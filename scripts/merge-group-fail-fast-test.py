#!/usr/bin/env python3
"""Tests for scripts/merge-group-fail-fast.py, against a recorded fake of the GitHub API.

The cases hold the two ways this can go wrong in each direction. It must cancel at the first
failed or timed-out job and when its group's ref is gone. It must not cancel for a cancelled job,
for its own job or ci-ok, for one 404 (a ref read can blip), or for a ref read that failed with
anything but 404, because an unread ref and a deleted one must not act alike. And it must report
a run it could never read as unjudged (exit 2), never as clean. A rate limit is waited out and
judges nothing. And the fail_fast job must run exactly this file's text while checking nothing
out; ``--write-inline`` writes that text into ci.yml.

Usage: uv run python scripts/merge-group-fail-fast-test.py [--write-inline]
Exit 0 when every case holds; 1 on a summary of failures.
"""

from __future__ import annotations

import contextlib
import email.message
import http.client
import importlib.util
import io
import os
import subprocess
import sys
import urllib.error
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path
from typing import Any
from unittest import mock

HERE = Path(__file__).resolve().parent
SOURCE = HERE / "merge-group-fail-fast.py"
WORKFLOW = HERE.parent / ".github" / "workflows" / "ci.yml"
OPEN = "          python3 -B - watch <<'PY'\n"
CLOSE = "          PY\n"
SPEC = importlib.util.spec_from_file_location("merge_group_fail_fast", SOURCE)
assert SPEC and SPEC.loader
FF = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = FF
SPEC.loader.exec_module(FF)

REPO, RUN, ME = "probityai/agent-evidence-vectors", "42", "fail_fast"
REF = "refs/heads/gh-readonly-queue/main/pr-767-1ab5db764216f36b3fc97db37aa5c20a188ab088"


def job(name: str, status: str = "in_progress", conclusion: str | None = None) -> dict[str, Any]:
    return {"name": name, "status": status, "conclusion": conclusion}


class FakeAPI:
    """Serves one scripted jobs list and one ref status per poll, and records every call."""

    def __init__(
        self,
        polls: Sequence[list[dict[str, Any]] | None],
        refs: list[int] | None = None,
        cancel_status: int = 202,
    ) -> None:
        self.polls, self.refs, self.cancel_status = polls, refs or [], cancel_status
        self.calls: list[tuple[str, str]] = []
        self.n_jobs = self.n_ref = 0

    def __call__(self, method: str, url: str) -> tuple[int, Any, Mapping[str, str]]:
        self.calls.append((method, url))
        if method == "POST":
            return self.cancel_status, None, {}
        if "/git/ref/" in url:
            status = self.refs[min(self.n_ref, len(self.refs) - 1)] if self.refs else 200
            self.n_ref += 1
            return status, None, {}
        jobs = self.polls[min(self.n_jobs, len(self.polls) - 1)]
        self.n_jobs += 1
        return (200, {"jobs": jobs}, {}) if jobs is not None else (502, None, {})

    @property
    def cancelled(self) -> bool:
        return any(m == "POST" for m, _ in self.calls)


def run(api: FakeAPI) -> tuple[int, list[str]]:
    said: list[str] = []
    code = FF.watch(api, REPO, RUN, ME, REF, sleep=lambda _s: None, say=said.append)
    return code, said


CASES: list[Callable[[], None]] = []


def case(fn: Callable[[], None]) -> Callable[[], None]:
    CASES.append(fn)
    return fn


@case
def the_first_failed_job_cancels_the_run() -> None:
    api = FakeAPI(
        [
            [job("ci__go"), job(ME)],
            [job("ci__go"), job("ci__python", "completed", "failure"), job(ME)],
        ]
    )
    code, said = run(api)
    assert code == 0 and api.cancelled, (code, said)
    assert ("POST", f"{FF.API}/repos/{REPO}/actions/runs/{RUN}/cancel") in api.calls
    assert "ci__python concluded failure" in said[-1], said


@case
def a_timed_out_job_cancels_the_run() -> None:
    code, said = run(FakeAPI([[job("ci__go", "completed", "timed_out"), job(ME)]]))
    assert code == 0 and "timed_out" in said[-1], said


@case
def a_clean_run_ends_without_a_cancel() -> None:
    done = [
        job("ci__go", "completed", "success"),
        job("parts / x", "completed", "skipped"),
        job(ME),
        job("ci-ok"),
    ]
    api = FakeAPI([[job("ci__go"), job(ME)], done])
    code, said = run(api)
    assert code == 0 and not api.cancelled and "no failure" in said[-1], said


@case
def a_cancelled_job_ci_ok_and_this_job_are_not_first_failures() -> None:
    jobs = [
        job("ci__go", "completed", "cancelled"),
        job("ci-ok", "completed", "failure"),
        job("parts / ci-ok", "completed", "failure"),
        job(ME, "in_progress", "failure"),
        job("ci__python", "completed", "success"),
    ]
    assert FF.decide(jobs, ME) == ("done", "2 other jobs finished with no failure")
    assert FF.decide([job(ME)], ME) == ("wait", ""), "a run with no other job yet is still starting"


@case
def a_dropped_group_is_cancelled_after_two_404s_only() -> None:
    api = FakeAPI([[job("ci__go"), job(ME)]], refs=[404, 404])
    code, said = run(api)
    assert code == 0 and api.cancelled and "dropped this group" in said[-1], said
    assert api.n_ref == 2
    blip = FakeAPI(
        [
            [job("ci__go"), job(ME)],
            [job("ci__go"), job(ME)],
            [job("ci__go", "completed", "success"), job(ME)],
        ],
        refs=[404, 200, 404],
    )
    code, said = run(blip)
    assert code == 0 and not blip.cancelled, said


@case
def an_unread_ref_is_not_a_dropped_group() -> None:
    api = FakeAPI(
        [[job("ci__go"), job(ME)]] * 4 + [[job("ci__go", "completed", "success"), job(ME)]],
        refs=[502, 0, 403, 500, 502],
    )
    code, said = run(api)
    assert code == 0 and not api.cancelled, said


@case
def a_run_that_cannot_be_read_is_not_judged_clean() -> None:
    api = FakeAPI([None])
    code, said = run(api)
    assert code == 2 and not api.cancelled and "not judged" in said[-1], said
    assert api.n_jobs == FF.MAX_UNREAD
    recovers = FakeAPI([None, None, [job("ci__go", "completed", "failure"), job(ME)]])
    code, _ = run(recovers)
    assert code == 0 and recovers.cancelled


@case
def a_refused_cancel_exits_2_and_a_finishing_run_is_fine() -> None:
    code, said = run(FakeAPI([[job("ci__go", "completed", "failure")]], cancel_status=403))
    assert code == 2 and "answered 403" in said[-1], said
    code, _ = run(FakeAPI([[job("ci__go", "completed", "failure")]], cancel_status=409))
    assert code == 0


@case
def every_page_of_jobs_is_read() -> None:
    first = [job(f"j{i}", "completed", "success") for i in range(100)]
    pages = {1: first, 2: [job("late", "completed", "failure")]}

    def fetch(method: str, url: str) -> tuple[int, Any, Mapping[str, str]]:
        if method == "POST":
            return 202, None, {}
        page = int(url.rsplit("page=", 1)[1])
        return 200, {"jobs": pages[page]}, {}

    jobs = FF.run_jobs(fetch, REPO, RUN)
    assert jobs is not None and len(jobs) == 101
    assert FF.decide(jobs, ME)[0] == "cancel"
    assert (
        FF.run_jobs(
            lambda m, u: (200, {"jobs": first}, {}) if u.endswith("&page=1") else (500, None, {}),
            REPO,
            RUN,
        )
        is None
    )
    assert FF.run_jobs(lambda m, u: (200, ["not", "a", "dict"], {}), REPO, RUN) is None
    # A page whose jobs list is missing, null or malformed is unread, never an empty page.
    for body in ({}, {"jobs": None}, {"jobs": "x"}, {"jobs": [job("a"), "not a job"]}):
        assert FF.run_jobs(lambda m, u, b=body: (200, b, {}), REPO, RUN) is None, body
    code, said = run(FakeAPI([None]))
    malformed = FakeAPI([[job(ME)]])
    malformed.__class__ = type(
        "NoJobsKey",
        (FakeAPI,),
        {
            "__call__": lambda self, m, u: (
                (200, {}, {}) if "/jobs" in u else FakeAPI.__call__(self, m, u)
            )
        },
    )
    code, said = run(malformed)
    assert code == 2 and not malformed.cancelled and "not judged" in said[-1], said
    endless = FF.run_jobs(lambda m, u: (200, {"jobs": first}, {}), REPO, RUN)
    assert endless is None, "a listing that never ends must be unread, not looped on"


@case
def http_returns_status_and_body_and_never_raises() -> None:
    class Resp(io.BytesIO):
        status = 200
        headers: dict[str, str] = {}

        def __enter__(self) -> Resp:
            return self

        def __exit__(self, *exc: object) -> None:
            return None

    with mock.patch("urllib.request.urlopen", return_value=Resp(b'{"jobs": []}')) as opened:
        assert FF.http("GET", "https://api.github.com/x", "t") == (200, {"jobs": []}, {})
        req = opened.call_args.args[0]
        assert req.get_header("Authorization") == "Bearer t" and req.get_method() == "GET"
    with mock.patch("urllib.request.urlopen", return_value=Resp(b"")):
        assert FF.http("POST", "https://api.github.com/x", "t") == (200, None, {})
    err = urllib.error.HTTPError("https://api.github.com/x", 404, "nf", {}, None)  # type: ignore[arg-type]
    with mock.patch("urllib.request.urlopen", side_effect=err):
        assert FF.http("GET", "https://api.github.com/x", "t") == (404, None, {})
    limited = urllib.error.HTTPError(
        "https://api.github.com/x",
        403,
        "limit",
        {"Retry-After": "90"},  # type: ignore[arg-type]
        io.BytesIO(b'{"message": "You have exceeded a secondary rate limit."}'),
    )
    with mock.patch("urllib.request.urlopen", side_effect=limited):
        status, body, headers = FF.http("GET", "https://api.github.com/x", "t")
        assert status == 403 and headers == {"retry-after": "90"}, headers
        assert "secondary rate limit" in body["message"], body
    with mock.patch("urllib.request.urlopen", side_effect=urllib.error.URLError("down")):
        assert FF.http("GET", "https://api.github.com/x", "t") == (0, None, {})


@case
def main_needs_the_runner_environment() -> None:
    quiet = contextlib.redirect_stderr(io.StringIO())
    with quiet, mock.patch.dict(os.environ, {}, clear=True):
        assert FF.main(["x", "watch"]) == 2
        assert FF.main(["x"]) == 2
    # A bad command line prints the usage even with no docstring (python -OO sets it to None).
    for bad_argv in ([], ["bogus"], ["watch", "extra"]):
        for doc in (FF.__doc__, None):
            err = io.StringIO()
            with contextlib.redirect_stderr(err), mock.patch.object(FF, "__doc__", doc):
                assert FF.main(["x", *bad_argv]) == 2
            assert "merge-group-fail-fast.py watch" in err.getvalue(), (bad_argv, doc)
    env = {
        "GITHUB_TOKEN": "t",
        "GITHUB_REPOSITORY": REPO,
        "GITHUB_RUN_ID": RUN,
        "GITHUB_REF": REF,
        "FAIL_FAST_JOB": ME,
    }
    seen: list[tuple[Any, ...]] = []

    def fake_watch(fetch: Any, *args: Any) -> int:
        seen.append(args)
        return 0

    with mock.patch.dict(os.environ, env, clear=True), mock.patch.object(FF, "watch", fake_watch):
        assert FF.main(["x", "watch"]) == 0
    assert seen == [(REPO, RUN, ME, REF)], seen


NOW = 1_000_000.0
PRIMARY: tuple[int, Any, dict[str, str]] = (
    403,
    None,
    {"x-ratelimit-remaining": "0", "x-ratelimit-reset": str(int(NOW) + 600)},
)
SECONDARY: tuple[int, Any, dict[str, str]] = (429, None, {"retry-after": "120"})
NAMED: tuple[int, Any, dict[str, str]] = (
    403,
    {"message": "You have exceeded a secondary rate limit."},
    {},
)
# A permission refusal carries the x-ratelimit headers every answer carries.
FORBIDDEN: tuple[int, Any, dict[str, str]] = (
    403,
    {"message": "Resource not accessible by integration"},
    {"x-ratelimit-remaining": "900", "x-ratelimit-reset": str(int(NOW) + 600)},
)


@case
def a_rate_limit_names_its_wait_and_a_plain_refusal_is_no_limit() -> None:
    for reply, wait in ((PRIMARY, 601.0), (SECONDARY, 120.0), (NAMED, float(FF.POLL_S))):
        assert FF.rate_limit_wait(reply, NOW) == wait, (reply, FF.rate_limit_wait(reply, NOW))
    for reply in (
        FORBIDDEN,
        (429, None, {}),
        (403, None, {}),
        (404, None, {"retry-after": "9"}),
        (200, None, {"x-ratelimit-remaining": "0"}),
        (502, None, {}),
    ):
        assert FF.rate_limit_wait(reply, NOW) is None, reply
    # A wait is never shorter than a poll, never longer than the hour, whatever the header says.
    for value, wait in (
        ("1", FF.POLL_S),
        ("999999", FF.MAX_WAIT_S),
        ("soon", FF.POLL_S),
        ("nan", FF.POLL_S),
        ("-5", FF.POLL_S),
        ("inf", FF.MAX_WAIT_S),
    ):
        assert FF.rate_limit_wait((429, None, {"retry-after": value}), NOW) == wait, value
    assert FF.rate_limit_wait((403, None, {"x-ratelimit-remaining": "0"}), NOW) == FF.POLL_S


class Limited(FakeAPI):
    """Answers the calls that match WHERE with REPLY the first TIMES times."""

    def __init__(
        self,
        where: str,
        reply: tuple[int, Any, dict[str, str]],
        times: int,
        polls: Sequence[list[dict[str, Any]] | None],
        refs: list[int] | None = None,
    ) -> None:
        super().__init__(polls, refs)
        self.where, self.reply, self.times = where, reply, times

    def __call__(self, method: str, url: str) -> tuple[int, Any, Mapping[str, str]]:
        matched = (
            method == "POST" if self.where == "POST" else self.where in url and method == "GET"
        )
        if matched and self.times > 0:
            self.times -= 1
            self.calls.append(("LIMITED " + method, url))
            return self.reply
        return super().__call__(method, url)


def slept_run(api: FakeAPI) -> tuple[int, list[str], list[float]]:
    said: list[str] = []
    slept: list[float] = []
    code = FF.watch(api, REPO, RUN, ME, REF, sleep=slept.append, say=said.append, now=lambda: NOW)
    return code, said, slept


@case
def a_limited_jobs_read_is_waited_out_and_never_unread_or_clean() -> None:
    done = [[job("ci__go", "completed", "success"), job(ME)]]
    for reply, wait in ((PRIMARY, 601.0), (SECONDARY, 120.0), (NAMED, 60.0)):
        times = FF.MAX_UNREAD * 3
        api = Limited("/jobs", reply, times, done)
        code, said, slept = slept_run(api)
        assert code == 0 and "no failure" in said[-1] and not api.cancelled, (reply, code, said)
        assert slept == [wait] * times, (reply, slept[:3])
        assert api.n_jobs == 1, "nothing is judged until an answered read"


@case
def a_plain_403_stays_unread_and_ends_unjudged() -> None:
    api = Limited("/jobs", FORBIDDEN, 10_000, [[job(ME)]])
    code, said, slept = slept_run(api)
    assert code == 2 and "not judged" in said[-1] and not api.cancelled, (code, said)
    assert slept == [FF.POLL_S] * (FF.MAX_UNREAD - 1), slept


@case
def a_limited_ref_read_neither_counts_as_gone_nor_as_there() -> None:
    api = Limited("/git/ref/", PRIMARY, 3, [[job("ci__go"), job(ME)]], refs=[404, 404])
    code, said, slept = slept_run(api)
    assert code == 0 and api.cancelled and api.n_ref == 2, (code, said, api.n_ref)
    assert slept == [601.0] * 3 + [FF.POLL_S], slept


@case
def a_limited_cancel_is_asked_again() -> None:
    api = Limited("POST", SECONDARY, 2, [[job("ci__go", "completed", "failure"), job(ME)]])
    code, said, slept = slept_run(api)
    assert code == 0 and api.cancelled and slept == [120.0, 120.0], (code, said, slept)


@case
def the_watcher_polls_once_a_minute() -> None:
    # Two job pages and one ref read a poll, two groups at once, within 1,000 requests an hour.
    assert FF.POLL_S >= 60 and 3 * 2 * 3600 / FF.POLL_S <= 500


@case
def a_reply_cut_off_mid_body_is_unread_never_a_crash() -> None:
    class Cut(io.BytesIO):
        status = 200
        headers: dict[str, str] = {}

        def __enter__(self) -> Cut:
            return self

        def __exit__(self, *exc: object) -> None:
            return None

        def read(self, *args: object) -> bytes:
            raise http.client.IncompleteRead(b"{")

    for broken in (http.client.IncompleteRead(b""), http.client.BadStatusLine("x")):
        with mock.patch("urllib.request.urlopen", side_effect=broken):
            assert FF.http("GET", "https://api.github.com/x", "t") == (0, None, {}), broken
    with mock.patch("urllib.request.urlopen", return_value=Cut()):
        assert FF.http("GET", "https://api.github.com/x", "t") == (0, None, {})
    headers = email.message.Message()
    headers["Retry-After"] = "90"
    refused = urllib.error.HTTPError("https://api.github.com/x", 403, "cut", headers, Cut())
    with mock.patch("urllib.request.urlopen", side_effect=refused):
        assert FF.http("GET", "https://api.github.com/x", "t") == (403, None, {"retry-after": "90"})


def inline_script(text: str) -> str:
    """The script the fail_fast step feeds to python3, without the block's indentation."""
    block = text.split(OPEN, 1)[1].split("\n" + CLOSE, 1)[0] + "\n"
    return "".join(
        line[10:] if line.startswith(" " * 10) else line for line in block.splitlines(keepends=True)
    )


def write_inline() -> None:
    text = WORKFLOW.read_text(encoding="utf-8")
    assert text.count(OPEN) == 1, "ci.yml holds no single inline watcher"
    head, rest = text.split(OPEN, 1)
    tail = rest.split("\n" + CLOSE, 1)[1]
    body = "".join(
        " " * 10 + line if line.strip() else "\n"
        for line in SOURCE.read_text(encoding="utf-8").splitlines(keepends=True)
    )
    WORKFLOW.write_text(head + OPEN + body + CLOSE + tail, encoding="utf-8")


@case
def the_fail_fast_job_runs_this_file_and_checks_nothing_out() -> None:
    import yaml

    jobs = yaml.safe_load(WORKFLOW.read_text(encoding="utf-8"))["jobs"]
    steps = jobs["fail_fast"]["steps"]
    assert len(steps) == 1 and "uses" not in steps[0], steps
    assert jobs["fail_fast"]["permissions"] == {"actions": "write", "contents": "read"}
    run = steps[0]["run"]
    assert run.startswith("python3 -B - watch <<'PY'\n") and run.rstrip().endswith("\nPY"), run[:80]
    assert "${{" not in run, "GitHub would rewrite an expression inside the script"
    body = run.split("<<'PY'\n", 1)[1].rsplit("PY", 1)[0]
    assert body == SOURCE.read_text(encoding="utf-8"), (
        "the step differs from the file; run merge-group-fail-fast-test.py --write-inline"
    )
    assert inline_script(WORKFLOW.read_text(encoding="utf-8")) == body
    # The step as the runner runs it, with no runner environment, refuses to judge.
    env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin")}
    done = subprocess.run(
        ["bash", "-c", run.replace("python3", sys.executable, 1)],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert done.returncode == 2 and "not run" in done.stderr, done


@case
def no_job_that_may_cancel_runs_checks_code_out() -> None:
    import yaml

    jobs = yaml.safe_load(WORKFLOW.read_text(encoding="utf-8"))["jobs"]
    holding = {
        name: job
        for name, job in jobs.items()
        if (job.get("permissions") or {}).get("actions") == "write"
    }
    assert set(holding) == {"fail_fast"}, sorted(holding)


def main(argv: Sequence[str] = ()) -> int:
    if list(argv) == ["--write-inline"]:
        write_inline()
        print("wrote the fail_fast step from scripts/merge-group-fail-fast.py")
        return 0
    failed = []
    for fn in CASES:
        try:
            with contextlib.redirect_stdout(io.StringIO()):
                fn()
        except AssertionError as exc:
            failed.append(f"FAIL {fn.__name__}: {exc}")
            continue
        print(f"ok   {fn.__name__}")
    for line in failed:
        print(line)
    print(f"merge-group-fail-fast: {len(CASES) - len(failed)} of {len(CASES)} cases hold")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
