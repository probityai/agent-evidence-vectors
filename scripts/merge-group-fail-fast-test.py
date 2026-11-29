#!/usr/bin/env python3
"""Tests for scripts/merge-group-fail-fast.py, against a recorded fake of the GitHub API.

The cases hold the two ways this can go wrong in each direction. It must cancel at the first
failed or timed-out job and when its group's ref is gone. It must not cancel for a cancelled job,
for its own job or ci-ok, for one 404 (a ref read can blip), or for a ref read that failed with
anything but 404, because an unread ref and a deleted one must not act alike. And it must report
a run it could never read as unjudged (exit 2), never as clean.

Usage: python3 scripts/merge-group-fail-fast-test.py
Exit 0 when every case holds; 1 on a summary of failures.
"""

from __future__ import annotations

import contextlib
import importlib.util
import io
import os
import sys
import urllib.error
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import Any
from unittest import mock

HERE = Path(__file__).resolve().parent
SPEC = importlib.util.spec_from_file_location(
    "merge_group_fail_fast", HERE / "merge-group-fail-fast.py"
)
assert SPEC and SPEC.loader
FF = importlib.util.module_from_spec(SPEC)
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

    def __call__(self, method: str, url: str) -> tuple[int, Any]:
        self.calls.append((method, url))
        if method == "POST":
            return self.cancel_status, None
        if "/git/ref/" in url:
            status = self.refs[min(self.n_ref, len(self.refs) - 1)] if self.refs else 200
            self.n_ref += 1
            return status, None
        jobs = self.polls[min(self.n_jobs, len(self.polls) - 1)]
        self.n_jobs += 1
        return (200, {"jobs": jobs}) if jobs is not None else (502, None)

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

    def fetch(method: str, url: str) -> tuple[int, Any]:
        if method == "POST":
            return 202, None
        page = int(url.rsplit("page=", 1)[1])
        return 200, {"jobs": pages[page]}

    jobs = FF.run_jobs(fetch, REPO, RUN)
    assert jobs is not None and len(jobs) == 101
    assert FF.decide(jobs, ME)[0] == "cancel"
    assert (
        FF.run_jobs(
            lambda m, u: (200, {"jobs": first}) if u.endswith("&page=1") else (500, None), REPO, RUN
        )
        is None
    )
    assert FF.run_jobs(lambda m, u: (200, ["not", "a", "dict"]), REPO, RUN) is None
    # A page whose jobs list is missing, null or malformed is unread, never an empty page.
    for body in ({}, {"jobs": None}, {"jobs": "x"}, {"jobs": [job("a"), "not a job"]}):
        assert FF.run_jobs(lambda m, u, b=body: (200, b), REPO, RUN) is None, body
    code, said = run(FakeAPI([None]))
    malformed = FakeAPI([[job(ME)]])
    malformed.__class__ = type(
        "NoJobsKey",
        (FakeAPI,),
        {
            "__call__": lambda self, m, u: (
                (200, {}) if "/jobs" in u else FakeAPI.__call__(self, m, u)
            )
        },
    )
    code, said = run(malformed)
    assert code == 2 and not malformed.cancelled and "not judged" in said[-1], said
    endless = FF.run_jobs(lambda m, u: (200, {"jobs": first}), REPO, RUN)
    assert endless is None, "a listing that never ends must be unread, not looped on"


@case
def http_returns_status_and_body_and_never_raises() -> None:
    class Resp(io.BytesIO):
        status = 200

        def __enter__(self) -> Resp:
            return self

        def __exit__(self, *exc: object) -> None:
            return None

    with mock.patch("urllib.request.urlopen", return_value=Resp(b'{"jobs": []}')) as opened:
        assert FF.http("GET", "https://api.github.com/x", "t") == (200, {"jobs": []})
        req = opened.call_args.args[0]
        assert req.get_header("Authorization") == "Bearer t" and req.get_method() == "GET"
    with mock.patch("urllib.request.urlopen", return_value=Resp(b"")):
        assert FF.http("POST", "https://api.github.com/x", "t") == (200, None)
    err = urllib.error.HTTPError("https://api.github.com/x", 404, "nf", {}, None)  # type: ignore[arg-type]
    with mock.patch("urllib.request.urlopen", side_effect=err):
        assert FF.http("GET", "https://api.github.com/x", "t") == (404, None)
    with mock.patch("urllib.request.urlopen", side_effect=urllib.error.URLError("down")):
        assert FF.http("GET", "https://api.github.com/x", "t") == (0, None)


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


def main() -> int:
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
    sys.exit(main())
