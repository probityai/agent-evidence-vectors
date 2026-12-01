#!/usr/bin/env python3
"""Cancel a merge-group CI run at its first failed job, or once GitHub has dropped its group.

Usage: see USAGE below (kept out of the docstring so ``python -OO`` still prints it).

WHY THIS EXISTS. The required check is ci-ok, which waits for every job of the run. A merge group
whose first job failed after five minutes still held its runners until the slowest job finished,
on a plan that runs 20 jobs at once across the organisation: from 14 to 28 Nov 2026, nine in ten
agent-evidence-vectors merge groups had a failed run, 3.3 failed group runs per queue drop, and a
failed run's p90 was 54 minutes. The merge queue removes
the entry as soon as ci-ok fails, so ending the run at the first failure frees the runners and
lets the queue rebuild the groups behind it an hour sooner.

A group GitHub has already dropped (its gh-readonly-queue ref deleted, because a group ahead
failed or merged) is tested for nobody, and the run is cancelled as well.

WHAT COUNTS. A job other than this one and ci-ok whose conclusion is failure or timed_out. A
cancelled job is not a first failure (a cancel is what this script does, and a cancel by hand
already ends the run). A ref read that fails for any reason but 404 is not a dropped group: an
unread ref and a deleted one must not act alike, so only two 404s in a row cancel.

RATE LIMITS. The run's token has an hourly budget for the whole repository, and a run lists two
pages of jobs, so the watcher polls once a minute. A 403 or 429 that GitHub marks as a rate limit
(``retry-after``, ``x-ratelimit-remaining: 0``, or a message naming a rate limit) is waited out
until the time GitHub gives. It is neither an unread poll nor a clean one: nothing is judged
while waiting, and a limit that outlasts the job's timeout ends the job red. Any other 403 is
an unread answer.

WHERE IT RUNS. The fail_fast job checks nothing out: this file's text is the step's script in
ci.yml, because every commit a merge group offers a checkout holds unmerged code (its own head,
and base_sha, which for a stacked group is the head of the entry ahead).
scripts/merge-group-fail-fast-test.py holds the two texts identical and rewrites the step with
``--write-inline``.

Exit 0 when every other job finished with no failure, or after it asked GitHub to cancel the run
(the run then ends cancelled and ci-ok fails); 2 when the API could not be read for
MAX_UNREAD polls in a row, or the cancel was refused. Standard library only.
"""

from __future__ import annotations

import json
import os
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable, Mapping
from http.client import HTTPException
from typing import Any

USAGE = """\
    merge-group-fail-fast.py watch      run inside the fail_fast job of ci.yml (merge_group only)"""
API = "https://api.github.com"
POLL_S = 60
MAX_UNREAD = 15
# GitHub's primary limit resets within the hour; no single wait is longer than that.
MAX_WAIT_S = 3600
# A run has about 100 jobs; a listing longer than this is a fault, not a run.
MAX_PAGES = 10
FAILED = frozenset({"failure", "timed_out"})
IGNORED = ("ci-ok",)

# (status, body, headers with lower-case names) of one API call; status 0 when nothing answered.
Reply = tuple[int, Any, Mapping[str, str]]
Fetch = Callable[[str, str], Reply]


class RateLimited(Exception):
    """GitHub refused a call for its rate; ``wait`` is how long it asks the caller to hold off."""

    def __init__(self, wait: float) -> None:
        super().__init__(wait)
        self.wait = wait


def rate_limit_wait(reply: Reply, now: float) -> float | None:
    """Seconds to wait when REPLY is a rate limit, else None.

    Every answer carries x-ratelimit headers, a plain permission refusal included, so their
    presence alone is no limit.
    """
    status, body, headers = reply
    if status not in (403, 429):
        return None
    message = str(body.get("message", "")) if isinstance(body, dict) else ""
    try:
        if "retry-after" in headers:
            wait = float(headers["retry-after"])
        elif headers.get("x-ratelimit-remaining") == "0":
            wait = float(headers["x-ratelimit-reset"]) - now + 1
        elif "rate limit" in message.lower():
            wait = float(POLL_S)
        else:
            return None
    except (KeyError, ValueError):
        wait = float(POLL_S)
    # `wait != wait` is a NaN header.
    return float(POLL_S) if wait != wait else min(max(wait, float(POLL_S)), float(MAX_WAIT_S))


def call(fetch: Fetch, method: str, url: str, now: Callable[[], float]) -> tuple[int, Any]:
    """One API call's (status, body); a rate limit raises, so no caller can read it as data."""
    reply = fetch(method, url)
    wait = rate_limit_wait(reply, now())
    if wait is not None:
        raise RateLimited(wait)
    return reply[0], reply[1]


def decide(jobs: list[dict[str, Any]], me: str) -> tuple[str, str]:
    """('cancel', why), ('done', why) or ('wait', '') for one read of the run's jobs."""
    others = [
        j for j in jobs if j.get("name") != me and not str(j.get("name", "")).endswith(IGNORED)
    ]
    failed = sorted(
        (str(j.get("name")), str(j.get("conclusion")))
        for j in others
        if j.get("conclusion") in FAILED
    )
    if failed:
        return "cancel", f"{failed[0][0]} concluded {failed[0][1]}"
    if others and all(j.get("status") == "completed" for j in others):
        return "done", f"{len(others)} other jobs finished with no failure"
    return "wait", ""


def lower_names(headers: Any) -> dict[str, str]:
    return {str(k).lower(): str(v) for k, v in headers.items()} if headers else {}


def http(method: str, url: str, token: str) -> Reply:
    req = urllib.request.Request(
        url,
        method=method,
        headers={
            "Authorization": f"Bearer {token}",
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
            "User-Agent": "merge-group-fail-fast",
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:  # noqa: S310 -- fixed https host
            raw = resp.read()
            return resp.status, json.loads(raw) if raw else None, lower_names(resp.headers)
    except urllib.error.HTTPError as exc:
        # The error's body names a secondary rate limit, which no header need show.
        try:
            body = json.loads(exc.read() or b"null")
        except (OSError, HTTPException, ValueError, AttributeError, KeyError):
            body = None
        return exc.code, body, lower_names(exc.headers)
    except (OSError, HTTPException, ValueError):
        # HTTPException: a reply cut off mid-body or a broken status line, which is no OSError.
        return 0, None, {}


def run_jobs(
    fetch: Fetch, repo: str, run_id: str, now: Callable[[], float] = time.time
) -> list[dict[str, Any]] | None:
    """Every job of the run's latest attempt, or None when any page could not be read."""
    jobs: list[dict[str, Any]] = []
    page = 1
    while True:
        status, body = call(
            fetch,
            "GET",
            f"{API}/repos/{repo}/actions/runs/{run_id}/jobs?filter=latest&per_page=100&page={page}",
            now,
        )
        if status != 200 or not isinstance(body, dict):
            return None
        # A page without a jobs list is unread, never an empty page: an empty read would reset
        # the unread count and let a malformed answer wait out the whole run as if it were clean.
        batch = body.get("jobs")
        if not isinstance(batch, list) or not all(isinstance(j, dict) for j in batch):
            return None
        jobs += batch
        if len(batch) < 100:
            return jobs
        page += 1
        if page > MAX_PAGES:
            return None


def watch(
    fetch: Fetch,
    repo: str,
    run_id: str,
    me: str,
    ref: str,
    sleep: Callable[[float], None] = time.sleep,
    say: Callable[[str], None] = print,
    now: Callable[[], float] = time.time,
) -> int:
    unread, gone = 0, 0
    ref_url = (
        f"{API}/repos/{repo}/git/ref/{urllib.parse.quote(ref.removeprefix('refs/'), safe='/')}"
    )
    while True:
        try:
            jobs = run_jobs(fetch, repo, run_id, now)
            if jobs is None:
                unread += 1
                if unread >= MAX_UNREAD:
                    say(
                        f"could not read the jobs of run {run_id} {unread} times in a row; "
                        "not judged"
                    )
                    return 2
            else:
                unread = 0
                verdict, why = decide(jobs, me)
                if verdict == "done":
                    say(why)
                    return 0
                if verdict == "cancel":
                    return cancel(fetch, repo, run_id, why, say, now)
            status, _ = call(fetch, "GET", ref_url, now)
            gone = gone + 1 if status == 404 else 0
            if gone >= 2:
                why = f"the merge queue dropped this group ({ref} is gone)"
                return cancel(fetch, repo, run_id, why, say, now)
        except RateLimited as limit:
            say(f"GitHub rate limit; waiting {limit.wait:.0f} s before reading again")
            sleep(limit.wait)
            continue
        sleep(POLL_S)


def cancel(
    fetch: Fetch,
    repo: str,
    run_id: str,
    why: str,
    say: Callable[[str], None],
    now: Callable[[], float] = time.time,
) -> int:
    status, _ = call(fetch, "POST", f"{API}/repos/{repo}/actions/runs/{run_id}/cancel", now)
    if status in (202, 409):
        # 409: the run is already finishing or cancelled; either way it ends now.
        say(f"cancelled run {run_id}: {why}")
        return 0
    say(f"asked to cancel run {run_id} ({why}) and GitHub answered {status}")
    return 2


def main(argv: list[str]) -> int:
    if argv[1:] != ["watch"]:
        print(USAGE, file=sys.stderr)
        return 2
    env = os.environ
    token = env.get("GITHUB_TOKEN", "")
    missing = [
        k
        for k in (
            "GITHUB_TOKEN",
            "GITHUB_REPOSITORY",
            "GITHUB_RUN_ID",
            "GITHUB_REF",
            "FAIL_FAST_JOB",
        )
        if not env.get(k)
    ]
    if missing:
        print(f"merge-group-fail-fast: not run, {', '.join(missing)} unset", file=sys.stderr)
        return 2
    return watch(
        lambda m, u: http(m, u, token),
        env["GITHUB_REPOSITORY"],
        env["GITHUB_RUN_ID"],
        env["FAIL_FAST_JOB"],
        env["GITHUB_REF"],
    )


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
