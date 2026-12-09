#!/usr/bin/env python3
"""Run the `changes` job's selector from .github/workflows/ci.yml on planted events.

The selector decides which checks a run starts. A merge-train/* pull request must start only
the cheap tier (the CHEAP list), because the merge queue runs the whole suite on the same tree;
a merge group must still start every check its diff selects, and a CHEAP list that names a
check the workflow does not hold must stop the run rather than select nothing. The selector is
read out of the workflow and run as written, so this cannot drift from what CI runs.

Usage: python3 scripts/ci-select-test.py
Exit 0 when every case holds; 1 on a summary of failures.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

import yaml

ROOT = Path(__file__).resolve().parent.parent
WORKFLOW = ROOT / ".github" / "workflows" / "ci.yml"


def selector() -> tuple[str, dict[str, str]]:
    step = next(
        s
        for s in yaml.safe_load(WORKFLOW.read_text())["jobs"]["changes"]["steps"]
        if s.get("id") == "select"
    )
    body = step["run"].split("<<'PY'\n", 1)[1].rsplit("\nPY", 1)[0]
    return body, {k: str(v) for k, v in step["env"].items()}


def select(event: str, **env: str) -> tuple[int, dict[str, bool], str]:
    body, base = selector()
    with tempfile.TemporaryDirectory() as tmp:
        out = Path(tmp) / "out"
        out.touch()
        values = {
            **base,
            "EVENT": event,
            "CRON": "",
            "BASE": "",
            "HEAD": "",
            "REF": "refs/heads/x",
            **env,
            "GITHUB_OUTPUT": str(out),
        }
        done = subprocess.run(
            [sys.executable, "-c", body],
            env={**os.environ, **values},
            capture_output=True,
            text=True,
            cwd=ROOT,
            check=False,
        )
        text = out.read_text()
    run = json.loads(text.split("run=", 1)[1]) if "run=" in text else {}
    return done.returncode, run, done.stdout + done.stderr


def main() -> int:
    failed: list[str] = []
    _, env = selector()
    filters: dict[str, Any] = json.loads(env["FILTERS"])
    cheap = set(json.loads(env["CHEAP"]))

    code, run, log = select("pull_request")
    want = {k for k, v in filters.items() if v["pr"] and k in cheap}
    if code != 0 or {k for k, v in run.items() if v} != want or set(run) != set(filters):
        failed.append(
            f"a merge-train pull request selected {sorted(k for k, v in run.items() if v)}, "
            f"not the cheap tier {sorted(want)} (exit {code}): {log[-300:]}"
        )
    if not want or len(want) != len(cheap):
        failed.append(
            f"the cheap tier {sorted(cheap)} is not every one a pull-request check: {sorted(want)}"
        )

    code, run, log = select("merge_group")
    every = {k for k, v in filters.items() if v["pr"]}
    if code != 0 or {k for k, v in run.items() if v} != every:
        failed.append(
            "a merge group with an unreadable base did not select every check "
            f"(exit {code}): {log[-300:]}"
        )

    code, run, log = select("pull_request", CHEAP='["secret_scan", "no_such_check"]')
    if code == 0 or run or "no_such_check" not in log:
        failed.append(f"a CHEAP list naming an unknown check did not stop the run (exit {code})")

    for line in failed:
        print("FAIL", line)
    print(f"ci select: {len(failed)} failure(s) over 3 planted events")
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
