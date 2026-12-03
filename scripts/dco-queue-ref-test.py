#!/usr/bin/env python3
"""The merge-queue branch parse in dco.yml reads a pull request number only from a well-formed queue ref.

dco.yml reads the pull request number of a merge-queue entry from its branch,
gh-readonly-queue/<base>/pr-<n>-<40-hex base sha>, with one sed expression in
its run step. The parse stays in the workflow, not in dco-check.sh, because the
merge-queue run checks the script out from the base commit: a new script option
would be absent there until it had landed. This test runs the exact expression
the workflow holds against the refs GitHub writes and against near misses, so a
malformed ref yields no number (the step then fails, nothing verified) and
never another pull request's number.

Exit 0 when every case holds, 1 on a failed case, 2 when the expression cannot
be read from the workflow.
"""

from __future__ import annotations

import re
import shutil
import subprocess
import sys
from pathlib import Path

import yaml

HERE = Path(__file__).resolve().parent
WORKFLOW = HERE.parent / ".github" / "workflows" / "dco.yml"
SED = re.compile(r"sed -n '([^']+)'")

SHA = "c3de9571354bcaa9c7c45c6184758cdd096e169b"
CASES: list[tuple[str, str, str]] = [
    (f"refs/heads/gh-readonly-queue/main/pr-791-{SHA}", "791", "the ref GitHub writes"),
    (f"refs/heads/gh-readonly-queue/release/pr-7-{SHA}", "7", "another base branch"),
    (f"refs/heads/gh-readonly-queue/main/pr-0-{SHA}", "", "pull request zero"),
    (f"refs/heads/gh-readonly-queue/main/pr-0791-{SHA}", "", "a leading zero"),
    (f"refs/heads/gh-readonly-queue/main/pr-791-{SHA[:-1]}", "", "a 39-hex sha"),
    (f"refs/heads/gh-readonly-queue/main/pr-791-{SHA}0", "", "a 41-hex sha"),
    (f"refs/heads/gh-readonly-queue/main/pr-791-{SHA.upper()}", "", "upper-case hex"),
    (f"refs/heads/gh-readonly-queue/main/pr-791-{SHA} ", "", "a trailing space"),
    (f" refs/heads/gh-readonly-queue/main/pr-791-{SHA}", "", "a leading space"),
    (f"refs/heads/gh-readonly-queue/main/pr-791-{SHA}\n", "791", "a trailing newline is the line end"),
    (f"refs/heads/gh-readonly-queue/main/pr-791-{SHA}\npr-5", "791", "a second line is never read as the number"),
    (f"refs/heads/gh-readonly-queue/a/b/pr-791-{SHA}", "", "a base with a slash"),
    (f"refs/heads/other/main/pr-791-{SHA}", "", "a branch outside the queue"),
    (f"refs/heads/gh-readonly-queue/main/pr-791-{SHA}/pr-5-{SHA}", "", "a nested queue ref"),
    (f"refs/heads/gh-readonly-queue/main/pr--1-{SHA}", "", "a negative number"),
    (f"refs/heads/gh-readonly-queue/main/pr-٧٩١-{SHA}", "", "non-ASCII digits"),
    ("", "", "an empty ref"),
]


def expression() -> str:
    doc = yaml.safe_load(WORKFLOW.read_text(encoding="utf-8"))
    steps = doc["jobs"]["dco"]["steps"]
    found = [m.group(1) for s in steps for m in SED.finditer(str(s.get("run", "")))]
    if len(found) != 1:
        raise ValueError(f"expected one sed expression in {WORKFLOW.name}, found {len(found)}")
    return found[0]


def parse(expr: str, ref: str) -> str:
    # The workflow pipes `printf '%s\n' "$QUEUE_REF"` into sed and keeps every printed line.
    out = subprocess.run(
        ["sed", "-n", expr], input=ref + "\n", capture_output=True, text=True, check=True
    )
    return out.stdout.strip("\n")


def main() -> int:
    if shutil.which("sed") is None:
        print("sed is not installed; nothing was verified", file=sys.stderr)
        return 2
    try:
        expr = expression()
    except (OSError, KeyError, TypeError, ValueError, yaml.YAMLError) as exc:
        print(f"could not read the queue-ref parse: {exc}", file=sys.stderr)
        return 2
    failed = 0
    for ref, want, label in CASES:
        got = parse(expr, ref)
        # A multi-line ref prints one line per matching line; the workflow then
        # holds a value with a newline, which gh api refuses. Only a single
        # line equal to `want` passes.
        if got == want:
            print(f"ok    {label}")
        else:
            print(f"FAIL  {label}: expected {want!r}, got {got!r}")
            failed = 1
    print("dco-queue-ref-test: " + ("FAILED" if failed else "ok"))
    return failed


if __name__ == "__main__":
    sys.exit(main())
