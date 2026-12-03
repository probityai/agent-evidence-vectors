#!/usr/bin/env python3
"""dco.yml reads a queue entry's pull request number only from a ref into the default branch.

dco.yml reads the pull request number of a merge-queue entry from its branch,
gh-readonly-queue/<default branch>/pr-<n>-<40-hex base sha>, in the run step
that then hands over to dco-check.sh. The parse stays in the workflow, not in
dco-check.sh, because the merge-queue run checks the script out from the base
commit: a new script option would be absent there until it had landed. This
test runs that step's whole script, as the workflow holds it, with `bash` on
PATH replaced by a stub that prints the pull request number it is handed, so
a malformed ref, or a queue for another branch, yields no number (the step
fails, nothing verified) and never another pull request's number.

Exit 0 when every case holds, 1 on a failed case, 2 when the step cannot be
read from the workflow.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

import yaml

HERE = Path(__file__).resolve().parent
WORKFLOW = HERE.parent / ".github" / "workflows" / "dco.yml"
STEP = "Check the sign-off on every commit"

SHA = "c3de9571354bcaa9c7c45c6184758cdd096e169b"
CASES: list[tuple[str, str, str]] = [
    (f"refs/heads/gh-readonly-queue/main/pr-791-{SHA}", "791", "the ref GitHub writes"),
    (f"refs/heads/gh-readonly-queue/release/pr-7-{SHA}", "", "a queue for another branch"),
    (f"refs/heads/gh-readonly-queue/Main/pr-7-{SHA}", "", "the default branch in another case"),
    (f"refs/heads/gh-readonly-queue/main/pr-0-{SHA}", "", "pull request zero"),
    (f"refs/heads/gh-readonly-queue/main/pr-0791-{SHA}", "", "a leading zero"),
    (f"refs/heads/gh-readonly-queue/main/pr-791-{SHA[:-1]}", "", "a 39-hex sha"),
    (f"refs/heads/gh-readonly-queue/main/pr-791-{SHA}0", "", "a 41-hex sha"),
    (f"refs/heads/gh-readonly-queue/main/pr-791-{SHA.upper()}", "", "upper-case hex"),
    (f"refs/heads/gh-readonly-queue/main/pr-791-{SHA} ", "", "a trailing space"),
    (f" refs/heads/gh-readonly-queue/main/pr-791-{SHA}", "", "a leading space"),
    (f"refs/heads/gh-readonly-queue/main/pr-791-{SHA}\n", "791", "a trailing newline"),
    (f"refs/heads/gh-readonly-queue/main/pr-791-{SHA}\npr-5", "791", "a second line is not read"),
    (f"refs/heads/gh-readonly-queue/a/b/pr-791-{SHA}", "", "a base with a slash"),
    (f"refs/heads/other/main/pr-791-{SHA}", "", "a branch outside the queue"),
    (f"refs/heads/gh-readonly-queue/main/pr-791-{SHA}/pr-5-{SHA}", "", "a nested queue ref"),
    (f"refs/heads/gh-readonly-queue/main/pr--1-{SHA}", "", "a negative number"),
    (f"refs/heads/gh-readonly-queue/main/pr-٧٩١-{SHA}", "", "non-ASCII digits"),
    ("", "", "an empty ref"),
]


# (default branch, ref, expected number, label): the queue segment is compared
# with the default branch as a literal string, never as a pattern.
DEFAULT_CASES: list[tuple[str, str, str, str]] = [
    (
        "trunk",
        f"refs/heads/gh-readonly-queue/trunk/pr-7-{SHA}",
        "7",
        "a default branch named trunk",
    ),
    (
        "trunk",
        f"refs/heads/gh-readonly-queue/main/pr-7-{SHA}",
        "",
        "main when the default is trunk",
    ),
    ("ma.n", f"refs/heads/gh-readonly-queue/main/pr-7-{SHA}", "", "a dot is not a wildcard"),
    ("m*", f"refs/heads/gh-readonly-queue/main/pr-7-{SHA}", "", "a star is not a glob"),
    ("", f"refs/heads/gh-readonly-queue/main/pr-7-{SHA}", "", "no default branch"),
    ("", f"refs/heads/gh-readonly-queue//pr-7-{SHA}", "", "no default branch, empty segment"),
]


def step_script() -> str:
    doc = yaml.safe_load(WORKFLOW.read_text(encoding="utf-8"))
    found = [s["run"] for s in doc["jobs"]["dco"]["steps"] if s.get("name") == STEP]
    if len(found) != 1 or not isinstance(found[0], str):
        raise ValueError(f"expected one step named {STEP!r} in {WORKFLOW.name}, found {len(found)}")
    return found[0]


def parse(script: str, stub_dir: str, ref: str, default: str) -> str | None:
    """The number the step hands to dco-check.sh, or None when the step refuses."""
    env = {
        "PATH": stub_dir + os.pathsep + os.environ.get("PATH", ""),
        "PR": "",
        "QUEUE_REF": ref,
        "DCO_DEFAULT_BRANCH": default,
        "REPO": "owner/repo",
        "DCO_EXPECT_HEAD": "",
    }
    bash = shutil.which("bash")
    assert bash is not None
    out = subprocess.run([bash, "-c", script], env=env, capture_output=True, text=True, check=False)
    if out.returncode != 0:
        return None
    return out.stdout


def main() -> int:
    if shutil.which("sed") is None or shutil.which("bash") is None:
        print("sed or bash is not installed; nothing was verified", file=sys.stderr)
        return 2
    try:
        script = step_script()
    except (OSError, KeyError, TypeError, ValueError, yaml.YAMLError) as exc:
        print(f"could not read the queue-ref parse: {exc}", file=sys.stderr)
        return 2
    failed = 0
    with tempfile.TemporaryDirectory() as stub_dir:
        stub = Path(stub_dir) / "bash"
        # The step ends with `exec bash .github/scripts/dco-check.sh "$REPO" "$PR"`.
        stub.write_text("#!/bin/sh\nprintf '%s' \"$3\"\n", encoding="utf-8")
        stub.chmod(0o755)
        cases = [("main", ref, want, label) for ref, want, label in CASES] + DEFAULT_CASES
        for default, ref, want, label in cases:
            got = parse(script, stub_dir, ref, default)
            # A refusal (no number) must stop the step; a number must reach
            # dco-check.sh exactly.
            ok = got is None if want == "" else got == want
            if ok:
                print(f"ok    {label}")
            else:
                print(f"FAIL  {label}: expected {want!r}, got {got!r}")
                failed = 1
    print("dco-queue-ref-test: " + ("FAILED" if failed else "ok"))
    return failed


if __name__ == "__main__":
    sys.exit(main())
