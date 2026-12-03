#!/usr/bin/env python3
"""Each guard of the default-branch refusal is held by a test that fails without it.

The refusal lives in three places: dco.yml's first step, base_is_default in
dco-check.sh, and the read checks of dco-judges.sh. For each guard this test
copies the four files and their tests into a scratch tree, removes or bends
the guard (a mutant), and runs the tests there. A mutant whose tests still
pass is a guard no test holds. The unmutated copy must pass first, and a
mutant whose text no longer occurs is reported, never silently skipped.

Exit 0 when every mutant is killed, 1 when one survives, 2 when the
unmutated copy fails or a mutant no longer applies.
"""

from __future__ import annotations

import re
import shutil
import subprocess
import sys
import tempfile
from collections.abc import Callable
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
FILES = [
    ".github/workflows/dco.yml",
    ".github/workflows/dco-judges.yml",
    ".github/scripts/dco-check.sh",
    ".github/scripts/dco-judges.sh",
    "scripts/dco-workflow-test.py",
    "scripts/dco-queue-ref-test.py",
]
TESTS = [
    ["bash", ".github/scripts/dco-check.sh", "--selftest"],
    ["bash", ".github/scripts/dco-judges.sh", "--selftest"],
    [sys.executable, "-B", "scripts/dco-workflow-test.py"],
    [sys.executable, "-B", "scripts/dco-queue-ref-test.py"],
]

STEP0 = re.compile(
    r"      # The first step, with no condition:.*?(?=      - uses: actions/checkout@)", re.S
)
CHECKOUT = re.compile(r"      - uses: actions/checkout@.*?(?=      - name: Self-test)", re.S)
BASE_CALL = (
    "  # Only a pull request into the default branch is judged, and the refusal\n"
    "  # comes before anything is fetched.\n"
    '  base_is_default "$pr_json" || return 2\n'
)
FETCH_END = (
    '    echo "::error::could not fetch the commits of $repo#$pr; nothing was verified"\n'
    "    return 2\n  fi\n"
)


def drop_step0(text: str) -> str:
    return STEP0.sub("", text, count=1)


def move_step0(text: str) -> str:
    step = STEP0.search(text)
    checkout = CHECKOUT.search(text)
    if step is None or checkout is None:
        return text
    return text[: step.start()] + checkout.group(0) + step.group(0) + text[checkout.end() :]


MARKER = re.compile(
    r"      # pull_request.base.sha is refreshed only.*?(?=      - name: Self-test)", re.S
)
SELFTEST = re.compile(r"      - name: Self-test the sign-off rule\n.*?\n\n", re.S)


def drop_marker(text: str) -> str:
    return MARKER.sub("", text, count=1)


def marker_after_selftest(text: str) -> str:
    step = MARKER.search(text)
    if step is None:
        return text
    rest = text[: step.start()] + text[step.end() :]
    selftest = SELFTEST.search(rest)
    if selftest is None:
        return text
    return rest[: selftest.end()] + step.group(0) + rest[selftest.end() :]


def call_after_fetch(text: str) -> str:
    if BASE_CALL not in text or FETCH_END not in text:
        return text
    return text.replace(BASE_CALL, "", 1).replace(
        FETCH_END, FETCH_END + '  base_is_default "$pr_json" || return 2\n', 1
    )


def sub(old: str, new: str) -> Callable[[str], str]:
    return lambda text: text.replace(old, new, 1)


# (label, file, mutation)
MUTANTS: list[tuple[str, str, Callable[[str], str]]] = [
    ("drop the refusal step", ".github/workflows/dco.yml", drop_step0),
    ("move the refusal step after the checkout", ".github/workflows/dco.yml", move_step0),
    ("drop the judge-marker step", ".github/workflows/dco.yml", drop_marker),
    (
        "move the judge-marker step after the self-test",
        ".github/workflows/dco.yml",
        marker_after_selftest,
    ),
    (
        "skip the job with if: false",
        ".github/workflows/dco.yml",
        sub("    name: dco/sign-off\n", "    name: dco/sign-off\n    if: false\n"),
    ),
    (
        "continue-on-error on the refusal step",
        ".github/workflows/dco.yml",
        sub("        id: base\n", "        id: base\n        continue-on-error: true\n"),
    ),
    (
        "invert the comparison",
        ".github/workflows/dco.yml",
        sub('[ "$got" != "$want" ]', '[ "$got" = "$want" ]'),
    ),
    (
        "drop the refs/heads/ strip",
        ".github/workflows/dco.yml",
        sub('got="${QUEUE_BASE_REF#refs/heads/}"; fi', 'got="$QUEUE_BASE_REF"; fi'),
    ),
    (
        "drop edited from the pull_request types",
        ".github/workflows/dco.yml",
        sub("[opened, synchronize, reopened, edited]", "[opened, synchronize, reopened]"),
    ),
    (
        "drop the queue segment check",
        ".github/workflows/dco.yml",
        sub('*) PR="" ;;', "*) ;;"),
    ),
    (
        "base_is_default accepts two empty values",
        ".github/scripts/dco-check.sh",
        sub(
            'if [ -n "$ref" ] && [ -n "$want" ] && [ "$ref" = "$want" ]',
            'if [ "$ref" = "$want" ]',
        ),
    ),
    (
        "base_is_default anchors with ^ and $",
        ".github/scripts/dco-check.sh",
        sub(r'test("\\A[A-Za-z0-9._/-]+\\z")', 'test("^[A-Za-z0-9._/-]+$")'),
    ),
    ("check_pr refuses after the fetch", ".github/scripts/dco-check.sh", call_after_fetch),
    (
        "dco-judges takes a failed read for an empty one",
        ".github/scripts/dco-judges.sh",
        sub(
            'branches=$(list_branches "$repo"); then',
            'branches=$(list_branches "$repo" || true); then',
        ),
    ),
    (
        "dco-judges does not require the default branch in the list",
        ".github/scripts/dco-judges.sh",
        sub('if [ "$seen_default" != 1 ]; then', "if false; then"),
    ),
]


def run_tests(tree: Path) -> bool:
    """True when every test passes in TREE."""
    for argv in TESTS:
        got = subprocess.run(argv, cwd=tree, capture_output=True, text=True, check=False)
        if got.returncode != 0:
            return False
    return True


def copy_tree(dest: Path) -> None:
    for rel in FILES:
        target = dest / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(ROOT / rel, target)


def main() -> int:
    with tempfile.TemporaryDirectory() as scratch:
        base = Path(scratch) / "base"
        copy_tree(base)
        if not run_tests(base):
            print("FAIL  the unmutated copy does not pass its own tests; nothing was verified")
            return 2
        print("ok    the unmutated copy passes")
        survived = stale = 0
        for i, (label, rel, mutate) in enumerate(MUTANTS):
            tree = Path(scratch) / f"m{i}"
            copy_tree(tree)
            path = tree / rel
            before = path.read_text(encoding="utf-8")
            after = mutate(before)
            if after == before:
                print(f"STALE {label}: the mutant no longer applies to {rel}")
                stale += 1
                continue
            path.write_text(after, encoding="utf-8")
            if run_tests(tree):
                print(f"FAIL  {label}: survived")
                survived += 1
            else:
                print(f"ok    {label}: killed")
    print(f"dco-mutation-test: {len(MUTANTS)} mutants, {survived} survived, {stale} stale")
    if stale:
        return 2
    return 1 if survived else 0


if __name__ == "__main__":
    sys.exit(main())
