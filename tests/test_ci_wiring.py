"""Every root script test is run by a workflow step, or is listed here with the board row that owns it.

A test no workflow runs proves nothing: scripts/secret-scan-allowlist-test.py sat unrun for fifteen days while two
allowlist entries passed any 44-character value under issuerKey or holderKey in every path, and four more root
script tests were found with no step that runs them. A mention is not a run: a test named only in a lint or
type-check list, or in a comment, is still unwired.
"""

from __future__ import annotations

import re
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
WORKFLOWS = ROOT / ".github" / "workflows"
SCRIPT_TEST = re.compile(r"scripts/(?:[^/]+-test|test_[^/]+|[^/]+_test)\.py")
RUNNER = re.compile(r"\b(?:python3?|pytest)\b")
LINT_ONLY = re.compile(r"\b(?:mypy|ruff|pyright|black|flake8|actionlint)\b")

# A root script test that no workflow runs yet, each with the board row that owns wiring it. The table must
# equal the set of unwired tests: an entry whose test is now run is stale and fails too.
UNWIRED_WITH_ROW: dict[str, str] = {}


def _script_tests() -> set[str]:
    done = subprocess.run(["git", "ls-files", "-z", "--", "scripts/"], cwd=ROOT, capture_output=True,
                          check=True)
    names = (name.decode("utf-8") for name in done.stdout.split(b"\0") if name)
    return {name for name in names if SCRIPT_TEST.fullmatch(name)}


def _run_lines_of(text: str) -> list[str]:
    """Every line of `text` that runs an interpreter or pytest, with its comment cut off."""
    lines = []
    for raw in text.splitlines():
        code = raw.split(" #", 1)[0]
        if code.lstrip().startswith("#") or LINT_ONLY.search(code) or not RUNNER.search(code):
            continue
        lines.append(code)
    return lines


def _run_lines() -> list[str]:
    return [line for workflow in sorted(WORKFLOWS.glob("*.yml"))
            for line in _run_lines_of(workflow.read_text(encoding="utf-8"))]


def _unwired(tests: set[str], lines: list[str]) -> set[str]:
    return {
        test for test in tests
        if not any(re.search(r"(?<![\w./-])(?:\./)?" + re.escape(test) + r"(?![\w.-])", line)
                   for line in lines)
    }


def test_every_script_test_is_run_by_a_workflow_or_listed_with_a_row() -> None:
    unwired = _unwired(_script_tests(), _run_lines())
    assert unwired == set(UNWIRED_WITH_ROW), {
        "run by no workflow and not listed": sorted(unwired - set(UNWIRED_WITH_ROW)),
        "listed but now run (drop the entry)": sorted(set(UNWIRED_WITH_ROW) - unwired),
    }
    for test, row in UNWIRED_WITH_ROW.items():
        assert re.fullmatch(r"[A-Z][A-Z0-9-]+", row), f"{test}: {row!r} is not a board row id"


def test_a_mention_in_a_lint_list_or_a_comment_is_not_a_run() -> None:
    tests = {"scripts/a-test.py", "scripts/test_b.py", "scripts/c_test.py", "scripts/d-test.py"}
    text = (
        "        run: uv run mypy scripts/a-test.py\n"
        "      #     python3 scripts/test_b.py\n"
        "        run: python3 scripts/c_test.py --selftest\n"
        "        run: python3 scripts/d-test.py.bak\n"
        "      - name: scripts/d-test.py proves the thing\n"
    )
    unwired = _unwired(tests, _run_lines_of(text))
    assert unwired == {"scripts/a-test.py", "scripts/test_b.py", "scripts/d-test.py"}


def test_the_test_pattern_finds_every_naming_form() -> None:
    for name in ("scripts/x-test.py", "scripts/test_x.py", "scripts/x_test.py"):
        assert SCRIPT_TEST.fullmatch(name), name
    for name in ("scripts/x.py", "scripts/sub/x-test.py", "scripts/testx.py", "tests/test_x.py"):
        assert not SCRIPT_TEST.fullmatch(name), name
