#!/usr/bin/env python3
"""Hold jcs-admit-python-wheel-coverage.py: it passes the real workflows and refuses each gap.

Run: python3 scripts/jcs-admit-python-wheel-coverage-test.py (exit 0 when every case holds).
"""

from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location(
    "coverage", HERE / "jcs-admit-python-wheel-coverage.py"
)
assert spec is not None and spec.loader is not None
cov = importlib.util.module_from_spec(spec)
spec.loader.exec_module(cov)

WF = HERE.parent / ".github" / "workflows"
BUILD = (WF / cov.BUILD_FILE).read_text(encoding="utf-8")
TEST = (WF / cov.TEST_FILE).read_text(encoding="utf-8")
ALPINE = "python:3.14-alpine"


def full_test_arm() -> list[dict]:
    return cov.arms_of(TEST, "python-wheel-test:")[1]


def with_full_arm(legs: list[dict]) -> str:
    old = json.dumps(full_test_arm(), separators=(",", ":"))
    assert old in TEST, "the real full arm must be compact JSON for this test to rewrite it"
    return TEST.replace(old, json.dumps(legs, separators=(",", ":")), 1)


def without(wheel: str, runner: str | None = None) -> list[dict]:
    return [
        leg
        for leg in full_test_arm()
        if not (leg["wheel"] == wheel and (runner is None or leg["runner"] == runner))
    ]


FAILURES: list[str] = []


def case(label: str, got: list[str], want_words: tuple[str, ...]) -> None:
    ok = (not got) if not want_words else all(any(w in line for line in got) for w in want_words)
    print(("ok    " if ok else "FAIL  ") + label)
    if not ok:
        FAILURES.append(f"{label}: {got}")


def main() -> int:
    case("the real workflows are sound", cov.check(BUILD, TEST), ())
    built = [leg["name"] for leg in cov.arms_of(BUILD, "python-wheels:")[1]]
    case("the full build arm makes seven wheels", [] if len(built) == 7 else ["not seven"], ())
    for wheel in ("macos-x86_64", "musllinux-x86_64", "musllinux-aarch64"):
        case(
            f"a missing {wheel} test leg is refused",
            cov.check(BUILD, with_full_arm(without(wheel))),
            (f"wheel {wheel} is built and published but has no test leg",),
        )
    legs = full_test_arm()
    wrong_intel = [
        dict(leg, runner="macos-latest") if leg["wheel"] == "macos-x86_64" else leg for leg in legs
    ]
    case(
        "macos-x86_64 on an Apple silicon runner is refused",
        cov.check(BUILD, with_full_arm(wrong_intel)),
        ("macos-x86_64", "macos-15-intel"),
    )
    no_image = [
        {k: v for k, v in leg.items() if k != "image"}
        if leg["wheel"].startswith("musllinux")
        else leg
        for leg in legs
    ]
    case(
        "a musllinux leg outside an Alpine image is refused",
        cov.check(BUILD, with_full_arm(no_image)),
        ("musllinux-x86_64", "Alpine"),
    )
    wrong_arch = [
        dict(leg, runner="ubuntu-latest") if leg["wheel"] == "musllinux-aarch64" else leg
        for leg in legs
    ]
    case(
        "musllinux-aarch64 on an x86_64 runner is refused",
        cov.check(BUILD, with_full_arm(wrong_arch)),
        ("musllinux-aarch64", "wrong runner"),
    )
    pr_old = json.dumps(cov.arms_of(TEST, "python-wheel-test:")[0], separators=(",", ":"))
    pr_mac = json.dumps(
        [{"wheel": "macos-aarch64", "runner": "macos-latest", "python": "3.14"}],
        separators=(",", ":"),
    )
    case(
        "a macOS leg in the pull request arm is refused",
        cov.check(BUILD, TEST.replace(pr_old, pr_mac, 1)),
        ("pull request arm",),
    )
    extra = legs + [{"wheel": "freebsd-x86_64", "runner": "ubuntu-latest", "python": "3.14"}]
    case(
        "a test leg for a wheel nobody builds is refused",
        cov.check(BUILD, with_full_arm(extra)),
        ("freebsd-x86_64",),
    )
    case(
        "an unreadable matrix is a finding, not a pass",
        cov.check("name: x\n", TEST),
        ("could not read",),
    )
    for line in FAILURES:
        print(line, file=sys.stderr)
    return 1 if FAILURES else 0


if __name__ == "__main__":
    sys.exit(main())
