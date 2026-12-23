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


def mac_legs() -> list[dict]:
    return cov.macos_test_legs(TEST)


def with_mac_legs(legs: list[dict]) -> str:
    old = json.dumps(mac_legs(), separators=(",", ":"))
    assert old in TEST, "the real macOS legs must be compact JSON for this test to rewrite it"
    return TEST.replace(old, json.dumps(legs, separators=(",", ":")), 1)


def without(wheel: str) -> str:
    """TEST with every leg of `wheel` removed from whichever job holds it."""
    if wheel.startswith("macos-"):
        return with_mac_legs([leg for leg in mac_legs() if leg["wheel"] != wheel])
    return with_full_arm([leg for leg in full_test_arm() if leg["wheel"] != wheel])


FAILURES: list[str] = []


def case(label: str, got: list[str], want_words: tuple[str, ...]) -> None:
    ok = (not got) if not want_words else all(any(w in line for line in got) for w in want_words)
    print(("ok    " if ok else "FAIL  ") + label)
    if not ok:
        FAILURES.append(f"{label}: {got}")


def main() -> int:
    case("the real workflows are sound", cov.check(BUILD, TEST), ())
    built = [leg["name"] for leg in cov.arms_of(BUILD, "python-wheels:")[1]]
    built += cov.macos_names(BUILD)
    case("the full build arm makes seven wheels", [] if len(built) == 7 else ["not seven"], ())
    for wheel in ("macos-x86_64", "musllinux-x86_64", "musllinux-aarch64"):
        case(
            f"a missing {wheel} test leg is refused",
            cov.check(BUILD, without(wheel)),
            (f"wheel {wheel} is built and published but has no test leg",),
        )
    legs = full_test_arm()

    def mac_leg(wheel: str, **changes: str) -> str:
        return with_mac_legs(
            [dict(leg, **changes) if leg["wheel"] == wheel else leg for leg in mac_legs()]
        )

    case(
        "the macOS legs are one job on Apple silicon, x86_64 under Rosetta 2",
        [] if cov.macos_test_runner(TEST) in cov.APPLE_SILICON else ["not Apple silicon"],
        (),
    )
    case(
        "macos-x86_64 in an arm64 CPython on Apple silicon is refused",
        cov.check(
            BUILD, mac_leg("macos-x86_64", python="cpython-3.14-macos-aarch64-none", arch="arm64")
        ),
        ("macos-x86_64", "Rosetta 2"),
    )
    case(
        "a macOS leg whose CPython is not of its architecture is refused",
        cov.check(BUILD, mac_leg("macos-x86_64", python="cpython-3.14-macos-aarch64-none")),
        ("macOS leg macos-x86_64 names CPython", "macos-x86_64 has no test leg on its own"),
    )
    case(
        "a macOS leg with no architecture is refused",
        cov.check(
            BUILD,
            with_mac_legs(
                [{"wheel": "macos-x86_64", "python": "3.14"}]
                + [leg for leg in mac_legs() if leg["wheel"] != "macos-x86_64"]
            ),
        ),
        ("runs as no architecture", "macos-x86_64 has no test leg on its own"),
    )
    case(
        "a leg of the one macOS job that names its own runner is refused",
        cov.check(BUILD, mac_leg("macos-x86_64", runner="macos-latest")),
        ("names runner macos-latest",),
    )
    case(
        "a suite that does not run under the leg's architecture is refused",
        cov.check(BUILD, TEST.replace('arch -"$arch" "$py" -m pytest', '"$py" -m pytest', 1)),
        ('arch -"$arch"', "macos-x86_64 has no test leg on its own"),
    )
    case(
        "a macOS job that does not check platform.machine() is refused",
        cov.check(BUILD, TEST.replace('test "$got" = "$arch"', "true", 1)),
        ("platform.machine()", "macos-aarch64 has no test leg on its own"),
    )
    retry = "- if: steps.download_2.outcome == 'failure'\n"
    assert TEST.count(retry) == 2, "the macOS x86_64 retry must be the second download_2 retry"
    first = TEST.index(retry)
    no_retry = TEST[: first + 1] + TEST[first + 1 :].replace(retry, "- if: false\n", 1)
    case(
        "a macOS wheel downloaded with no retry is refused",
        cov.check(BUILD, no_retry),
        ("macOS leg macos-x86_64 is not downloaded into built/macos-x86_64 with one retry",),
    )
    case(
        "a macOS wheel the job does not download is refused",
        cov.check(BUILD, TEST.replace("path: built/macos-aarch64", "path: built", 2)),
        ("macOS leg macos-aarch64 is not downloaded",),
    )
    block = cov.job_block(TEST, "python-wheel-test-macos:")
    case(
        "the one macOS job on an Intel runner is refused for the aarch64 wheel",
        cov.check(
            BUILD,
            TEST.replace(
                block, block.replace("runs-on: macos-latest", "runs-on: macos-15-intel", 1), 1
            ),
        ),
        ("macos-aarch64", "Apple silicon"),
    )
    legs_line = next(ln for ln in TEST.splitlines() if ln.strip().startswith("MACOS_LEGS:"))

    def as_matrix(runners: dict[str, str]) -> str:
        matrix = [{"wheel": w, "runner": r, "python": "3.14"} for w, r in runners.items()]
        include = json.dumps(matrix, separators=(",", ":"))
        return TEST.replace(legs_line, f"      MATRIX_FORM: x\n        include: {include}", 1)

    case(
        "a matrix of macOS legs, each on its own runner, is still read",
        cov.check(
            BUILD, as_matrix({"macos-aarch64": "macos-latest", "macos-x86_64": "macos-15-intel"})
        ),
        (),
    )
    case(
        "a matrix leg of macos-x86_64 on Apple silicon, with no Rosetta proof, is refused",
        cov.check(
            BUILD, as_matrix({"macos-aarch64": "macos-latest", "macos-x86_64": "macos-latest"})
        ),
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
    mac_in_queue = legs + [{"wheel": "macos-aarch64", "runner": "macos-latest", "python": "3.14"}]
    case(
        "a macOS leg in the Linux and Windows arm is refused",
        cov.check(BUILD, with_full_arm(mac_in_queue)),
        ("takes a macOS runner",),
    )
    no_skip = TEST.replace("|| github.event_name == 'merge_group' ||", "||", 1)
    case(
        "a macOS test job that runs in the merge queue is refused",
        cov.check(BUILD, no_skip),
        ("macOS test job does not skip",),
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
