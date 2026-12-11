#!/usr/bin/env python3
"""Refuse a jcs-admit Python wheel that is built and published but never tested on its own platform.

jcs-admit-python-build.yml builds one abi3 wheel per platform (seven in all on main and on a
release). crate-jcs-admit.yml's python-wheel-test installs each built wheel alone and runs the
binding's suite against it. A wheel with no test leg reaches PyPI untested: before this check
the macOS x86_64 wheel and both musllinux wheels were such wheels. Both matrices hold a
`fromJSON(<pull request arm> || <full arm>)` list; only the full arm builds all seven.

Rules, each a refusal:
  1. Every wheel the full build arm makes has a test leg of the full test arm that names it.
  2. A leg is on the platform of its wheel: a macOS wheel on a macOS runner (macos-x86_64 on an
     Intel one), a musllinux wheel in an Alpine image on a runner of its architecture, a
     manylinux or Windows wheel on a runner of its operating system and architecture.
  3. The pull request arm of the test matrix names no macOS runner, so a pull request takes no
     macOS slot (the free plan runs five at a time).

Exit 0 when the matrices are sound, 1 on a finding, 2 when a file could not be read.
Usage: python3 scripts/jcs-admit-python-wheel-coverage.py [--workflows DIR]
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
DEFAULT_DIR = HERE.parent / ".github" / "workflows"
BUILD_FILE = "jcs-admit-python-build.yml"
TEST_FILE = "crate-jcs-admit.yml"
ARMS = re.compile(r"'(\[[^']*\])'")
# The runner a wheel must be tested on, by wheel family: (operating system prefix, architecture).
ARM_RUNNERS = {"ubuntu-24.04-arm", "ubuntu-24.04-arm64"}


def arms_of(text: str, key: str) -> tuple[list[dict], list[dict]]:
    """The (pull request arm, full arm) lists of the `include: ${{ fromJSON(...) }}` after `key`."""
    start = text.index(key)
    line = next(
        (ln for ln in text[start:].splitlines() if "include:" in ln and "fromJSON" in ln), None
    )
    if line is None:
        raise ValueError(f"no fromJSON include after {key!r}")
    found = [json.loads(m) for m in ARMS.findall(line)]
    if len(found) != 2:
        raise ValueError(f"expected a pull request arm and a full arm, found {len(found)}")
    return found[0], found[1]


def runner_ok(wheel: str, leg: dict) -> str | None:
    """None when the leg tests the wheel on its own platform, else why not."""
    runner, image = str(leg.get("runner", "")), str(leg.get("image", ""))
    arm = runner in ARM_RUNNERS
    if wheel.startswith("macos-x86_64"):
        return None if runner == "macos-15-intel" else f"needs macos-15-intel, has {runner}"
    if wheel.startswith("macos-aarch64"):
        return (
            None
            if runner in {"macos-latest", "macos-15"}
            else f"needs an Apple silicon runner, has {runner}"
        )
    if wheel.startswith("windows-"):
        return None if runner.startswith("windows-") else f"needs a Windows runner, has {runner}"
    if wheel.startswith("musllinux-"):
        if "alpine" not in image:
            return "needs an Alpine image"
        want_arm = wheel.endswith("aarch64")
        return (
            None if arm == want_arm and runner.startswith("ubuntu-") else f"wrong runner {runner}"
        )
    if wheel.startswith("manylinux-"):
        want_arm = wheel.endswith("aarch64")
        return (
            None
            if arm == want_arm and runner.startswith("ubuntu-") and not image
            else f"wrong runner {runner}"
        )
    return f"unknown wheel family {wheel}"


def check(build_text: str, test_text: str) -> list[str]:
    found: list[str] = []
    try:
        _, built = arms_of(build_text, "python-wheels:")
        pr_tests, full_tests = arms_of(test_text, "python-wheel-test:")
    except (ValueError, json.JSONDecodeError) as exc:
        return [f"could not read the wheel matrices: {exc}"]
    names = [str(leg["name"]) for leg in built]
    tested: dict[str, list[dict]] = {}
    for leg in full_tests:
        tested.setdefault(str(leg["wheel"]), []).append(leg)
    for name in names:
        legs = tested.get(name, [])
        if not legs:
            found.append(f"wheel {name} is built and published but has no test leg")
            continue
        if not any(runner_ok(name, leg) is None for leg in legs):
            reasons = "; ".join(str(runner_ok(name, leg)) for leg in legs)
            found.append(f"wheel {name} has no test leg on its own platform: {reasons}")
    for wheel in tested:
        if wheel not in names:
            found.append(f"test leg for {wheel}, which the build does not make")
    for leg in pr_tests:
        if str(leg.get("runner", "")).startswith("macos-"):
            found.append(f"the pull request arm of the test matrix takes a macOS runner: {leg}")
    return found


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--workflows", type=Path, default=DEFAULT_DIR)
    args = ap.parse_args(argv)
    try:
        build = (args.workflows / BUILD_FILE).read_text(encoding="utf-8")
        test = (args.workflows / TEST_FILE).read_text(encoding="utf-8")
    except OSError as exc:
        print(f"could not read the workflows: {exc}", file=sys.stderr)
        return 2
    findings = check(build, test)
    for f in findings:
        print(f"FINDING: {f}")
    print(f"checked the wheel matrices, {len(findings)} findings")
    return 1 if findings else 0


if __name__ == "__main__":
    sys.exit(main())
