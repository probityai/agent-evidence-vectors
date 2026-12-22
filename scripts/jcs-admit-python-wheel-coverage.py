#!/usr/bin/env python3
"""Refuse a jcs-admit Python wheel that is built and published but never tested on its own platform.

jcs-admit-python-build.yml builds one abi3 wheel per platform (seven in all on a nightly run and
on a release): five in python-wheels and, only where macOS is allowed, the two macOS wheels in
python-wheels-macos. crate-jcs-admit.yml's python-wheel-test (five platforms) and
python-wheel-test-macos (both macOS wheels, in one Apple silicon job that runs the x86_64 one
under Rosetta 2) install each built wheel alone and run the binding's suite against it. A wheel
with no test leg reaches PyPI untested: before this check the macOS x86_64 wheel and both
musllinux wheels were such wheels. python-wheels and python-wheel-test hold a
`fromJSON(<pull request arm> || <full arm>)` list; the macOS test job holds a literal list of
legs, each naming the wheels it tests, space-separated, under "wheels" (the matrix takes only
scalar values).

Rules, each a refusal:
  1. Every wheel the full build arm makes has a test leg of the full test arm that names it.
  2. A leg is on the platform of its wheel: a macOS wheel on a macOS runner (macos-x86_64 on an
     Intel one, or on an Apple silicon one in a leg marked "rosetta" whose job runs it with
     `arch -x86_64`), a musllinux wheel in an Alpine image on a runner of its architecture, a
     manylinux or Windows wheel on a runner of its operating system and architecture.
  3. The pull request arm of the test matrix names no macOS runner, and every macOS job (the
     build and the test) is skipped on a pull request, a merge group and a push to main, so
     neither takes a macOS slot (the free plan runs five at a time).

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


MACOS_SKIP = ("pull_request", "merge_group", "push")


def macos_names(build_text: str) -> list[str]:
    """The macOS wheels python-wheels-macos uploads, from its upload-artifact names."""
    start = build_text.index("python-wheels-macos:")
    end = build_text.find("\n  python-sdist:", start)
    block = build_text[start : end if end != -1 else None]
    return re.findall(r"name: python-wheel-(macos-[a-z0-9_]+)", block)


def macos_test_include(test_text: str) -> list[dict]:
    """The literal include list of python-wheel-test-macos, as written."""
    start = test_text.index("python-wheel-test-macos:")
    line = next(
        (ln for ln in test_text[start:].splitlines() if ln.strip().startswith("include: [")), None
    )
    if line is None:
        raise ValueError("no literal include list after 'python-wheel-test-macos:'")
    legs: list[dict] = json.loads(line.split("include:", 1)[1])
    return legs


def macos_job_block(test_text: str) -> str:
    start = test_text.index("python-wheel-test-macos:")
    nxt = re.search(r"\n  [a-z0-9_-]+:\n", test_text[start + 1 :])
    return test_text[start : start + 1 + nxt.start() if nxt else None]


def macos_test_legs(test_text: str) -> list[dict]:
    """One leg per wheel of python-wheel-test-macos. A leg that tests several wheels (its
    space-separated "wheels") counts for each; a "rosetta" leg counts only when its job runs
    x86_64 code with `arch -x86_64`, the one way the steps can reach Rosetta 2."""
    rosetta_run = "arch -x86_64" in macos_job_block(test_text)
    legs: list[dict] = []
    for leg in macos_test_include(test_text):
        wheels = str(leg.get("wheels", leg.get("wheel", ""))).split()
        base = {k: v for k, v in leg.items() if k != "wheels"}
        if base.get("rosetta") and not rosetta_run:
            base["rosetta"] = False
        legs.extend(dict(base, wheel=w) for w in wheels)
    return legs


def macos_skip_findings(build_text: str, test_text: str) -> list[str]:
    found = []
    for label, text, key in (
        ("build", build_text, "python-wheels-macos:"),
        ("test", test_text, "python-wheel-test-macos:"),
    ):
        start = text.index(key)
        cond = next((ln for ln in text[start:].splitlines() if ln.strip().startswith("if:")), "")
        if not all(word in cond for word in MACOS_SKIP):
            found.append(
                f"the macOS {label} job does not skip a pull request, a merge group and a push"
            )
    return found


def runner_ok(wheel: str, leg: dict) -> str | None:
    """None when the leg tests the wheel on its own platform, else why not."""
    runner, image = str(leg.get("runner", "")), str(leg.get("image", ""))
    arm = runner in ARM_RUNNERS
    if wheel.startswith("macos-x86_64"):
        if runner == "macos-15-intel":
            return None
        if runner in {"macos-latest", "macos-15"} and leg.get("rosetta") is True:
            return None
        return f"needs macos-15-intel, or Rosetta 2 run with arch -x86_64, has {runner}"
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
        mac_names = macos_names(build_text)
        mac_tests = macos_test_legs(test_text)
        found.extend(macos_skip_findings(build_text, test_text))
    except (ValueError, json.JSONDecodeError) as exc:
        return [f"could not read the wheel matrices: {exc}"]
    names = [str(leg["name"]) for leg in built] + mac_names
    linux_tests = full_tests
    full_tests = full_tests + mac_tests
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
    for leg in pr_tests + linux_tests:
        if str(leg.get("runner", "")).startswith("macos-"):
            found.append(
                "the pull request arm or the Linux and Windows arm of the test matrix"
                f" takes a macOS runner: {leg}"
            )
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
