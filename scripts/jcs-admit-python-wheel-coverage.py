#!/usr/bin/env python3
"""Refuse a jcs-admit Python wheel that is built and published but never tested on its own platform.

jcs-admit-python-build.yml builds one abi3 wheel per platform (seven in all on a nightly run and
on a release): five in python-wheels and, only where macOS is allowed, the two macOS wheels in
python-wheels-macos. crate-jcs-admit.yml's python-wheel-test (five platforms) and
python-wheel-test-macos (the two macOS wheels) install each built wheel alone and run the
binding's suite against it. A wheel with no test leg reaches PyPI untested: before this check
the macOS x86_64 wheel and both musllinux wheels were such wheels. python-wheels and
python-wheel-test hold a `fromJSON(<pull request arm> || <full arm>)` list. The macOS test job
is one job on one runner, so a run asks for one macOS runner for both wheels; its legs are the
literal list in its MACOS_LEGS env (wheel, CPython, architecture), which its steps run. A
literal `include: [...]` matrix of legs, each on its own runner, is read too.

Rules, each a refusal:
  1. Every wheel the full build arm makes has a test leg of the full test arm that names it.
  2. A leg is on the platform of its wheel: a macOS wheel on a macOS runner of its architecture,
     or the macOS x86_64 wheel on Apple silicon in an x86_64 CPython under Rosetta 2 (below);
     a musllinux wheel in an Alpine image on a runner of its architecture; a manylinux or
     Windows wheel on a runner of its operating system and architecture.
  3. The pull request arm of the test matrix names no macOS runner, and every macOS job (the
     build and the test) is skipped on a pull request, a merge group and a push to main, so
     neither takes a macOS slot (the free plan runs five at a time).
  4. In the one macOS test job, each leg's architecture is its wheel's and its CPython's
     (`cpython-3.N-macos-<aarch64|x86_64>-none`), each leg's wheel is downloaded into its own
     directory with one retry, and the steps read MACOS_LEGS and run the suite under the leg's
     architecture (`arch -"$arch"`) after checking `platform.machine()`. Only then does an
     x86_64 leg on Apple silicon count as tested on its own platform.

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


MACOS_JOB = "python-wheel-test-macos:"
APPLE_SILICON = {"macos-latest", "macos-15"}
# The architecture a macOS wheel, and so its leg, runs as: platform.machine() and the tag suffix.
MACOS_ARCH = {"macos-aarch64": "arm64", "macos-x86_64": "x86_64"}
MACOS_CPYTHON = re.compile(r"cpython-3\.\d+-macos-(aarch64|x86_64)-none")
LEGS_ENV = re.compile(r"^\s+MACOS_LEGS: '(\[[^']*\])'\s*$", re.M)
# The steps that make the job's legs real: they read MACOS_LEGS, prove each CPython's
# architecture and run the suite under it.
LEG_STEPS = (
    'os.environ["MACOS_LEGS"]',
    'got=$(arch -"$arch" "$RUNNER_TEMP/venv-$wheel/bin/python" -c "import platform; '
    'print(platform.machine())")',
    'test "$got" = "$arch"',
    'arch -"$arch" "$py" -m pytest crates/jcs-admit/python/tests',
)


def job_block(text: str, key: str) -> str:
    """The lines of the job `key` (two-space indent), up to the next job."""
    start = text.index(f"\n  {key}\n") + 1
    end = re.search(r"\n  \S", text[start + 1 :])
    return text[start : start + 1 + end.start() if end else None]


def macos_test_legs(test_text: str) -> list[dict]:
    """The legs of python-wheel-test-macos as written: its MACOS_LEGS list, else its literal
    `include: [...]` matrix."""
    block = job_block(test_text, MACOS_JOB)
    env = LEGS_ENV.search(block)
    if env:
        folded: list[dict] = json.loads(env.group(1))
        return folded
    line = next((ln for ln in block.splitlines() if ln.strip().startswith("include: [")), None)
    if line is None:
        raise ValueError(f"no MACOS_LEGS list and no literal include list after {MACOS_JOB!r}")
    legs: list[dict] = json.loads(line.split("include:", 1)[1])
    return legs


def macos_test_runner(test_text: str) -> str:
    """The one runner of python-wheel-test-macos when its legs are MACOS_LEGS, else ""."""
    block = job_block(test_text, MACOS_JOB)
    if not LEGS_ENV.search(block):
        return ""
    found = re.search(r"^    runs-on:\s*(\S+)\s*$", block, re.M)
    if found is None:
        raise ValueError(f"{MACOS_JOB!r} holds MACOS_LEGS but no fixed runs-on label")
    return found.group(1)


def downloaded_with_retry(block: str, wheel: str) -> bool:
    """Whether the job downloads python-wheel-<wheel> into built/<wheel>, then once more on a
    failure of that first try."""
    artifact = r"uses: actions/download-artifact@[0-9a-f]{40}[^\n]*\n"
    target = rf"\s+name: python-wheel-{re.escape(wheel)}\n\s+path: built/{re.escape(wheel)}\n"
    first = re.search(
        rf"- id: (\w+)\n\s+{artifact}\s+continue-on-error: true\n\s+with:\n{target}", block
    )
    if first is None:
        return False
    retry = rf"- if: steps\.{first.group(1)}\.outcome == 'failure'\n\s+{artifact}\s+with:\n{target}"
    return re.search(retry, block[first.end() :]) is not None


def folded_findings(test_text: str, legs: list[dict], runner: str) -> tuple[list[str], set[str]]:
    """(Rule 4's findings for the one macOS test job, the wheels whose legs it proves)."""
    block = job_block(test_text, MACOS_JOB)
    found: list[str] = []
    steps_ok = all(s in block for s in LEG_STEPS)
    if not steps_ok:
        found.append(
            "the macOS test job does not read MACOS_LEGS, check each CPython's platform.machine()"
            ' and run the suite under the leg\'s architecture (arch -"$arch")'
        )
    proven: set[str] = set()
    for leg in legs:
        wheel, arch = str(leg.get("wheel", "")), str(leg.get("arch", ""))
        py = MACOS_CPYTHON.fullmatch(str(leg.get("python", "")))
        py_arch = {"aarch64": "arm64", "x86_64": "x86_64"}.get(py.group(1)) if py else None
        problems = []
        if "runner" in leg:
            problems.append(f"names runner {leg['runner']}, but every leg runs on {runner}")
        if MACOS_ARCH.get(wheel) != arch:
            problems.append(f"runs as {arch or 'no architecture'}, not its wheel's")
        if py_arch != arch:
            problems.append(f"names CPython {leg.get('python')!r}, not a macOS {arch} CPython")
        if not downloaded_with_retry(block, wheel):
            problems.append(f"is not downloaded into built/{wheel} with one retry")
        for problem in problems:
            found.append(f"macOS leg {wheel} {problem}")
        if steps_ok and not problems:
            proven.add(wheel)
    return found, proven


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


def legs_as_run(test_text: str, legs: list[dict], runner: str) -> tuple[list[str], list[dict]]:
    """(Rule 4's findings, the legs of the one macOS test job as rule 2 reads them).

    Every leg runs on the job's runner. A leg rule 4 proves carries `rosetta: True`, which
    rule 2 needs for an x86_64 leg on Apple silicon; one it does not prove counts as no
    platform at all, so neither macOS wheel passes on a leg the job does not really run.
    """
    found, proven = folded_findings(test_text, legs, runner)
    as_run = [
        dict(leg, runner=runner, rosetta=True)
        if leg.get("wheel") in proven
        else dict(leg, runner=runner, rosetta=False, arch="unproven")
        for leg in legs
    ]
    return found, as_run


def macos_legs(test_text: str) -> tuple[list[str], list[dict]]:
    """(Rule 4's findings, the macOS test legs as rule 2 reads them), from either form."""
    legs = macos_test_legs(test_text)
    runner = macos_test_runner(test_text)
    return legs_as_run(test_text, legs, runner) if runner else ([], legs)


def runner_ok(wheel: str, leg: dict) -> str | None:
    """None when the leg tests the wheel on its own platform, else why not."""
    runner, image = str(leg.get("runner", "")), str(leg.get("image", ""))
    arm = runner in ARM_RUNNERS
    if wheel.startswith("macos-x86_64"):
        if runner == "macos-15-intel":
            return None
        if runner in APPLE_SILICON and leg.get("rosetta") is True:
            return None
        return (
            "needs macos-15-intel, or an Apple silicon runner with an x86_64 CPython under"
            f" Rosetta 2 that the job proves, has {runner}"
        )
    if wheel.startswith("macos-aarch64"):
        if runner in APPLE_SILICON and leg.get("arch", "arm64") == "arm64":
            return None
        return f"needs an Apple silicon runner and an arm64 CPython, has {runner}"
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
        mac_found, mac_tests = macos_legs(test_text)
        found.extend(macos_skip_findings(build_text, test_text))
        found.extend(mac_found)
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
