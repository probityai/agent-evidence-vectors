#!/usr/bin/env python3
"""Show that each part of the line-break fix has a test that fails without it.

Each mutant undoes one part of the fix in one file, runs the suite that guards
that part, and counts as killed only when the test it names is among the
failures; a non-zero exit alone proves nothing, since any other red test would
give one. The unmutated suites must pass first, or no mutant is judged. The `base`
mode runs the same suites against the files as they were before the fix (a
directory holding them at their repository paths, written with `git show
<rev>:<path>`, so the run needs no history) and must see them fail too. Files are
mutated in place and restored in a `finally`, so run this in a clean checkout:
it refuses to start when a file it would touch has uncommitted changes.

Usage:
    python3 scripts/commit-msg-line-break-mutants.py            every mutant
    python3 scripts/commit-msg-line-break-mutants.py --base DIR  the pre-fix files

Exit 0 when every mutant (or the base) is caught; 1 when any survives.
"""

from __future__ import annotations

import argparse
import os
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import NamedTuple

ROOT = Path(__file__).resolve().parents[1]
HOOK = ".githooks/commit-msg"
SCAN = "scripts/pre-push-identity-scan.py"
LINE_TEST = [sys.executable, "scripts/commit-msg-line-break-test.py", "-v"]
SCAN_TEST = [sys.executable, "scripts/pre-push-identity-scan-test.py"]


class Mutant(NamedTuple):
    name: str
    path: str
    old: str
    new: str
    workdir: str
    command: list[str]
    red: str


def hook_mutant(name: str, path: str, old: str, new: str, red: str) -> Mutant:
    env_hooks = [sys.executable, "scripts/commit-msg-line-break-test.py", "-v"]
    return Mutant(name, path, old, new, ".", env_hooks, red)


MUTANTS = (
    hook_mutant(
        "split at every splitlines break", HOOK,
        '    lines = text.split("\\n")\n    if lines[-1] == "":\n        lines.pop()\n',
        "    lines = text.splitlines()\n",
        "test_subject_length_counts_the_whole_line",
    ),
    hook_mutant(
        "no control rule in lint", HOOK,
        "        control = CONTROL.search(line)\n", "        control = None\n",
        "test_control_rule_names_the_character",
    ),
    hook_mutant(
        "trailing CR kept", HOOK,
        '    return [line[:-1] if line.endswith("\\r") else line for line in lines]\n',
        "    return lines\n",
        "test_crlf_line_endings",
    ),
    hook_mutant(
        "no control check on sidecars", HOOK,
        "        match = CONTROL.search(line)\n        if match:\n            raise",
        "        match = None\n        if match:\n            raise",
        "test_a_permit_hidden_after_a_form_feed_is_refused",
    ),
    hook_mutant(
        "stored messages read like the hook's", HOOK,
        "        if not verbatim:\n", "        if True:\n",
        "test_a_stored_message_is_read_verbatim",
    ),
    hook_mutant(
        "the old loose scissors pattern", HOOK,
        "            if line == SCISSORS:\n",
        '            if re.match(r"^\\s*#\\s*-+\\s*>8\\s*-+", line):\n',
        "test_only_gits_scissors_line_ends_the_read",
    ),
    hook_mutant(
        "str.strip() reads a separator line as blank", HOOK,
        "    while lines and not lines[-1].strip(BLANK):\n",
        "    while lines and not lines[-1].strip():\n",
        "test_a_last_line_of_one_separator_is_not_blank",
    ),
    hook_mutant(
        "title ends stripped unread", HOOK,
        "    control = CONTROL.search(ends)\n", "    control = None\n",
        "test_title_ends_are_judged_before_they_are_stripped",
    ),
    hook_mutant(
        "range lint not verbatim", HOOK,
        "            verbatim=True,\n        )\n", "            verbatim=False,\n        )\n",
        "test_range",
    ),
    hook_mutant(
        "title not verbatim", HOOK,
        "errors = lint(subject, extra, forbidden, permits, verbatim=True)",
        "errors = lint(subject, extra, forbidden, permits, verbatim=False)",
        "test_title_is_read_verbatim",
    ),
    *(
        hook_mutant(
            f"{copy} copy splits at every splitlines break", f"packages/{copy}/{HOOK}",
            '    lines = text.split("\\n")\n    if lines[-1] == "":\n        lines.pop()\n',
            "    lines = text.splitlines()\n",
            "test_subject_length_counts_the_whole_line",
        )
        for copy in ("vocabulary", "admission")
    ),
    *(
        Mutant(
            f"identity scan{where} cuts the diff at every splitlines break",
            f"{prefix}{SCAN}", ').split("\\n"):\n', ").splitlines():\n",
            prefix or ".", SCAN_TEST, "a host after U+",
        )
        for where, prefix in (("", ""), (" (vocabulary)", "packages/vocabulary/"),
                              (" (admission)", "packages/admission/"))
    ),
)


def run(command: list[str], workdir: str, env: dict[str, str]) -> tuple[int, str]:
    done = subprocess.run(command, cwd=ROOT / workdir, env=env, capture_output=True,
                          text=True, timeout=1800, check=False)
    return done.returncode, done.stdout + done.stderr


def red_tests(output: str) -> list[str]:
    """The failed unittest names (`FAIL: name (...)`) and the scan test's `FAIL <case>` lines."""
    lines = output.split("\n")
    named = {line.split(": ", 1)[1].split(" (")[0] for line in lines
             if line.startswith(("FAIL: ", "ERROR: "))}
    cases = {line[len("FAIL "):] for line in lines if line.startswith("FAIL a host")}
    return sorted(named | cases)


def killed(red: str, failures: list[str]) -> bool:
    """A unittest name must fail exactly; a scan case is matched by its prefix."""
    if red.startswith("test_"):
        return red in failures
    return any(name.startswith(red) for name in failures)


def baseline_green() -> bool:
    """The unmutated suites pass, so a failure under a mutant is the mutant's."""
    suites = [(LINE_TEST, "."), *((SCAN_TEST, p) for p in (".", "packages/vocabulary",
                                                           "packages/admission"))]
    for command, workdir in suites:
        status, output = run(command, workdir, dict(os.environ))
        if status != 0:
            print(f"refusing: the unmutated suite in {workdir} fails: {red_tests(output)}")
            return False
    return True


def apply(mutant: Mutant) -> str:
    path = ROOT / mutant.path
    original = path.read_text(encoding="utf-8")
    if original.count(mutant.old) != 1:
        raise SystemExit(f"{mutant.name}: the text to mutate occurs "
                         f"{original.count(mutant.old)} times in {mutant.path}")
    path.write_text(original.replace(mutant.old, mutant.new), encoding="utf-8")
    return original


def mutants() -> int:
    if not baseline_green():
        return 2
    survived = 0
    for mutant in MUTANTS:
        original = apply(mutant)
        try:
            status, output = run(mutant.command, mutant.workdir, dict(os.environ))
        finally:
            (ROOT / mutant.path).write_text(original, encoding="utf-8")
        caught = status != 0 and killed(mutant.red, red_tests(output))
        survived += not caught
        verdict = "KILLED" if caught else "SURVIVED"
        print(f"{verdict} {mutant.name}: exit {status}; red: {red_tests(output)[:6]}")
    print(f"mutants: {len(MUTANTS) - survived}/{len(MUTANTS)} killed")
    return 1 if survived else 0


def base(directory: Path) -> int:
    """The suites against the pre-fix copies held in `directory`."""
    hooks = [HOOK, f"packages/vocabulary/{HOOK}", f"packages/admission/{HOOK}"]
    caught = 0
    with tempfile.TemporaryDirectory() as raw:
        paths = []
        for index, hook in enumerate(hooks):
            target = Path(raw) / str(index) / "commit-msg"
            target.parent.mkdir()
            target.write_bytes((directory / hook).read_bytes())
            paths.append(str(target))
        env = {**os.environ, "COMMIT_MSG_HOOKS": os.pathsep.join(paths)}
        status, output = run(LINE_TEST, ".", env)
        caught += status != 0
        print(f"base hooks from {directory}: exit {status}; red: {red_tests(output)}")
    for prefix in ("", "packages/vocabulary/", "packages/admission/"):
        path = ROOT / f"{prefix}{SCAN}"
        original = path.read_bytes()
        path.write_bytes((directory / f"{prefix}{SCAN}").read_bytes())
        try:
            status, output = run(SCAN_TEST, prefix or ".", dict(os.environ))
        finally:
            path.write_bytes(original)
        caught += status != 0 and killed("a host after U+", red_tests(output))
        print(f"base scanner {prefix or './'}: exit {status}; red: {red_tests(output)[:3]}")
    print(f"base: {caught}/4 suites red on the pre-fix code")
    return 0 if caught == 4 else 1


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=(__doc__ or "").split("\n")[0])
    parser.add_argument("--base", metavar="DIR", type=Path,
                        help="run the suites on the pre-fix files held in DIR")
    args = parser.parse_args(argv[1:])
    touched = [m.path for m in MUTANTS]
    dirty = subprocess.run(["git", "status", "--porcelain", "--", *touched], cwd=ROOT,
                           capture_output=True, text=True, check=True).stdout.strip()
    if dirty:
        print(f"refusing: uncommitted changes in files this mutates:\n{dirty}", file=sys.stderr)
        return 2
    return base(args.base) if args.base else mutants()


if __name__ == "__main__":
    sys.exit(main(sys.argv))
