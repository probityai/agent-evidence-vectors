#!/usr/bin/env python3
"""Write docs/guides/offline-verify/requirements.txt from uv.lock.

The offline verification page tells a reader to download one hash-pinned set of
wheels and install it with no network. That set is the closure of
``agent-evidence-verify`` that the ``crosscheck`` dependency group already locks,
so the file is derived: `uv export --locked` writes every version and every
published SHA-256 from uv.lock, and this script keeps the closure of the
verifier and drops the interpreter marker the group adds for the repository's
own tooling (the page runs on Python 3.12 and later and says so, and its pins
test reads ``name==version \\`` at the start of a line).

A bump of the verifier or of one of its dependencies in uv.lock therefore moves
the page's pins in the same pull request; nothing edits the file by hand, and a
Dependabot pull request for it is not wanted (the directory is not listed in
.github/dependabot.yml).

Usage (from the repository root):
    python3 scripts/gen-offline-verify-pins.py          # write the file
    python3 scripts/gen-offline-verify-pins.py --check  # exit 1 when it differs from uv.lock

scripts/regenerate-derived.py runs it with the other derived files. The page's
transcripts bind this file's digest (scripts/offline-verify-page-test.py), so a
changed pin still needs a fresh recording (scripts/offline-verify-run.sh).
"""

from __future__ import annotations

import argparse
import re
import subprocess
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
TARGET = REPO / "docs" / "guides" / "offline-verify" / "requirements.txt"
ROOT_PACKAGE = "agent-evidence-verify"
#: The interpreter bound the crosscheck group puts on its own requirement; the page states its own.
GROUP_MARKER = "python_full_version >= '3.12'"
HEADER = (
    "# Derived from uv.lock by scripts/gen-offline-verify-pins.py; do not edit by hand.\n"
    "# Regenerate with scripts/regenerate-derived.py after a change to uv.lock.\n"
)
EXPORT = [
    "uv", "export", "--locked", "--no-dev", "--only-group", "crosscheck",
    "--no-emit-project", "--format", "requirements-txt", "--no-header",
]
REQUIREMENT = re.compile(r"^([A-Za-z0-9._-]+)==(\S+)(?: ; (.+?))? \\$")


def export(repo: Path) -> str:
    done = subprocess.run(EXPORT, cwd=repo, capture_output=True, text=True)
    if done.returncode != 0:
        raise SystemExit(f"FAIL: {' '.join(EXPORT)}: {done.stderr.strip()}")
    return done.stdout


def parse(text: str) -> tuple[dict[str, list[str]], dict[str, set[str]]]:
    """Split an export into its entries (name -> lines) and the packages each is needed by."""
    entries: dict[str, list[str]] = {}
    needed_by: dict[str, set[str]] = {}
    name = ""
    for line in text.splitlines():
        match = REQUIREMENT.match(line)
        if match:
            name = match.group(1)
            entries[name] = [line]
            needed_by[name] = set()
        elif name and line.strip().startswith("# via"):
            parents = line.strip()[len("# via"):].split(",")
            needed_by[name] |= {p.strip() for p in parents if p.strip()}
            entries[name].append(line)
        elif name and line.strip():
            entries[name].append(line)
    return entries, needed_by


def closure(needed_by: dict[str, set[str]], root: str) -> set[str]:
    """The root and every package that the root needs, directly or through another."""
    if root not in needed_by:
        raise SystemExit(
            f"FAIL: uv export does not list {root}; the crosscheck group no longer holds it")
    keep, grew = {root}, True
    while grew:
        grew = False
        for name, parents in needed_by.items():
            if name not in keep and parents & keep:
                keep.add(name)
                grew = True
    return keep


def without_group_marker(line: str) -> str:
    match = REQUIREMENT.match(line)
    if not match or not match.group(3):
        return line
    terms = [t for t in match.group(3).split(" and ") if t != GROUP_MARKER]
    head = f"{match.group(1)}=={match.group(2)}"
    return f"{head} ; {' and '.join(terms)} \\" if terms else f"{head} \\"


def render(text: str) -> str:
    entries, needed_by = parse(text)
    keep = closure(needed_by, ROOT_PACKAGE)
    out = [HEADER]
    for name in sorted(keep):
        lines = entries[name]
        out.append("\n".join([without_group_marker(lines[0]), *lines[1:]]) + "\n")
    return "".join(out)


def main() -> int:
    parser = argparse.ArgumentParser(description=(__doc__ or "").split("\n")[0])
    parser.add_argument("--check", action="store_true", help="refuse rather than write")
    args = parser.parse_args()
    want = render(export(REPO))
    have = TARGET.read_text(encoding="utf-8") if TARGET.is_file() else ""
    if args.check:
        if have != want:
            print(f"FAIL: {TARGET.relative_to(REPO)} differs from uv.lock; "
                  "run scripts/regenerate-derived.py and commit the file", file=sys.stderr)
            return 1
        print("offline-verify pins: every pin is what uv.lock holds")
        return 0
    TARGET.write_text(want, encoding="utf-8")
    print(f"wrote {TARGET.relative_to(REPO)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
