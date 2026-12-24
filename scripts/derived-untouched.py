#!/usr/bin/env python3
"""Refuse a pull request that changes a derived file.

The derived files (the `derived` attribute in .gitattributes) are a function of the whole
tree, so every pull request that rewrote them conflicted with every other one that did, on
the same generated lines, and each merge sent the rest back to be merged and queued again.
A pull request therefore leaves them as its base has them: the pull request's own checks and
the merge queue accept them stale (DERIVED_STALE_OK in ci.yml), and derived-refresh.yml
rebuilds them on main after every merge. The nightly run, a release tag, a manual run and
release.yml's build-corpus job still judge them strictly.

The pull request's own change is what it adds over the merge base with its base branch
(BASE...HEAD), so a merge of the base that brings a refresh in is not counted. Which paths
are derived is read from .gitattributes at that merge base, so a pull request cannot drop
the attribute and edit the file in one change.

Two pull requests may change them, and only from a branch of this repository, where only
someone with write access can push: the refresh pull request (branch derived-refresh/main),
and a release cut, which commits the signed digest list and the intake records that name it
(RELEASING.md steps 3b and 4) and is the only change that touches the list's signature.

    python3 scripts/derived-untouched.py BASE [--head HEAD] [--head-ref REF]
                                              [--head-repo OWNER/NAME] [--base-repo OWNER/NAME]

--head-repo and --base-repo default to $HEAD_REPO and $GITHUB_REPOSITORY. Exit 0 when no
derived path changed or the pull request is one of the two above; 1 when one changed, naming
each and how to put it back; 2 when git could not answer, so nothing was checked.
"""

from __future__ import annotations

import argparse
import os
import shlex
import subprocess
import sys
from pathlib import Path

REFRESH_BRANCH = "derived-refresh/main"
RELEASE_SIGNATURE = "release/CORPUS-DIGESTS.txt.sig"


class GitError(Exception):
    """git could not answer, so nothing was checked."""


def _git(repo: Path, *args: str, stdin: bytes | None = None) -> bytes:
    done = subprocess.run(["git", "-C", str(repo), *args], input=stdin, capture_output=True)
    if done.returncode != 0:
        raise GitError(f"git {' '.join(args)}: {done.stderr.decode('utf-8', 'replace').strip()}")
    return done.stdout


def _decode(raw: bytes) -> str:
    return raw.decode("utf-8", "surrogateescape")


def changes(repo: Path, base: str, head: str) -> tuple[str, list[tuple[str, str]]]:
    """The merge base, and (status letter, path) for every path the pull request changes."""
    merge_base = _decode(_git(repo, "merge-base", base, head)).strip()
    fields = _git(repo, "diff", "--name-status", "--no-renames", "-z", merge_base, head, "--")
    parts = [_decode(p) for p in fields.split(b"\0") if p]
    return merge_base, list(zip(parts[0::2], parts[1::2], strict=True))


def derived_paths(repo: Path, source: str, paths: list[str]) -> set[str]:
    """The paths that carry the `derived` attribute in .gitattributes at commit SOURCE."""
    if not paths:
        return set()
    stdin = b"".join(p.encode("utf-8", "surrogateescape") + b"\0" for p in paths)
    out = _git(repo, "check-attr", f"--source={source}", "--stdin", "-z", "derived", stdin=stdin)
    fields = [_decode(f) for f in out.split(b"\0")]
    return {fields[i] for i in range(0, len(fields) - 2, 3) if fields[i + 2] == "set"}


def exemption(head_ref: str, head_repo: str, base_repo: str, changed: set[str]) -> str | None:
    """Why this pull request may change derived files, or None."""
    if not head_repo or head_repo != base_repo:
        return None
    if head_ref == REFRESH_BRANCH:
        return f"{REFRESH_BRANCH} is the refresh pull request"
    if RELEASE_SIGNATURE in changed:
        return f"it changes {RELEASE_SIGNATURE}, so it is a release cut"
    return None


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=(__doc__ or "").splitlines()[0])
    parser.add_argument("base", help="the base branch or commit, such as origin/main")
    parser.add_argument("--head", default="HEAD")
    parser.add_argument("--head-ref", default="", help="the pull request's head branch")
    parser.add_argument("--head-repo", default=os.environ.get("HEAD_REPO", ""))
    parser.add_argument("--base-repo", default=os.environ.get("GITHUB_REPOSITORY", ""))
    args = parser.parse_args(argv)
    repo = Path.cwd()
    try:
        merge_base, changed = changes(repo, args.base, args.head)
        derived = derived_paths(repo, merge_base, [path for _, path in changed])
    except GitError as exc:
        print(f"derived-untouched: nothing was checked: {exc}", file=sys.stderr)
        return 2
    why = exemption(args.head_ref, args.head_repo, args.base_repo, {p for _, p in changed})
    if why:
        print(f"derived-untouched: may change derived files: {why}")
        return 0
    touched = [(status, path) for status, path in changed if path in derived]
    if not touched:
        print("derived-untouched: no derived file changed")
        return 0
    lines = []
    for status, path in touched:
        quoted = shlex.quote(path)
        put_back = (f"git rm -- {quoted}" if status == "A"
                    else f"git checkout {merge_base[:12]} -- {quoted}")
        lines.append(f"  {status} {path}    ({put_back})")
    print(
        "FAIL: a pull request leaves derived files as its base has them; derived-refresh.yml "
        "rebuilds them on main after the merge. These changed:\n" + "\n".join(lines),
        file=sys.stderr,
    )
    return 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
