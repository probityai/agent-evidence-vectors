#!/usr/bin/env python3
"""Suite-commit gate: a commit an outside record cites must still be in a clone.

An outside implementation's run record binds itself to this corpus by commit
ID, and the record is only worth its ID if a reader can fetch that commit. On
2026-09-18 this repository's history was rewritten, every commit received a new
ID, and every record pinned to an old one named a commit that no clone of this
repository carries. Nothing here noticed. ``docs/INDEPENDENT-RUNS.json`` itself
went on recording the old corpus ID for three hosted dispatches, copied from
the packets that named it, the day after the rewrite.

What a clone carries is decided by refs, not by objects. The GitHub API goes on
serving an unreachable commit until the server collects it, and so does
``actions/checkout``, which asks the server for a SHA directly. Both answer yes
about a commit that ``git clone`` followed by ``git checkout <sha>`` cannot
reach, which is the reproducer's path and the only one that matters here. So
this gate does not ask whether an object exists. It asks whether the default
branch or a tag reaches it. Other branches do not count: a branch can be
deleted or rewritten under a record at any time, and a tag under ``cited/`` is
the durable way to hold a cited commit that is not on the default branch.

It reads two files:

- ``docs/INDEPENDENT-RUNS.json``: every non-null ``suiteCommit``, in runs and
  attempts alike, must name exactly one commit that the default branch or a tag
  reaches.
- ``docs/REWRITE-MAP-2026-09-18.json``: every ``rewritten`` ID must do the same,
  and every ``tag`` a row names must exist and point at that row's rewritten
  commit, so the map cannot promise a tag that is missing or has moved.

Where it cannot answer, it says so and exits 2 rather than 0. A shallow clone
carries no history to walk, and a clone without the default branch's
remote-tracking ref has nothing to measure reachability against; in either
case "every commit resolves" would be a statement about a clone that could see
nothing. The workflow that runs this checks out with full history, which
fetches every branch and every tag.

An outside implementation that records the suite commit of each of its runs can
be checked the same way. ``--index PATH_OR_URL`` (repeatable) reads such a file,
the shape of ``reports/INDEX.json`` in an implementation's repository: a
``records`` list whose rows carry ``suiteCommit`` and, for a record made before
the rewrite, ``suiteCommitBeforeRewrite``. Every non-null ``suiteCommit`` must
pass the same reachability test, and when a row also names its pre-rewrite ID,
the tag ``cited/<first seven characters of that ID>`` must exist and point at
the row's ``suiteCommit``, so a cited tag that was moved or never pushed is
refused. A row whose pre-rewrite value is not a commit ID is refused too.

A gate that checked nothing did not run. Each of these is exit 2, never a pass:
a file that cannot be read or is not strict JSON (a repeated member included), an
index with no ``records`` list, a row that is not an object or has no
``suiteCommit`` member (null is a stated "no commit"; a missing member is a shape
this gate does not read, such as a renamed key), and an index, a run ledger or a
rewrite map that yields no commit to check. Any other failure of the gate itself
is exit 2 as well: exit 1 means only that a cited commit failed the test.

A cited ID, full or short, must be a prefix of the commit it resolves to, so the
ID of an annotated tag object is not accepted as the ID of the commit it tags.

What it does not catch: a commit ID cited somewhere this repository does not
record. The map lists the IDs found in public records when it was written, and
a record found later has to be added to it by hand.

Usage: python3 scripts/suite-commit-gate.py [--repo DIR] [--index PATH_OR_URL]...
Exit 0 when every cited commit is reachable, 1 when one is not, 2 when the
clone cannot answer.
"""

from __future__ import annotations

import argparse
import http.client
import json
import os
import re
import subprocess
import sys
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))
import _fetch_retry  # noqa: E402

REPO_ROOT = Path(__file__).resolve().parent.parent
LEDGER = Path("docs") / "INDEPENDENT-RUNS.json"
REWRITE_MAP = Path("docs") / "REWRITE-MAP-2026-09-18.json"
DEFAULT_REF = "refs/remotes/origin/main"
HEX = re.compile(r"[0-9a-f]{7,40}")


class CannotAnswer(Exception):
    """The clone cannot say what a fresh clone would carry."""


def git(repo: Path, *args: str) -> subprocess.CompletedProcess[str]:
    # GIT_NO_LAZY_FETCH: a partial clone would otherwise fetch a missing object
    # from the server on demand, and the server still holds the old commits.
    env = dict(os.environ, GIT_NO_LAZY_FETCH="1")
    return subprocess.run(
        ["git", "-C", str(repo), *args], capture_output=True, text=True, env=env
    )


def check_clone(repo: Path) -> None:
    shallow = git(repo, "rev-parse", "--is-shallow-repository")
    if shallow.returncode != 0:
        raise CannotAnswer(f"{repo} is not a git repository: {shallow.stderr.strip()}")
    if shallow.stdout.strip() != "false":
        raise CannotAnswer("the clone is shallow, so reachability cannot be walked")
    if git(repo, "rev-parse", "-q", "--verify", f"{DEFAULT_REF}^{{commit}}").returncode != 0:
        raise CannotAnswer(f"{DEFAULT_REF} does not resolve; fetch the default branch")


def resolve(repo: Path, cited: str) -> str | None:
    """The full ID of the commit ``cited`` is an ID of, or None.

    ``^{commit}`` peels a tag object, and ``rev-parse`` also reads a ref name that
    happens to be hexadecimal; neither is a commit ID, and both resolve to a commit
    whose ID does not start with what was cited.
    """
    done = git(repo, "rev-parse", "-q", "--verify", f"{cited}^{{commit}}")
    full = done.stdout.strip()
    return full if done.returncode == 0 and full.startswith(cited) else None


def reachable(repo: Path, commit: str) -> bool:
    done = git(
        repo, "for-each-ref", "--count=1", "--contains", commit,
        "--format=%(refname)", DEFAULT_REF, "refs/tags",
    )
    if done.returncode != 0:
        raise CannotAnswer(f"git for-each-ref failed: {done.stderr.strip()}")
    return bool(done.stdout.strip())


def is_commit_id(cited: Any) -> bool:
    return isinstance(cited, str) and HEX.fullmatch(cited) is not None


def commit_failure(repo: Path, where: str, cited: Any) -> tuple[str | None, str | None]:
    """Return (full ID, failure). Exactly one of the two is None."""
    if not is_commit_id(cited):
        return None, f"{where}: {cited!r} is not a commit ID"
    full = resolve(repo, cited)
    if full is None:
        return None, (
            f"{where}: {cited} does not name exactly one commit in this clone; "
            f"if it is an ID from before the 2026-09-18 rewrite, "
            f"{REWRITE_MAP.as_posix()} translates it"
        )
    if not reachable(repo, full):
        return None, (
            f"{where}: {cited} exists here but neither the default branch nor any "
            f"tag reaches it, so a fresh clone does not carry it; tag it cited/{full[:7]}"
        )
    return full, None


def cited_rows(source: str, name: str, rows: Any) -> list[tuple[str, dict[str, Any]]]:
    """Every row of one list that cites suite commits, each an object, or CannotAnswer."""
    if not isinstance(rows, list):
        raise CannotAnswer(f"{source} has no {name} list")
    out = []
    for position, row in enumerate(rows):
        if not isinstance(row, dict):
            raise CannotAnswer(f"{source} {name}[{position}] is not an object")
        out.append((f"{source} {name}[{position}]", row))
    return out


def suite_commits(rows: list[tuple[str, dict[str, Any]]]) -> list[tuple[str, dict[str, Any]]]:
    """The rows that name a suite commit. A null says there is none; a row without the
    member is a shape this gate does not read, so the gate cannot answer for it."""
    for where, row in rows:
        if "suiteCommit" not in row:
            raise CannotAnswer(f"{where} has no suiteCommit member")
    return [(where, row) for where, row in rows if row["suiteCommit"] is not None]


def checked_some(source: str, found: list[Any]) -> None:
    if not found:
        raise CannotAnswer(f"{source} yields no commit to check")


def ledger_commits(ledger: dict[str, Any]) -> list[tuple[str, Any]]:
    out = []
    for group in ("runs", "attempts"):
        rows = cited_rows(LEDGER.as_posix(), group, ledger.get(group))
        out += [(where, row["suiteCommit"]) for where, row in suite_commits(rows)]
    checked_some(LEDGER.as_posix(), out)
    return out


def tag_failure(repo: Path, where: str, tag: str, full: str) -> str | None:
    done = git(repo, "rev-parse", "-q", "--verify", f"refs/tags/{tag}^{{commit}}")
    if done.returncode != 0:
        return f"{where}: tag {tag} does not exist in this clone"
    if done.stdout.strip() != full:
        return f"{where}: tag {tag} points at {done.stdout.strip()}, not {full}"
    return None


def map_failures(repo: Path, rewrite_map: dict[str, Any]) -> tuple[int, list[str]]:
    failures = []
    rows = cited_rows(REWRITE_MAP.as_posix(), "commits", rewrite_map.get("commits"))
    checked_some(REWRITE_MAP.as_posix(), rows)
    for where, row in rows:
        full, failure = commit_failure(repo, where, row.get("rewritten"))
        if failure:
            failures.append(failure)
        elif row.get("tag") is not None and full is not None:
            failures.extend(f for f in [tag_failure(repo, where, row["tag"], full)] if f)
    return len(rows), failures


def _refuse_repeated(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out = dict(pairs)
    if len(out) != len(pairs):
        raise ValueError("an object names one member twice")
    return out


def _refuse_constant(name: str) -> Any:
    raise ValueError(f"{name} is not a JSON number")


def strict_object(source: str, raw: bytes) -> dict[str, Any]:
    """One JSON object, read strictly: a reader that keeps the last of two members
    would check one list while another reader reads the other."""
    try:
        loaded = json.loads(
            raw.decode("utf-8"),
            object_pairs_hook=_refuse_repeated,
            parse_constant=_refuse_constant,
        )
    except (ValueError, RecursionError) as why:
        raise CannotAnswer(f"{source} cannot be read: {why}") from why
    if not isinstance(loaded, dict):
        raise CannotAnswer(f"{source} is not a JSON object")
    return loaded


def load(repo: Path, rel: Path) -> dict[str, Any]:
    path = repo / rel
    if not path.is_file():
        raise CannotAnswer(f"{rel.as_posix()} is missing")
    return strict_object(rel.as_posix(), path.read_bytes())


def read_index(source: str) -> list[tuple[str, dict[str, Any]]]:
    """The rows of an outside implementation's INDEX.json, from a path or a URL."""
    try:
        if "://" in source:
            with _fetch_retry.urlopen(source, timeout=30) as response:  # noqa: S310
                raw = response.read()
        else:
            raw = Path(source).read_bytes()
    except (OSError, ValueError, http.client.HTTPException) as why:
        raise CannotAnswer(f"index {source} cannot be read: {why}") from why
    rows = strict_object(f"index {source}", raw).get("records")
    return cited_rows(source, "records", rows)


def cited_tag_failure(repo: Path, where: str, row: dict[str, Any], full: str) -> str | None:
    """The tag a row's pre-rewrite ID names must exist and hold the row's commit."""
    old = row.get("suiteCommitBeforeRewrite")
    if old is None:
        return None
    if not is_commit_id(old):
        return f"{where}: suiteCommitBeforeRewrite {old!r} is not a commit ID"
    return tag_failure(repo, where, f"cited/{old[:7]}", full)


def index_failures(repo: Path, source: str) -> tuple[int, list[str]]:
    """Failures of every suiteCommit in one index, and how many were checked."""
    failures: list[str] = []
    cited = suite_commits(read_index(source))
    checked_some(f"index {source}", cited)
    for place, row in cited:
        where = f"{place} ({row.get('file', 'no file name')})"
        full, failure = commit_failure(repo, where, row["suiteCommit"])
        if full is not None:
            failure = cited_tag_failure(repo, where, row, full)
        if failure:
            failures.append(failure)
    return len(cited), failures


def check(repo: Path, indexes: list[str] | None = None) -> int:
    try:
        check_clone(repo)
        ledger = load(repo, LEDGER)
        rewrite_map = load(repo, REWRITE_MAP)
        cited = ledger_commits(ledger)
        failures = [f for where, c in cited for f in [commit_failure(repo, where, c)[1]] if f]
        mapped, more = map_failures(repo, rewrite_map)
        indexed = 0
        index_more: list[str] = []
        for source in indexes or []:
            count, found = index_failures(repo, source)
            indexed += count
            index_more += found
    except Exception as why:  # every fault of the gate itself, not only CannotAnswer
        fault = "" if isinstance(why, CannotAnswer) else f"{type(why).__name__}: "
        print(f"suite-commit gate did not run: {fault}{why}", file=sys.stderr)
        return 2
    failures += more + index_more
    if failures:
        print("\n".join(failures), file=sys.stderr)
        return 1
    print(
        f"OK: {len(cited)} suite commit(s) in the run ledger and {mapped} rewritten "
        f"commit(s) in the rewrite map are each reachable from the default branch or a tag."
    )
    if indexes:
        print(f"OK: {indexed} suite commit(s) in {len(indexes)} index file(s) are each reachable.")
    return 0


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(
        description="Refuse a cited commit that a fresh clone does not carry."
    )
    parser.add_argument("--repo", type=Path, default=REPO_ROOT)
    parser.add_argument(
        "--index", action="append", default=[], metavar="PATH_OR_URL",
        help="an implementation's INDEX.json whose suiteCommit values must be reachable too",
    )
    args = parser.parse_args(argv)
    return check(args.repo, args.index)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
