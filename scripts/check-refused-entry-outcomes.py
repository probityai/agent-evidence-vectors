"""Refuse a declared corpus answer this item changes, adds or removes without a record entry.

    python3 scripts/check-refused-entry-outcomes.py --base origin/main

The guard takes M = git merge-base <base> HEAD and every path `git diff -M --name-only M HEAD`
changes under corpora/ or packaging/agent_evidence_vectors/<name>/corpus/. Each such path is an
entry of corpusreaders/testdata/refused-entry-outcome-changes.json with a reason, and an entry
whose path the diff does not change is stale. A change main makes after the fork never enters
that diff, before or after the item merges main.

An entry of kind `members` names a file holding a top-level `cases` or `vectors` list of objects
with an `id`. Every id at M is at HEAD with an equal `expected` (and `kind`), unless the entry's
`changed` list names it with its base and head answers and a reason; every id new at HEAD is in
the entry's `added` list. An entry of kind `digests` names a JSON object whose `members` map holds
only sha256 digests; every key whose digest changed names a file of the same directory that is
itself an entry. Any other changed corpus file fails. Exit 0 when every change is accounted for.
"""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
from pathlib import PurePosixPath
from typing import Any, cast

SCHEMA = "refused-entry-outcome-changes/v1"
RECORD = "corpusreaders/testdata/refused-entry-outcome-changes.json"
CORPUS_PATH = re.compile(r"^(corpora/|packaging/agent_evidence_vectors/[^/]+/corpus/)")
DIGEST = re.compile(r"^sha256:[0-9a-f]{64}$")


def _git(repo: str, *args: str) -> str:
    return subprocess.run(["git", "-C", repo, *args], capture_output=True, text=True,
                          check=True).stdout


def _load(repo: str, rev: str, path: str) -> Any:
    """The JSON a file holds at a revision, or None when it is absent there."""
    try:
        return json.loads(_git(repo, "show", f"{rev}:{path}"))
    except (subprocess.CalledProcessError, ValueError):
        return None


def _members(doc: Any) -> dict[str, dict[str, Any]] | None:
    if not isinstance(doc, dict):
        return None
    listed = doc.get("cases", doc.get("vectors"))
    if not isinstance(listed, list) or not all(
            isinstance(m, dict) and isinstance(m.get("id"), str) for m in listed):
        return None
    return {m["id"]: {k: m.get(k) for k in ("expected", "kind")} for m in listed}


def _check_members(entry: dict[str, Any], base: Any, head: Any) -> list[str]:
    path = entry["path"]
    at_base, at_head = _members(base) if base is not None else {}, _members(head)
    if at_base is None or at_head is None:
        return [f"{path}: kind members, but it holds no cases or vectors list of ids"]
    problems = []
    changed = {c.get("id"): c for c in entry.get("changed", [])}
    for cid, answer in at_base.items():
        if cid not in at_head:
            problems.append(f"{path}: member {cid} is removed")
        elif at_head[cid] != answer:
            listed = changed.pop(cid, None)
            if listed is None:
                problems.append(f"{path}: the declared answer of {cid} changes and is not listed")
            elif (listed.get("base") != answer.get("expected")
                  or listed.get("head") != at_head[cid].get("expected")
                  or len(str(listed.get("reason", "")).split()) < 3):
                problems.append(f"{path}: the listed change of {cid} does not give its base and "
                                "head answers and a reason")
    for cid in changed:
        problems.append(f"{path}: the listed change of {cid} is stale")
    new = set(at_head) - set(at_base)
    added = set(entry.get("added", []))
    problems += [f"{path}: member {cid} is new and not listed as added"
                 for cid in sorted(new - added)]
    problems += [f"{path}: member {cid} is listed as added and is not new"
                 for cid in sorted(added - new)]
    return problems


def _check_digests(entry: dict[str, Any], base: Any, head: Any, listed: set[str]) -> list[str]:
    path = entry["path"]
    maps = [doc.get("members") if isinstance(doc, dict) else None for doc in (base, head)]
    if not all(isinstance(m, dict) and all(isinstance(v, str) and DIGEST.match(v)
                                           for v in m.values()) for m in maps):
        return [f"{path}: kind digests, but its members map holds something not a sha256 digest"]
    old, new = cast("dict[str, str]", maps[0]), cast("dict[str, str]", maps[1])
    folder = PurePosixPath(path).parent
    problems = []
    for key in sorted(set(old) | set(new)):
        if old.get(key) != new.get(key) and (folder / key).as_posix() not in listed:
            problems.append(f"{path}: the digest of {key} changes and {folder / key}"
                            " is not an entry")
    return problems


def check(repo: str, base: str, record_path: str = RECORD) -> list[str]:
    merge_base = _git(repo, "merge-base", base, "HEAD").strip()
    diff = _git(repo, "diff", "-M", "--name-only", merge_base, "HEAD").split()
    changed = sorted(p for p in diff if CORPUS_PATH.match(p))
    record = _load(repo, "HEAD", record_path)
    if not isinstance(record, dict) or record.get("schema") != SCHEMA:
        return [f"{record_path}: not a {SCHEMA} record"]
    entries = record.get("entries", [])
    by_path: dict[str, Any] = {str(e.get("path")): e for e in entries if isinstance(e, dict)}
    problems = []
    if len(by_path) != len(entries):
        problems.append(f"{record_path}: an entry is not an object or names a path twice")
    for path in changed:
        entry = by_path.get(path)
        if entry is None:
            problems.append(f"{path}: changed and not an entry of {record_path}")
            continue
        if len(str(entry.get("reason", "")).split()) < 2:
            problems.append(f"{path}: the entry gives no reason")
        base_doc, head_doc = _load(repo, merge_base, path), _load(repo, "HEAD", path)
        if entry.get("kind") == "members":
            problems += _check_members(entry, base_doc, head_doc)
        elif entry.get("kind") == "digests":
            problems += _check_digests(entry, base_doc, head_doc, set(by_path))
        else:
            problems.append(f"{path}: kind {entry.get('kind')!r} is neither members nor digests")
    for path in sorted(set(by_path) - set(changed)):
        problems.append(f"{path}: a stale entry; the item does not change it")
    return problems


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=(__doc__ or "").split("\n\n")[0])
    parser.add_argument("--base", required=True, help="the live base tip, such as origin/main")
    parser.add_argument("--repo", default=".")
    args = parser.parse_args(argv)
    problems = check(args.repo, args.base)
    for problem in problems:
        print(f"REFUSED {problem}")
    if not problems:
        print("OK every changed corpus file is an entry of the record")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
