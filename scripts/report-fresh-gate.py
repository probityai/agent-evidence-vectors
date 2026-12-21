#!/usr/bin/env python3
"""The committed conformance report is the report the harness writes today.

``packaging/conformance-report.json`` is a committed record. A run of the harness
never replaces it unless asked, so nothing refreshes it, and a corpus change
leaves it describing a corpus that no longer exists. This gate runs the harness
into ``.build/fresh-report.json`` and fails when that report differs from the
committed one anywhere except the ``verifierResult`` header, which names the
corpus release and digest the run was stamped against.

On a difference it prints the command that regenerates the record:

    python3 packaging/run_vectors.py --report packaging/conformance-report.json --replace-record

Usage: python3 scripts/report-fresh-gate.py [--fresh PATH]
``--fresh`` compares an already written report instead of running the harness
(for the gate's own test). Exit 0 when the record is current; 1 when it differs;
2 when a report could not be read or the harness failed to run.
"""

from __future__ import annotations

import argparse
import json
import math
import subprocess
import sys
from collections import Counter
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
COMMITTED = REPO_ROOT / "packaging" / "conformance-report.json"
HARNESS = REPO_ROOT / "packaging" / "run_vectors.py"
FRESH = REPO_ROOT / ".build" / "fresh-report.json"
HEADER = "verifierResult"
REGENERATE = (
    "python3 packaging/run_vectors.py --report packaging/conformance-report.json --replace-record"
)


def _unique(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in pairs:
        if key in out:
            raise ValueError(f"member {key!r} appears twice")
        out[key] = value
    return out


def _no_constant(name: str) -> Any:
    raise ValueError(f"{name} is not JSON")


def _finite(text: str) -> float:
    value = float(text)
    if not math.isfinite(value):
        raise ValueError(f"{text} is out of range for a JSON number")
    return value


def load(path: Path) -> dict[str, Any]:
    document = json.loads(
        path.read_text(encoding="utf-8"),
        object_pairs_hook=_unique,
        parse_constant=_no_constant,
        parse_float=_finite,
    )
    if not isinstance(document, dict):
        raise ValueError(f"{path} is not a JSON object")
    return document


def canonical(value: Any) -> str:
    """One spelling per JSON value, so false and 0, or 1 and 1.0, stay apart as JSON keeps them.

    Python's == calls False equal to 0 and 1.0 equal to 1, so comparing the parsed values
    would pass a record whose count reads false where the harness writes 0."""
    return json.dumps(
        value, sort_keys=True, ensure_ascii=False, separators=(",", ":"), allow_nan=False
    )


def _differs(fresh: dict[str, Any], committed: dict[str, Any], key: str) -> bool:
    if (key in fresh) != (key in committed):
        return True  # a member that is null on one side is not one left out on the other
    return canonical(fresh[key]) != canonical(committed[key]) if key in fresh else False


def differences(fresh: dict[str, Any], committed: dict[str, Any]) -> list[str]:
    """The top-level members that differ, ignoring the stamped header."""
    keys = sorted((set(fresh) | set(committed)) - {HEADER})
    return [key for key in keys if _differs(fresh, committed, key)]


def _rows(rows: list[Any]) -> dict[tuple[int, str | int], str]:
    """Each row by its id when that id is a string no other row shares, else by its position."""
    ids = [row.get("id") if isinstance(row, dict) else None for row in rows]
    count = Counter(i for i in ids if isinstance(i, str))
    keyed: dict[tuple[int, str | int], str] = {}
    for position, (row, row_id) in enumerate(zip(rows, ids, strict=True)):
        key: tuple[int, str | int]
        if isinstance(row_id, str) and count[row_id] == 1:
            key = (0, row_id)
        else:
            key = (1, position)
        keyed[key] = canonical(row)
    return keyed


def vector_differences(fresh: dict[str, Any], committed: dict[str, Any]) -> list[str]:
    """The vector rows that differ, when both reports carry a vectors list.

    A row is named by its id, or as "row N" when it has no id, shares its id, or is not an
    object, so no differing row is left out of the count."""
    fresh_rows, committed_rows = fresh.get("vectors"), committed.get("vectors")
    if not (isinstance(fresh_rows, list) and isinstance(committed_rows, list)):
        return []
    mine, theirs = _rows(fresh_rows), _rows(committed_rows)
    keys = sorted(set(mine) | set(theirs))
    return [str(k[1]) if k[0] == 0 else f"row {k[1]}" for k in keys if mine.get(k) != theirs.get(k)]


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--fresh", default=None)
    ns = ap.parse_args()
    fresh_path = Path(ns.fresh) if ns.fresh else FRESH
    if ns.fresh is None:
        fresh_path.parent.mkdir(exist_ok=True)
        run = subprocess.run(
            [sys.executable, str(HARNESS), "--report", str(fresh_path)],
            cwd=REPO_ROOT,
            capture_output=True,
            text=True,
            check=False,
        )
        if run.returncode != 0 or not fresh_path.is_file():
            print(f"FAIL: the harness exited {run.returncode} and wrote no fresh report")
            print((run.stdout + run.stderr)[-600:])
            return 2
    try:
        fresh, committed = load(fresh_path), load(COMMITTED)
    except (OSError, ValueError) as exc:
        print(f"FAIL: a report could not be read: {exc}")
        return 2
    members = differences(fresh, committed)
    if not members:
        print("ok   packaging/conformance-report.json is the report the harness writes today")
        return 0
    rows = vector_differences(fresh, committed)
    print(f"FAIL packaging/conformance-report.json is stale: {len(members)} member(s) differ")
    print(f"  members: {', '.join(members)}")
    if rows:
        print(f"  vector rows: {len(rows)} differ, first: {', '.join(rows[:5])}")
    print(f"  regenerate it with: {REGENERATE}")
    return 1


if __name__ == "__main__":
    sys.exit(main())
