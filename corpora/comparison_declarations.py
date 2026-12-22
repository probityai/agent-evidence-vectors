"""The comparison declaration every corpus manifest carries.

A reader that scores a corpus needs two facts the manifest used to leave to code inside the
package: which member field carries the verdict, and how a rail's answer is compared with it.
`corpora/COMPARISON.toml` holds one row per corpus; a corpus generator calls `declared` on its
manifest just before writing it, so the row reaches `comparisonSurface` without a hand edit of
a generated file. `scripts/comparison-declaration-gate.py` holds the written manifests to the
same rows and to the members' own `expected` blocks.

The block adds keys and removes none: a corpus that already declares `normative`, `measured`
and `note` keeps them unchanged, and the readers that use those keys read them as before.
"""

from __future__ import annotations

import tomllib
from pathlib import Path
from typing import Any

TABLE = Path(__file__).resolve().parent / "COMPARISON.toml"
KINDS = ("single-case", "set", "multi-observation", "digest", "aggregate")
SCOPES = ("expected", "entry")


def rows() -> dict[str, dict[str, Any]]:
    with open(TABLE, "rb") as handle:
        return tomllib.load(handle)


def block(row: dict[str, Any]) -> dict[str, Any]:
    """The keys a row adds to a manifest's `comparisonSurface`."""
    out: dict[str, Any] = {
        "verdictFields": list(row["verdict"]),
        "fieldScope": row["scope"],
        "comparison": list(row["comparison"]),
    }
    if row.get("also"):
        out["otherAnswerFields"] = list(row["also"])
    return out


def row_for_suite(suite: str) -> dict[str, Any] | None:
    """The row whose `suite` is this manifest's `suite` (a directory name is not a suite name)."""
    found = [row for row in rows().values() if row.get("suite") == suite]
    # Two corpora may share one suite name (artifact-binding and dependency-selection do); they
    # then have to declare the same thing, or the suite name would not say which row applies.
    return found[0] if found and all(row == found[0] for row in found) else None


def declared(manifest: dict[str, Any]) -> dict[str, Any]:
    """The manifest with its corpus's row merged into `comparisonSurface` (created when absent)."""
    row = row_for_suite(manifest.get("suite", ""))
    if row is None:
        raise KeyError(
            f"corpora/COMPARISON.toml has no single row for suite {manifest.get('suite')!r}"
        )
    surface = dict(manifest.get("comparisonSurface") or {})
    surface.update(block(row))
    out = dict(manifest)
    out["comparisonSurface"] = surface
    return out
