#!/usr/bin/env python3
"""Comparison declaration gate: every manifest says which field carries the verdict.

Two readers can open the same `MANIFEST.json`, each apply a defensible rule, and publish
different totals. Until this gate a manifest left the rule to code inside the package: only
five of the 104 manifests named any comparison surface (agent-evidence-vectors#817, requirement 1).

What it requires of every `corpora/*/MANIFEST.json` and of `vectors/MANIFEST.json`:

  * a `comparisonSurface` block with `verdictFields` (a non-empty list of field paths),
    `fieldScope` (`expected`, a path into each member's `expected` block, or `entry`, a path
    into the member entry itself, for a corpus whose members carry no `expected`) and
    `comparison` (a non-empty list of: single-case, set, multi-observation, digest, aggregate);
  * the block equals the corpus's row in `corpora/COMPARISON.toml`, found by the manifest's
    `suite`, so a generator that stopped copying its row is refused and so is a row nobody uses;
  * every member carries all the `verdictFields`, or any one of the block's
    `otherAnswerFields` (the members that answer in another shape, such as a canonical digest),
    so a declaration naming a field no member holds is refused;
  * `normative` and `measured`, where a manifest declares them, are not changed by this gate;
  * a corpus vendored byte for byte, whose `corpusDigest` is upstream's (`vendored = true` in its
    row), carries no block: its manifest cannot gain a member without breaking that digest, so the
    row is its declaration and the members are held to it.

Usage: python3 scripts/comparison-declaration-gate.py [--root DIR]
Exit 0 when every manifest holds; 1 and one line per defect otherwise.
"""

from __future__ import annotations

import argparse
import json
import sys
import tomllib
from pathlib import Path
from typing import Any

KINDS = ("single-case", "set", "multi-observation", "digest", "aggregate")
SCOPES = ("expected", "entry")
KEYS = ("verdictFields", "fieldScope", "comparison", "otherAnswerFields")


def has_path(obj: Any, path: str) -> bool:
    for part in path.split("."):
        if not isinstance(obj, dict) or part not in obj:
            return False
        obj = obj[part]
    return True


def expected_block(row: dict[str, Any]) -> dict[str, Any]:
    out: dict[str, Any] = {
        "verdictFields": list(row["verdict"]),
        "fieldScope": row["scope"],
        "comparison": list(row["comparison"]),
    }
    if row.get("also"):
        out["otherAnswerFields"] = list(row["also"])
    return out


def manifests(root: Path) -> list[Path]:
    return sorted(root.glob("corpora/*/MANIFEST.json")) + sorted(root.glob("vectors/MANIFEST.json"))


def check_block(name: str, surface: Any) -> list[str]:
    if not isinstance(surface, dict):
        return [f"{name}: no comparisonSurface block"]
    problems: list[str] = []
    fields = surface.get("verdictFields")
    if not (isinstance(fields, list) and fields and all(isinstance(f, str) and f for f in fields)):
        problems.append(
            f"{name}: comparisonSurface.verdictFields is not a non-empty list of field paths"
        )
    if surface.get("fieldScope") not in SCOPES:
        problems.append(
            f"{name}: comparisonSurface.fieldScope is {surface.get('fieldScope')!r}, "
            f"not one of {SCOPES}"
        )
    kinds = surface.get("comparison")
    if not (isinstance(kinds, list) and kinds and all(k in KINDS for k in kinds)):
        problems.append(
            f"{name}: comparisonSurface.comparison is {kinds!r}, "
            f"not a non-empty list drawn from {KINDS}"
        )
    return problems


def check_members(name: str, manifest: dict[str, Any], surface: dict[str, Any]) -> list[str]:
    fields = surface.get("verdictFields") or []
    other = surface.get("otherAnswerFields") or []
    scope = surface.get("fieldScope")
    members = manifest.get("vectors")
    if not isinstance(members, list) or not members:
        return [f'{name}: lists no members under "vectors"']
    problems: list[str] = []
    for member in members:
        target = member.get("expected") if scope == "expected" else member
        if not isinstance(target, dict):
            problems.append(
                f"{name}: member {member.get('id')!r} has no "
                f"{'expected block' if scope == 'expected' else 'entry'} to read {fields} from"
            )
            continue
        if all(has_path(target, f) for f in fields) or any(has_path(target, f) for f in other):
            continue
        problems.append(
            f"{name}: member {member.get('id')!r} carries none of the declared verdict "
            f"fields {fields} (other answer fields {other})"
        )
    return problems


def run(root: Path) -> list[str]:
    with open(root / "corpora" / "COMPARISON.toml", "rb") as handle:
        table = tomllib.load(handle)
    by_suite: dict[str, list[tuple[str, dict[str, Any]]]] = {}
    for corpus, row in table.items():
        by_suite.setdefault(row["suite"], []).append((corpus, row))
    problems: list[str] = []
    seen: set[str] = set()
    for path in manifests(root):
        name = str(path.relative_to(root).parent)
        manifest = json.loads(path.read_text(encoding="utf-8"))
        surface = manifest.get("comparisonSurface")
        rows = by_suite.get(manifest.get("suite", ""), [])
        if surface is None and rows and rows[0][1].get("vendored"):
            # Its bytes and its corpusDigest are upstream's, so the row is read as its declaration.
            surface = expected_block(rows[0][1])
        problems += check_block(name, surface)
        if not isinstance(surface, dict):
            continue
        if not rows:
            problems.append(
                f"{name}: corpora/COMPARISON.toml has no row for suite {manifest.get('suite')!r}"
            )
        else:
            seen.update(corpus for corpus, _ in rows)
            want = expected_block(rows[0][1])
            have = {k: surface[k] for k in KEYS if k in surface}
            if have != want:
                problems.append(
                    f"{name}: comparisonSurface differs from its COMPARISON.toml row: "
                    f"manifest {have}, row {want}"
                )
        problems += check_members(name, manifest, surface)
    for corpus in sorted(set(table) - seen):
        problems.append(f"corpora/COMPARISON.toml: row {corpus!r} matches no manifest")
    return problems


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=(__doc__ or "").splitlines()[0])
    parser.add_argument("--root", default=str(Path(__file__).resolve().parent.parent))
    args = parser.parse_args(argv)
    problems = run(Path(args.root))
    for line in problems:
        print(line)
    if problems:
        print(f"comparison-declaration-gate: {len(problems)} defect(s)")
        return 1
    print("comparison-declaration-gate: every manifest declares its verdict fields and comparison")
    return 0


if __name__ == "__main__":
    sys.exit(main())
