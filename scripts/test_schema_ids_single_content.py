"""One ``$id``, one content: every schema identifier names exactly one document.

Two files once carried the verdict-line/v1 identifier and disagreed: the one the checker
enforced was strict, the one the site published at the identifier was loose. A reader who
fetched the identifier got a weaker contract than verifiers are held to. This test reads every
JSON Schema under ``spec/schemas/`` and ``vectors/`` and requires that every ``$id`` found in
more than one file has the same parsed content in each, so the class is closed for every
schema, verdict-line/v2 included.

Usage: python -m pytest scripts/test_schema_ids_single_content.py
"""

from __future__ import annotations

import json
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PLACES = (ROOT / "spec" / "schemas", ROOT / "vectors")


def schema_files() -> list[Path]:
    return sorted(p for place in PLACES for p in place.rglob("*.schema.json"))


def contents_by_id(files: list[Path], root: Path = ROOT) -> dict[str, dict[str, list[str]]]:
    """``$id`` to canonical content to the files that carry it."""
    found: dict[str, dict[str, list[str]]] = defaultdict(lambda: defaultdict(list))
    for path in files:
        document = json.loads(path.read_text(encoding="utf-8"))
        schema_id = document.get("$id") if isinstance(document, dict) else None
        if isinstance(schema_id, str):
            canonical = json.dumps(document, sort_keys=True, separators=(",", ":"))
            found[schema_id][canonical].append(path.relative_to(root).as_posix())
    return found


def test_every_schema_id_has_one_content() -> None:
    files = schema_files()
    found = contents_by_id(files)
    split = {i: sorted(f for fs in c.values() for f in fs) for i, c in found.items() if len(c) > 1}
    assert split == {}, f"one $id, several contents: {split}"
    # The verdict-line identifiers are the ones this test was written for; both are read.
    v1 = "https://probityai.github.io/agent-evidence-vectors/schema/verdict-line/v1"
    v2 = "https://probityai.github.io/agent-evidence-vectors/schema/verdict-line/v2"
    assert sorted(f for fs in found[v1].values() for f in fs) == [
        "spec/schemas/verdict-line-v1.schema.json",
        "vectors/verdict-line.schema.json",
    ]
    assert [f for fs in found[v2].values() for f in fs] == [
        "spec/schemas/verdict-line-v2.schema.json"
    ]


def test_a_second_content_under_one_id_is_found(tmp_path: Path) -> None:
    strict = json.loads((ROOT / "vectors" / "verdict-line.schema.json").read_text(encoding="utf-8"))
    loose = dict(strict, additionalProperties=True)
    (tmp_path / "strict.schema.json").write_text(json.dumps(strict), encoding="utf-8")
    (tmp_path / "loose.schema.json").write_text(json.dumps(loose, indent=1), encoding="utf-8")
    (tmp_path / "same.schema.json").write_text(json.dumps(strict, indent=4), encoding="utf-8")
    found = contents_by_id(sorted(tmp_path.glob("*.schema.json")), tmp_path)
    assert len(found[strict["$id"]]) == 2
    assert sorted(len(files) for files in found[strict["$id"]].values()) == [1, 2]
