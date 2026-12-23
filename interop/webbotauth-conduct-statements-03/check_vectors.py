"""Judge every conduct-statement member and check that each expectation rests on the draft's text.

Exits 0 only when, for the pinned draft text and every member in MANIFEST.json:

1. the draft text matches the SHA-256 the manifest records;
2. every member file matches its recorded SHA-256 and no member file is unlisted;
3. every quotation is in the draft text, once page headers and footers are removed and white space
   is collapsed;
4. verifier.py reads each member to the verdict, code and flags the manifest declares, which were
   written in gen_vectors.py from the draft and not taken from the reader.

    uv run python interop/webbotauth-conduct-statements-03/check_vectors.py
"""

from __future__ import annotations

import hashlib
import json
import re
import sys
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

from verifier import judge  # noqa: E402

LEVELS = {"MUST", "SHOULD", "check", "reading"}
PAGE_LINE = re.compile(r"^(McKenna\s+Expires .*|Internet-Draft\s+Attested Collection .*)$", re.M)


def _pairs(items: list[tuple[str, object]]) -> dict[str, object]:
    out: dict[str, object] = {}
    for key, value in items:
        if key in out:
            raise ValueError(f"repeated member {key!r}")
        out[key] = value
    return out


def _strict(data: bytes) -> Any:
    return json.loads(data, object_pairs_hook=_pairs)


def normalised(text: str) -> str:
    """The draft text without page headers and footers, white space collapsed."""
    return " ".join(PAGE_LINE.sub("", text.replace("\f", "")).split())


def failures() -> list[str]:
    manifest = _strict((HERE / "MANIFEST.json").read_bytes())
    out: list[str] = []
    source = (HERE / manifest["source"]).read_bytes()
    if hashlib.sha256(source).hexdigest() != manifest["sourceSha256"]:
        out.append("source: the draft text is not the pinned bytes")
    text = normalised(source.decode("utf-8"))
    listed = {entry["id"] for entry in manifest["members"]}
    on_disk = {path.stem for path in (HERE / "members").glob("*.json")}
    out += [f"{name}: member file is not in MANIFEST.json" for name in sorted(on_disk - listed)]
    for entry in manifest["members"]:
        name = entry["id"]
        path = HERE / "members" / f"{name}.json"
        if not path.is_file():
            out.append(f"{name}: member file is missing")
            continue
        data = path.read_bytes()
        if hashlib.sha256(data).hexdigest() != entry["sha256"]:
            out.append(f"{name}: member bytes do not match the recorded digest")
        if entry["level"] not in LEVELS:
            out.append(f"{name}: unknown requirement level {entry['level']!r}")
        if " ".join(entry["quote"].split()) not in text:
            out.append(f"{name}: quotation is not in the pinned draft text")
        got = judge(_strict(data))
        if got != entry["expected"]:
            out.append(f"{name}: read {got}, declared {entry['expected']}")
    return out


def main() -> int:
    found = failures()
    for line in found:
        print(f"FAIL {line}")
    members = len(_strict((HERE / "MANIFEST.json").read_bytes())["members"])
    print(f"webbotauth-conduct-statements-03: {members} members, {len(found)} failures")
    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main())
