"""The corpus digest of vectors-c2sp-witness, with nothing outside the standard library.

``corpus_digest`` recomputes every file hash from the committed bytes, refuses a case whose file
set or bytes differ from the manifest, and hashes the vector list in the manifest's own encoding.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any


def canonical(value: object) -> bytes:
    """The encoding of every JSON file in the corpus: sorted keys, two-space indent, ASCII, newline."""
    return (json.dumps(value, indent=2, sort_keys=True, ensure_ascii=True) + "\n").encode("ascii")


def corpus_digest(manifest: dict[str, Any], root: str) -> str:
    """Recompute the digest from the committed files, not their declared hashes."""
    base = Path(root)
    entries = []
    for entry in manifest["vectors"]:
        directory = base / entry["path"]
        declared = entry["files"]
        if {p.name for p in directory.iterdir() if p.is_file()} != set(declared):
            raise ValueError(f"{entry['id']}: file set changed")
        files = {name: hashlib.sha256((directory / name).read_bytes()).hexdigest() for name in declared}
        if files != declared:
            raise ValueError(f"{entry['id']}: file digest mismatch")
        entries.append({**entry, "files": files})
    return hashlib.sha256(canonical(entries)).hexdigest()
