"""This corpus's preimage, in a module that imports nothing but the standard library.

scripts/release-digests.py recomputes every corpus digest by loading the module that
owns the preimage, and a reader who cloned the tag and installed nothing has to be able
to run it. The generator imports the signing library to derive its test keys; this
module imports nothing outside the standard library.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def canonical_json(value: object) -> bytes:
    return (json.dumps(value, indent=2, sort_keys=True, ensure_ascii=True) + "\n").encode()


def corpus_digest(manifest: dict[str, Any], root: str) -> str:
    """Recompute the digest from the files on disk, not their declared hashes.

    ``scripts/release-digests.py`` calls this for every corpus, so the digest it lists is
    the one the files hash to; a case edited by hand, added or removed makes it raise
    instead of listing the number the manifest claims.
    """
    base = Path(root)
    entries = []
    for entry in manifest["vectors"]:
        directory = base / entry["path"]
        declared = entry["files"]
        if {p.name for p in directory.iterdir() if p.is_file()} != set(declared):
            raise ValueError(f"{entry['id']}: file set changed")
        files = {name: sha256_hex((directory / name).read_bytes()) for name in declared}
        if files != declared:
            raise ValueError(f"{entry['id']}: file digest mismatch")
        entries.append({**entry, "files": files})
    return sha256_hex(canonical_json(entries))
