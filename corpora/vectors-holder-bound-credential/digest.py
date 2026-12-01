"""This corpus's preimage, in a module that imports nothing but the standard library.

scripts/release-digests.py recomputes every corpus digest by loading the module
that OWNS that corpus's preimage and calling it. For this corpus that cannot be
gen_vectors.py: the generator signs its keys with the ``cryptography`` package at
import time, and verifying a published release has to work for somebody who
installed nothing (`python3 scripts/release-digests.py --check` in a fresh clone).
scripts/scitt-digest-isolation-test.py holds that property by running the check in
a subprocess that cannot see any third-party package.

So the preimage lives here, the generator imports it, and release-digests.py
loads it because the corpus ships a digest.py. One definition, reached through the
standard library alone. Generation may depend on whatever it needs; verification
may not.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def canonical_json(value: object) -> bytes:
    """The bytes every member and the manifest are written as."""
    return (json.dumps(value, indent=2, sort_keys=True, ensure_ascii=True) + "\n").encode()


def corpus_digest(manifest: dict[str, Any], root: str) -> str:
    """Recompute the corpus digest from the committed case files, not from their declared hashes."""
    base = Path(root)
    entries = []
    for entry in manifest["vectors"]:
        directory = base / entry["path"]
        declared = entry["files"]
        if {path.name for path in directory.iterdir() if path.is_file()} != set(declared):
            raise ValueError(f"{entry['id']}: file set changed")
        files = {name: sha((directory / name).read_bytes()) for name in declared}
        if files != declared:
            raise ValueError(f"{entry['id']}: file digest mismatch")
        entries.append({**entry, "files": files})
    return sha(canonical_json(entries))
