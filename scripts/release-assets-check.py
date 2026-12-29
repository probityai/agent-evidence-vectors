#!/usr/bin/env python3
"""Refuse a GitHub release whose attached files do not verify.

scripts/release-gate.py judges the files committed in a tree. A reader who
downloads a release gets the ATTACHED files, which can differ: one release
carried the signature and timestamps of an earlier release beside the current
digest list, while its tag tree was correct.

So this takes a directory of downloaded assets and requires that all four are
there, that the digest list is byte for byte the one of the tree, and that the
signature, the timestamp token and the OpenTimestamps proof verify over it with
the tree's public key and pinned roots, by the same checks release-gate.py runs.

Usage:
  python scripts/release-assets-check.py --assets <dir> [--root <tree>]

Exit 0 when the attached files verify; 1 when they do not.
"""

from __future__ import annotations

import argparse
import importlib.util
import shutil
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
_SPEC = importlib.util.spec_from_file_location(
    "release_gate", Path(__file__).resolve().parent / "release-gate.py"
)
assert _SPEC is not None and _SPEC.loader is not None
gate = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(gate)

ATTACHED = (gate.DIGESTS_REL, gate.SIGNATURE_REL, gate.TSR_REL, gate.OTS_REL)
FROM_TREE = (gate.PUBLIC_KEY_REL, gate.ROOTS_REL, "scripts/release-timestamps.sh")


def check(assets: Path, root: Path) -> list[str]:
    missing = [Path(rel).name for rel in ATTACHED if not (assets / Path(rel).name).is_file()]
    if missing:
        return [f"not attached to the release: {', '.join(missing)}"]
    listed = Path(gate.DIGESTS_REL).name
    if (assets / listed).read_bytes() != (root / gate.DIGESTS_REL).read_bytes():
        return [f"the attached {listed} is not {gate.DIGESTS_REL} of this tree"]
    with tempfile.TemporaryDirectory() as tmp:
        # The tree's layout, holding the attached files and the tree's trust roots.
        view = Path(tmp)
        for rel in (*ATTACHED, *FROM_TREE):
            source = assets / Path(rel).name if rel in ATTACHED else root / rel
            (view / rel).parent.mkdir(parents=True, exist_ok=True)
            shutil.copy(source, view / rel)
        signature = Path(gate.SIGNATURE_REL).name
        errors = [f"attached {signature}: {error}" for error in gate.check_signature(view)]
        return errors or gate.check_timestamps(view)


def main() -> int:
    parser = argparse.ArgumentParser(description=(__doc__ or "").splitlines()[0])
    parser.add_argument("--assets", type=Path, required=True, help="the downloaded release assets")
    parser.add_argument("--root", type=Path, default=gate.REPO_ROOT, help="the tree they belong to")
    args = parser.parse_args()
    errors = check(args.assets.resolve(), args.root.resolve())
    for error in errors:
        print(f"release-assets-check: {error}", file=sys.stderr)
    if not errors:
        print("release-assets-check: OK: the attached list, signature, token and proof verify")
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
