"""Run the claim-evidence cases through the reference reader or a named verifier."""

from __future__ import annotations

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "packaging"))

from agent_evidence_vectors import strictjson  # noqa: E402
from agent_evidence_vectors.claimevidence import ROOT, check, main, verify  # noqa: E402, F401

KINDS = {"verified": "accept", "refused": "reject", "incomplete": "indeterminate"}


def corpus_json() -> int:
    """Print every case's decision as one JSON object, for the intake record."""
    manifest = strictjson.loads((ROOT / "MANIFEST.json").read_text(encoding="utf-8"))
    members = [{"id": entry["id"],
                "kind": KINDS[verify(ROOT / entry["path"] / "record.json")["decision"]]}
               for entry in manifest["vectors"]]
    print(json.dumps({"dir": ROOT.name, "members": members, "suite": manifest["suite"]},
                     sort_keys=True, separators=(",", ":")))
    return 0


if __name__ == "__main__":
    raise SystemExit(corpus_json() if sys.argv[1:] == ["--json"] else main())
