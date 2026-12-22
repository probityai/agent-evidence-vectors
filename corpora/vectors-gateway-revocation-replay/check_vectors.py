"""Run the gateway-revocation-replay cases through the reference reader or a named verifier."""

from __future__ import annotations

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "packaging"))

from agent_evidence_vectors import strictjson  # noqa: E402
from agent_evidence_vectors.gatewayreplay import check, main, verify  # noqa: E402, F401

#: The intake record's kinds for the three decisions. A deny and a not-established answer
#: both keep the gateway from vouching for a forward; they stay two kinds, so the
#: record's per-kind counts tell a refusal from an unestablished case.
KIND = {"allow": "accept", "deny": "reject", "not_established": "indeterminate"}


def corpus_json() -> int:
    """Print every case's decision as one JSON object, for the intake record."""
    root = Path(__file__).resolve().parent
    manifest = strictjson.loads((root / "MANIFEST.json").read_text(encoding="utf-8"))
    members = [
        {"id": entry["id"], "kind": KIND[verify(root / entry["path"] / "trust.json")["decision"]]}
        for entry in sorted(manifest["vectors"], key=lambda e: e["id"])
    ]
    print(
        json.dumps(
            {"suite": manifest["suite"], "dir": root.name, "members": members},
            sort_keys=True,
            separators=(",", ":"),
        )
    )
    return 0


if __name__ == "__main__":
    args = sys.argv[1:]
    raise SystemExit(corpus_json() if args == ["--json"] else main())
