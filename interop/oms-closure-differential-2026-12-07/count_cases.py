"""Count the cases check.py of michikuehne/model-signing-spec 4130e3f849 runs.

It reads check.py as text and never imports it.
"""

import json
import sys
from pathlib import Path

root = Path(sys.argv[1]) / "test-vectors/closure/v0.1"
valid = sorted((root / "valid").glob("*.json"))
invalid = sorted((root / "invalid").glob("*.json"))
md = json.loads((root / "manifest-digest.json").read_text())["cases"]
bd = json.loads((root / "binding.json").read_text())["cases"]
fc = json.loads((root / "fetch-check.json").read_text())["cases"]
print("valid", len(valid), "invalid", len(invalid))
print("manifest-digest", len(md), [c["id"] for c in md])
print("binding", len(bd), [(c["id"], c["expected"]) for c in bd])
print("fetch-check", len(fc), [(c["id"], c["expected"]) for c in fc])
print("total", len(valid) + len(invalid) + len(md) + len(bd) + len(fc))
