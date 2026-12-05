#!/usr/bin/env python3
"""w68 close proof step (overlay): a mutant that restores str(...) in the JWK x read and in the
receipt kid read must fail the new probes. Usage: MUT_TREE (a copy of the head tree)."""
from __future__ import annotations
import subprocess, sys
from pathlib import Path

tree = Path(sys.argv[1])
ib = tree / "packaging/agent_evidence_vectors/identitybinding.py"
rs = tree / "packaging/agent_evidence_vectors/receiptsignature.py"
text = ib.read_text()
old = '''        x = jwk.get("x")
        if not isinstance(x, str):
            return None
        try:
            raw = strictb64.url(x)'''
assert old in text
ib.write_text(text.replace(old, '''        try:
            raw = strictb64.url(str(jwk.get("x", "")))'''))
text = rs.read_text()
old = '''            kid = key.get("kid") if isinstance(key, dict) else 0
            if kid is None:
                kid = ""  # absent or null reads as the empty string, as in the Go reader
            if not isinstance(kid, str):'''
assert old in text
rs.write_text(text.replace(old, '''            kid = str(key.get("kid"))
            if False:'''))
p = subprocess.run([sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", "-o", "addopts=",
                    "tests/test_reader_byte_profile.py", "-k", "integer or jwk or kid"],
                   cwd=tree, capture_output=True, text=True)
print(p.stdout[-6000:])
failed = {l.split(" - ")[0].split("::")[-1] for l in p.stdout.splitlines() if l.startswith("FAILED")}
want = ["ib wba fingerprint key with integer x", "ib key-1 integer x at signing", "JSON integer",
        "kid_that_is_not_a_string"]
missing = [w for w in want if not any(w in f for f in failed)]
print(f"MUTANT failed={len(failed)} missing={missing}")
raise SystemExit(0 if p.returncode != 0 and not missing else 1)
