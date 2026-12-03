#!/usr/bin/env python3
"""w68 r4 proof step (overlay, not committed): judge the base commit's inputs with the base
readers and with the head readers, on both rails, and print every row whose outcome,
statuses or signatureVerifies moved.

Inputs: every committed member of the two corpora at the base, and every table probe of
the base's reader-byte-probes.json applied to the base corpus. The step fails unless the
moved rows are exactly the ones the design names (web-key-replaced-before-proof).

Usage: test_w68close_before_after.py BASE_TREE HEAD_TREE WORK INPUTS(base|head) MOVES_FILE
MOVES_FILE holds one expected moved row label per line. Also fails on any input that went from
a refusal to an allow (the count is printed).
"""
from __future__ import annotations

import importlib.util
import json
import subprocess
import sys
from pathlib import Path

IB, OC = "agent-did-identity-binding/v1", "owner-checks/v1"
CORPUS = {OC: "vectors-owner-checks", IB: "vectors-identity-binding"}

EVAL = r'''
import importlib.util, json, sys
from pathlib import Path
tree = Path(sys.argv[1])
sys.path.insert(0, str(tree / "packaging"))
import run_vectors
from agent_evidence_vectors import identitybinding as ib
spec = importlib.util.spec_from_file_location("oc_eval", tree / "corpora/vectors-owner-checks/check_vectors.py")
oc = importlib.util.module_from_spec(spec); sys.modules["oc_eval"] = oc; spec.loader.exec_module(oc)
for line in sys.stdin:
    suite, case = json.loads(line)
    try:
        if suite == "owner-checks/v1":
            a = oc.judge(Path(case)); row = [f"{a['decision']}/{a['reason']}", a["kinds"], None]
        else:
            a = ib.report(Path(case)); row = [f"{a['decision']}/{a['reason']}", a["checks"], ib.signature_verifies(ib.load(Path(case)))]
    except ib.InvalidCase:
        row = ["invalid", {}, None]
    print(json.dumps(row, sort_keys=True), flush=True)
'''


def inputs(base: Path, work: Path) -> list[tuple[str, str, Path]]:
    rows = []
    for suite, corpus in CORPUS.items():
        manifest = json.loads((base / "corpora" / corpus / "MANIFEST.json").read_text())
        for v in manifest["vectors"]:
            rows.append((suite, f"member {v['id']}", base / "corpora" / corpus / "cases" / v["id"] / "case.json"))
    spec = importlib.util.spec_from_file_location("base_probes", base / "tests" / "test_reader_byte_profile.py")
    assert spec and spec.loader
    probes = importlib.util.module_from_spec(spec)
    sys.modules["base_probes"] = probes
    sys.path.insert(0, str(base / "packaging"))
    spec.loader.exec_module(probes)
    for i, p in enumerate(probes.TABLE["probes"]):
        rows.append((p["suite"], f"probe {p['name']}", probes.apply(p, work / "probes" / f"p{i}")))
    return rows


def judge(tree: Path, work: Path, rows: list[tuple[str, str, Path]], tag: str) -> list[tuple]:
    py = subprocess.run([sys.executable, "-c", EVAL, str(tree)], cwd=tree, check=True,
                        input="".join(json.dumps([s, str(c)]) + "\n" for s, _, c in rows),
                        capture_output=True, text=True).stdout.splitlines()
    binary = work / f"case-verdict-{tag}"
    subprocess.run(["env", "GOWORK=off", "go", "build", "-o", str(binary), "./cmd/case-verdict"],
                   cwd=tree, check=True)
    go: dict[str, list[str]] = {}
    for suite in CORPUS:
        cases = [str(c) for s, _, c in rows if s == suite]
        out = subprocess.run([str(binary), "-suite", suite, "-batch"], cwd=tree, check=True,
                             input="".join(c + "\n" for c in cases), capture_output=True,
                             text=True).stdout.splitlines()
        assert len(out) == len(cases), (suite, len(out), len(cases))
        go[suite] = out
    seen = {s: 0 for s in CORPUS}
    result = []
    for (suite, label, _), line in zip(rows, py, strict=True):
        g = json.loads(go[suite][seen[suite]])
        seen[suite] += 1
        result.append((json.loads(line), [g["outcome"], g["statuses"]]))
    return result


def main() -> int:
    base, head, work = (Path(a) for a in sys.argv[1:4])
    rows = inputs(base if sys.argv[4] == "base" else head, work)
    expected = {l for l in Path(sys.argv[5]).read_text().splitlines() if l}
    before = judge(base, work, rows, "base")
    after = judge(head, work, rows, "head")
    moved = set()
    refuse_to_allow = 0
    for (suite, label, _), (pb, gb), (pa, ga) in zip(rows, before, after, strict=True):
        allow = lambda o: o.startswith(("verified/", "supported/"))
        for was, now in ((pb[0], pa[0]), (gb[0], ga[0])):
            if not allow(was) and allow(now):
                refuse_to_allow += 1
                print(f"REFUSE->ALLOW {suite} [{label}] {was} -> {now}")
        if pb != pa or gb != ga:
            moved.add((suite, label))
            print(f"MOVED {suite} [{label}] python {pb} -> {pa} | go {gb} -> {ga}")
        if pa[0] != ga[0] or pa[1] != ga[1]:
            print(f"PARTED {suite} [{label}] at head: python {pa} | go {ga}")
            moved.add((suite, "PARTED " + label))
    print(f"BEFORE-AFTER {len(rows)} inputs judged at base and head on both rails; "
          f"{len(moved)} moved: {sorted(l for _, l in moved)}")
    print(f"REFUSE->ALLOW count={refuse_to_allow}")
    if refuse_to_allow:
        return 1
    if {l for _, l in moved} != expected:
        print(f"FAIL: the moved rows are not exactly {sorted(expected)}")
        return 1
    print("OK only the rows the design names moved")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
