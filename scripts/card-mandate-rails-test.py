#!/usr/bin/env python3
"""Both readers of corpora/vectors-card-mandate/ derive the same outcome for every case.

``aee-verify <dir>`` judges the corpus through corpusreaders/cardmandate.go and
``packaging/agent_evidence_vectors/cardmandate.py`` renders the lines it would
print. Three checks hold the two rails together.

Committed. Both rails print the same lines on the committed corpus and pass.

Derived. A copy of the corpus declares no real outcome for any case, so each rail
prints the decision and reason it derived for every case. The two lists must be
equal, and equal to what MANIFEST.json declares.

Mutants. Every leaf of every case.json is mutated twice: the member is removed, and
its value is moved (the last character of a string changed, a number raised by
one, a list emptied). Each mutant is a case of its own in one more copy, again with
no declared outcome, and the two rails must derive the same decision and reason
for each. The mutants must also move outcomes, across every reason the corpus
names: a differential over mutants nobody notices proves nothing.

Usage: python3 scripts/card-mandate-rails-test.py
Exit 0 when every check holds; 1 otherwise.
"""

from __future__ import annotations

import copy
import hashlib
import json
import re
import shutil
import subprocess
import sys
import tempfile
from collections.abc import Iterator
from pathlib import Path
from typing import Any

REPO = Path(__file__).resolve().parent.parent
CORPUS = "corpora/vectors-card-mandate"
DERIVED = re.compile(r"^FAIL (\S+): derived (\S+)/(\S+), the manifest declares ", re.M)
UNDECLARED = {"decision": "accept", "reason": "undeclared"}

sys.path.insert(0, str(REPO / "packaging"))
from agent_evidence_vectors import cardmandate  # noqa: E402


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def pretty(value: object) -> bytes:
    return (json.dumps(value, indent=2, sort_keys=True, ensure_ascii=True) + "\n").encode()


def undeclared_corpus(target: Path, cases: dict[str, bytes]) -> None:
    """A corpus of the given case.json bodies with no real outcome declared."""
    rows = []
    for name in sorted(cases):
        directory = target / "cases" / name
        directory.mkdir(parents=True)
        (directory / "case.json").write_bytes(cases[name])
        rows.append({"expected": UNDECLARED, "files": {"case.json": sha(cases[name])},
                     "id": name, "path": f"cases/{name}"})
    manifest = {"corpusDigest": sha(pretty(rows)), "suite": cardmandate.SUITE, "vectors": rows}
    (target / "MANIFEST.json").write_bytes(pretty(manifest))


def derived(out: str) -> dict[str, tuple[str, str]]:
    return {m.group(1): (m.group(2), m.group(3)) for m in DERIVED.finditer(out)}


def both(binary: Path, corpus: Path) -> tuple[tuple[int, str], tuple[int, str]]:
    proc = subprocess.run([str(binary), str(corpus)], cwd=REPO, capture_output=True,
                          text=True, check=False)
    judged = cardmandate.judge(corpus)
    return (proc.returncode, proc.stdout), (0 if judged.ok() else 1, cardmandate.render(judged))


def committed_cases() -> dict[str, bytes]:
    manifest = json.loads((REPO / CORPUS / "MANIFEST.json").read_text())
    return {v["id"]: (REPO / CORPUS / v["path"] / "case.json").read_bytes()
            for v in manifest["vectors"]}


def check_committed(binary: Path) -> int:
    (go_status, go_out), (py_status, py_out) = both(binary, REPO / CORPUS)
    if go_out != py_out or go_status != 0 or py_status != 0:
        print(f"FAIL committed: go exit {go_status}, python exit {py_status}")
        print("--- go\n" + go_out + "--- python\n" + py_out)
        return 1
    print("ok   committed: both rails pass and print the same lines")
    return 0


def check_derived(work: Path, binary: Path) -> int:
    manifest = json.loads((REPO / CORPUS / "MANIFEST.json").read_text())
    corpus = work / "derived" / CORPUS
    undeclared_corpus(corpus, committed_cases())
    (_, go_out), (_, py_out) = both(binary, corpus)
    want = {v["id"]: (v["expected"]["decision"], v["expected"]["reason"])
            for v in manifest["vectors"]}
    go_derived, py_derived = derived(go_out), derived(py_out)
    if go_out != py_out or go_derived != want or py_derived != want:
        print("FAIL derived: the rails parted, or parted from MANIFEST.json")
        for name in sorted(want):
            row = (want[name], go_derived.get(name), py_derived.get(name))
            if len(set(row)) > 1:
                print(f"  {name}: manifest {row[0]}, go {row[1]}, python {row[2]}")
        return 1
    print(f"ok   derived: both rails derive the manifest's outcome for {len(want)} of "
          f"{len(want)} cases")
    return 0


def leaves(value: Any, path: tuple[Any, ...] = ()) -> Iterator[tuple[Any, ...]]:
    if isinstance(value, dict):
        for key in sorted(value):
            yield path + (key,)
            yield from leaves(value[key], path + (key,))
    elif isinstance(value, list):
        for index, item in enumerate(value):
            yield from leaves(item, path + (index,))


def moved(value: Any) -> Any:
    if isinstance(value, str):
        return value[:-1] + chr(ord(value[-1]) ^ 1) if value else "x"
    if isinstance(value, bool) or value is None:
        return "x"
    if isinstance(value, int | float):
        return value + 1
    if isinstance(value, list):
        return []
    return {}


def mutants(body: Any) -> Iterator[tuple[str, Any]]:
    for path in leaves(body):
        parent = body
        for step in path[:-1]:
            parent = parent[step]
        label = "-".join(str(step) for step in path)
        dropped = copy.deepcopy(body)
        target = dropped
        for step in path[:-1]:
            target = target[step]
        if isinstance(target, dict):
            del target[path[-1]]
            yield f"drop-{label}", dropped
        changed = copy.deepcopy(body)
        target = changed
        for step in path[:-1]:
            target = target[step]
        target[path[-1]] = moved(parent[path[-1]])
        yield f"move-{label}", changed


def check_mutants(work: Path, binary: Path) -> int:
    manifest = json.loads((REPO / CORPUS / "MANIFEST.json").read_text())
    base = {v["id"]: (v["expected"]["decision"], v["expected"]["reason"])
            for v in manifest["vectors"]}
    cases: dict[str, bytes] = {}
    for name, raw in committed_cases().items():
        try:
            body = json.loads(raw)
        except ValueError:
            continue
        for label, mutant in mutants(body):
            slug = re.sub(r"[^a-z0-9]+", "-", label.lower()).strip("-")
            cases[f"{name}--{slug}"] = pretty(mutant)
    corpus = work / "mutant-corpus" / CORPUS
    undeclared_corpus(corpus, cases)
    (go_status, go_out), (py_status, py_out) = both(binary, corpus)
    go_derived, py_derived = derived(go_out), derived(py_out)
    parted = sorted(n for n in cases if go_derived.get(n) != py_derived.get(n))
    if go_out != py_out or go_status != 1 or py_status != 1 or len(go_derived) != len(cases):
        print(f"FAIL mutants: go exit {go_status}, python exit {py_status}, "
              f"{len(go_derived)} of {len(cases)} cases derived by go, "
              f"{len(py_derived)} by python")
        for name in parted[:30]:
            print(f"  {name}: go {go_derived.get(name)}, python {py_derived.get(name)}")
        return 1
    moved_count = sum(1 for n, got in go_derived.items() if got != base[n.split("--")[0]])
    reasons = {reason for _, reason in go_derived.values()}
    missing = {*cardmandate.CHECKS, cardmandate.MALFORMED, cardmandate.AUTHORIZED} - reasons
    if moved_count < len(cases) // 4 or missing:
        print(f"FAIL mutants: {moved_count} of {len(cases)} moved an outcome; reasons never "
              f"reached: {sorted(missing)}")
        return 1
    print(f"ok   mutants: both rails derive the same outcome for {len(cases)} of {len(cases)} "
          f"mutated cases; {moved_count} moved an outcome, across {len(reasons)} reasons")
    return 0


def main() -> int:
    with tempfile.TemporaryDirectory(prefix="card-mandate-rails-") as tmp:
        work = Path(tmp)
        binary = work / "aee-verify"
        proc = subprocess.run(["env", "GOWORK=off", "go", "build", "-o", str(binary),
                               "./cmd/aee-verify"], cwd=REPO, capture_output=True, text=True,
                              check=False)
        if proc.returncode != 0:
            print(f"FAIL: aee-verify did not build:\n{proc.stdout}{proc.stderr}")
            return 1
        failures = (check_committed(binary) + check_derived(work, binary)
                    + check_mutants(work, binary))
    if failures:
        print(f"\n{failures} check(s) failed")
        return 1
    print("\nOK both rails derive the same outcome for every case and every mutant")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
