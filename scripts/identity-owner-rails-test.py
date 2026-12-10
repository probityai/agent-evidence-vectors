#!/usr/bin/env python3
"""Both readers of the owner-checks and identity-binding corpora derive the same outcome.

The Go readers (corpusreaders/ownerchecks.go and identitybinding.go, run through
cmd/case-verdict) and the Python reference readers
(corpora/vectors-owner-checks/check_vectors.py and
packaging/agent_evidence_vectors/identitybinding.py) are held together three ways.

Contract. Each corpus's own checker runs the Go reader as the verifier under test, through
``verifier case.json --json``: every committed case is answered with the declared decision
and the exit code of its verdict.

Probes. Every probe of corpusreaders/testdata/reader-byte-probes.json is judged by both
rails, which must give the outcome the table states and the same per-kind or per-check
statuses.

Mutants. Each JSON value of each file of each committed case is deleted, or replaced by a
value drawn deterministically from a fixed list, one edit per copy; a pinned owner block is
re-pinned after its edit. Both rails must derive the same outcome and statuses for every
copy, and the copies must move outcomes, or the differential is not exercising the rules.
The list holds instants with offset minutes past 59 and at the +23:59 edge, and the JWK x of
the identity point and of the point of order 2.

Permutation. Every committed identity-binding member whose resolution holds two or more
versions is judged again with the versions listed in reverse: both rails must give the
outcome and statuses of the committed order, because a history's list order is not evidence.

File shapes. Each reader's command line runs as a child under a 10 s deadline and a 4 GiB
address-space limit, on a case whose file is a FIFO, a link to /dev/null or a link to
/dev/zero, made at test time and never committed. A non-regular file at an optional name
(the resolution fixture, the owner block) is not there; at a required name (case.json, the
envelope) it is input with no decision, exit 2 and nothing on stdout. A regression fails
here instead of hanging or exhausting CI.

Usage: python3 scripts/identity-owner-rails-test.py
Exit 0 when every check holds; 1 otherwise.
"""

from __future__ import annotations

import copy
import hashlib
import importlib.util
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from types import ModuleType
from typing import Any

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO / "packaging"))

import run_vectors  # noqa: E402, F401  (the identity-binding reader borrows its Ed25519)
from agent_evidence_vectors import identitybinding  # noqa: E402

OWNER, IDENTITY = "owner-checks/v1", "agent-did-identity-binding/v1"
CORPUS = {OWNER: "vectors-owner-checks", IDENTITY: "vectors-identity-binding"}
VARIANTS_PER_NODE = 6
VALUES: list[Any] = [
    None, True, False, 0, -1, 1.0, 1000.0, 9007199254740991, 9007199254740992, "", "x", [], {},
    "2026-09-15T12:00:00Z", "2026-09-15T12:00:00.000001+00:00", "1970-01-01T00:00:00Z",
    "2026-06-01T00:00:00Z", "owner.example.org", "Owner.Name@OWNER.example.org", "github",
    "domain", "email", "did:web:agents.example.com:alice",
    "did:web:agents.example.com:alice#key-1", {"host": "github.com", "id": 48213907},
    ["domain"], ["email", "domain"], "é", "\U0001f600",
    "2026-09-15T13:00:00+00:60", "2026-09-15T12:00:00-00:75", "2026-09-15T12:00:00+23:59",
    # JWK x of the identity point and of the point of order 2: keys no private key holds.
    "AQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", "7P_______________________________________38",
    # A JSON integer whose 43 digits are base64url of a 32-byte key: x is a string, so a
    # reader that turns it into text reads a key the other rail refuses.
    1000000000000000000000000000000000000000000,
]


def _load(name: str, path: Path) -> ModuleType:
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


OWNER_READER = _load("owner_checks_rails", REPO / "corpora" / "vectors-owner-checks" /
                     "check_vectors.py")
PROBES = _load("reader_byte_profile_rails", REPO / "tests" / "test_reader_byte_profile.py")


def python_outcome(suite: str, case: Path) -> tuple[str, dict[str, str]]:
    try:
        if suite == OWNER:
            answer = OWNER_READER.judge(case)
            statuses = answer["kinds"]
        else:
            answer = identitybinding.report(case)
            statuses = answer["checks"]
    except identitybinding.InvalidCase:
        return "invalid", {}
    return f"{answer['decision']}/{answer['reason']}", dict(statuses)


def go_outcomes(binary: Path, suite: str, cases: list[Path]) -> list[tuple[str, dict[str, str]]]:
    proc = subprocess.run([str(binary), "-suite", suite, "-batch"], cwd=REPO,
                          input="".join(f"{c}\n" for c in cases), capture_output=True,
                          text=True, check=False)
    lines = proc.stdout.splitlines()
    if proc.returncode != 0 or len(lines) != len(cases):
        raise SystemExit(f"FAIL: case-verdict -batch exit {proc.returncode}, {len(lines)} of "
                         f"{len(cases)} lines: {proc.stderr[-500:]}")
    out = []
    for line in lines:
        row = json.loads(line)
        out.append((row["outcome"], dict(row["statuses"])))
    return out


def check_contract(binary: Path) -> int:
    failures = 0
    for suite, checker in ((OWNER, OWNER_READER.check), (IDENTITY, identitybinding.check)):
        answered, errors = checker([str(binary), "-suite", suite])
        root = REPO / "corpora" / CORPUS[suite]
        total = len(json.loads((root / "MANIFEST.json").read_text(encoding="utf-8"))["vectors"])
        if errors or answered != total:
            failures += 1
            print(f"FAIL contract {suite}: answered {answered} of {total}")
            for error in errors[:20]:
                print(f"  {error}")
        else:
            print(f"ok   contract {suite}: the Go reader answers {total} of {total} cases "
                  "through the corpus checker")
    return failures


def check_probes(binary: Path, work: Path) -> int:
    probes = PROBES.TABLE["probes"]
    cases: dict[str, list[tuple[dict[str, Any], Path]]] = {s: [] for s in CORPUS}
    for i, probe in enumerate(probes):
        cases[probe["suite"]].append((probe, PROBES.apply(probe, work / f"probe-{i}")))
    failures = 0
    for suite, rows in cases.items():
        go = go_outcomes(binary, suite, [case for _, case in rows])
        for (probe, case), go_answer in zip(rows, go, strict=True):
            py_answer = python_outcome(suite, case)
            if py_answer != go_answer or py_answer[0] != probe["expect"]:
                failures += 1
                print(f"FAIL probe {probe['name']}: table {probe['expect']}, "
                      f"python {py_answer}, go {go_answer}")
    if not failures:
        print(f"ok   probes: both rails give the table's outcome for {len(probes)} probes")
    return failures


def _paths(value: Any, prefix: tuple[Any, ...] = ()) -> list[tuple[Any, ...]]:
    out: list[tuple[Any, ...]] = []
    items = (value.items() if isinstance(value, dict)
             else enumerate(value) if isinstance(value, list) else ())
    for key, child in items:
        out.append((*prefix, key))
        out.extend(_paths(child, (*prefix, key)))
    return out


def _edit(doc: Any, path: tuple[Any, ...], value: Any, delete: bool) -> Any:
    out = copy.deepcopy(doc)
    parent = out
    for key in path[:-1]:
        parent = parent[key]
    if delete:
        del parent[path[-1]]
    else:
        parent[path[-1]] = copy.deepcopy(value)
    return out


def _variants(label: str) -> list[tuple[bool, Any]]:
    """The edits one node receives: deletion, and values drawn by the node's label."""
    digest = hashlib.sha256(label.encode()).digest()
    picks = sorted({digest[i] % len(VALUES) for i in range(VARIANTS_PER_NODE)})
    return [(True, None), *((False, VALUES[i]) for i in picks)]


def _dump(value: Any) -> bytes:
    return (json.dumps(value, indent=2, sort_keys=True, ensure_ascii=True) + "\n").encode()


def mutants(suite: str, work: Path) -> list[tuple[str, Path, str]]:
    """Every mutant of every committed case: (label, case.json, outcome of the original)."""
    root = REPO / "corpora" / CORPUS[suite]
    out = []
    n = 0
    for case_dir in sorted(p for p in (root / "cases").iterdir() if p.is_dir()):
        base = python_outcome(suite, case_dir / "case.json")[0]
        for file in sorted(case_dir.glob("*.json")):
            doc = json.loads(file.read_bytes())
            for path in _paths(doc):
                label = f"{case_dir.name}/{file.name}{list(path)}"
                for delete, value in _variants(label):
                    target = work / f"m{n}"
                    n += 1
                    shutil.copytree(case_dir, target)
                    body = _dump(_edit(doc, path, value, delete))
                    (target / file.name).write_bytes(body)
                    if suite == OWNER and file.name != "case.json":
                        case = json.loads((target / "case.json").read_bytes())
                        if case.get("ownerBlock") == file.name:
                            case["ownerBlockSha256"] = hashlib.sha256(body).hexdigest()
                            (target / "case.json").write_bytes(_dump(case))
                    out.append((f"{label} := {'<deleted>' if delete else value!r}",
                                target / "case.json", base))
    return out


def check_mutants(binary: Path, work: Path) -> int:
    failures = 0
    for suite in CORPUS:
        rows = mutants(suite, work / CORPUS[suite])
        go = go_outcomes(binary, suite, [case for _, case, _ in rows])
        parted, moved, outcomes = [], 0, set()
        for (label, case, base), go_answer in zip(rows, go, strict=True):
            py_answer = python_outcome(suite, case)
            outcomes.add(py_answer[0])
            moved += py_answer[0] != base
            if py_answer != go_answer:
                parted.append((label, py_answer, go_answer))
        if parted or moved < len(rows) // 4 or len(outcomes) < 8:
            failures += 1
            print(f"FAIL mutants {suite}: {len(parted)} of {len(rows)} parted, {moved} moved "
                  f"an outcome, {len(outcomes)} outcomes seen")
            for label, py_answer, go_answer in parted[:20]:
                print(f"  {label}\n    python {py_answer}\n    go     {go_answer}")
        else:
            print(f"ok   mutants {suite}: both rails agree on {len(rows)} of {len(rows)}; "
                  f"{moved} moved an outcome, across {len(outcomes)} outcomes")
    return failures


def check_permutation(binary: Path, work: Path) -> int:
    """Reversing a committed history moves no outcome on either rail."""
    root = REPO / "corpora" / CORPUS[IDENTITY] / "cases"
    rows: list[tuple[str, Path, tuple[str, dict[str, str]]]] = []
    for case_dir in sorted(p for p in root.iterdir() if p.is_dir()):
        target = work / case_dir.name
        shutil.copytree(case_dir, target)
        reversed_any = False
        for file in sorted(target.glob("did-*.json")):
            doc = json.loads(file.read_bytes())
            if len(doc.get("versions", [])) >= 2:
                doc["versions"].reverse()
                file.write_bytes(_dump(doc))
                reversed_any = True
        if reversed_any:
            rows.append((case_dir.name, target / "case.json",
                         python_outcome(IDENTITY, case_dir / "case.json")))
    go = go_outcomes(binary, IDENTITY, [case for _, case, _ in rows])
    failures = 0
    for (name, case, committed), go_answer in zip(rows, go, strict=True):
        py_answer = python_outcome(IDENTITY, case)
        if py_answer != committed or go_answer != committed:
            failures += 1
            print(f"FAIL permutation {name}: committed {committed}, reversed python "
                  f"{py_answer}, go {go_answer}")
    if len(rows) < 5:
        failures += 1
        print(f"FAIL permutation: only {len(rows)} members hold two or more versions")
    if not failures:
        print(f"ok   permutation: {len(rows)} histories listed in reverse keep their outcome "
              "on both rails")
    return failures


def _cap() -> None:
    import resource
    resource.setrlimit(resource.RLIMIT_AS, (4 << 30, 4 << 30))


def _cli(argv: list[str]) -> str:
    """One reader's command line: decision/reason with its exit code, invalid with its exit
    code when stdout holds no decision, or TIMEOUT."""
    try:
        proc = subprocess.run(argv, capture_output=True, text=True, timeout=10, check=False,
                              cwd=REPO, preexec_fn=_cap)
    except subprocess.TimeoutExpired:
        return "TIMEOUT"
    if not proc.stdout.strip():
        return f"invalid rc={proc.returncode}"
    try:
        answer = json.loads(proc.stdout)
        return f"{answer['decision']}/{answer['reason']} rc={proc.returncode}"
    except (ValueError, KeyError, TypeError):
        return f"unreadable stdout rc={proc.returncode}"


# (suite, committed case, file replaced, expected on both rails). The expectations are
# written here by hand from the rule, never read back from a reader.
FILE_SHAPES = [
    (IDENTITY, "web-verified", "did-alice.json", "not_established/did_unresolvable rc=2"),
    (IDENTITY, "web-verified", "case.json", "invalid rc=2"),
    (IDENTITY, "web-verified", "envelope.json", "invalid rc=2"),
    (OWNER, "all-in-force", "owner-block.json", "not_established/owner_block_unavailable rc=2"),
    (OWNER, "all-in-force", "case.json", "invalid rc=2"),
]


def check_file_shapes(binary: Path, work: Path) -> int:
    failures = runs = 0
    for suite, base, name, want in FILE_SHAPES:
        reader = REPO / "corpora" / CORPUS[suite] / "check_vectors.py"
        for shape in ("fifo", "devnull", "devzero"):
            target = work / f"{CORPUS[suite]}-{base}-{name}-{shape}"
            shutil.copytree(REPO / "corpora" / CORPUS[suite] / "cases" / base, target)
            (target / name).unlink()
            if shape == "fifo":
                os.mkfifo(target / name)
            else:
                os.symlink(f"/dev/{shape[3:]}", target / name)
            case = str(target / "case.json")
            py = _cli([sys.executable, str(reader), case, "--json"])
            go = _cli([str(binary), "-suite", suite, case, "--json"])
            runs += 1
            if py != want or go != want:
                failures += 1
                print(f"FAIL file shape {suite} {name} is {shape}: want {want}, python {py}, "
                      f"go {go}")
    if not failures:
        print(f"ok   file shapes: both command lines give the rule's answer on {runs} cases")
    return failures


def main() -> int:
    with tempfile.TemporaryDirectory(prefix="identity-owner-rails-") as tmp:
        work = Path(tmp)
        binary = work / "case-verdict"
        build = subprocess.run(["env", "GOWORK=off", "go", "build", "-o", str(binary),
                                "./cmd/case-verdict"], cwd=REPO, capture_output=True, text=True,
                               check=False)
        if build.returncode != 0:
            print(f"FAIL: case-verdict did not build:\n{build.stdout}{build.stderr}")
            return 1
        failures = (check_contract(binary) + check_probes(binary, work / "probes")
                    + check_permutation(binary, work / "permutation")
                    + check_file_shapes(binary, work / "shapes")
                    + check_mutants(binary, work / "mutants"))
    if failures:
        print(f"\n{failures} check(s) failed")
        return 1
    print("\nOK both rails derive the same outcome for every case, probe and mutant")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
