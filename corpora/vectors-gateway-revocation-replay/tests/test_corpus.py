"""The corpus regenerates, every code is forced by a case, every wrong reading of the rule
changes at least one answer, and the inputs an attacker or a crash can shape are refused."""

from __future__ import annotations

import ast
import base64
import copy
import hashlib
import importlib.util
import json
import shutil
import sys
from collections.abc import Callable
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[1]
REPO = ROOT.parents[1]


def _load(name: str, path: Path) -> ModuleType:
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


corpus = _load("gateway_replay_corpus", ROOT / "check_vectors.py")
gen = _load("gateway_replay_generator", ROOT / "gen_vectors.py")
from agent_evidence_vectors import gatewayreplay as reader  # noqa: E402

MANIFEST = json.loads((ROOT / "MANIFEST.json").read_text(encoding="utf-8"))
EXPECTED = {v["id"]: v["expected"] for v in MANIFEST["vectors"]}
DENIED = {cid: e["reason"] for cid, e in EXPECTED.items() if e["decision"] == "deny"}
ALLOWED = sorted(cid for cid, e in EXPECTED.items() if e["decision"] == "allow")


def _verdict(cid: str, **kw: Any) -> dict[str, Any]:
    return reader.verify(ROOT / "cases" / cid / "trust.json", **kw)


def _failed(errors: list[str]) -> set[str]:
    return {error.split(":", 1)[0] for error in errors}


def _staged(tmp_path: Path, cid: str) -> Path:
    staged = tmp_path / cid
    shutil.copytree(ROOT / "cases" / cid, staged)
    return staged


# ---- the corpus itself -------------------------------------------------------------------------


def test_regeneration_is_byte_identical(tmp_path: Path) -> None:
    assert gen.generate(tmp_path) == []
    committed = {
        p.relative_to(ROOT): p.read_bytes()
        for p in [ROOT / "MANIFEST.json", *(ROOT / "cases").rglob("*")]
        if p.is_file()
    }
    regenerated = {
        p.relative_to(tmp_path): p.read_bytes() for p in tmp_path.rglob("*") if p.is_file()
    }
    assert regenerated == committed


def test_reference_reader_agrees_with_every_case() -> None:
    answered, errors = corpus.check()
    assert errors == []
    assert answered == len(MANIFEST["vectors"])


def test_counts_and_revision_come_from_the_manifest() -> None:
    counts: dict[str, int] = {}
    for e in EXPECTED.values():
        counts[e["decision"]] = counts.get(e["decision"], 0) + 1
    assert MANIFEST["counts"] == counts
    heading = next(
        line
        for line in (ROOT / "CHANGES.md").read_text(encoding="utf-8").splitlines()
        if line.startswith("## suiteRevision ")
    )
    assert MANIFEST["suiteRevision"] == reader.SUITE_REVISION == int(heading.split()[2])


def test_every_face_code_has_its_denied_case() -> None:
    reasons = set(DENIED.values())
    for codes in reader.FACE_CODES.values():
        assert set(codes) <= reasons


def test_every_input_refusal_has_a_case() -> None:
    reasons = {e["reason"].split(":", 1)[0] for e in EXPECTED.values()}
    folded = set(reader.FOLD_CODES) - {"revocation_list_signature_unverified"}
    assert set(reader.INPUT_CODES) - folded <= reasons


def test_a_code_names_one_stage_only() -> None:
    """An input refusal answers before any face runs and a face code answers from one, so a
    code on both lists would name two different verdict shapes."""
    face_codes = [c for codes in reader.FACE_CODES.values() for c in codes]
    assert len(set(reader.INPUT_CODES)) == len(reader.INPUT_CODES)
    assert len(set(face_codes)) == len(face_codes)
    assert set(reader.INPUT_CODES).isdisjoint(face_codes)
    assert reader.DENY_INPUTS <= set(reader.INPUT_CODES)
    assert set(reader.FOLD_CODES) <= set(reader.INPUT_CODES)
    assert reader.READER_FAULT not in reader.INPUT_CODES
    assert reader.READER_FAULT not in face_codes
    assert set(reader.SET_ASIDE) <= set(reader.INPUT_CODES)
    assert reader.DENY_INPUTS.isdisjoint(reader.SET_ASIDE)


#: Where each code-carrying call takes its code, and the functions that only pass on a code
#: their own caller named.
CODE_ARGUMENT = {"Refused": 0, "_check": 0, "fail": 2}
FORWARDERS = {"Refused": {"_check"}, "_check": set(), "fail": {"fail"}}


def _code_literals(node: ast.expr) -> list[str] | None:
    """The codes an expression can name when every branch of it is a string literal."""
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return [node.value]
    if isinstance(node, ast.IfExp):
        left, right = _code_literals(node.body), _code_literals(node.orelse)
        return None if left is None or right is None else left + right
    return None


def _code_sites(source: str) -> tuple[dict[str, set[str]], list[str]]:
    """Every code each callee is handed, and every call site whose code is not a literal: a
    variable, a keyword, a formatted string, or no code at all. A forwarder (``_check`` for
    ``Refused``, ``fail`` for ``fail``) may pass on a parameter its own callers are scanned for."""
    tree = ast.parse(source)
    enclosing: dict[ast.AST, ast.FunctionDef | ast.AsyncFunctionDef | None] = {}

    def visit(node: ast.AST, function: ast.FunctionDef | ast.AsyncFunctionDef | None) -> None:
        for child in ast.iter_child_nodes(node):
            enclosing[child] = function
            inner = child if isinstance(child, ast.FunctionDef | ast.AsyncFunctionDef) else function
            visit(child, inner)

    visit(tree, None)
    codes: dict[str, set[str]] = {callee: set() for callee in CODE_ARGUMENT}
    opaque: list[str] = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        callee = ast.unparse(node.func).rsplit(".", 1)[-1]
        if callee not in CODE_ARGUMENT:
            continue
        function = enclosing.get(node)
        where = f"{function.name if function else '<module>'}:{node.lineno}"
        position = CODE_ARGUMENT[callee]
        if node.keywords and any(k.arg in (None, "code") for k in node.keywords):
            opaque.append(f"{where} passes its code by keyword")
            continue
        if len(node.args) <= position or any(isinstance(a, ast.Starred) for a in node.args):
            opaque.append(f"{where} passes no code it names")
            continue
        argument = node.args[position]
        literal = _code_literals(argument)
        if literal is not None:
            codes[callee].update(literal)
        elif not (
            function is not None
            and function.name in FORWARDERS[callee]
            and isinstance(argument, ast.Name)
            and argument.id in {a.arg for a in function.args.args}
        ):
            opaque.append(f"{where} passes {ast.unparse(argument)}")
    return codes, opaque


def test_every_code_the_reader_raises_belongs_to_its_stage() -> None:
    codes, opaque = _code_sites(Path(reader.__file__).read_text(encoding="utf-8"))
    face_codes = {c for codes in reader.FACE_CODES.values() for c in codes}
    assert opaque == []
    assert codes["Refused"] | codes["_check"] <= set(reader.INPUT_CODES)
    assert codes["fail"] == face_codes


def test_the_code_site_scan_flags_a_code_it_cannot_read() -> None:
    """A variable, a keyword, a formatted string or a spread code is flagged, so a code can
    not escape the stage test by being spelled another way; a literal branch is read."""
    source = (
        "def g(c):\n"
        "    Refused(c)\n"
        "    _check(code='x', failed=True)\n"
        "    self.fail(line, 'face', f'{c}')\n"
        "    _check(*c)\n"
        "    _check('ok' if c else 'also', True)\n"
        "def _check(code, failed):\n"
        "    Refused(code)\n"
        "Refused(name)\n"
    )
    codes, opaque = _code_sites(source)
    assert codes["_check"] == {"ok", "also"}
    assert sorted(o.split(" ", 1)[0] for o in opaque) == ["<module>:9", "g:2", "g:3", "g:4", "g:5"]


@pytest.mark.parametrize("code", [c for codes in reader.FACE_CODES.values() for c in codes])
def test_switching_off_a_face_code_moves_exactly_cases_that_fail_its_face(code: str) -> None:
    _, errors = corpus.check(skip=frozenset({code}))
    face = next(f for f, codes in reader.FACE_CODES.items() if code in codes)
    named = {
        cid
        for cid, reason in DENIED.items()
        if reason == code and EXPECTED[cid]["faces"][face] == "failed"
    }
    assert named <= _failed(errors)
    assert _failed(errors) <= {cid for cid, e in EXPECTED.items() if e["faces"][face] == "failed"}


#: Each wrong reading of the rule and the cases whose answer it must change.
KILLED_BY = {
    "subjects-fenced-from-install": ["deny-forwarded-after-revocation-begin"],
    "currency-from-begin": ["allow-unrevoked-subject-while-list-pending"],
    "order-by-recorded-at": [
        "deny-decision-line-after-begin-recorded-earlier",
        "allow-decision-line-before-begin-recorded-later",
    ],
    "named-must-be-forwarded-before-begin": [
        "allow-named-call-decided-after-begin-unforwarded",
        "allow-named-call-without-decision",
    ],
    "relay-binds-before-begin": ["allow-named-call-outcome-before-begin-relayed"],
    "outcome-bound-by-action-id": ["allow-retry-two-decisions-one-action-id"],
    "missing-record-is-no-list": ["deny-list-not-journalled"],
    "sealed-subjects-empty": ["not-established-sealed-without-disclosures"],
    "unpublished-type-accepted": ["deny-predicate-type-unpublished-urn"],
    "refusals-are-forwards": ["allow-refused-decision-after-begin"],
    "disclosure-taken-on-trust": ["deny-opened-subjects-not-committed"],
    "held-forward-not-exempt": ["allow-forward-held-before-release"],
    "before-release-on-trust": [
        "deny-release-refusal-unfounded-list-revokes-nothing",
        "deny-release-refusal-unfounded-begin-after-outcome",
    ],
    "admission-seq-against-install": ["allow-admitted-under-earlier-list-committed-under-current"],
    "committed-under-ignored": ["deny-committed-under-superseded-list"],
    "behind-chain-is-deny": ["not-established-chain-behind-journal"],
    "unjudged-line-refuses": [
        "deny-relayed-after-revocation-unreadable-last-line",
        "deny-forwarded-after-revocation-behind-chain-record-first",
    ],
    "unreadable-line-set-aside": ["deny-record-unreadable-within-chain-covered"],
    "behind-chain-cuts": ["deny-forwarded-after-revocation-behind-chain-record-first"],
    "unknown-list-read-as-empty": ["deny-forwarded-after-revocation-behind-chain-newest-record"],
    "unknown-list-verified": ["not-established-chain-behind-journal-forward-after-unknown-list"],
    "torn-tail-refuses": ["deny-forwarded-after-revocation-torn-tail"],
    "latency-inverted": ["deny-list-not-applied", "allow-list-applied-within-bound"],
    "latency-unjudged": ["deny-list-not-applied"],
    "outcome-binding-unjudged": [
        "deny-outcome-unbound",
        "deny-outcome-without-forward",
        "deny-outcome-repeated",
    ],
    "signer-key-from-begin": ["allow-signer-key-revoked-after-last-line"],
    "signer-key-unjudged": ["deny-signer-key-revoked"],
    "agent-subject-unjudged": [
        "deny-subjects-omit-agent",
        "deny-subjects-omit-agent-configured-principal",
    ],
    "currency-after-admission": ["deny-list-digest-not-in-chain-before-admission"],
    "enumeration-ignores-earlier-outcome": ["allow-unnamed-call-outcome-before-begin"],
    "record-anywhere-journals": ["deny-list-not-journalled-record-after-decision"],
    "exemption-by-verdict": [
        "allow-verdict-allow-unforwarded-revoked-subject",
        "deny-forwarded-after-revocation-verdict-block",
    ],
    "named-set-is-the-delta": ["allow-superseding-begin-names-earlier-victims"],
    "head-count-only": ["deny-journal-truncated-head-digest"],
    "agent-subject-on-sealed": ["allow-sealed-agent-check-not-applicable"],
    "apply-bound-defaulted": [
        "not-established-trust-max-apply-seconds-absent",
        "not-established-trust-max-apply-seconds-boolean",
    ],
    "released-without-commit-skipped": ["deny-record-malformed-released-without-committed-under"],
    "revoking-list-unjudged": ["deny-committed-under-revoking-list"],
    "committed-digest-unjudged": ["deny-list-digest-not-in-chain-committed-under"],
    "ungated-judged-as-gated": ["not-established-journal-not-gated"],
    "agent-subject-on-any-string": [
        "allow-no-agent-member-subjects-name-principal",
        "allow-empty-client-id-subjects-name-principal",
    ],
    "empty-chain-pinned": ["not-established-revocation-chain-empty"],
    "outcome-subject-unjudged": [
        "deny-outcome-names-another-call",
        "deny-outcome-names-another-call-sealed",
    ],
    "statement-subject-unread": [
        "deny-record-malformed-outcome-subject-digest",
        "deny-record-malformed-decision-subject-intent-digest",
        "deny-record-malformed-sealed-subject-leaf",
    ],
    "subject-id-any-string": ["deny-record-malformed-subjects-grant-upper-case"],
    "latency-forwards-only": ["deny-list-not-applied-outcome-released"],
    "signer-key-installed-only": [
        "deny-signer-key-revoked-list-not-taken-up",
        "deny-signer-key-revoked-list-not-taken-up-unreleased",
    ],
}


def test_every_wrong_reading_has_a_killing_case() -> None:
    assert set(KILLED_BY) == set(reader.VARIANTS)
    assert all(cid in EXPECTED for cids in KILLED_BY.values() for cid in cids)


@pytest.mark.parametrize("variant", sorted(KILLED_BY))
def test_each_wrong_reading_changes_the_answer_of_its_cases(variant: str) -> None:
    for cid in KILLED_BY[variant]:
        answer = _verdict(cid, variant=frozenset({variant}))
        assert answer["reason"] != reader.READER_FAULT, (variant, cid)
        assert answer != EXPECTED[cid], (variant, cid)


# ---- second reader -----------------------------------------------------------------------------


def _script(tmp_path: Path, body: str) -> str:
    path = tmp_path / "verifier.py"
    path.write_text(body, encoding="ascii")
    return f"{sys.executable} {path}"


def test_a_verifier_that_denies_everything_fails_every_other_case(tmp_path: Path) -> None:
    answer = {
        "decision": "deny",
        "reason": "outcome_unbound",
        "faces": dict.fromkeys(reader.FACES, "failed"),
        "judgedLines": 0,
        "namedWithoutDecision": 0,
    }
    command = _script(tmp_path, f"import json, sys\nprint(json.dumps({answer!r}))\nsys.exit(1)\n")
    _, errors = corpus.check(command)
    assert set(EXPECTED) == _failed(errors)


def test_a_verifier_that_allows_everything_fails_every_other_case(tmp_path: Path) -> None:
    answer = {
        "decision": "allow",
        "reason": reader.ALLOWED_REASON,
        "faces": dict.fromkeys(reader.FACES, "verified"),
        "judgedLines": 0,
        "namedWithoutDecision": 0,
    }
    command = _script(tmp_path, f"import json, sys\nprint(json.dumps({answer!r}))\nsys.exit(0)\n")
    _, errors = corpus.check(command)
    assert set(EXPECTED) == _failed(errors)


def test_the_reference_reader_as_a_verifier_passes_and_an_exit_lie_is_caught(
    tmp_path: Path,
) -> None:
    honest = f"{sys.executable} {ROOT / 'check_vectors.py'}"
    answered, errors = corpus.check(honest)
    assert (answered, errors) == (len(EXPECTED), [])
    liar = _script(
        tmp_path,
        "import subprocess, sys\n"
        f"r = subprocess.run([{sys.executable!r}, {str(ROOT / 'check_vectors.py')!r}, "
        "*sys.argv[1:]], "
        "capture_output=True, text=True)\nprint(r.stdout)\nsys.exit(0)\n",
    )
    _, errors = corpus.check(liar)
    assert _failed(errors) == {cid for cid, e in EXPECTED.items() if e["decision"] != "allow"}


def test_a_missing_verifier_answers_nothing(tmp_path: Path) -> None:
    answered, errors = corpus.check(str(tmp_path / "no-such-verifier"))
    assert answered == 0 and errors


def test_the_rail_report_counts_every_case(tmp_path: Path) -> None:
    report = tmp_path / "report.json"
    assert reader.run(str(ROOT), None, str(report), "reference") == 0
    body = json.loads(report.read_text(encoding="utf-8"))
    assert body["totals"] == {
        "vectors": len(EXPECTED),
        "conform": len(EXPECTED),
        "fail": 0,
        "suiteRefusals": 0,
    }


def test_an_edited_case_file_is_refused(tmp_path: Path) -> None:
    root = tmp_path / "corpus"
    shutil.copytree(ROOT, root, ignore=shutil.ignore_patterns("tests", "__pycache__"))
    target = root / "cases" / ALLOWED[0] / "lists.json"
    target.write_bytes(target.read_bytes() + b" ")
    _, errors = corpus.check(None, root)
    assert errors == [f"{ALLOWED[0]}: fixture digest mismatch"]


# ---- the published constructions the generator reproduces --------------------------------------


def test_the_list_fold_reproduces_the_shared_revocation_vectors() -> None:
    pinned = json.loads((ROOT / "tests" / "revocation-shared.json").read_text(encoding="utf-8"))
    for vector in pinned["vectors"]:
        expected = vector["expected"]
        try:
            states = reader.fold(vector["lists"], vector["roots"])
        except reader.Refused as exc:
            assert "refused" in expected and exc.code == expected["refused"], vector["id"]
            continue
        assert "state" in expected, vector["id"]
        state = expected["state"]
        last = states[max(states)]
        assert (last.seq, last.digest) == (state["seq"], state["head"]), vector["id"]
        revoked = {
            kind: sorted(i for k, i in last.revoked if k == kind) for kind in reader.LIST_KINDS
        }
        assert revoked == state["revoked"], vector["id"]


def test_the_seal_reproduces_the_shared_erasure_vector() -> None:
    pinned = json.loads((ROOT / "tests" / "erasure-shared.json").read_text(encoding="utf-8"))
    vectors = {v["id"]: v for v in pinned["vectors"]}
    s1 = vectors["S1"]["input"]
    rules = [
        gen.Rule(r["path"], r["class"], r["subject"], r["commit"]) for r in s1["schema"]["rules"]
    ]
    nonces = {tuple(k.split("/")): bytes.fromhex(v) for k, v in s1["nonces"].items()}
    kept, erasure, digest = gen.seal(
        s1["schema"]["name"],
        rules,
        s1["record"],
        {k: bytes.fromhex(v) for k, v in s1["keys"].items()},
        s1["subjectValue"],
        s1["subjectRole"],
        bytes.fromhex(s1["leaf"]),
        nonces,
    )
    want = vectors["S1"]["expected"]
    assert (kept, erasure, digest) == (want["kept"], want["erasure"], want["subjectDigest"])
    for vid in ("V1", "V2", "V3"):
        v = vectors[vid]
        assert (
            reader.disclosure_holds(v["input"]["erasure"], v["input"]["disclosure"])
            is v["expected"]["valid"]
        ), vid


def test_the_pinned_fixtures_name_their_source_bytes() -> None:
    for name in ("revocation-shared.json", "erasure-shared.json"):
        source = json.loads((ROOT / "tests" / name).read_text(encoding="utf-8"))["source"]
        assert source["repository"] == "https://github.com/probityai/probity"
        assert len(source["sha256"]) == 64


# ---- what the bytes carry ----------------------------------------------------------------------

#: The repository's identity scanner: salted digests of the words no public file may carry,
#: matched over every window of every line and every decoded view (base64 payloads included),
#: so this test names no word it refuses.
scan = _load("gateway_replay_identity_scan", REPO / "scripts" / "pre-push-identity-scan.py")


def _payloads(data: bytes) -> list[bytes]:
    out = []
    for line in data.split(b"\n"):
        try:
            out.append(base64.b64decode(json.loads(line)["payload"]))
        except (ValueError, KeyError, TypeError):
            continue
    return out


#: Words the shared list does not carry yet, as salted digests by length, matched the same way.
WITHHELD_SALT = b"gateway-revocation-replay/withheld/"
WITHHELD = {
    "a5de4ae7499139cf33dddf419e534abfb25c253982016b3150beab9d38c04c9b": 8,
    "c0a0c532aef1cb4ca8263dbc66d1d632fc08527bcb4b788fce0998a401f90742": 10,
    "d39f989987cb2daecfaa65304a20036127ac80cbc43b708dee6528ee7daf8177": 15,
    "f613734a254cf3a1d6418344f8de489a29bc7647e2ba92002546ea06be33f2a2": 19,
}


def _withheld(line: str, table: dict[str, int] = WITHHELD) -> list[str]:
    low = line.lower().encode("utf-8")
    found = []
    for width in sorted(set(table.values())):
        for start in range(len(low) - width + 1):
            digest = hashlib.sha256(WITHHELD_SALT + low[start : start + width]).hexdigest()
            if digest in table:
                found.append(digest[:12])
    return found


def test_the_withheld_matcher_finds_a_digested_word_in_any_case() -> None:
    """The probe is a table of its own, built here from parts: it is never in the table the
    scan below reads, and no file holds it whole."""
    probe = "-".join(("synthetic", "probe", "word"))
    digest = hashlib.sha256(WITHHELD_SALT + probe.encode("utf-8")).hexdigest()
    table = {digest: len(probe)}
    assert _withheld(f"a {probe.upper()} here", table) == [digest[:12]]
    assert _withheld(f"a {probe} here", table) == [digest[:12]]
    assert _withheld("no withheld word here", table) == []
    assert _withheld(f"a {probe} here") == []


def test_no_case_or_document_names_a_withheld_word() -> None:
    sidecar = scan.Sidecar()
    files = [p for p in ROOT.rglob("*") if p.is_file() and "__pycache__" not in p.parts]
    files += [REPO / "spec" / "predicates" / "gateway-journal-record.md", Path(reader.__file__)]
    hits: list[str] = []
    for path in files:
        text = path.read_bytes().decode("utf-8")
        views = [text] + [p.decode("utf-8") for p in _payloads(path.read_bytes())]
        for n, view in enumerate(views):
            for line in view.splitlines():
                hits += scan._bare_hits(f"{path.name}#{n}", line, sidecar)
                hits += scan._decoded_hits(f"{path.name}#{n}", line, sidecar)
                hits += [f"{path.name}#{n}: {d}" for d in _withheld(line)]
    assert hits == []


# ---- attack families ---------------------------------------------------------------------------


def _statements(data: bytes) -> list[dict[str, Any]]:
    return [json.loads(p) for p in _payloads(data)]


#: Every case line's digest and the sequence it was written at, so a rewrite can follow an
#: outcome to its decision by where the decision stood, whatever was edited since.
ORIGIN = {
    hashlib.sha256(line).hexdigest(): n
    for path in ROOT.glob("cases/*/journal.jsonl")
    for n, line in enumerate(path.read_bytes().split(b"\n"), start=1)
}


def _rewrite(
    statements: list[dict[str, Any]],
    key: Any = None,
    edit: Callable[[int, dict[str, Any]], dict[str, Any]] | None = None,
) -> bytes:
    """Re-chain and re-sign statements in order, following each outcome to its decision's
    new digest. ``edit`` sees each statement after its chain members are set and before it
    is signed, so it can reach those members too."""
    key = key or gen.JOURNAL_KEY
    moved: dict[int, str] = {}
    lines: list[bytes] = []
    previous = reader.GENESIS
    for n, st in enumerate(copy.deepcopy(statements), start=1):
        p = st["predicate"]
        was = p.get("sequence")
        p["sequence"], p["previous_record_sha256"] = n, previous
        bound = p.get("decision_record_sha256")
        if p.get("record_kind") == "outcome" and isinstance(bound, str):
            target = moved.get(ORIGIN.get(bound, 0))
            if target is not None:
                p["decision_record_sha256"] = st["subject"][0]["digest"]["sha256"] = target
        if edit is not None:
            st = edit(n - 1, st)
        line = gen.envelope(gen.jcs(st), key)
        previous = hashlib.sha256(line).hexdigest()
        if isinstance(was, int) and not isinstance(was, bool):
            moved[was] = previous
        lines.append(line)
    return b"".join(line + b"\n" for line in lines)


def _judge(tmp_path: Path, cid: str, journal: bytes | None = None, **files: Any) -> dict[str, Any]:
    staged = _staged(tmp_path, cid)
    if journal is not None:
        (staged / "journal.jsonl").write_bytes(journal)
    for name, value in files.items():
        (staged / f"{name}.json").write_bytes(gen._json(value))
    return reader.verify(staged / "trust.json")


CONTROL = "allow-two-lists"


def test_rewrite_keeps_the_control_allowed(tmp_path: Path) -> None:
    data = (ROOT / "cases" / CONTROL / "journal.jsonl").read_bytes()
    assert _judge(tmp_path, CONTROL, _rewrite(_statements(data))) == EXPECTED[CONTROL]


HOSTILE: tuple[Any, ...] = (None, True, -1, 0, 2**53 - 1, "", "x", [], {}, ["x"], {"x": 1})
#: The in-range ends of every bounded type the inputs carry: the top exact integer, the first
#: and last instant each time form admits, and the last calendar second a list may name.
EDGES: tuple[Any, ...] = (
    -(2**53 - 1),
    1,
    "0001-01-01T00:00:00.000000Z",
    "9999-12-31T23:59:59.999999Z",
    "0001-01-01T00:00:00Z",
    "9999-12-31T23:59:59Z",
)
VALUES = HOSTILE + EDGES

JsonPath = tuple[str | int, ...]


def _paths(value: Any, prefix: JsonPath = ()) -> list[JsonPath]:
    """Every member and element path inside a JSON value, the value itself excluded."""
    items = (
        value.items()
        if isinstance(value, dict)
        else enumerate(value)
        if isinstance(value, list)
        else ()
    )
    out: list[JsonPath] = []
    for key, child in items:
        out.append((*prefix, key))
        out += _paths(child, (*prefix, key))
    return out


def _set(value: Any, path: JsonPath, new: Any) -> Any:
    edited = copy.deepcopy(value)
    node = edited
    for key in path[:-1]:
        node = node[key]
    node[path[-1]] = new
    return edited


def _answered(answer: dict[str, Any], where: Any) -> None:
    assert answer["decision"] in reader.EXIT_FOR, where
    assert answer["reason"] != reader.READER_FAULT, where
    assert set(answer) == {"decision", "reason", "faces", "judgedLines", "namedWithoutDecision"}


SWEPT = [CONTROL, "allow-forward-held-before-release", "allow-revoked-call-named-and-withheld"]


@pytest.mark.parametrize("cid", SWEPT)
def test_any_value_at_any_depth_of_any_line_gets_an_answer_never_an_exception(
    tmp_path: Path, cid: str
) -> None:
    """Every member and element of every signed statement, the subject and the predicate at
    every depth, takes every hostile and every edge value, re-signed and re-chained."""
    statements = _statements((ROOT / "cases" / cid / "journal.jsonl").read_bytes())
    for index, st in enumerate(statements):
        for path in _paths(st):
            for n, value in enumerate(VALUES):

                def edit(
                    at: int,
                    s: dict[str, Any],
                    i: int = index,
                    at_path: JsonPath = path,
                    v: Any = value,
                ) -> Any:
                    return _set(s, at_path, v) if at == i else s

                where = tmp_path / f"{index}-{n}"
                _answered(_judge(where, cid, _rewrite(statements, edit=edit)), (index, path, value))
                shutil.rmtree(where)


def test_any_value_at_any_depth_of_the_trust_file_gets_an_answer(tmp_path: Path) -> None:
    base = gen.trust(journalHead={"count": 3, "sha256": "0" * 64})
    for path in _paths(base):
        for n, value in enumerate(VALUES):
            where = tmp_path / f"{n}"
            _answered(_judge(where, CONTROL, trust=_set(base, path, value)), (path, value))
            shutil.rmtree(where)


def test_any_value_at_any_depth_of_a_signed_list_gets_an_answer(tmp_path: Path) -> None:
    """Each list body is edited and signed again by the pinned root, so the edit reaches the
    fold's checks after the signature, not only the signature check."""
    lists = json.loads((ROOT / "cases" / CONTROL / "lists.json").read_text(encoding="utf-8"))
    for index, signed in enumerate(lists):
        for path in _paths(signed["body"]):
            for n, value in enumerate(VALUES):
                edited = list(lists)
                edited[index] = gen.sign_list(_set(signed["body"], path, value))
                where = tmp_path / f"{index}-{n}"
                _answered(_judge(where, CONTROL, lists=edited), (index, path, value))
                shutil.rmtree(where)


def test_any_value_at_any_depth_of_the_opened_file_gets_an_answer(tmp_path: Path) -> None:
    cid = "allow-sealed-opened-by-disclosures"
    opened = json.loads((ROOT / "cases" / cid / "opened.json").read_text(encoding="utf-8"))
    for path in _paths(opened):
        for n, value in enumerate(VALUES):
            where = tmp_path / f"{n}"
            _answered(_judge(where, cid, opened=_set(opened, path, value)), (path, value))
            shutil.rmtree(where)


def test_a_missing_journal_file_gets_an_answer(tmp_path: Path) -> None:
    staged = _staged(tmp_path, CONTROL)
    (staged / "journal.jsonl").unlink()
    for where in ("no journal", "a directory for a journal"):
        answer = reader.verify(staged / "trust.json")
        _answered(answer, where)
        assert (answer["decision"], answer["reason"]) == ("not_established", "journal_not_supplied")
        assert (answer["judgedLines"], set(answer["faces"].values())) == (0, {"not_checked"})
        (staged / "journal.jsonl").mkdir(exist_ok=True)


def test_an_empty_chain_is_not_pinned(tmp_path: Path) -> None:
    answer = _judge(tmp_path, CONTROL, lists=[])
    assert (answer["decision"], answer["reason"]) == (
        "not_established",
        "revocation_chain_not_pinned",
    )


def test_the_command_line_always_prints_one_answer(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """A fault inside the reader is never an exit 1 (read as deny) with nothing printed: it
    is not_established reader_fault, exit 2."""
    trust = ROOT / "cases" / CONTROL / "trust.json"
    assert reader.main([str(trust), "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["decision"] == "allow"

    def broken(*_: Any, **__: Any) -> dict[str, Any]:
        raise RuntimeError("a fault inside the reader")

    monkeypatch.setattr(reader, "_verify", broken)
    answer = reader.verify(trust)
    assert (answer["decision"], answer["reason"]) == ("not_established", "reader_fault")
    assert (answer["judgedLines"], set(answer["faces"].values())) == (0, {"not_checked"})
    assert "reader_fault: RuntimeError" in capsys.readouterr().err
    assert reader.main([str(trust), "--json"]) == 2
    printed = json.loads(capsys.readouterr().out)
    assert (printed["decision"], printed["reason"]) == ("not_established", "reader_fault")
    assert set(printed["faces"].values()) == {"not_checked"}
    assert reader.main([str(trust)]) == 2
    assert capsys.readouterr().out.strip() == "not_established reader_fault"


@pytest.mark.parametrize(
    ("skip", "variant"),
    [
        (frozenset(), frozenset()),
        (frozenset({"outcome_unbound"}), frozenset()),
        (frozenset(), frozenset({"latency-unjudged"})),
        (frozenset({"record_malformed"}), frozenset({"outcome-bound-by-action-id"})),
    ],
)
def test_a_fault_under_a_skip_or_variant_is_a_reader_fault_never_allow(
    monkeypatch: pytest.MonkeyPatch, skip: frozenset[str], variant: frozenset[str]
) -> None:
    """A fault inside the faces, with a check switched off or a wrong reading on, is still
    not_established reader_fault: a crash is never an allow and never a variant's kill."""

    def broken(*_: Any, **__: Any) -> Any:
        raise KeyError("a fault inside a face")

    monkeypatch.setattr(reader, "judge", broken)
    answer = _verdict(CONTROL, skip=skip, variant=variant)
    assert (answer["decision"], answer["reason"]) == ("not_established", "reader_fault")
    assert set(answer["faces"].values()) == {"not_checked"}


def test_a_cut_inside_any_line_never_reads_as_allow(tmp_path: Path) -> None:
    data = (ROOT / "cases" / CONTROL / "journal.jsonl").read_bytes()
    ends = [i for i, b in enumerate(data) if b == 0x0A]
    for cut in sorted({e - 1 for e in ends} | {e - 200 for e in ends if e > 200}):
        answer = _judge(tmp_path / str(cut), CONTROL, data[:cut])
        assert answer["decision"] == "not_established", cut
        assert answer["reason"] in ("torn_tail", "journal_not_gated"), cut


def test_dropping_any_line_never_reads_as_allow_unless_it_is_the_last(tmp_path: Path) -> None:
    lines = (ROOT / "cases" / CONTROL / "journal.jsonl").read_bytes().split(b"\n")[:-1]
    for index in range(len(lines) - 1):
        kept = lines[:index] + lines[index + 1 :]
        answer = _judge(tmp_path / str(index), CONTROL, b"".join(x + b"\n" for x in kept))
        assert answer["decision"] != "allow", index


def test_adding_a_begin_before_a_forward_never_turns_a_deny_into_allow(tmp_path: Path) -> None:
    exempt = {"list_not_journalled", "list_not_applied", "release_refusal_unfounded"}
    for cid, reason in DENIED.items():
        if reason not in sum(reader.FACE_CODES.values(), ()) or "sealed" in cid or "torn" in cid:
            continue
        statements = _statements((ROOT / "cases" / cid / "journal.jsonl").read_bytes())
        begins = [st for st in statements if st["predicate"].get("record_kind") == "revocation"]
        for index, st in enumerate(statements):
            p = st["predicate"]
            if p.get("record_kind") != "decision" or p.get("forwarded") is not True:
                continue
            for begin in begins:
                added = copy.deepcopy(begin)
                added["predicate"]["revoked_in_flight"] = sorted(
                    {*added["predicate"]["revoked_in_flight"], st["subject"][0]["name"]}
                )
                answer = _judge(
                    tmp_path / f"{cid}-{index}-{begin['predicate']['sequence']}",
                    cid,
                    _rewrite(statements[:index] + [added] + statements[index:]),
                )
                assert answer["decision"] == "deny" or reason in exempt, (cid, index, answer)


def _highest_named(cid: str) -> int:
    """The highest list seq a judged line of the case names; 0 for none."""
    case = ROOT / "cases" / cid
    trust = reader.read_trust(json.loads((case / "trust.json").read_text()), frozenset())
    raw = (case / "journal.jsonl").read_bytes().split(b"\n")[:-1]
    journal = reader.read_journal(raw, trust.keys, frozenset())
    return max((s for line in journal.lines for s in reader._named_seqs(journal, line)), default=0)


def test_a_stale_chain_never_turns_a_deny_into_allow(tmp_path: Path) -> None:
    """Every deny case, its chain cut below the highest list its journal names (each cut in
    turn), never answers allow: a list beyond the cut is read through its lower bound. A cut
    that keeps every list the journal names carries no such claim: nothing in the journal
    shows that chain is stale (a list the gateway never took up), so no reader can tell."""
    judged = 0
    for cid in sorted(DENIED):
        case = ROOT / "cases" / cid
        if not (case / "lists.json").is_file() or not (case / "journal.jsonl").is_file():
            continue
        lists = json.loads((case / "lists.json").read_text(encoding="utf-8"))
        try:
            top = min(_highest_named(cid), len(lists) if isinstance(lists, list) else 0)
        except reader.Refused:
            continue  # the journal itself is refused, whatever the chain holds
        for keep in range(1, top):
            answer = _judge(tmp_path / f"{cid}-{keep}", cid, lists=lists[:keep])
            assert answer["decision"] != "allow", (cid, keep, answer)
            judged += 1
    assert judged >= 25


def test_a_deny_on_a_stale_chain_is_a_deny_on_the_full_chain(tmp_path: Path) -> None:
    """The spec's D2 sentence: replacing a list beyond the chain's head by the list the chain
    holds at that seq never turns a deny into allow. Every case, its chain cut to each proper
    prefix: a deny the lower bound finds is a deny under the full chain. This direction is
    not implied by the reason order, unlike the never-allow property above."""
    judged = 0
    for cid in sorted(EXPECTED):
        case = ROOT / "cases" / cid
        if not (case / "lists.json").is_file() or not (case / "journal.jsonl").is_file():
            continue
        lists = json.loads((case / "lists.json").read_text(encoding="utf-8"))
        if not isinstance(lists, list):
            continue
        for keep in range(1, len(lists)):
            cut = _judge(tmp_path / f"{cid}-{keep}", cid, lists=lists[:keep])
            if cut["decision"] == "deny":
                assert EXPECTED[cid]["decision"] == "deny", (cid, keep, cut, EXPECTED[cid])
                judged += 1
    assert judged >= 90


def test_a_line_over_one_mebibyte_is_unreadable(tmp_path: Path) -> None:
    """Padded last, the line is set aside; padded first, it is inside the chain and denies."""
    lines = (ROOT / "cases" / CONTROL / "journal.jsonl").read_bytes().split(b"\n")[:-1]
    pad = b',"x":"' + b"a" * (1 << 20) + b'"}'
    last = lines[:-1] + [lines[-1][:-1] + pad]
    answer = _judge(tmp_path / "last", CONTROL, b"".join(x + b"\n" for x in last))
    assert (answer["decision"], answer["reason"]) == ("not_established", "record_unreadable")
    assert answer["judgedLines"] == len(lines) - 1
    first = [lines[0][:-1] + pad] + lines[1:]
    answer = _judge(tmp_path / "first", CONTROL, b"".join(x + b"\n" for x in first))
    assert (answer["decision"], answer["reason"]) == ("deny", "record_unreadable_within_chain")


def test_a_sequence_beyond_exact_integers_is_unreadable_inside_the_signed_payload(
    tmp_path: Path,
) -> None:
    statements = _statements((ROOT / "cases" / CONTROL / "journal.jsonl").read_bytes())
    data = _rewrite(statements)
    lines = data.split(b"\n")
    st = statements[0]
    st["predicate"]["sequence"] = 2**53
    payload = json.dumps(st, sort_keys=True, separators=(",", ":")).encode()
    lines[0] = gen.envelope(payload)
    assert _judge(tmp_path, CONTROL, b"\n".join(lines))["reason"] == "record_malformed:payload"


def test_a_repeated_member_inside_a_signed_payload_is_malformed(tmp_path: Path) -> None:
    data = (ROOT / "cases" / CONTROL / "journal.jsonl").read_bytes()
    lines = data.split(b"\n")
    payload = base64.b64decode(json.loads(lines[0])["payload"])
    lines[0] = gen.envelope(payload[:-1] + b',"_type":"x"}')
    assert _judge(tmp_path, CONTROL, b"\n".join(lines))["reason"] == "record_malformed:payload"


@pytest.mark.parametrize("spelling", ["pad", "urlsafe", "space"])
def test_a_signature_in_another_base64_spelling_is_unverified(
    tmp_path: Path, spelling: str
) -> None:
    data = (ROOT / "cases" / CONTROL / "journal.jsonl").read_bytes()
    lines = data.split(b"\n")
    env = json.loads(lines[0])
    sig = env["signatures"][0]["sig"]
    env["signatures"][0]["sig"] = {
        "pad": sig.rstrip("=") + "===",
        "urlsafe": sig.replace("+", "-").replace("/", "_"),
        "space": sig[:10] + " " + sig[10:],
    }[spelling]
    if env["signatures"][0]["sig"] == sig:
        env["signatures"][0]["sig"] = sig + "="
    lines[0] = json.dumps(env, sort_keys=True, separators=(",", ":")).encode()
    assert _judge(tmp_path, CONTROL, b"\n".join(lines))["reason"] == "record_signature_unverified"


def test_a_second_signature_entry_is_unverified(tmp_path: Path) -> None:
    data = (ROOT / "cases" / CONTROL / "journal.jsonl").read_bytes()
    lines = data.split(b"\n")
    env = json.loads(lines[0])
    env["signatures"].append(dict(env["signatures"][0]))
    lines[0] = json.dumps(env, sort_keys=True, separators=(",", ":")).encode()
    assert _judge(tmp_path, CONTROL, b"\n".join(lines))["reason"] == "record_signature_unverified"


def test_trailing_whitespace_on_the_last_line_keeps_the_verdict_and_elsewhere_breaks_the_chain(
    tmp_path: Path,
) -> None:
    lines = (ROOT / "cases" / CONTROL / "journal.jsonl").read_bytes().split(b"\n")[:-1]
    last = lines[:-1] + [lines[-1] + b" "]
    assert (
        _judge(tmp_path / "last", CONTROL, b"".join(x + b"\n" for x in last)) == EXPECTED[CONTROL]
    )
    first = [lines[0] + b" "] + lines[1:]
    assert (
        _judge(tmp_path / "first", CONTROL, b"".join(x + b"\n" for x in first))["reason"]
        == "chain_broken"
    )


@pytest.mark.parametrize(
    ("member", "value"),
    [
        ("maxApplySeconds", 2**53),
        ("journalKeys", []),
        ("journalKeys", ["AAAA"]),
        ("revocationRoots", ["AB" * 32]),
        ("journalHead", {"count": 0, "sha256": "0" * 64}),
        ("extra", 1),
    ],
)
def test_a_trust_member_out_of_range_is_refused(tmp_path: Path, member: str, value: Any) -> None:
    t = gen.trust(**{member: value})
    answer = _judge(tmp_path, CONTROL, trust=t)
    assert answer["decision"] == "not_established" and answer["reason"].startswith(
        "trust_malformed:"
    )


def test_a_list_seq_of_zero_on_a_record_is_malformed(tmp_path: Path) -> None:
    statements = _statements((ROOT / "cases" / CONTROL / "journal.jsonl").read_bytes())
    statements[0]["predicate"]["list_seq"] = 0
    assert _judge(tmp_path, CONTROL, _rewrite(statements))["reason"] == "record_malformed:list_seq"


def test_the_host_alias_of_a_published_type_is_the_same_type(tmp_path: Path) -> None:
    statements = _statements((ROOT / "cases" / CONTROL / "journal.jsonl").read_bytes())
    for st in statements:
        st["predicateType"] = st["predicateType"].replace("probityai.github.io", "probityai.org")
    assert _judge(tmp_path, CONTROL, _rewrite(statements)) == EXPECTED[CONTROL]


def test_an_opened_file_that_names_no_sealed_decision_is_refused(tmp_path: Path) -> None:
    answer = _judge(tmp_path, CONTROL, opened={"0" * 64: []})
    assert answer["reason"] == "opened_subjects_not_committed"
