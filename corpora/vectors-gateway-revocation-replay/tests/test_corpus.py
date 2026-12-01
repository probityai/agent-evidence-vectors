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
    folded = set(reader.INPUT_CODES[2:12]) - {"revocation_list_signature_unverified"}
    assert set(reader.INPUT_CODES) - folded <= reasons


def test_a_code_names_one_stage_only() -> None:
    """An input refusal answers before any face runs and a face code answers from one, so a
    code on both lists would name two different verdict shapes."""
    face_codes = [c for codes in reader.FACE_CODES.values() for c in codes]
    assert len(set(reader.INPUT_CODES)) == len(reader.INPUT_CODES)
    assert len(set(face_codes)) == len(face_codes)
    assert set(reader.INPUT_CODES).isdisjoint(face_codes)
    assert reader.DENY_INPUTS <= set(reader.INPUT_CODES)


def _literal_codes(callee: str, position: int) -> set[str]:
    tree = ast.parse(Path(reader.__file__).read_text(encoding="utf-8"))
    return {
        node.args[position].value
        for node in ast.walk(tree)
        if isinstance(node, ast.Call)
        and ast.unparse(node.func).rsplit(".", 1)[-1] == callee
        and len(node.args) > position
        and isinstance(node.args[position], ast.Constant)
        and isinstance(node.args[position].value, str)
    }


def test_every_code_the_reader_raises_belongs_to_its_stage() -> None:
    assert _literal_codes("Refused", 0) | _literal_codes("_check", 0) <= set(reader.INPUT_CODES)
    assert _literal_codes("fail", 2) <= {c for codes in reader.FACE_CODES.values() for c in codes}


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
}


def test_every_wrong_reading_has_a_killing_case() -> None:
    assert set(KILLED_BY) == set(reader.VARIANTS)
    assert all(cid in EXPECTED for cids in KILLED_BY.values() for cid in cids)


@pytest.mark.parametrize("variant", sorted(KILLED_BY))
def test_each_wrong_reading_changes_the_answer_of_its_cases(variant: str) -> None:
    for cid in KILLED_BY[variant]:
        assert _verdict(cid, variant=frozenset({variant})) != EXPECTED[cid], (variant, cid)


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


def _rewrite(statements: list[dict[str, Any]], key: Any = None) -> bytes:
    """Re-chain and re-sign statements in order, following each outcome to its decision's
    new digest."""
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


HOSTILE = (None, True, -1, 0, 2**53 - 1, "", "x", [], {}, ["x"], {"x": 1})


@pytest.mark.parametrize(
    "cid", [CONTROL, "allow-forward-held-before-release", "allow-revoked-call-named-and-withheld"]
)
def test_any_value_in_any_member_gets_an_answer_never_an_exception(
    tmp_path: Path, cid: str
) -> None:
    statements = _statements((ROOT / "cases" / cid / "journal.jsonl").read_bytes())
    for index, st in enumerate(statements):
        for member in sorted(st["predicate"]):
            for value in HOSTILE:
                edited = copy.deepcopy(statements)
                edited[index]["predicate"][member] = value
                answer = _judge(tmp_path / f"{index}-{member}", cid, _rewrite(edited))
                assert answer["decision"] in reader.EXIT_FOR, (index, member, value)
                shutil.rmtree(tmp_path / f"{index}-{member}")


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


def test_a_line_over_one_mebibyte_is_unreadable(tmp_path: Path) -> None:
    data = (ROOT / "cases" / CONTROL / "journal.jsonl").read_bytes()
    first, rest = data.split(b"\n", 1)
    padded = first[:-1] + b',"x":"' + b"a" * (1 << 20) + b'"}'
    assert _judge(tmp_path, CONTROL, padded + b"\n" + rest)["reason"] == "record_unreadable"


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
