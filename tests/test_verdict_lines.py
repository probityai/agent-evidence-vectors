"""Corpus verdict lines: the schema, the validator, and the reference rail's corpus mode.

The rail's corpus mode runs over the AEE corpus and the two record-family
corpora; every line must satisfy the schema (checked by the stdlib validator and
by jsonschema against the schema file, which must agree), every manifest member
must be answered once, and every answer must match the manifest. Each guarantee
is then broken on purpose and the validator must notice.
"""

from __future__ import annotations

import copy
import json
import sys
from pathlib import Path

import jsonschema
import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "packaging"))
import run_vectors
from agent_evidence_vectors import verdictlines

CORPORA = [ROOT / "vectors", ROOT / "corpora/vectors-approval-binding",
           ROOT / "corpora/vectors-uncertain-effect"]
SCHEMA = json.loads((ROOT / "vectors/verdict-line.schema.json").read_text(encoding="utf-8"))
VERIFIER = ("agent-evidence-vectors", "test")


@pytest.fixture(scope="module")
def corpora() -> list[verdictlines.Corpus]:
    return [verdictlines.load_corpus(str(p)) for p in CORPORA]


@pytest.fixture(scope="module")
def rail_lines() -> list[dict]:
    return [line for p in CORPORA for line in run_vectors.corpus_verdict_lines(str(p), VERIFIER)]


def _bare(line: dict, **changes: str) -> dict:
    """``line`` with ``changes`` applied and no result token, as a non-accept line carries none."""
    out = {k: v for k, v in line.items() if k != "result"}
    out.update(changes)
    return out


def _text(lines: list[dict]) -> str:
    return "\n".join(verdictlines.dumps(line) for line in lines) + "\n"


def test_schema_id_matches_module() -> None:
    assert SCHEMA["$id"] == verdictlines.SCHEMA_ID
    assert set(SCHEMA["properties"]) == verdictlines.LINE_KEYS
    assert set(SCHEMA["required"]) == verdictlines.REQUIRED_KEYS
    assert tuple(SCHEMA["properties"]["verdict"]["enum"]) == verdictlines.VERDICTS


def test_rail_answers_every_member_as_the_manifest_expects(corpora, rail_lines) -> None:
    total = sum(len(c.members) for c in corpora)
    assert len(rail_lines) == total == 288 + 47 + 54
    for line in rail_lines:
        jsonschema.validate(line, SCHEMA)
        assert verdictlines.validate_line(line) == []
    report = verdictlines.check(_text(rail_lines), corpora)
    assert report.failures == []
    assert report.answered == total and report.not_applicable == 0 and report.errors == 0


def test_check_counts_against_the_manifest_not_the_lines(corpora, rail_lines) -> None:
    # The validator's verdict on each line comes from the manifest: flipping
    # every line's verdict must fail every line, not just some.
    swap = {"accept": "reject", "reject": "accept"}
    flipped = [dict(ln, verdict=swap[ln["verdict"]]) for ln in rail_lines]
    for ln in flipped:
        ln.pop("result", None)
        if ln["verdict"] == "reject" and ln["reason"] is None:
            ln["reason"] = "flipped"
    report = verdictlines.check(_text(flipped), corpora)
    wrong = [f for f in report.failures if "the manifest expects" in f]
    # The two indeterminate members declare only refusing readings, so they too admit only reject.
    assert len(wrong) == len(rail_lines)


@pytest.mark.parametrize(
    "mutate, needle",
    [
        (lambda ls: ls[1:], "unanswered"),
        (lambda ls: ls + ls[:1], "answered twice"),
        (lambda ls: [dict(ls[0], vector="v-not-in-any-manifest")] + ls[1:], "no such member"),
        (lambda ls: [dict(ls[0], corpusDigest="0" * 64)] + ls[1:], "corpusDigest"),
        (lambda ls: [dict(ls[0], suite="unknown/v1")] + ls[1:], "no corpus handed in"),
        (lambda ls: [_bare(ls[0], verdict="error", reason="crash")] + ls[1:], "could not answer"),
        (
            lambda ls: [_bare(ls[0], verdict="not-applicable", reason="x")] + ls[1:],
            "not-applicable",
        ),
        (lambda ls: [dict(ls[0], verifier={"name": "other", "version": "1"})] + ls[1:], "differs"),
    ],
)
def test_each_guarantee_is_enforced(corpora, rail_lines, mutate, needle) -> None:
    report = verdictlines.check(_text(mutate(copy.deepcopy(rail_lines))), corpora)
    assert any(needle in f for f in report.failures), report.failures


def test_wrong_result_and_normative_reason_fail(corpora, rail_lines) -> None:
    aee_accept = next(i for i, ln in enumerate(rail_lines) if ln.get("result"))
    decision = next(i for i, ln in enumerate(rail_lines) if ln["suite"] == "approval-binding/v1")
    lines = copy.deepcopy(rail_lines)
    lines[aee_accept]["result"] = "not-a-result"
    lines[decision]["reason"] = "not-the-reason"
    failures = verdictlines.check(_text(lines), corpora).failures
    assert any("result 'not-a-result'" in f for f in failures)
    assert any("reason 'not-the-reason'" in f for f in failures)


def test_aee_reason_codes_are_parity_not_conformance(corpora, rail_lines) -> None:
    lines = copy.deepcopy(rail_lines)
    reject = next(
        ln for ln in lines if ln["suite"].startswith("adversarial") and ln["verdict"] == "reject"
    )
    reject["reason"] = "a-code-of-another-vocabulary"
    report = verdictlines.check(_text(lines), corpora)
    assert report.failures == [] and report.reason_parity["differ"] == 1


@pytest.mark.parametrize(
    "line",
    [
        {},
        {"schema": "x"},
        dict.fromkeys(verdictlines.REQUIRED_KEYS, "x"),
    ],
)
def test_validator_and_jsonschema_agree_on_bad_lines(line) -> None:
    assert verdictlines.validate_line(line)
    with pytest.raises(jsonschema.ValidationError):
        jsonschema.validate(line, SCHEMA)


def test_validator_and_jsonschema_agree_on_each_field(rail_lines) -> None:
    base = rail_lines[0]
    cases = [
        dict(base, verdict="valid"),
        dict(base, reason=""),
        dict(base, verdict="reject", reason=None),
        dict(base, verdict="reject", reason="x", result="pass"),
        dict(base, verifier={"name": "a"}),
        dict(base, corpusDigest="ABC"),
        dict(base, extra=1),
    ]
    for case in cases:
        stdlib = bool(verdictlines.validate_line(case))
        try:
            jsonschema.validate(case, SCHEMA)
            schema_bad = False
        except jsonschema.ValidationError:
            schema_bad = True
        assert stdlib and schema_bad, case


def test_agree_finds_a_disagreement_and_an_unanswered_member(corpora, rail_lines) -> None:
    second = copy.deepcopy(rail_lines)
    for ln in second:
        ln["verifier"] = {"name": "second", "version": "1"}
    same = verdictlines.agree([verdictlines.check(_text(rail_lines), corpora),
                               verdictlines.check(_text(second), corpora)])
    assert same["ok"] and same["answeredBy"] == {"2": len(rail_lines)}

    second[0]["verdict"] = "reject" if second[0]["verdict"] == "accept" else "accept"
    second[0]["reason"] = second[0]["reason"] or "flipped"
    second[0].pop("result", None)
    split = verdictlines.agree([verdictlines.check(_text(rail_lines), corpora),
                                verdictlines.check(_text(second), corpora)])
    assert not split["ok"] and len(split["disagreements"]) == 1

    # A not-applicable member leaves one answer: under-answered, not agreement.
    na = copy.deepcopy(rail_lines)
    for ln in na:
        ln["verifier"] = {"name": "second", "version": "1"}
    na[0].update(verdict="not-applicable", reason="suite-not-implemented")
    na[0].pop("result", None)
    out = verdictlines.agree([verdictlines.check(_text(rail_lines), corpora),
                              verdictlines.check(_text(na), corpora, allow_not_applicable=True)])
    assert not out["ok"] and len(out["underAnswered"]) == 1


# verdict-line/v2: the x402 payment binding suite states two findings per member.

BINDING = ROOT / "corpora/vectors-x402-payment-binding"
SCHEMA_V2 = json.loads(
    (ROOT / "spec/schemas/verdict-line-v2.schema.json").read_text(encoding="utf-8")
)
GO_LINES = ROOT / "tests/fixtures/verdict_lines/aee-verify-x402-payment-binding.jsonl"


@pytest.fixture(scope="module")
def binding() -> verdictlines.Corpus:
    return verdictlines.load_corpus(str(BINDING))


@pytest.fixture(scope="module")
def binding_lines() -> list[dict]:
    return run_vectors.corpus_verdict_lines(str(BINDING), VERIFIER)


def _schema_valid(line: dict) -> bool:
    schema = SCHEMA_V2 if line.get("schema") == verdictlines.SCHEMA_ID_V2 else SCHEMA
    try:
        jsonschema.validate(line, schema)
    except jsonschema.ValidationError:
        return False
    return True


def test_v2_lines_state_both_findings_and_are_scored_against_the_manifest(
    binding, binding_lines
) -> None:
    manifest = json.loads((BINDING / "MANIFEST.json").read_text(encoding="utf-8"))
    assert binding.line_schema == verdictlines.SCHEMA_ID_V2 == SCHEMA_V2["$id"]
    assert manifest["verdictLine"]["schema"] == verdictlines.SCHEMA_ID_V2
    assert len(binding_lines) == len(binding.members) == len(manifest["vectors"]) == 32
    for line in binding_lines:
        jsonschema.validate(line, SCHEMA_V2)
        assert verdictlines.validate_line(line) == []
        assert set(line["findings"]) == {"authorization", "settlement"}
    report = verdictlines.check(_text(binding_lines), [binding])
    assert report.failures == [] and report.answered == 32
    assert report.reason_parity == {"match": 32, "differ": 0}
    # Each finding is scored, state and reason: changing either one fails that member only.
    for finding, field in (("authorization", "state"), ("settlement", "reason"),
                           ("settlement", "state")):
        lines = copy.deepcopy(binding_lines)
        lines[0]["findings"][finding][field] = (
            "contradicted" if field == "state" and lines[0]["findings"][finding][field]
            != "contradicted" else "indeterminate" if field == "state" else "another_reason")
        failures = verdictlines.check(_text(lines), [binding]).failures
        assert len(failures) == 1 and "the manifest expects" in failures[0], failures
    # A third finding, or one missing, is not the manifest's answer either.
    extra = copy.deepcopy(binding_lines)
    extra[1]["findings"]["delivery"] = {"state": "verified", "reason": "x"}
    missing = copy.deepcopy(binding_lines)
    del missing[2]["findings"]["settlement"]
    assert len(verdictlines.check(_text(extra), [binding]).failures) == 1
    assert len(verdictlines.check(_text(missing), [binding]).failures) == 1
    # A manifest whose member misspells a finding, or names an unknown shape, is refused.
    for change in (
        lambda m: m["vectors"][0]["expected"].update(setlement=m["vectors"][0]["expected"]
                                                     .pop("settlement")),
        lambda m: m["vectors"][0]["expected"]["settlement"].update(state="pending"),
        lambda m: m["verdictLine"].update(schema=verdictlines.SCHEMA_ID),
        lambda m: m["verdictLine"].update(findings=["authorization", "authorization"]),
    ):
        _assert_manifest_refused(manifest, change)


def _assert_manifest_refused(manifest: dict, change) -> None:  # type: ignore[no-untyped-def]
    import tempfile

    staged = copy.deepcopy(manifest)
    change(staged)
    with tempfile.TemporaryDirectory() as work:
        Path(work, "MANIFEST.json").write_text(json.dumps(staged), encoding="utf-8")
        with pytest.raises(verdictlines.CorpusError):
            verdictlines.load_corpus(work)


def test_an_answered_line_must_use_the_shape_its_suite_declares(
    corpora, rail_lines, binding, binding_lines
) -> None:
    every = [*corpora, binding]
    # A v1 accept or reject on the v2 suite cannot state two findings: refused.
    v1_on_v2 = [
        verdictlines.make_line(binding, ln["vector"], "reject", "not_found", VERIFIER)
        for ln in binding_lines
    ]
    report = verdictlines.check(_text(rail_lines + v1_on_v2), every)
    assert sum("the suite declares" in f for f in report.failures) == 32
    # A v2 answered line on a v1 suite has nothing to score: refused.
    v2_on_v1 = [dict(ln) for ln in rail_lines]
    v2_on_v1[0] = verdictlines.make_line(corpora[0], rail_lines[0]["vector"], "answered", None,
                                         VERIFIER, findings={"verdict": {"state": "verified",
                                                                         "reason": "valid"}})
    report = verdictlines.check(_text(v2_on_v1 + binding_lines), every)
    assert [f for f in report.failures if "the suite declares" in f] == [
        f"{rail_lines[0]['suite']} {rail_lines[0]['vector']}: answered in "
        f"{verdictlines.SCHEMA_ID_V2}, the suite declares {verdictlines.SCHEMA_ID}"
    ]
    # not-applicable and error carry no answer, so either shape is valid on any suite and is
    # counted, never a pass.
    na_v1 = [verdictlines.make_line(binding, ln["vector"], "not-applicable",
                                    "suite-not-implemented", VERIFIER) for ln in binding_lines]
    na_v2 = [{k: v for k, v in ln.items() if k != "findings"} | {
        "outcome": "not-applicable", "reason": "suite-not-implemented"} for ln in binding_lines]
    for lines in (na_v1, na_v2):
        assert all(_schema_valid(ln) and not verdictlines.validate_line(ln) for ln in lines)
        counted = verdictlines.check(_text(lines), [binding], allow_not_applicable=True)
        assert counted.failures == [] and counted.not_applicable == 32 and counted.answered == 0
        refused = verdictlines.check(_text(lines), [binding])
        assert len(refused.failures) == 32
    error_v2 = dict(na_v2[0], outcome="error", reason="crash")
    assert "could not answer" in verdictlines.check(_text([error_v2]), [binding]).failures[0]


def test_a_v2_line_with_a_padded_state_or_finding_name_is_refused(binding_lines) -> None:
    base = binding_lines[0]
    pads = []
    for pad in (" {}", "{} ", "{}\n", "\t{}", "{}\r", "\u00a0{}"):
        for finding in ("authorization", "settlement"):
            state = copy.deepcopy(base)
            state["findings"][finding]["state"] = pad.format(state["findings"][finding]["state"])
            reason = copy.deepcopy(base)
            reason["findings"][finding]["reason"] = pad.format(
                reason["findings"][finding]["reason"])
            name = copy.deepcopy(base)
            name["findings"][pad.format(finding)] = name["findings"].pop(finding)
            pads += [state, reason, name]
    outcome = dict(base, outcome="answered ")
    for line in [*pads, outcome]:
        assert verdictlines.validate_line(line), line
        assert not _schema_valid(line), line


def test_a_v2_member_answered_twice_is_refused(binding, binding_lines) -> None:
    twice = binding_lines + [binding_lines[3]]
    failures = verdictlines.check(_text(twice), [binding]).failures
    assert failures == [f"{binding.suite} {binding_lines[3]['vector']}: answered twice"]
    # A second answer that differs does not replace the first.
    other = copy.deepcopy(binding_lines[3])
    other["findings"]["settlement"] = {"state": "verified", "reason": "transfer_identified"}
    report = verdictlines.check(_text(binding_lines + [other]), [binding])
    assert report.verdicts[(binding.suite, other["vector"])] == binding_lines[3]
    assert any("answered twice" in f for f in report.failures)


def test_a_truncated_last_v2_line_leaves_its_member_unanswered(binding, binding_lines) -> None:
    text = _text(binding_lines)
    cut = text.rstrip("\n")
    for keep in (len(cut) - 1, len(cut) - 20, cut.rindex("\n") + 2):
        report = verdictlines.check(cut[:keep], [binding])
        assert report.answered == 31
        assert any("not JSON" in f for f in report.failures)
        assert any("1 of 32 member(s) unanswered" in f for f in report.failures), report.failures


def test_go_and_python_v2_lines_agree_on_every_binding_member(binding, binding_lines) -> None:
    go = GO_LINES.read_text(encoding="utf-8")
    go_report = verdictlines.check(go, [binding])
    assert go_report.failures == [] and go_report.answered == 32
    assert go_report.verifier == {"name": "aee-verify", "version": "fixture"}
    summary = verdictlines.agree([verdictlines.check(_text(binding_lines), [binding]), go_report])
    assert summary["ok"] and summary["answeredBy"] == {"2": 32}, summary
    # One finding's reason apart on one member is a disagreement.
    lines = [json.loads(raw) for raw in go.splitlines()]
    lines[5]["findings"]["settlement"]["reason"] = "another_reason"
    split = verdictlines.agree([verdictlines.check(_text(binding_lines), [binding]),
                                verdictlines.check(_text(lines), [binding])])
    assert not split["ok"] and len(split["disagreements"]) == 1


def test_v2_validator_and_jsonschema_agree_on_every_sample_and_mutant() -> None:
    sys.path.insert(0, str(ROOT / "scripts"))
    import schema_counts

    checked = 0
    for version in ("v1", "v2"):
        for path in sorted((ROOT / f"spec/schemas/samples/verdict-line-{version}").glob("*.json")):
            sample = json.loads(path.read_text(encoding="utf-8"))
            for doc in [sample, *schema_counts.mutants(sample)]:
                stdlib = not verdictlines.validate_line(doc)
                assert stdlib == _schema_valid(doc), (path.name, doc)
                checked += 1
            assert _schema_valid(sample) == path.name.startswith("accept-"), path.name
    assert checked > 100


def test_load_corpus_census_over_every_corpus() -> None:
    """Every corpus manifest in the tree either loads or is refused by name; none crashes."""
    loaded, refused = {}, {}
    for manifest in sorted([ROOT / "vectors/MANIFEST.json",
                            *(ROOT / "corpora").glob("*/MANIFEST.json")]):
        try:
            corpus = verdictlines.load_corpus(str(manifest.parent))
        except verdictlines.CorpusError as exc:
            refused[manifest.parent.name] = str(exc)
        else:
            loaded[manifest.parent.name] = corpus
    assert loaded["vectors-x402-payment-binding"].line_schema == verdictlines.SCHEMA_ID_V2
    assert [n for n, c in loaded.items() if c.line_schema == verdictlines.SCHEMA_ID_V2] == [
        "vectors-x402-payment-binding"]
    assert {"vectors", "vectors-approval-binding", "vectors-uncertain-effect"} <= set(loaded)
    # The join suite keeps its named refusal until its own line shape is decided.
    assert "vectors-x402-evidence-join" not in loaded
    assert refused["vectors-x402-evidence-join"].endswith("decision 'accepted'")
    assert all(msg.startswith(str(ROOT)) for msg in refused.values())
    # The census measured when the binding corpus gained its v2 shape: a move is a change to read.
    assert (len(loaded), len(refused)) == (28, 72)
