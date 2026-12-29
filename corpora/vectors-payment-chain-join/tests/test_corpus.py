"""The corpus regenerates and forces every check in order, and in every case each record
holds on its own terms: only a join between records fails."""

from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]


def _load(name: str, path: Path):  # type: ignore[no-untyped-def]
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


corpus = _load("payment_chain_join_corpus", ROOT / "check_vectors.py")
generator = _load("payment_chain_join_generator", ROOT / "gen_vectors.py")
from agent_evidence_vectors import paymentchainjoin as reader  # noqa: E402

CHECKS = reader.CHECKS
DENIED = {case[0]: case[3] for case in generator.cases() if case[2] == "deny"}
ALLOWED = [case[0] for case in generator.cases() if case[2] == "allow"]
#: The cases whose defect is in the envelope or in one record alone, not in a join.
NOT_A_JOIN = {"reject-contract-id-missing", "reject-contract-id-unknown",
              "reject-settlement-fee-does-not-add-up"}


def _records() -> dict[str, dict]:  # type: ignore[type-arg]
    return {p.parent.name: json.loads(p.read_text(encoding="utf-8"))
            for p in (ROOT / "cases").glob("*/record.json")}


def _failed(errors: list[str]) -> set[str]:
    return {error.split(":", 1)[0] for error in errors}


def test_regeneration_is_byte_identical(tmp_path: Path) -> None:
    generator.generate(tmp_path)
    committed = {p.relative_to(ROOT): p.read_bytes()
                 for p in [ROOT / "MANIFEST.json", *(ROOT / "cases").rglob("*")] if p.is_file()}
    regenerated = {p.relative_to(tmp_path): p.read_bytes()
                   for p in tmp_path.rglob("*") if p.is_file()}
    assert regenerated == committed


def test_reference_reader_agrees_with_every_case() -> None:
    answered, errors = corpus.check()
    assert errors == []
    assert answered == len(generator.cases())


def test_counts_come_from_the_manifest() -> None:
    manifest = json.loads((ROOT / "MANIFEST.json").read_text(encoding="utf-8"))
    assert manifest["counts"] == {"allow": len(ALLOWED), "deny": len(DENIED)}


@pytest.mark.parametrize("name", sorted(DENIED))
def test_each_denied_case_fails_exactly_its_named_check(name: str) -> None:
    record, reason = _records()[name], DENIED[name]
    assert reader._first_failure(record, frozenset()) == reason
    assert reader._first_failure(record, frozenset(CHECKS[CHECKS.index(reason):])) is None


@pytest.mark.parametrize("name", CHECKS)
def test_every_check_is_forced_by_some_case(name: str) -> None:
    _, errors = corpus.check(skip=frozenset({name}))
    assert errors, f"switching off {name} changed no verdict"


@pytest.mark.parametrize("name", sorted(set(DENIED) - NOT_A_JOIN))
def test_every_record_of_a_refused_join_holds_on_its_own(name: str) -> None:
    record = _records()[name]
    for kind in ("approval", "execution", "settlement", "outcome"):
        if kind in record:
            assert reader._is_valid(kind, record[kind]), f"{name}: the {kind} fails alone"


def test_the_own_terms_failure_is_one_record_failing_alone() -> None:
    record = _records()["reject-settlement-fee-does-not-add-up"]
    assert not reader._is_valid("settlement", record["settlement"])
    for kind in ("approval", "execution", "outcome"):
        assert reader._is_valid(kind, record[kind])


def test_the_120_eur_case_is_pinned_both_ways() -> None:
    """150 EUR paid under a 120 EUR approval is refused, and 120 EUR paid under a 150 EUR
    limit is accepted: the two readings the discussion gave of one case."""
    records = _records()
    assert DENIED["reject-payment-exceeds-approval"] == "execution_exceeds_approval"
    over = records["reject-payment-exceeds-approval"]
    assert (over["approval"]["limit"]["value"], over["execution"]["amount"]["value"]) == (
        "12000", "15000")
    under = records["allow-payment-under-the-limit"]
    assert (under["approval"]["limit"]["value"], under["execution"]["amount"]["value"]) == (
        "15000", "12000")
    assert "allow-payment-under-the-limit" in ALLOWED


def test_a_digest_does_not_depend_on_key_order() -> None:
    record = _records()["allow-consistent-120-eur-chain"]["execution"]
    shuffled = dict(reversed(list(record.items())))
    assert reader.digest(shuffled) == reader.digest(record)


def test_verifier_that_denies_everything_fails_the_controls(tmp_path: Path) -> None:
    script = tmp_path / "deny.py"
    script.write_text('import json, sys\nprint(json.dumps({"decision": "deny", '
                      '"reason": "contract_id_missing"}))\nsys.exit(1)\n', encoding="ascii")
    _, errors = corpus.check(f"{sys.executable} {script}")
    assert set(ALLOWED) <= _failed(errors)


def test_verifier_that_allows_everything_fails_every_refusal(tmp_path: Path) -> None:
    script = tmp_path / "allow.py"
    script.write_text('import json\nprint(json.dumps({"decision": "allow", '
                      '"reason": "chain_consistent"}))\n', encoding="ascii")
    _, errors = corpus.check(f"{sys.executable} {script}")
    assert set(DENIED) <= _failed(errors)


def test_missing_verifier_does_not_count_as_answered(tmp_path: Path) -> None:
    answered, errors = corpus.check(str(tmp_path / "no-such-verifier"))
    assert answered == 0 and errors


_ID = {"contractId": reader.CONTRACT_ID}
MALFORMED = [
    [],
    _ID,
    {**_ID, "approval": 3, "execution": 3, "settlement": 3},
    {**_ID, "claim": 7, "approval": {}, "execution": {}, "settlement": {}},
]


@pytest.mark.parametrize("body", [json.dumps(item) for item in MALFORMED])
def test_a_malformed_chain_is_refused_not_crashed(tmp_path: Path, body: str) -> None:
    path = tmp_path / "record.json"
    path.write_text(body, encoding="utf-8")
    assert reader.verify(path)["decision"] == "deny"


@pytest.mark.parametrize(
    "stamp", ["2026-12-01Z", "2026-12-01T12:00Z", "2026-12-01T12:00:00+01:00Z"]
)
def test_a_time_that_is_not_a_full_utc_date_time_is_refused_not_crashed(
    tmp_path: Path, stamp: str
) -> None:
    record = json.loads(json.dumps(_records()["allow-consistent-120-eur-chain"]))
    record["approval"]["approvedAt"] = stamp
    # Re-link the chain, so the time is the only defect and no digest check denies first.
    record["execution"]["approvalDigest"] = reader.digest(record["approval"])
    record["settlement"]["executionDigest"] = reader.digest(record["execution"])
    if "outcome" in record:
        record["outcome"]["approvalDigest"] = reader.digest(record["approval"])
        record["outcome"]["receiptDigest"] = reader.digest(record["execution"])
    path = tmp_path / "record.json"
    path.write_text(json.dumps(record), encoding="utf-8")
    assert reader.verify(path)["decision"] == "deny"
    with pytest.raises(ValueError):
        reader._at(stamp)


def test_a_repeated_member_name_is_refused(tmp_path: Path) -> None:
    path = tmp_path / "record.json"
    path.write_text('{"contractId": "a", "contractId": "b"}', encoding="utf-8")
    with pytest.raises(ValueError):
        reader.verify(path)
