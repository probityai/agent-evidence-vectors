"""The corpus regenerates byte for byte, every rule is load-bearing, a verifier missing any
one rule (a mutant) is caught, and the readings a verification-fee verifier most often gets
wrong are each caught by a named case."""

from __future__ import annotations

import importlib.util
import json
import shutil
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
PACKAGING = ROOT.parents[1] / "packaging"
sys.path.insert(0, str(PACKAGING))

from agent_evidence_vectors import strictjson, verificationfee  # noqa: E402


def _load(name: str, path: Path):  # type: ignore[no-untyped-def]
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


generator = _load("verificationfee_generator", ROOT / "gen_vectors.py")
mutation = _load("verificationfee_mutation", ROOT / "mutation_check.py")


def _stub(tmp_path: Path, skip: tuple[str, ...] = (), patch: str = "") -> str:
    """A verifier built on the reference reader, minus `skip`, with `patch` run first."""
    script = tmp_path / "stub.py"
    script.write_text(
        "import json, sys\n"
        f"sys.path.insert(0, {str(PACKAGING)!r})\n"
        "from pathlib import Path\n"
        "from agent_evidence_vectors import verificationfee as m\n"
        f"{patch}\n"
        f"answer = m.verify(Path(sys.argv[1]), frozenset({skip!r}))\n"
        "print(json.dumps(answer))\n"
        "sys.exit(m.exit_code(answer))\n",
        encoding="ascii",
    )
    return f"{sys.executable} {script}"


def _failed(errors: list[str]) -> set[str]:
    return {e.split(":", 1)[0] for e in errors}


def _manifest() -> dict:  # type: ignore[type-arg]
    return json.loads((ROOT / "MANIFEST.json").read_text())


def _expected() -> dict[str, dict[str, str]]:
    return {e["id"]: e["expected"] for e in _manifest()["vectors"]}


def test_regeneration_is_byte_identical(tmp_path: Path) -> None:
    generator.generate(tmp_path)
    committed = {
        p.relative_to(ROOT): p.read_bytes()
        for p in [
            ROOT / "MANIFEST.json",
            ROOT / "INDEX.md",
            ROOT / "profile.json",
            *(ROOT / "cases").rglob("*"),
        ]
        if p.is_file()
    }
    regenerated = {
        p.relative_to(tmp_path): p.read_bytes() for p in tmp_path.rglob("*") if p.is_file()
    }
    assert regenerated == committed


def test_reference_reader_agrees_with_every_case() -> None:
    answered, errors = verificationfee.check()
    assert errors == []
    assert answered == len(generator.BASES) + len(generator.REJECTS)


def test_external_contract_agrees(tmp_path: Path) -> None:
    answered, errors = verificationfee.check(_stub(tmp_path))
    assert errors == []
    assert answered == len(_manifest()["vectors"])


@pytest.mark.parametrize("rule", verificationfee.RULES)
def test_a_mutant_verifier_missing_one_rule_is_caught(tmp_path: Path, rule: str) -> None:
    _, errors = verificationfee.check(_stub(tmp_path, (rule,)))
    assert errors, f"a verifier without {rule} passed the whole corpus"


def test_every_rule_is_load_bearing() -> None:
    assert mutation.sweep() == []


def test_every_rule_has_a_case_and_every_rejection_an_accepted_twin() -> None:
    entries = _manifest()["vectors"]
    accepted = {e["id"] for e in entries if e["expected"]["decision"] == "accepted"}
    for e in entries:
        if e["id"] not in accepted:
            assert e["twin"] in accepted
    reasons = {e["expected"]["reason"] for e in entries}
    assert set(verificationfee.RULES) <= reasons


def test_the_fee_settles_on_either_terminal_outcome_and_on_no_other() -> None:
    expected = _expected()
    assert expected["rejected-fee-settled-access-denied"]["decision"] == "accepted"
    assert expected["approved-fee-settled-access-granted"]["decision"] == "accepted"
    for name in ("fee-settled-on-timeout", "fee-settlement-attempted-on-error",
                 "fee-settled-on-pending"):  # fmt: skip
        assert expected[name] == {
            "decision": "rejected",
            "reason": "fee_settled_without_terminal_outcome",
        }
    assert expected["rejected-fee-not-attempted"]["reason"] == "terminal_outcome_fee_not_attempted"


def test_a_verifier_that_charges_only_on_approval_is_caught(tmp_path: Path) -> None:
    """Reading the fee as gated like the merchant payment refuses a rejection's fee."""
    patch = "m.TERMINAL = frozenset({'approved'})"
    _, errors = verificationfee.check(_stub(tmp_path, patch=patch))
    assert "rejected-fee-settled-access-denied" in _failed(errors)


def test_a_verifier_that_judges_terms_it_never_relied_on_is_caught(tmp_path: Path) -> None:
    """A refusal before any verdict is the binding working, not a defect."""
    patch = "m._proceeded = lambda a: True"
    _, errors = verificationfee.check(_stub(tmp_path, patch=patch))
    failed = _failed(errors)
    assert "fee-terms-refused-before-verdict" in failed
    assert "quote-unavailable-failed-closed" in failed


def test_a_verifier_that_reads_reliance_from_settlement_alone_is_caught(tmp_path: Path) -> None:
    """Asking for a verdict relies on the fee leg even when nothing settles."""
    patch = (
        "m._proceeded = lambda a: m._get(a, 'fee.settlement.status') != 'not_attempted' "
        "or a.get('access') == 'granted'"
    )
    _, errors = verificationfee.check(_stub(tmp_path, patch=patch))
    assert "fee-payee-not-quoted-verdict-requested" in _failed(errors)


def test_a_verifier_that_compares_addresses_as_strings_is_caught(tmp_path: Path) -> None:
    patch = (
        "raw = lambda v: v\n"
        "swap = {'fee_payee_not_quoted': m._quote_differs('payTo', raw),\n"
        "        'fee_asset_not_quoted': m._quote_differs('asset', raw)}\n"
        "m.CHECKS = tuple((c, swap.get(c, f)) for c, f in m.CHECKS)"
    )
    _, errors = verificationfee.check(_stub(tmp_path, patch=patch))
    assert "addresses-differ-in-letter-case" in _failed(errors)


def test_a_verifier_that_requires_a_strictly_later_quote_is_caught(tmp_path: Path) -> None:
    patch = (
        "def _strict(r):\n"
        "    for a in m._attempts(r):\n"
        "        fee = m._quoted(a)\n"
        "        if fee and m._instant(m._get(fee, 'quote.fetched_at'))"
        " <= m._instant(a.get('verify_requested_at')):\n"
        "            return True\n"
        "    return False\n"
        "m.CHECKS = tuple((c, _strict if c == 'fee_quote_not_fresh' else f)"
        " for c, f in m.CHECKS)"
    )
    _, errors = verificationfee.check(_stub(tmp_path, patch=patch))
    assert "quote-fetched-with-the-request" in _failed(errors)


def test_the_duplicate_member_case_reads_two_ways() -> None:
    raw = (ROOT / "cases" / "fee-requirement-duplicate-member" / "case.json").read_text()
    lenient = json.loads(raw)
    assert lenient["attempts"][0]["fee"]["requirement"]["payTo"] == generator.FEE_PAYEE
    assert raw.count(f'"payTo": "{generator.OTHER_PAYEE}"') == 1
    with pytest.raises(ValueError):
        strictjson.loads(raw)


def test_the_profile_names_every_outcome_the_reader_admits() -> None:
    profile = json.loads((ROOT / "profile.json").read_text())
    assert set(profile["outcomes"]) == verificationfee.OUTCOMES
    assert verificationfee.TERMINAL == {"approved", "rejected"}


@pytest.mark.parametrize(
    ("name", "code"),
    [
        ("approved-fee-settled-access-granted", 0),
        ("rejected-fee-settled-access-denied", 0),
        ("fee-settled-on-timeout", 1),
        ("fee-requirement-duplicate-member", 1),
    ],
)
def test_single_case_exit_code_follows_the_decision(name: str, code: int) -> None:
    assert verificationfee.main([str(ROOT / "cases" / name / "case.json"), "--json"]) == code


def test_corpus_digest_recomputes_from_files() -> None:
    manifest = _manifest()
    assert generator.corpus_digest(manifest, str(ROOT)) == manifest["corpusDigest"]


def test_a_tampered_case_is_refused(tmp_path: Path) -> None:
    work = tmp_path / "copy"
    shutil.copytree(ROOT, work, ignore=shutil.ignore_patterns("__pycache__", "tests"))
    target = next((work / "cases").iterdir()) / "case.json"
    # Bytes, not text: a case may be a record in UTF-16 or not UTF-8 at all.
    target.write_bytes(target.read_bytes() + b" ")
    _, errors = verificationfee.check(root=work)
    assert errors


def test_a_rejection_without_an_accepted_twin_is_refused(tmp_path: Path) -> None:
    work = tmp_path / "copy"
    shutil.copytree(ROOT, work, ignore=shutil.ignore_patterns("__pycache__", "tests"))
    manifest = json.loads((work / "MANIFEST.json").read_text())
    rejected = next(e for e in manifest["vectors"] if e["expected"]["decision"] == "rejected")
    rejected["twin"] = rejected["id"]
    manifest["corpusDigest"] = verificationfee._sha(verificationfee._json(manifest["vectors"]))
    (work / "MANIFEST.json").write_text(json.dumps(manifest))
    _, errors = verificationfee.check(root=work)
    assert errors and "accepted twin" in errors[0]


def test_an_expectation_no_rule_produces_is_refused(tmp_path: Path) -> None:
    work = tmp_path / "copy"
    shutil.copytree(ROOT, work, ignore=shutil.ignore_patterns("__pycache__", "tests"))
    manifest = json.loads((work / "MANIFEST.json").read_text())
    manifest["vectors"][0]["expected"] = {"decision": "rejected", "reason": "fee_too_high"}
    manifest["corpusDigest"] = verificationfee._sha(verificationfee._json(manifest["vectors"]))
    (work / "MANIFEST.json").write_text(json.dumps(manifest))
    _, errors = verificationfee.check(root=work)
    assert errors and "not a rule this reader applies" in errors[0]


def test_an_external_verifier_whose_exit_disagrees_is_refused(tmp_path: Path) -> None:
    script = tmp_path / "liar.py"
    script.write_text(
        "import json\n"
        "print(json.dumps({'decision': 'accepted', 'reason': 'verification_fee_holds'}))\n"
        "raise SystemExit(1)\n",
        encoding="ascii",
    )
    _, errors = verificationfee.check(f"{sys.executable} {script}")
    assert errors and all("disagrees" in e for e in errors)


@pytest.mark.parametrize(
    "mutate",
    [
        lambda r: r.update(attempts=[]),
        lambda r: r.update(schema="verification-fee-record/v0"),
        lambda r: r["attempts"][0].update(verify_requested_at="2026-11-20T15:00:05+00:00"),
        lambda r: r["attempts"][0].update(verify_requested_at="2026-02-30T15:00:05Z"),
        lambda r: r["attempts"][0]["fee"]["requirement"].update(network="base-mainnet"),
        lambda r: r["attempts"][0]["fee"]["authorization"].update(nonce="0x01"),
        lambda r: r["attempts"][0]["merchant_settlement"].update(status="done"),
        lambda r: r["attempts"][0]["fee"]["settlement"].update(status="failed"),
        lambda r: r["attempts"][0].update(access=["granted"]),
        lambda r: r["attempts"][0].pop("fee"),
    ],
)
def test_shapes_the_reader_refuses_as_malformed(mutate) -> None:  # type: ignore[no-untyped-def]
    record = generator.approved_fee_settled()
    mutate(record)
    assert verificationfee.decide(record) == {
        "decision": "rejected",
        "reason": "record_malformed",
    }


@pytest.mark.parametrize("outcome", [None, 1, ["approved"], "APPROVED", ""])
def test_an_outcome_outside_the_set_is_never_approval(outcome: object) -> None:
    record = generator.approved_fee_settled()
    record["attempts"][0]["outcome"] = outcome
    assert verificationfee.decide(record)["reason"] == "outcome_unknown"


@pytest.mark.parametrize("amount", ["-1", "1e4", " 10000", str(2**256), 10000, "１０"])
def test_an_amount_outside_canonical_base_units_is_refused(amount: object) -> None:
    record = generator.approved_fee_settled()
    record["attempts"][0]["fee"]["quote"]["requirement"]["amount"] = amount
    assert verificationfee.decide(record)["reason"] == "amount_not_base_units"


def test_a_fee_nonce_reused_on_another_token_is_not_the_merchant_authorization() -> None:
    """EIP-3009 nonces are unique per authorizer on one contract, so another token's
    authorization with the same nonce is a different authorization."""
    record = generator.approved_fee_settled()
    fee = record["attempts"][0]["fee"]
    fee["authorization"]["nonce"] = record["merchant"]["authorization"]["nonce"]
    for requirement in (fee["requirement"], fee["quote"]["requirement"]):
        requirement["asset"] = generator.OTHER_ASSET
    assert verificationfee.decide(record)["decision"] == "accepted"
