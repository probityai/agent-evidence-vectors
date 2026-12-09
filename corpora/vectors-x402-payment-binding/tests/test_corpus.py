"""The corpus regenerates byte for byte, every rule is load-bearing, a verifier
missing any one rule (a mutant) is caught, and a verifier that answers with one
verdict instead of two is caught."""

from __future__ import annotations

import copy
import importlib.util
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT.parents[1] / "packaging"))

from agent_evidence_vectors import x402binding  # noqa: E402


def _load(name: str, path: Path):  # type: ignore[no-untyped-def]
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


generator = _load("x402binding_generator", ROOT / "gen_vectors.py")
mutation = _load("x402binding_mutation", ROOT / "mutation_check.py")


def _stub(tmp_path: Path, skip: tuple[str, ...], collapse: bool = False) -> str:
    """A verifier built on the reference reader, minus `skip`, optionally single-verdict.

    A collapsed verifier keeps one decision with one reason, as a one-verdict record
    does, and reports it for both the authorization and the settlement.
    """
    script = tmp_path / "stub.py"
    script.write_text(
        "import json, sys\n"
        f"sys.path.insert(0, {str(ROOT.parents[1] / 'packaging')!r})\n"
        "from pathlib import Path\n"
        "from agent_evidence_vectors import x402binding as m\n"
        f"answer = m.verify(Path(sys.argv[1]), frozenset({skip!r}))\n"
        f"if {collapse!r}:\n"
        "    first = answer['authorization']\n"
        "    worst = answer['settlement'] if first['state'] == 'verified' else first\n"
        "    answer = {'authorization': worst, 'settlement': worst}\n"
        "print(json.dumps(answer))\n"
        "sys.exit(m.exit_code(answer))\n",
        encoding="ascii",
    )
    return f"{sys.executable} {script}"


def _manifest() -> dict:  # type: ignore[type-arg]
    return json.loads((ROOT / "MANIFEST.json").read_text())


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
    answered, errors = x402binding.check()
    assert errors == []
    assert answered == len(generator.MEMBERS)


def test_external_contract_agrees(tmp_path: Path) -> None:
    answered, errors = x402binding.check(_stub(tmp_path, ()))
    assert errors == []
    assert answered == len(generator.MEMBERS)


@pytest.mark.parametrize("rule", x402binding.RULES)
def test_a_mutant_verifier_missing_one_rule_is_caught(tmp_path: Path, rule: str) -> None:
    _, errors = x402binding.check(_stub(tmp_path, (rule,)))
    assert errors, f"a verifier without {rule} passed the whole corpus"


def test_a_single_verdict_verifier_is_caught(tmp_path: Path) -> None:
    _, errors = x402binding.check(_stub(tmp_path, (), collapse=True))
    failed = {e.split(":", 1)[0] for e in errors}
    assert "c-authorization-not-yet-used" in failed


def test_every_rule_is_load_bearing() -> None:
    assert mutation.sweep() == []


def test_a_and_c_differ_in_the_authorization_verdict() -> None:
    by_id = {e["id"]: e["expected"] for e in _manifest()["vectors"]}
    a, c = by_id["a-option-only-two-payments-fit"], by_id["c-authorization-not-yet-used"]
    assert a["authorization"]["state"] == "indeterminate"
    assert c["authorization"] == {"state": "verified", "reason": "authorization_identified"}
    assert a["settlement"]["state"] == c["settlement"]["state"] == "indeterminate"
    assert a["settlement"]["reason"] != c["settlement"]["reason"]


def test_read_failed_and_not_found_carry_different_reasons() -> None:
    by_id = {e["id"]: e["expected"]["settlement"] for e in _manifest()["vectors"]}
    failed, not_found = by_id["c-chain-read-failed"], by_id["c-authorization-not-yet-used"]
    assert failed["state"] == not_found["state"] == "indeterminate"
    assert failed["reason"] == "chain_read_failed"
    assert not_found["reason"] == "authorization_not_yet_used"


def test_the_network_alias_pair_answers_alike_and_keeps_the_served_form() -> None:
    by_id = {e["id"]: e["expected"] for e in _manifest()["vectors"]}
    assert by_id["c-confirmed-network-served-as-base"] == by_id["c-confirmed-single-transfer"]
    served = json.loads(
        (ROOT / "cases" / "c-confirmed-network-served-as-base" / "case.json").read_text()
    )
    assert served["offer"]["accepted"]["network"] == "base"
    assert served["binding"]["authorization"]["network"] == "base"


def test_the_profile_carries_the_reader_network_table() -> None:
    profile = json.loads((ROOT / "profile.json").read_text())
    table = profile["networkIdentifiers"]["v1"]
    assert table == {k: f"eip155:{v}" for k, v in x402binding.V1_CHAIN_IDS.items()}


def test_every_member_not_verified_twice_names_an_accepted_twin() -> None:
    entries = _manifest()["vectors"]
    accepted = {
        e["id"]
        for e in entries
        if all(e["expected"][v]["state"] == "verified" for v in x402binding.VERDICTS)
    }
    assert accepted
    for e in entries:
        if e["id"] not in accepted:
            assert e["twin"] in accepted
    reasons = {e["expected"][v]["reason"] for e in entries for v in x402binding.VERDICTS}
    assert set(x402binding.RULES) <= reasons


@pytest.mark.parametrize(
    ("name", "code"),
    [
        ("b-batch-log-index-names-transfer", 0),
        ("c-valid-before-passed", 1),
        ("c-authorization-not-yet-used", 2),
        ("c-no-chain-read", 2),
    ],
)
def test_single_case_exit_code_follows_the_verdicts(name: str, code: int) -> None:
    assert x402binding.main([str(ROOT / "cases" / name / "case.json"), "--json"]) == code


def test_corpus_digest_recomputes_from_files() -> None:
    manifest = _manifest()
    assert generator.corpus_digest(manifest, str(ROOT)) == manifest["corpusDigest"]


def test_a_tampered_case_is_refused(tmp_path: Path) -> None:
    work = tmp_path / "copy"
    shutil.copytree(ROOT, work, ignore=shutil.ignore_patterns("__pycache__", "tests"))
    target = next((work / "cases").iterdir()) / "case.json"
    target.write_text(target.read_text() + " ", encoding="utf-8")
    _, errors = x402binding.check(root=work)
    assert errors


def test_a_one_verdict_manifest_row_is_refused(tmp_path: Path) -> None:
    work = tmp_path / "copy"
    shutil.copytree(ROOT, work, ignore=shutil.ignore_patterns("__pycache__", "tests"))
    manifest = json.loads((work / "MANIFEST.json").read_text())
    manifest["vectors"][0]["expected"] = {"decision": "accepted", "reason": "join_holds"}
    manifest["corpusDigest"] = x402binding._sha(x402binding._json(manifest["vectors"]))
    (work / "MANIFEST.json").write_text(json.dumps(manifest))
    _, errors = x402binding.check(root=work)
    assert errors and "expected must carry exactly" in errors[0]


# The lagging read, Transfer pairing and the 0.40.0 census.

LITERALS = json.loads((ROOT / "tests" / "block-number-literals.json").read_text())
BEHIND, NOT_FOUND = "chain_read_behind_settlement", "authorization_not_yet_used"


def _case(name: str) -> dict:  # type: ignore[type-arg]
    return json.loads((ROOT / "cases" / name / "case.json").read_text())


def _with_literals(block: str, head: str) -> dict:  # type: ignore[type-arg]
    """The base record with both numbers replaced by literal JSON text, parsed strictly."""
    record = json.loads((ROOT / LITERALS["base"]).read_text())
    record["binding"]["settlement"]["block_number"] = "@BLOCK@"
    record["chain_read"]["head"]["number"] = "@HEAD@"
    text = json.dumps(record).replace('"@BLOCK@"', block).replace('"@HEAD@"', head)
    return x402binding.strictjson.loads(text)


def _settlement(record: dict) -> str:  # type: ignore[type-arg]
    return x402binding.decide(record)["settlement"]["reason"]


# The 21 members of 0.40.0 and their (authorization, settlement) verdicts, recorded from
# MANIFEST.json of that release before the lag rule existed. Literal data: never read back
# from the manifest the change rewrites.
CENSUS_0_40_0 = (
    ("b-batch-log-index-names-transfer",
     ("verified", "authorization_identified"),
     ("verified", "transfer_identified")),
    ("c-confirmed-single-transfer",
     ("verified", "authorization_identified"),
     ("verified", "transfer_identified")),
    ("c-confirmed-network-served-as-base",
     ("verified", "authorization_identified"),
     ("verified", "transfer_identified")),
    ("a-option-only-two-payments-fit",
     ("indeterminate", "option_fits_more_than_one_payment"),
     ("indeterminate", "authorization_not_identified")),
    ("a-option-only-one-payment-fits",
     ("indeterminate", "bound_by_accepted_option_only"),
     ("indeterminate", "authorization_not_identified")),
    ("b-batch-without-log-index",
     ("verified", "authorization_identified"),
     ("indeterminate", "transaction_carries_more_than_one_transfer")),
    ("b-log-index-names-other-payment",
     ("verified", "authorization_identified"),
     ("contradicted", "transfer_not_authorization_terms")),
    ("b-named-transaction-did-not-use-authorization",
     ("verified", "authorization_identified"),
     ("contradicted", "transaction_did_not_use_authorization")),
    ("c-authorization-not-yet-used",
     ("verified", "authorization_identified"),
     ("indeterminate", "authorization_not_yet_used")),
    ("c-settlement-pending-broadcast-hash",
     ("verified", "authorization_identified"),
     ("indeterminate", "authorization_not_yet_used")),
    ("c-valid-before-passed",
     ("verified", "authorization_identified"),
     ("contradicted", "authorization_expired_unused")),
    ("c-valid-before-passed-head-not-finalized",
     ("verified", "authorization_identified"),
     ("indeterminate", "authorization_not_yet_used")),
    ("c-authorization-canceled",
     ("verified", "authorization_identified"),
     ("contradicted", "authorization_canceled")),
    ("c-authorization-used-event-not-read",
     ("verified", "authorization_identified"),
     ("indeterminate", "authorization_use_not_read")),
    ("c-chain-read-failed",
     ("verified", "authorization_identified"),
     ("indeterminate", "chain_read_failed")),
    ("c-no-chain-read",
     ("verified", "authorization_identified"),
     ("not_evaluated", "no_chain_read")),
    ("c-chain-read-other-network",
     ("verified", "authorization_identified"),
     ("indeterminate", "chain_read_not_bound_network")),
    ("c-transfer-pays-other-address",
     ("verified", "authorization_identified"),
     ("contradicted", "transfer_not_authorization_terms")),
    ("network-identifier-unknown",
     ("indeterminate", "binding_network_unknown"),
     ("indeterminate", "authorization_not_identified")),
    ("binding-nonce-not-payment-nonce",
     ("contradicted", "binding_not_record_authorization"),
     ("indeterminate", "authorization_not_identified")),
    ("binding-without-asset",
     ("indeterminate", "authorization_scope_incomplete"),
     ("indeterminate", "authorization_not_identified")),
)  # fmt: skip


def test_every_0_40_0_member_keeps_its_verdict() -> None:
    by_id = {e["id"]: e for e in _manifest()["vectors"]}
    assert len(CENSUS_0_40_0) == 21
    for name, (a_state, a_reason), (s_state, s_reason) in CENSUS_0_40_0:
        want = {
            "authorization": {"state": a_state, "reason": a_reason},
            "settlement": {"state": s_state, "reason": s_reason},
        }
        assert by_id[name]["expected"] == want, name
        assert x402binding.decide(_case(name)) == want, name
        # No 0.40.0 record names a block, so the new rule cannot reach one.
        assert "block_number" not in (_case(name)["binding"].get("settlement") or {}), name
    added = set(by_id) - {name for name, _, _ in CENSUS_0_40_0}
    assert len(added) == 11 and len(by_id) == 32


def test_the_lagging_read_pair_and_its_rule_order() -> None:
    codes = [code for code, _, _ in x402binding.SETTLEMENT_CHECKS]
    at = codes.index(BEHIND)
    assert codes[at - 1] == "authorization_expired_unused"
    assert codes[at + 1] == NOT_FOUND
    assert at < codes.index("authorization_use_not_read")
    assert x402binding.STATE_OF[BEHIND] == "indeterminate"
    # XFuel-Lab's pair: one record, read behind the claimed block and read at it.
    behind, at_block = (
        _case("c-read-behind-claimed-block"),
        _case("c-read-at-claimed-block-not-found"),
    )
    assert behind["binding"] == at_block["binding"]
    assert behind["chain_read"]["head"]["number"] < behind["binding"]["settlement"]["block_number"]
    assert (
        at_block["chain_read"]["head"]["number"]
        == at_block["binding"]["settlement"]["block_number"]
    )
    assert _settlement(behind) == BEHIND
    assert _settlement(at_block) == NOT_FOUND
    # A read lag never outranks a fact read from the chain.
    assert x402binding.decide(_case("c-read-behind-claimed-block-expired"))["settlement"] == {
        "state": "contradicted",
        "reason": "authorization_expired_unused",
    }
    assert (
        _settlement(_case("c-read-behind-claimed-block-state-used")) == "authorization_use_not_read"
    )
    canceled = _case("c-read-behind-claimed-block")
    canceled["chain_read"]["logs"] = _case("c-authorization-canceled")["chain_read"]["logs"]
    assert _settlement(canceled) == "authorization_canceled"
    # A read that found the use settles on the existing rules whatever block it names.
    settled = _case("c-read-at-claimed-block-settled")
    settled["chain_read"]["head"]["number"] = 1
    assert x402binding.decide(settled)["settlement"]["state"] == "verified"
    # The rule changes a reason, never a state: switched off, it gives the not-found reason.
    assert x402binding.decide(behind, frozenset({BEHIND}))["settlement"] == {
        "state": "indeterminate",
        "reason": NOT_FOUND,
    }
    # The read-quality rules keep their reasons in front of it.
    failed = _case("c-read-behind-claimed-block")
    failed["chain_read"]["status"] = "failed"
    assert _settlement(failed) == "chain_read_failed"


def test_a_claimed_block_that_is_not_a_json_integer_is_not_reached() -> None:
    at_block = _case("c-read-at-claimed-block-not-found")
    head = at_block["chain_read"]["head"]["number"]
    for claimed in (
        str(head),
        hex(head),
        "30000001",
        f"{head}.0",
        " 30000001",
        True,
        False,
        float(head),
        -head,
        [head],
        {"n": head},
        2**63,
        2**64,
        -0.0,
    ):
        record = copy.deepcopy(at_block)
        record["binding"]["settlement"]["block_number"] = claimed
        assert _settlement(record) == BEHIND, repr(claimed)
    for claimed in (None, head, head - 1, 0):
        record = copy.deepcopy(at_block)
        record["binding"]["settlement"]["block_number"] = claimed
        assert _settlement(record) == NOT_FOUND, repr(claimed)
    absent = copy.deepcopy(at_block)
    del absent["binding"]["settlement"]["block_number"]
    assert _settlement(absent) == NOT_FOUND
    # The committed case states the hex form of the head's own number.
    hexed = _case("c-claimed-block-hex-string")
    assert (
        int(hexed["binding"]["settlement"]["block_number"], 16)
        == hexed["chain_read"]["head"]["number"]
    )
    assert _settlement(hexed) == BEHIND


def test_claimed_block_at_behind_and_past_the_int64_bound() -> None:
    rows = LITERALS["rows"]
    literals = {row["block"] for row in rows} | {row["head"] for row in rows}
    # The inputs where a 64-bit parse and an unbounded one could part ways are all held.
    assert {
        "-0",
        "1e3",
        "30000001.0",
        "true",
        '"0x1c9c380"',
        str(2**63),
        str(2**63 - 1),
    } <= literals
    for row in rows:
        got = _settlement(_with_literals(row["block"], row["head"]))
        assert got == row["settlement"], (row, got)
    past = _case("c-claimed-block-past-int64")
    assert (
        past["binding"]["settlement"]["block_number"]
        == past["chain_read"]["head"]["number"]
        == 2**63
    )
    assert _settlement(past) == BEHIND
    assert x402binding.MAX_BLOCK == 2**63 - 1


def test_an_ok_read_without_a_head_number_is_not_reached() -> None:
    base = _case("c-read-at-claimed-block-not-found")
    assert _settlement(_case("c-read-head-without-number")) == BEHIND
    for head in (None, {}, {"timestamp": 1794999500, "finalized": False}, {"number": None}, []):
        record = copy.deepcopy(base)
        record["chain_read"]["head"] = head
        assert _settlement(record) == BEHIND, repr(head)
    no_head = copy.deepcopy(base)
    del no_head["chain_read"]["head"]
    assert _settlement(no_head) == BEHIND
    # Without a claimed block, a missing head number changes nothing.
    del no_head["binding"]["settlement"]["block_number"]
    assert _settlement(no_head) == NOT_FOUND


def test_only_the_bound_asset_logs_pair_with_the_authorization() -> None:
    second = _case("c-second-token-transfer-in-settling-transaction")
    asset = second["binding"]["authorization"]["asset"]
    transfers = [g for g in second["chain_read"]["logs"] if g["event"] == "Transfer"]
    assert len(transfers) == 2 and {g["address"] for g in transfers} - {asset}
    assert "settlement" not in second["binding"]
    assert x402binding.decide(second)["settlement"] == {
        "state": "verified",
        "reason": "transfer_identified",
    }
    named = _case("c-log-index-names-second-token-transfer")
    log = next(
        g
        for g in named["chain_read"]["logs"]
        if g["log_index"] == named["binding"]["settlement"]["log_index"]
    )
    assert log["event"] == "Transfer" and log["address"] != asset
    assert x402binding.decide(named)["settlement"] == {
        "state": "contradicted",
        "reason": "transfer_not_authorization_terms",
    }
    other_used = _case("c-authorization-used-on-other-token")
    used = [g for g in other_used["chain_read"]["logs"] if g["event"] == "AuthorizationUsed"]
    assert used and all(g["address"] != asset for g in used)
    assert _settlement(other_used) == "authorization_use_not_read"
    # The same holds for a canceled event of another contract: it is not this authorization's.
    canceled = _case("c-authorization-canceled")
    canceled["chain_read"]["logs"][0]["address"] = "0x" + "a7" * 20
    assert _settlement(canceled) != "authorization_canceled"


def test_a_second_token_transfer_listed_first_is_not_paired() -> None:
    second = _case("c-second-token-transfer-in-settling-transaction")
    asset = second["binding"]["authorization"]["asset"]
    logs = second["chain_read"]["logs"]
    first = next(g for g in logs if g["event"] == "Transfer")
    assert first["address"] != asset
    # Every order of the logs, and a repeated foreign Transfer, gives the same answer.
    for order in (
        logs,
        logs[::-1],
        [logs[1], logs[0], logs[2]],
        [logs[0], logs[1], logs[1], logs[2]],
    ):
        record = copy.deepcopy(second)
        record["chain_read"]["logs"] = copy.deepcopy(order)
        assert x402binding.decide(record)["settlement"]["reason"] == "transfer_identified", order
    # Two Transfers of the bound asset still leave the transfer open, as before.
    doubled = copy.deepcopy(second)
    doubled["chain_read"]["logs"].append(dict(logs[2], log_index=8))
    assert _settlement(doubled) == "transaction_carries_more_than_one_transfer"


def test_an_external_verifier_that_dies_mid_answer_is_caught(tmp_path: Path) -> None:
    """A verifier killed while it writes, or after it wrote, is reported, never a pass."""
    script = tmp_path / "dies.py"
    script.write_text(
        "import json, os, signal, sys\n"
        f"sys.path.insert(0, {str(ROOT.parents[1] / 'packaging')!r})\n"
        "from pathlib import Path\n"
        "from agent_evidence_vectors import x402binding as m\n"
        "answer = m.verify(Path(sys.argv[1]))\n"
        "text = json.dumps(answer)\n"
        "if 'c-read-behind-claimed-block/' in sys.argv[1].replace(os.sep, '/'):\n"
        "    sys.stdout.write(text[: len(text) // 2]); sys.stdout.flush()\n"
        "    os.kill(os.getpid(), signal.SIGKILL)\n"
        "if 'c-claimed-block-hex-string/' in sys.argv[1].replace(os.sep, '/'):\n"
        "    sys.stdout.write(text); sys.stdout.flush()\n"
        "    os.kill(os.getpid(), signal.SIGKILL)\n"
        "print(text)\n"
        "sys.exit(m.exit_code(answer))\n",
        encoding="ascii",
    )
    answered, errors = x402binding.check(f"{sys.executable} {script}")
    failed = {e.split(":", 1)[0] for e in errors}
    assert failed == {"c-read-behind-claimed-block", "c-claimed-block-hex-string"}, errors
    assert answered == len(generator.MEMBERS)


def test_the_profile_states_the_pairing_and_lag_rules() -> None:
    profile = json.loads((ROOT / "profile.json").read_text())
    note = profile["note"]
    assert generator.PAIRING_NOTE in note and generator.LAG_NOTE in note
    for phrase in (
        "only logs emitted by the bound asset contract count",
        "No verifier pairs logs by their position",
        "binding.settlement.block_number",
        "chain_read_behind_settlement",
        "the suite stays x402-payment-binding/v1",
    ):
        assert phrase in note, phrase
    assert profile["map"][
        "settlement reference: network, transaction, log index, block number"
    ] == ("binding.settlement")
    assert (
        profile["map"]["the head the read was taken at (number and time), and whether it is final"]
        == "chain_read.head"
    )


def test_the_readme_run_block_uses_the_installed_module() -> None:
    readme = (ROOT / "README.md").read_text()
    block = readme.split("## Run it", 1)[1].split("```bash", 1)[1].split("```", 1)[0]
    commands = [line.strip() for line in block.strip().splitlines()]
    assert commands == [
        "pip install agent-evidence-vectors",
        "python -m agent_evidence_vectors.x402binding",
    ]
    assert "check_vectors.py" not in readme.split("## Verifier contract", 1)[0]
    env = dict(os.environ, PYTHONPATH=str(ROOT.parents[1] / "packaging"))
    done = subprocess.run(
        [sys.executable, *commands[1].split()[1:]],
        capture_output=True,
        text=True,
        env=env,
        cwd=tempfile.gettempdir(),
        timeout=300,
        check=False,
    )
    total = len(_manifest()["vectors"])
    assert done.returncode == 0, done.stdout + done.stderr
    assert done.stdout.strip().splitlines()[-1] == f"answered {total} of {total} cases"
