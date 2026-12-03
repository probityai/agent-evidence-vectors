"""The reference reader reaches the decision the shared payload table states on every payload a
fresh verifier built, never crashes on bytes, and reads timestamps by one calendar.

The table and the payloads live in corpusreaders/testdata/, where the Go reader is held to the
same answers by corpusreaders/verificationfee_payloads_internal_test.go.
"""

from __future__ import annotations

import calendar
import json
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

REPO = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(REPO / "packaging"))

from agent_evidence_vectors import verificationfee  # noqa: E402

TESTDATA = REPO / "corpusreaders" / "testdata"
TABLE = json.loads((TESTDATA / "verification-fee-payloads.json").read_text(encoding="utf-8"))
PAYLOADS = TESTDATA / "verification-fee-payloads"


def test_the_table_names_every_payload_file() -> None:
    assert {p.stem for p in PAYLOADS.iterdir()} == set(TABLE["expected"])
    assert len(TABLE["expected"]) >= 50


@pytest.mark.parametrize("name", sorted(TABLE["expected"]))
def test_the_reader_reaches_the_table_decision(name: str) -> None:
    answer = verificationfee.verify(PAYLOADS / f"{name}.json")
    assert f"{answer['decision']}/{answer['reason']}" == TABLE["expected"][name]


@pytest.mark.parametrize(
    "name", ["D8-extra-nesting-2000", "D8b-extra-nesting-20000", "S11d-amount-5000-digits"]
)
def test_the_command_line_answers_bytes_it_cannot_read(name: str) -> None:
    """A record nested past every interpreter's stack, or an amount past the interpreter's
    digit limit, is a decision on stdout and exit 1, never a traceback."""
    result = subprocess.run(
        [sys.executable, "-m", "agent_evidence_vectors.verificationfee",
         str(PAYLOADS / f"{name}.json"), "--json"],
        capture_output=True, text=True, check=False, cwd=REPO / "packaging",
    )
    assert result.returncode == 1, result.stderr
    assert json.loads(result.stdout)["decision"] == "rejected"
    assert "Traceback" not in result.stderr


@pytest.mark.parametrize("rule", verificationfee.RULES)
@pytest.mark.parametrize("name", sorted(TABLE["expected"]))
def test_a_mutant_never_stops_on_a_payload(rule: str, name: str) -> None:
    """With any one rule switched off, the reader still answers: the lenient read and the
    amount comparison take every payload without raising."""
    answer = verificationfee.verify(PAYLOADS / f"{name}.json", frozenset({rule}))
    assert answer["decision"] in {verificationfee.ACCEPTED, verificationfee.REJECTED}


DEPTHS = json.loads((TESTDATA / "json-depth.json").read_text(encoding="utf-8"))


@pytest.mark.parametrize("case", DEPTHS["cases"], ids=lambda case: repr(case["text"][:40]))
def test_deepest_counts_what_the_go_reader_counts(case: dict[str, Any]) -> None:
    """The nesting count reads brackets outside strings only, as jsonDepth in
    corpusreaders/rulecorpus.go does over the same table."""
    assert verificationfee._deepest(case["text"]) == case["depth"]


@pytest.mark.parametrize("rule", ["", verificationfee.MALFORMED])
def test_nesting_past_the_bound_reads_the_same_on_every_interpreter(
    rule: str, tmp_path: Path
) -> None:
    """Past MAX_DEPTH the strict read refuses and the lenient read reads None before
    either parser runs, so a record nested 2000 deep never reaches a stack limit."""
    deep = tmp_path / "deep.json"
    deep.write_text("[" * 2000 + "]" * 2000, encoding="utf-8")
    assert verificationfee._lenient(deep.read_bytes()) is None
    answer = verificationfee.verify(deep, frozenset({rule}) if rule else frozenset())
    if not rule:
        assert answer == {"decision": "rejected", "reason": "record_malformed"}
    at = "[" * verificationfee.MAX_DEPTH + "]" * verificationfee.MAX_DEPTH
    assert verificationfee._lenient(at.encode()) == json.loads(at)


def test_units_compares_by_value_at_any_length() -> None:
    long = "1" * 5000
    assert verificationfee._units(long) == verificationfee._units("000" + long)
    assert verificationfee._units("010000") == verificationfee._units("10000")
    assert verificationfee._units("0") == verificationfee._units("000")
    assert verificationfee._units("10000") != verificationfee._units("1000")
    assert verificationfee._units("") == ""
    assert verificationfee._units("١٠") == "١٠"



def _valid(year: int, month: int, day: int, hour: int, minute: int, second: int) -> bool:
    in_range = 1 <= year <= 9999 and 1 <= month <= 12
    if not (in_range and hour <= 23 and minute <= 59 and second <= 59):
        return False
    return 1 <= day <= calendar.monthrange(year, month)[1]


@settings(max_examples=4000, deadline=None)
@given(
    st.integers(0, 9999), st.integers(0, 13), st.integers(0, 32),
    st.integers(0, 25), st.integers(0, 61), st.integers(0, 61),
)
def test_instant_reads_one_calendar(year: int, month: int, day: int, hour: int, minute: int,
                                    second: int) -> None:
    """The calendar the Go reader's TestVFInstantCalendar states too: year 0001 to 9999 and
    each month's own days, so year 0000, day 00, hour 24 and second 60 are malformed."""
    text = f"{year:04d}-{month:02d}-{day:02d}T{hour:02d}:{minute:02d}:{second:02d}Z"
    admitted = verificationfee._instant(text) is not None
    assert admitted is _valid(year, month, day, hour, minute, second)


@pytest.mark.parametrize("text", [
    "2024-02-29T00:00:00Z", "2000-02-29T00:00:00Z", "0001-01-01T00:00:00Z", "9999-12-31T23:59:59Z",
])
def test_instant_edges_inside_the_calendar(text: str) -> None:
    assert verificationfee._instant(text) is not None


@pytest.mark.parametrize("text", [
    "0000-01-01T00:00:00Z", "1900-02-29T00:00:00Z", "2026-11-20T15:00:05z", "2026-11-20 15:00:05Z",
    "2026-11-20T15:00:05.000Z", "2026-11-20T15:00:05+00:00", "2026-11-20T15:00:05Z\n",
    "\u0662026-11-20T15:00:05Z",
])
def test_instant_edges_outside_the_calendar(text: str) -> None:
    assert verificationfee._instant(text) is None


NETWORKS = json.loads((TESTDATA / "network-spellings.json").read_text(encoding="utf-8"))
CAIP2_ALPHABET = "-_0123456789abcdefABCDEFxXz:eipvmEIPVM١１ \n"


def _fee_is_merchant_on(network: object) -> dict[str, object]:
    """C0 with the fee authorization made the merchant authorization, the fee requirement and
    its quote naming the merchant's requirement on ``network``."""
    record = json.loads((PAYLOADS / "C0-one-attempt-accepted.json").read_text(encoding="utf-8"))
    merchant = record["merchant"]
    fee = record["attempts"][0]["fee"]
    fee["authorization"] = json.loads(json.dumps(merchant["authorization"]))
    for leg in (fee["requirement"], fee["quote"]["requirement"]):
        leg.update(json.loads(json.dumps(merchant["requirement"])))
        leg["network"] = network
    return record


def _judge_network(network: object) -> None:
    from agent_evidence_vectors.caip2 import evm_network  # noqa: PLC0415

    record = _fee_is_merchant_on(network)
    answer = verificationfee.decide(record)
    reading = f"{answer['decision']}/{answer['reason']}"
    merchant = evm_network(record["merchant"]["requirement"]["network"])
    if evm_network(network) is None:
        assert reading == "rejected/record_malformed", (network, reading)
    elif evm_network(network) == merchant:
        assert reading == "rejected/fee_authorization_is_merchant_authorization", (network, reading)
    else:
        assert reading != "rejected/record_malformed", (network, reading)


@pytest.mark.parametrize(
    "network",
    [case["served"] for case in NETWORKS["cases"]] + NETWORKS["nonString"],
    ids=repr,
)
def test_a_fee_network_is_an_evm_chain_or_the_record_is_malformed(network: object) -> None:
    """One authorization keyed under two spellings of one chain is the defect this holds shut:
    every spelling either names no EVM chain, and the record is refused, or names the chain the
    merchant's names, and the fee is the merchant authorization."""
    _judge_network(network)


@settings(max_examples=2000, deadline=None)
@given(st.text(alphabet=CAIP2_ALPHABET, min_size=1, max_size=40))
def test_a_drawn_fee_network_is_an_evm_chain_or_the_record_is_malformed(network: str) -> None:
    _judge_network(network)
