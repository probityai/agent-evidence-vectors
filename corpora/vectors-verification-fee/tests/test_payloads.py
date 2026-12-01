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
    "name", ["D9-extra-invalid-utf8", "D16-utf16", "D14-bom", "S11d-amount-5000-digits"]
)
def test_the_command_line_answers_bytes_it_cannot_read(name: str) -> None:
    """A file that is not UTF-8, or an amount past the interpreter's digit limit, is a
    decision on stdout and exit 1, never a traceback."""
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
