"""The Python readers refuse a final newline and a digit outside 0-9, as the Go readers do.

``$`` also matches before a final newline and ``\\d`` takes any Unicode decimal digit. Go's
``regexp`` accepts neither, so a pattern written with them gave one record two verdicts.
"""

from __future__ import annotations

import importlib
import re
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "packaging"))

HEX64 = "ab" * 32
TIME = "2026-11-29T23:30:00Z"
WHOLE_VALUE = [
    ("evmsig", "_ADDRESS", "0x" + "ab" * 20),
    ("evmsig", "_BYTES32", "0x" + HEX64),
    ("evmsig", "_UINT", "10"),
    ("gradefloor", "HEX64", HEX64),
    ("mcpowasp", "_ID", "MCPVS-1"),
    ("observedeffect", "TIMESTAMP_GRAMMAR", TIME),
    ("paymentmandate", "HEX64", HEX64),
    ("paymentmandate", "HEX128", HEX64 * 2),
    ("paymentmandate", "RFC3339", TIME),
    ("paymentmandate", "_ADDRESS", "0x" + "ab" * 20),
    ("paymentmandate", "_NONCE", "0x" + HEX64),
    ("paymentmandate", "_SIGNATURE", "0x" + "ab" * 65),
    ("paymentmandate", "_DECIMAL", "10"),
    ("runmetrics", "TIMESTAMP", TIME),
    ("runmetrics", "AMOUNT", "-1.50"),
    ("verdictlines", "HEX64", HEX64),
    ("x402join", "HEX64", HEX64),
]
TIMES = [
    ("agentidentity", "TIME"),
    ("cardreceipt", "TIME"),
    ("donerecords", "INSTANT"),
    ("emptyinterval", "_INSTANT"),
    ("paymentmandate", "RFC3339"),
]


def _pattern(module: str, name: str) -> re.Pattern[str]:
    return getattr(importlib.import_module(f"agent_evidence_vectors.{module}"), name)


@pytest.mark.parametrize(("module", "name", "value"), WHOLE_VALUE)
def test_a_final_newline_is_refused(module: str, name: str, value: str) -> None:
    pattern = _pattern(module, name)
    assert pattern.match(value)
    assert not pattern.match(value + "\n")


@pytest.mark.parametrize(("module", "name"), TIMES)
def test_a_digit_outside_ascii_is_refused(module: str, name: str) -> None:
    pattern = _pattern(module, name)
    assert pattern.fullmatch(TIME)
    for at, char in enumerate(TIME):
        if char.isdigit():
            other = chr(0x660 + int(char))
            assert not pattern.fullmatch(TIME[:at] + other + TIME[at + 1 :])
