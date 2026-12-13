"""The number grammar's reference, its vectors and the Python reader, run as tests.

``scripts/json-number-grammar-test.py`` is the reference of ``corpusreaders/JSON-NUMBERS.md``
and holds ``strictjson`` to it. These tests run that check, and then show the check can fail:
a reader that drops one rule of the double profile must be reported, or the vectors hold
nothing. The last test starts the reader under another integer digit limit, the one setting
of the interpreter that could move rule D2.
"""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path
from types import ModuleType

import pytest

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "packaging"))
from agent_evidence_vectors import strictjson  # noqa: E402


def _grammar() -> ModuleType:
    spec = importlib.util.spec_from_file_location(
        "json_number_grammar", REPO / "scripts" / "json-number-grammar-test.py"
    )
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


grammar = _grammar()
ROWS = grammar.build()["vectors"]


def test_the_vectors_and_the_python_reader_hold() -> None:
    assert grammar.check() == 0


def test_every_kind_of_answer_is_in_the_vectors() -> None:
    kinds = {(row["class"], row["double"].split(":")[0][:7]) for row in ROWS}
    assert ("float", "refused") in kinds
    assert ("integer", "refused") in kinds
    assert ("not-a-number", "refused") in kinds
    assert any(row["double"].startswith("i") for row in ROWS)
    assert any(row["double"].startswith("f") for row in ROWS)
    assert {row["lexeme"] for row in ROWS} >= {"1e400", "-1e400", "1e-400", "-0", "5e-324"}


def test_a_reader_that_reads_an_overflow_as_infinity_is_reported(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(strictjson, "_finite_float", float)
    differences = grammar.reader_differences(ROWS)
    assert any(text.startswith("'1e400'") for text in differences)


def test_a_reader_that_reads_one_digit_more_is_reported(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(strictjson, "MAX_INTEGER_DIGITS", strictjson.MAX_INTEGER_DIGITS + 1)
    assert grammar.reader_differences(ROWS)


def test_a_reader_that_reads_one_digit_fewer_is_reported(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(strictjson, "MAX_INTEGER_DIGITS", strictjson.MAX_INTEGER_DIGITS - 1)
    assert grammar.reader_differences(ROWS)


def test_a_draw_reports_a_reader_that_differs(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(strictjson, "_finite_float", float)
    _, refused, failures = grammar.draw(400, 3)
    assert refused and failures


@pytest.mark.parametrize(
    ("token", "answer"),
    [
        ("1e400", "refused:number-not-finite"),
        ("-1e400", "refused:number-not-finite"),
        ("1.7976931348623158e308", "f7fefffffffffffff"),
        ("1.7976931348623159e308", "refused:number-not-finite"),
        ("1e-400", "f0000000000000000"),
        ("-1e-400", "f8000000000000000"),
        ("5e-324", "f0000000000000001"),
        ("-0", "i0"),
        ("1.0", "f3ff0000000000000"),
        ("9" * 4301, "refused:integer-too-long"),
        ("01", "refused:not-a-number"),
        ("NaN", "refused:not-a-number"),
    ],
)
def test_the_reference_and_the_reader_give_the_written_answer(token: str, answer: str) -> None:
    assert grammar.double_answer(token) == answer
    assert grammar.python_answer(token) == answer


def test_the_reader_does_not_depend_on_the_interpreter_digit_limit() -> None:
    longest = "9" * strictjson.MAX_INTEGER_DIGITS
    tokens = (longest, "-" + longest, longest + "9", "1" + "0" * 700)
    rows = [grammar._row(token) for token in tokens]
    before = sys.get_int_max_str_digits()
    sys.set_int_max_str_digits(640)
    try:
        assert grammar.reader_differences(rows) == []
    finally:
        sys.set_int_max_str_digits(before)
