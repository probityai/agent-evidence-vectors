"""The nesting rule of ``corpusreaders/JSON-NESTING.md``, held in the Python reader.

``scripts/json-nesting-test.py`` is the rule's reference and holds ``strictjson.loads_record``
to its vectors; ``corpusreaders/strictnesting_test.go`` holds the Go reader to the same file.
These tests run that check, attack the scan family by family, and hold the three identity
readers to the rule at the limit and one level past it. The records the reader tests build
are built byte for byte the same way in the Go test, and both expect the same answers.
"""

from __future__ import annotations

import base64
import importlib.util
import json
import sys
from pathlib import Path
from types import ModuleType

import pytest

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "packaging"))
from agent_evidence_vectors import (  # noqa: E402
    assurancelevels,
    destexchange,
    holderbound,
    strictjson,
)

CORPORA = REPO / "corpora"
DNE_TRUST = CORPORA / "vectors-destination-narrowed-exchange" / "TRUST.json"
READ, TOO_DEEP, NOT_JSON = "read", "refused:nesting-too-deep", "refused:not-json"
BACKSLASH = chr(92)
BOM = chr(0xFEFF)


def _reference() -> ModuleType:
    spec = importlib.util.spec_from_file_location(
        "json_nesting", REPO / "scripts" / "json-nesting-test.py"
    )
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


reference = _reference()


def nest(depth: int, core: str = "0") -> str:
    return "[" * depth + core + "]" * depth


def nest_objects(depth: int, core: str = "0") -> str:
    return '{"k":' * depth + core + "}" * depth


def expect(cases: dict[str | bytes, tuple[int, str]]) -> None:
    for doc, (depth, answer) in cases.items():
        data = doc if isinstance(doc, bytes) else doc.encode("utf-8")
        try:
            text = data.decode("utf-8")
        except UnicodeDecodeError:
            text = None
        if text is not None:
            assert strictjson.nesting_depth(text) == depth, doc[:60]
        assert reference.python_answer(data) == answer, doc[:60]


def test_the_vectors_and_the_python_reader_hold() -> None:
    assert reference.check() == 0


def test_strings_and_escapes_do_not_count() -> None:
    b = BACKSLASH
    expect(
        {
            '"[[[["': (0, READ),
            nest(128, '"[[[[[[[[]]]]]]]]"'): (128, READ),
            nest(128, '"' + b + b + '"'): (128, READ),
            nest(128, '"' + b + '"]]]]"'): (128, READ),
            nest(128, '"' + b + "u005b" + b + "u007b" + b + 'u0022"'): (128, READ),
            nest(128, '"' + chr(0xE9) + chr(0x1F600) + '["'): (128, READ),
            nest(129, '"]]]]]]]]]]"'): (129, TOO_DEEP),
            nest(129, '"' + b + b + '"'): (129, TOO_DEEP),
            '["' + b + '"' + "[" * 200 + '"]': (1, READ),
            '["' + b + b + '"' + "[" * 200: (129, TOO_DEEP),
            BOM + nest(129): (129, TOO_DEEP),
            BOM + "[]": (1, NOT_JSON),
            b'["\xff' + b"[" * 200: (1, NOT_JSON),
            b'"\xed\xa0\x80"' + b"[" * 200: (129, NOT_JSON),
        }
    )


def test_whitespace_and_separators_between_levels() -> None:
    cases: dict[str | bytes, tuple[int, str]] = {" [\t[\r\n[ ] ]\n] ": (3, READ)}
    for ws in (" ", "\t", "\r", "\n", " \n\t\r"):
        cases[("[" + ws) * 128 + "0" + (ws + "]") * 128] = (128, READ)
        cases[("[" + ws) * 129 + "0" + (ws + "]") * 129] = (129, TOO_DEEP)
    cases['{"k" : ' * 128 + "0" + " } " * 128] = (128, READ)
    cases["[0 , " * 129 + "0" + " ]" * 129] = (129, TOO_DEEP)
    expect(cases)


def test_the_depth_is_the_deepest_point_not_the_number_of_opens() -> None:
    expect(
        {
            "[[],[],[]]": (2, READ),
            "[" + "[]," * 299 + "[]]": (2, READ),
            "[" + (nest(127) + ",") * 3 + "0]": (128, READ),
            nest(128, "") + nest(128, ""): (128, NOT_JSON),
            "]" * 200 + nest(129): (129, TOO_DEEP),
            "}" * 5 + nest(128): (128, NOT_JSON),
            "[]" + "[" * 129: (129, TOO_DEEP),
            '[1,{"a":1,"a":2}]': (2, NOT_JSON),
            nest_objects(129, '{"a":1,"a":2}'): (129, TOO_DEEP),
        }
    )


def test_the_limit_and_one_past() -> None:
    assert strictjson.MAX_NESTING_DEPTH == 128
    expect(
        {
            "0": (0, READ),
            nest(127): (127, READ),
            nest(128): (128, READ),
            nest_objects(128): (128, READ),
            nest(129): (129, TOO_DEEP),
            nest_objects(129): (129, TOO_DEEP),
            nest(129, "1e400"): (129, TOO_DEEP),
            nest(128, "1e400"): (128, NOT_JSON),
            nest(10000): (129, TOO_DEEP),
            nest(10001): (129, TOO_DEEP),
            nest_objects(100000): (129, TOO_DEEP),
            "[" * 1000000: (129, TOO_DEEP),
        }
    )


def test_a_reader_without_the_rule_is_reported(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(strictjson, "loads_record", strictjson.loads)
    assert reference.check() == 1


def _hb_control() -> str:
    path = (
        CORPORA
        / "vectors-holder-bound-credential"
        / "cases"
        / "accept-single-presentation"
        / "record.json"
    )
    return path.read_text(encoding="utf-8")


def _dne_control() -> str:
    path = (
        CORPORA
        / "vectors-destination-narrowed-exchange"
        / "cases"
        / "accept-single-destination"
        / "record.json"
    )
    return path.read_text(encoding="utf-8")


def _plain(depth: int) -> str:
    return '{"a":' + nest(depth - 1) + "}"


def _deep_header(depth: int) -> str:
    text = _hb_control()
    protected = json.loads(text)["presentations"][0]["proof"]["protected"]
    header = base64.urlsafe_b64decode(protected + "=" * (-len(protected) % 4)).decode("utf-8")
    deep = header[:-1] + ',"zz":' + nest(depth - 1) + "}"
    encoded = base64.urlsafe_b64encode(deep.encode("utf-8")).decode("ascii").rstrip("=")
    return text.replace(f'"{protected}"', f'"{encoded}"', 1)


def _deep_statement(depth: int) -> str:
    text = _dne_control()
    at = text.index('"entitlements"')
    return text[:at] + '"zz":' + nest(depth - 4) + "," + text[at:]


def _decide(suite: str, text: str, tmp_path: Path) -> dict[str, str]:
    case = tmp_path / suite / "cases" / "x"
    case.mkdir(parents=True, exist_ok=True)
    record = case / "record.json"
    record.write_text(text, encoding="utf-8")
    if suite == "hbc":
        return holderbound.verify(record)
    if suite == "ial":
        return assurancelevels.verify(record)
    return destexchange.verify(record, DNE_TRUST)


def test_the_three_readers_read_the_limit_and_refuse_one_past(tmp_path: Path) -> None:
    cases = {
        "hbc": {
            _plain(128): "contract_id_missing",
            _plain(129): "record_malformed",
            _deep_header(128): "proof_signature_invalid",
            _deep_header(129): "proof_malformed",
        },
        "ial": {_plain(128): "contract_id_missing", _plain(129): "record_malformed"},
        "dne": {
            _plain(128): "contract_id_missing",
            _plain(129): "record_malformed",
            _deep_statement(128): "statement_signature_invalid",
            _deep_statement(129): "record_malformed",
        },
    }
    for suite, records in cases.items():
        for text, reason in records.items():
            got = _decide(suite, text, tmp_path)
            assert got == {"decision": "reject", "reason": reason}, (
                suite,
                strictjson.nesting_depth(text),
            )


def test_the_readers_answer_a_far_too_deep_record_without_crashing(tmp_path: Path) -> None:
    text = _dne_control()
    at = text.index('"entitlements"')
    records = [
        '{"a":' + nest(100000) + "}",
        '{"a":' + "[" * 1000000,
        text[:at] + '"zz":' + nest(700) + "," + text[at:],
    ]
    for suite in ("hbc", "ial", "dne"):
        for record in records:
            assert _decide(suite, record, tmp_path) == {
                "decision": "reject",
                "reason": "record_malformed",
            }


def _encodings(text: str) -> dict[str, bytes]:
    """The member's bytes in encodings a reader must refuse: only UTF-8 is a record."""
    body = text.encode("utf-8")
    at = body.index(b'"', body.index(b":")) + 1  # just inside the first string after a colon
    return {
        "a 0xFF byte inside a string": body[:at] + b"\xff" + body[at:],
        "the UTF-8 form of a surrogate": body[:at] + b"\xed\xa0\x80" + body[at:],
        "UTF-16-LE with its BOM": b"\xff\xfe" + text.encode("utf-16-le"),
        "UTF-16-LE without a BOM": text.encode("utf-16-le"),
        "UTF-16-BE without a BOM": text.encode("utf-16-be"),
        "UTF-16-BE with its BOM": b"\xfe\xff" + text.encode("utf-16-be"),
        "UTF-32-BE with its BOM": b"\x00\x00\xfe\xff" + text.encode("utf-32-be"),
        "UTF-32-LE without a BOM": text.encode("utf-32-le"),
    }


def _ial_control() -> str:
    path = CORPORA / "vectors-identity-assurance" / "cases" / "bearer-credential" / "record.json"
    return path.read_text(encoding="utf-8")


def _controls() -> dict[str, str]:
    return {"hbc": _hb_control(), "ial": _ial_control(), "dne": _dne_control()}


def _decide_bytes(suite: str, body: bytes) -> dict[str, str]:
    if suite == "hbc":
        return holderbound.decide_bytes(body)
    if suite == "ial":
        return assurancelevels.decide_bytes(body)
    return destexchange.decide_bytes(body, destexchange.load_trust(DNE_TRUST))


def test_the_readers_refuse_every_encoding_but_utf8() -> None:
    controls = _controls()
    malformed = {"decision": "reject", "reason": "record_malformed"}
    for suite, text in controls.items():
        for label, body in _encodings(text).items():
            assert _decide_bytes(suite, body) == malformed, (suite, label)


def test_verify_is_decide_bytes_over_the_file(tmp_path: Path) -> None:
    controls = _controls()
    for suite, text in controls.items():
        bodies = [text.encode("utf-8"), _plain(129).encode("utf-8"), b"[" + text.encode() + b"]"]
        bodies += list(_encodings(text).values())
        for index, body in enumerate(bodies):
            case = tmp_path / suite / "cases" / str(index)
            case.mkdir(parents=True)
            (case / "record.json").write_bytes(body)
            if suite == "hbc":
                via_file = holderbound.verify(case / "record.json")
            elif suite == "ial":
                via_file = assurancelevels.verify(case / "record.json")
            else:
                via_file = destexchange.verify(case / "record.json", DNE_TRUST)
            assert via_file == _decide_bytes(suite, body), (suite, index)


def test_a_record_that_is_not_an_object_is_malformed() -> None:
    for suite, text in _controls().items():
        for body in (b"[" + text.encode() + b"]", b"1", b'"x"', b"null"):
            assert _decide_bytes(suite, body) == {
                "decision": "reject",
                "reason": "record_malformed",
            }, (suite, body[:20])


def test_the_trust_bundle_must_be_an_object(tmp_path: Path) -> None:
    assert isinstance(destexchange.load_trust(DNE_TRUST), dict)
    for body in (b"[]", b"1", b"not json", b"\xff\xfe[\x00]\x00"):
        bundle = tmp_path / "TRUST.json"
        bundle.write_bytes(body)
        with pytest.raises(ValueError):
            destexchange.load_trust(bundle)


def test_a_vector_row_of_another_shape_is_refused() -> None:
    assert reference.document({"hex": "5b5d"}) == b"[]"
    assert (
        reference.document({"repeat": {"open": "5b", "core": "30", "close": "5d", "count": 2}})
        == b"[[0]]"
    )
    bad = [
        {"hex": 5},
        {},
        {"repeat": []},
        {"repeat": {"open": "5b", "core": "30", "close": "5d", "count": True}},
        {"repeat": {"open": "5b", "core": "30", "close": "5d", "count": -1}},
        {"repeat": {"open": "5b", "core": "30", "close": "5d", "count": "2"}},
        {"repeat": {"open": 91, "core": "30", "close": "5d", "count": 2}},
    ]
    for row in bad:
        with pytest.raises(ValueError):
            reference.document(row)
