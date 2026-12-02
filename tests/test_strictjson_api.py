"""The strictjson API a reader builds its own refusals on: the nesting subclass, a reader's
number hook running before the profile's integer bound, and the one lenient read."""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "packaging"))

from agent_evidence_vectors import strictjson  # noqa: E402


class OwnRefusal(Exception):
    """A refusal a reader names under its own code (not a ValueError)."""


def _nested(depth: int) -> str:
    return '{"a":' * depth + "1" + "}" * depth


@pytest.mark.parametrize("depth", [129, 130, 600, 5000, 50000, 500000])
def test_nesting_past_the_bound_is_the_nesting_subclass(depth: int) -> None:
    with pytest.raises(strictjson.NestingTooDeep):
        strictjson.loads(_nested(depth))
    with pytest.raises(strictjson.NotStrictJson):  # still the one refusal every caller catches
        strictjson.loads(_nested(depth).encode())


@pytest.mark.parametrize("depth", [1, 64, 128])
def test_nesting_at_the_bound_is_read(depth: int) -> None:
    assert strictjson.loads(_nested(depth)) is not None


def test_the_waived_bound_keeps_its_subclass_past_512() -> None:
    assert strictjson.loads(_nested(512), max_depth=strictjson.WAIVED_MAX_DEPTH) is not None
    with pytest.raises(strictjson.NestingTooDeep):
        strictjson.loads(_nested(513), max_depth=strictjson.WAIVED_MAX_DEPTH)


@pytest.mark.parametrize(
    "text",
    ["[NaN]", '{"a": 1} x', '{"a": 1, "a": 2}', "[1e999]", "[" + "9" * 641 + "]", '["\\ud800"]'],
)
def test_every_other_refusal_is_not_the_nesting_subclass(text: str) -> None:
    with pytest.raises(strictjson.NotStrictJson) as caught:
        strictjson.loads(text)
    assert not isinstance(caught.value, strictjson.NestingTooDeep)


@pytest.mark.parametrize("digits", [641, 4300, 4301, 5000, 20000])
def test_no_integer_hook_leaves_the_interpreters_own_limit_out_of_it(digits: int) -> None:
    with pytest.raises(strictjson.NotStrictJson) as caught:
        strictjson.loads("[" + "9" * digits + "]")
    assert "digits" in caught.value.msg and "Exceeds" not in caught.value.msg


@pytest.mark.parametrize("digits", [17, 641, 4301, 5000])
def test_a_readers_integer_hook_runs_before_the_profile_bound(digits: int) -> None:
    def own(literal: str) -> int:
        if len(literal.lstrip("-")) > 16:
            raise OwnRefusal("unsafe-integer")
        return int(literal)

    with pytest.raises(OwnRefusal):  # not a ValueError, so loads lets it through unchanged
        strictjson.loads("[" + "9" * digits + "]", parse_int=own)
    with pytest.raises(OwnRefusal):
        strictjson.loads("[-" + "9" * digits + "]", parse_int=own)


def test_the_profile_bound_still_holds_after_a_hook_that_admits() -> None:
    with pytest.raises(strictjson.NotStrictJson):
        strictjson.loads("[" + "9" * 641 + "]", parse_int=lambda literal: "token")
    assert strictjson.loads("[" + "9" * 640 + "]", parse_int=lambda literal: "token") == ["token"]


def test_a_hook_that_raises_value_error_is_the_one_refusal() -> None:
    def own(literal: str) -> int:
        raise ValueError("no integers here")

    with pytest.raises(strictjson.NotStrictJson):
        strictjson.loads("[1]", parse_int=own)


def test_lenient_reads_what_a_lenient_reader_reads() -> None:
    assert strictjson.lenient(b'{"a": 1, "a": 2}') == {"a": 2}
    nan = strictjson.lenient('{"a": NaN}')["a"]
    assert nan != nan
    assert strictjson.lenient(b'{"a": 1e999}') == {"a": float("inf")}
    assert strictjson.lenient(b'{"a": "\xff"}') == {"a": "�"}
    assert strictjson.lenient(bytearray(b"[1]")) == [1]


@pytest.mark.parametrize(
    "data", [b"", b"{", b"[1,]", b"x", _nested(500000).encode(), b"[" + b"9" * 5000 + b"]"]
)
def test_lenient_returns_none_where_even_it_cannot_read(data: bytes) -> None:
    assert strictjson.lenient(data) is None


def test_lenient_is_not_loads() -> None:
    for text in (b'{"a": 1, "a": 2}', b"[NaN]", b"[1e999]", b'["\\ud800"]'):
        assert repr(strictjson.lenient(text)) == repr(json.loads(text.decode()))
        with pytest.raises(strictjson.NotStrictJson):
            strictjson.loads(text)
