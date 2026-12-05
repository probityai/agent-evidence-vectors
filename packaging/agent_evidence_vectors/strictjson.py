"""The one JSON parser every reader in this package uses for bytes it did not write.

Python's ``json`` module reads three things a JSON text may not carry and keeps going:

* ``NaN``, ``Infinity`` and ``-Infinity``, which RFC 8259 section 6 does not admit as numbers.
  A reader that compares ``amount > cap`` gets ``False`` for ``NaN``, so a record whose amount
  is ``NaN`` passes every cap a policy states.
* A finite literal too large for a double, such as ``1e999``, which ``float`` turns into
  ``inf``: the same value as ``Infinity`` under a spelling no constant hook sees.
* An object that repeats a member. ``json`` keeps the last one; a reader in another language
  may keep the first, and a signature covers the bytes, so the record one reader verified is
  not the record another reader judged.

A strict reader refuses all three. :func:`loads` and :func:`load` raise :class:`NotStrictJson`
for them, and for anything else ``json`` refuses. It subclasses ``json.JSONDecodeError``, so
every reader that already maps a parse failure to its own malformed-input refusal maps these
bytes to the same refusal without a second handler.

The Go readers under ``corpusreaders/`` refuse the same bytes: ``encoding/json`` refuses the
three constants and an overflowing literal, and ``strictUnmarshal`` there refuses a repeated
member.

:func:`check_record` is the record grammar a corpus reader applies before it reads a record at
all, written once here as ``readRecord`` is written once in ``corpusreaders/record.go``: one
JSON text, nested at most :data:`MAX_DEPTH` deep, every string I-JSON text
(:class:`NotIJsonText`), no repeated member and no number past the range of a double.
"""

from __future__ import annotations

import json
import math
import re
from collections.abc import Iterator
from typing import IO, Any

__all__ = [
    "MAX_DEPTH",
    "NOT_IJSON",
    "NotIJsonText",
    "NotStrictJson",
    "check_record",
    "load",
    "loads",
    "refuse_constant",
    "refuse_repeated",
]

MAX_DEPTH = 128
"""The deepest nesting of objects and arrays a record may carry, as ``maxRecordDepth`` in Go."""

# The code points RFC 7493 section 2.1 keeps out of every string: the surrogates (a lone
# one is all a parsed string can still hold) and the 66 noncharacters. Go's aee.CheckIJSON
# refuses the same set (isNoncharacter in aee/jcs.go).
NOT_IJSON = re.compile(
    "[\ud800-\udfff\ufdd0-\ufdef"
    + "".join(chr(plane * 0x10000 + low) for plane in range(17) for low in (0xFFFE, 0xFFFF))
    + "]"
)


class NotStrictJson(json.JSONDecodeError):
    """Bytes a strict reader refuses: not JSON, a non-finite number, or a repeated member."""


class NotIJsonText(NotStrictJson):
    """A record that is one JSON text but carries a string that is not I-JSON text."""


def _refused(message: str) -> NotStrictJson:
    return NotStrictJson(message, "", 0)


def refuse_repeated(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    """An ``object_pairs_hook`` that refuses an object naming one member twice.

    A reader that keeps its own ``json.loads`` call for a profile of its own (exact integers,
    no floats) passes this hook, and :func:`refuse_constant`, so the two refusals hold there too.
    """
    out: dict[str, Any] = {}
    for key, value in pairs:
        if key in out:
            raise _refused(f"repeated member {key!r}")
        out[key] = value
    return out


def refuse_constant(name: str) -> Any:
    """A ``parse_constant`` hook: ``NaN``, ``Infinity`` and ``-Infinity`` are not JSON numbers."""
    raise _refused(f"non-finite number {name}")


def _finite_float(literal: str) -> float:
    value = float(literal)
    if not math.isfinite(value):
        raise _refused(f"number {literal} overflows to a non-finite value")
    return value


def _text(data: str | bytes | bytearray) -> str:
    if isinstance(data, str):
        return data
    return bytes(data).decode("utf-8", "replace")


def loads(data: str | bytes | bytearray, *, parse_float: Any = None, parse_int: Any = None) -> Any:
    """Parse one JSON text, refusing what :mod:`json` lets through.

    ``parse_float`` and ``parse_int`` pass through for readers that keep numbers exact
    (``decimal.Decimal``); the constant and repeated-member refusals cannot be turned off.
    """
    try:
        return json.loads(
            data,
            object_pairs_hook=refuse_repeated,
            parse_constant=refuse_constant,
            parse_float=parse_float or _finite_float,
            parse_int=parse_int,
        )
    except NotStrictJson as exc:
        raise NotStrictJson(exc.msg, _text(data), 0) from None
    except json.JSONDecodeError as exc:
        raise NotStrictJson(exc.msg, exc.doc, exc.pos) from None
    except (ValueError, RecursionError) as exc:
        # Bytes that are not text in a JSON encoding, or nesting deeper than the
        # interpreter's stack: the same refusal, never a crash a caller has to expect.
        raise NotStrictJson(str(exc) or type(exc).__name__, _text(data), 0) from None


def load(fp: IO[str] | IO[bytes]) -> Any:
    """:func:`loads` over a file object's whole contents."""
    return loads(fp.read())


class Pairs(list):  # type: ignore[type-arg]
    """One object's members as spelled, repeated ones included."""


def walk(node: Any) -> Iterator[tuple[Any, int]]:
    """Every value and member name in a parsed record with the number of containers
    it sits in, itself included. Iterative, so no record overflows the stack.

    A :class:`Pairs` list is an object as spelled, so a member a later one of the same
    name would hide is walked too."""
    stack: list[tuple[Any, int]] = [(node, 0)]
    while stack:
        value, depth = stack.pop()
        if isinstance(value, dict):
            depth += 1
            stack.extend((item, depth) for pair in value.items() for item in pair)
        elif isinstance(value, Pairs):
            depth += 1
            stack.extend((item, depth) for pair in value for item in pair)
        elif isinstance(value, list):
            depth += 1
            stack.extend((item, depth) for item in value)
        yield value, depth


def _within_double(token: str) -> str:
    if not math.isfinite(float(token)):
        raise _refused(f"number {token[:40]} is past the range of a double")
    return token


def check_record(text: str) -> None:
    """Apply the record grammar, in the order Go's ``readRecord`` applies it.

    Raises :class:`NotStrictJson` for text that is not one JSON text or is nested deeper
    than :data:`MAX_DEPTH`; then :class:`NotIJsonText` for a string, member names
    included, that is not I-JSON text; then :class:`NotStrictJson` for a repeated member
    or a number past the range of a double. Strings are checked before the repeated-member
    rule, which a reader that decodes a lone surrogate to U+FFFD would apply to two
    different names.
    """
    try:
        spelled = json.loads(
            text,
            object_pairs_hook=Pairs,
            parse_constant=refuse_constant,
            parse_int=str,
            parse_float=str,
        )
    except RecursionError:
        raise _refused("nested past the parser's stack") from None
    except NotStrictJson:
        raise
    except json.JSONDecodeError as exc:
        raise NotStrictJson(exc.msg, exc.doc, exc.pos) from None
    if any(depth > MAX_DEPTH for _, depth in walk(spelled)):
        raise _refused(f"nested deeper than {MAX_DEPTH}")
    if any(isinstance(value, str) and NOT_IJSON.search(value) for value, _ in walk(spelled)):
        raise NotIJsonText("a string of the record is not I-JSON text", "", 0)
    loads(text, parse_int=_within_double, parse_float=_within_double)
