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

A strict reader also refuses a string, or a member name, holding a lone surrogate (an escape
such as ``\\ud800`` with no partner, or its UTF-8 bytes): it is not a Unicode scalar value, it
cannot be written as UTF-8, and RFC 8785 signing input cannot be built from it. Go's decoder folds
every such escape to U+FFFD, so two distinct names would read as one there.

A strict reader refuses all of these. :func:`loads` and :func:`load` raise :class:`NotStrictJson`
for them, and for anything else ``json`` refuses. It subclasses ``json.JSONDecodeError``, so
every reader that already maps a parse failure to its own malformed-input refusal maps these
bytes to the same refusal without a second handler.

Numbers follow one written grammar, ``corpusreaders/JSON-NUMBERS.md``. :func:`loads` with no
number hook reads the grammar's *double* profile: an integer token of at most
:data:`MAX_INTEGER_DIGITS` digits is that exact integer, a longer one is refused, and a token
with a fraction or an exponent is the nearest double, refused when that is not finite. A caller
that passes ``parse_int`` or ``parse_float`` reads the *token* profile for that class of token:
nothing is refused here and its own encoder decides.

The Go twin of the double profile is ``decodeStrictJSON`` in ``corpusreaders/strictrecord.go``;
the Go twin of the token profile is ``decodeJSONNumbers``. Both languages are held to the
vectors ``scripts/json-number-grammar-test.py`` writes from the grammar, and that script's
``--fuzz`` mode compares them over documents no list names.
"""

from __future__ import annotations

import json
import math
from typing import IO, Any

__all__ = [
    "MAX_INTEGER_DIGITS",
    "NotStrictJson",
    "load",
    "loads",
    "refuse_constant",
    "refuse_repeated",
]

#: The longest integer token the double profile reads (JSON-NUMBERS.md rule D2). It is the
#: figure CPython's own integer parser stops at by default, written down here so the Go reader
#: can hold the same line and so an interpreter started with another limit reads no differently.
MAX_INTEGER_DIGITS = 4300

#: Digits converted per step in :func:`_exact_int`: below the smallest limit an interpreter
#: can be configured with (640), so no setting of that limit changes what this module reads.
_INT_CHUNK = 500


class NotStrictJson(json.JSONDecodeError):
    """Bytes a strict reader refuses: not JSON, a non-finite number, or a repeated member."""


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
    """Rules D3 and D4: the nearest double, refused when it is not finite."""
    value = float(literal)
    if not math.isfinite(value):
        raise _refused(f"number-not-finite: {literal[:40]}")
    return value


def _exact_int(literal: str) -> int:
    """Rules D1 and D2: the exact integer, refused past :data:`MAX_INTEGER_DIGITS` digits."""
    digits = literal.removeprefix("-")
    if len(digits) > MAX_INTEGER_DIGITS:
        raise _refused(f"integer-too-long: {len(digits)} digits")
    value = 0
    for start in range(0, len(digits), _INT_CHUNK):
        chunk = digits[start : start + _INT_CHUNK]
        value = value * 10 ** len(chunk) + int(chunk)
    return -value if literal.startswith("-") else value


def _refuse_lone_surrogates(value: Any) -> None:
    """Raise when any string or member name in ``value`` holds a lone surrogate."""
    stack = [value]
    while stack:
        item = stack.pop()
        if isinstance(item, str):
            if any(0xD800 <= ord(c) <= 0xDFFF for c in item):
                raise _refused("string holds a lone surrogate")
        elif isinstance(item, dict):
            stack.extend(item.keys())
            stack.extend(item.values())
        elif isinstance(item, list):
            stack.extend(item)


def _text(data: str | bytes | bytearray) -> str:
    if isinstance(data, str):
        return data
    return bytes(data).decode("utf-8", "replace")


def loads(data: str | bytes | bytearray, *, parse_float: Any = None, parse_int: Any = None) -> Any:
    """Parse one JSON text, refusing what :mod:`json` lets through.

    ``parse_float`` and ``parse_int`` pass through for readers that keep a number's token
    (the token profile of ``corpusreaders/JSON-NUMBERS.md``); without them a number is read by
    the double profile. The constant and repeated-member refusals cannot be turned off.
    """
    try:
        value = json.loads(
            data,
            object_pairs_hook=refuse_repeated,
            parse_constant=refuse_constant,
            parse_float=parse_float or _finite_float,
            parse_int=parse_int or _exact_int,
        )
        _refuse_lone_surrogates(value)
        return value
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
