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

Those three are not every place the two languages part. :func:`loads_profiled` is the byte
profile a reader with a Go twin uses, and ``decodeProfiled`` in corpusreaders/strictjson.go
is the same rule, held to one table of probes (corpusreaders/testdata/reader-byte-probes.json)
on both rails. On top of :func:`loads` it refuses:

* bytes that are not UTF-8, and a byte order mark. ``json.loads`` on bytes detects UTF-16
  and UTF-32 and drops a UTF-8 BOM, and decodes with ``surrogatepass``; Go reads only UTF-8,
  refuses a BOM and turns invalid bytes into U+FFFD. RFC 8259 section 8.1.
* a ``\\u`` escape naming half of a surrogate pair, in a value or a member name. Python
  keeps it as a lone surrogate and Go turns it into U+FFFD, so two different escapes compare
  unequal in one reader and equal in the other. RFC 7493 section 2.1.
* nesting deeper than :data:`MAX_DEPTH` (128), arrays and objects together. Python's limit
  is its recursion limit and Go's is 10000.
* an integer literal of more than :data:`MAX_INTEGER_DIGITS` digits, and a literal with a
  fraction or exponent that overflows a double. Within the profile numbers stay exact:
  Python reads an integer as ``int``, the Go readers as ``json.Number``.
"""

from __future__ import annotations

import json
import math
from typing import IO, Any

__all__ = ["MAX_DEPTH", "MAX_INTEGER_DIGITS", "NotStrictJson", "load", "loads",
           "loads_profiled", "refuse_constant", "refuse_repeated"]

#: The deepest nesting of arrays and objects the profile reads.
MAX_DEPTH = 128
#: The most digits an integer literal may carry: CPython's default
#: ``sys.get_int_max_str_digits``, stated here so neither rail inherits it.
MAX_INTEGER_DIGITS = 4300
_HEX_DIGITS = frozenset("0123456789abcdefABCDEF")
_NUMBER_CHARS = frozenset("+-.eE0123456789")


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


def _hex4(text: str, at: int) -> int | None:
    digits = text[at:at + 4]
    if len(digits) != 4 or not set(digits) <= _HEX_DIGITS:
        return None
    return int(digits, 16)


def _scan_string(text: str, at: int) -> int:
    """The index after the string whose content starts at ``at``; refuses a lone surrogate.

    Malformed escapes are left to the parser, which refuses them.
    """
    end = len(text)
    while at < end:
        char = text[at]
        if char == '"':
            return at + 1
        if char != "\\":
            at += 1
            continue
        if text[at + 1:at + 2] != "u":
            at += 2
            continue
        code = _hex4(text, at + 2)
        if code is not None and 0xD800 <= code <= 0xDBFF:
            low = _hex4(text, at + 8) if text[at + 6:at + 8] == "\\u" else None
            if low is None or not 0xDC00 <= low <= 0xDFFF:
                raise _refused(f"lone surrogate escape \\u{code:04x}")
            at += 12
            continue
        if code is not None and 0xDC00 <= code <= 0xDFFF:
            raise _refused(f"lone surrogate escape \\u{code:04x}")
        at += 6
    return end


def _check_number(literal: str) -> None:
    if set(literal) & set(".eE"):
        try:
            value = float(literal)
        except ValueError:
            return  # not a JSON number; the parser refuses it
        if not math.isfinite(value):
            raise _refused(f"number {literal} overflows to a non-finite value")
    elif len(literal.removeprefix("-")) > MAX_INTEGER_DIGITS:
        raise _refused(f"an integer of {len(literal.removeprefix('-'))} digits exceeds "
                       f"{MAX_INTEGER_DIGITS}")


def _utf8(data: bytes | bytearray) -> str:
    """The text of ``data`` when it is UTF-8 with no byte order mark."""
    if not isinstance(data, (bytes, bytearray)):
        raise _refused("the profile reads bytes, not decoded text")
    raw = bytes(data)
    if raw.startswith(b"\xef\xbb\xbf"):
        raise _refused("a byte order mark")
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise _refused(f"not UTF-8: {exc.reason} at byte {exc.start}") from None


def _profiled_text(data: bytes | bytearray) -> str:
    """The text of ``data`` when it meets the profile's byte rules, or :class:`NotStrictJson`."""
    text = _utf8(data)
    depth, at, end = 0, 0, len(text)
    while at < end:
        char = text[at]
        if char == '"':
            at = _scan_string(text, at + 1)
            continue
        if char in "[{":
            depth += 1
            if depth > MAX_DEPTH:
                raise _refused(f"nesting deeper than {MAX_DEPTH}")
        elif char in "]}":
            depth -= 1
        elif char == "-" or "0" <= char <= "9":
            start = at
            while at < end and text[at] in _NUMBER_CHARS:
                at += 1
            _check_number(text[start:at])
            continue
        at += 1
    return text


def loads_profiled(data: bytes | bytearray) -> Any:
    """Parse one JSON text under the two-rail byte profile (see the module docstring).

    The Go readers' ``decodeProfiled`` accepts exactly the bytes this accepts. Integers are
    ``int`` and every other number a finite ``float``.
    """
    return loads(_profiled_text(data))
