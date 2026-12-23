"""The one JSON parser every reader in this package uses for bytes it did not write.

Python's ``json`` module reads three things a JSON text may not carry and keeps going:

* ``NaN``, ``Infinity`` and ``-Infinity``, which RFC 8259 section 6 does not admit as numbers.
  A reader that compares ``amount > cap`` gets ``False`` for ``NaN``, so a record whose amount
  is ``NaN`` passes every cap a policy states.
* A finite literal too large for a double, such as ``1e999``, which ``float`` turns into
  ``inf``: the same value as ``Infinity`` under a spelling no constant hook sees. An integer
  literal no double holds (``1`` and 400 zeros) is the same value to ``JSON.parse`` and to every
  double reader, while ``int`` keeps it exact, so it is refused too; its length is checked before
  ``int`` runs, so the refusal does not depend on the interpreter's digit limit.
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

A record reader calls :func:`loads_record`, which also holds the nesting rule of
``corpusreaders/JSON-NESTING.md``: at most :data:`MAX_NESTING_DEPTH` levels of arrays and
objects, counted on the text before the parser runs.

A reader with a Go twin that reads bytes it did not write calls :func:`loads_profiled`: the
record reader over bytes only, held to one table of probes
(``corpusreaders/testdata/reader-byte-probes.json``) on both rails. It refuses a byte order mark
and bytes that are not UTF-8 (``json.loads`` on bytes would detect UTF-16 and UTF-32), and an
escape naming half of a surrogate pair, in a value or a member name (RFC 7493 section 2.1; Go
folds each such escape to U+FFFD, so two names would read as one).

The Go twin of the double profile is ``decodeStrictJSON`` in ``corpusreaders/strictrecord.go``;
the Go twin of the token profile is ``decodeJSONNumbers``. Both languages are held to the
vectors ``scripts/json-number-grammar-test.py`` writes from the grammar, and that script's
``--fuzz`` mode compares them over documents no list names.
"""

from __future__ import annotations

import json
import math
import re
from collections.abc import Iterator
from typing import IO, Any

__all__ = [
    "DOUBLE_DIGITS",
    "MAX_DEPTH",
    "MAX_INTEGER_DIGITS",
    "MAX_NESTING_DEPTH",
    "NOT_IJSON",
    "NotIJsonText",
    "NotStrictJson",
    "check_record",
    "load",
    "loads",
    "loads_profiled",
    "loads_record",
    "nesting_depth",
    "not_scalar_text",
    "refuse_constant",
    "refuse_overflowing_int",
    "refuse_repeated",
    "scalar_text_throughout",
    "too_deep",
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

#: The longest integer token the double profile reads (JSON-NUMBERS.md rule D2). It is the
#: figure CPython's own integer parser stops at by default, written down here so the Go reader
#: can hold the same line and so an interpreter started with another limit reads no differently.
MAX_INTEGER_DIGITS = 4300

#: The deepest a record's arrays and objects may nest (``corpusreaders/JSON-NESTING.md``). It is
#: ``maxNestingDepth`` in ``corpusreaders/strictrecord.go``. It sits far below the first point
#: either language fails on its own: Go's ``encoding/json`` stops at 10000 levels, CPython's
#: ``json`` near 10000, and this package's RFC 8785 canonicalizer near 500 under the default
#: recursion limit.
MAX_NESTING_DEPTH = 128

#: The characters :func:`nesting_depth` acts on outside a string, and inside one: everything
#: else it steps over. Outside a string a backslash is not JSON and counts nothing.
_NESTING_MARKS = re.compile(r'["\[\]{}]')
_STRING_MARKS = re.compile(r'["\\]')

#: Digits converted per step in :func:`_exact_int`: below the smallest limit an interpreter
#: can be configured with (640), so no setting of that limit changes what this module reads.
_INT_CHUNK = 500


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
    """Rules D3 and D4: the nearest double, refused when it is not finite."""
    value = float(literal)
    if not math.isfinite(value):
        raise _refused(f"number-not-finite: {literal[:40]}")
    return value


def too_deep(text: str, limit: int = MAX_DEPTH) -> bool:
    """True when the text nests arrays and objects deeper than limit (strings are skipped).

    The json module's C scanner refuses deep text at a depth that depends on the interpreter
    (3.11 counts it against the recursion limit, 1000; 3.14 parses 100000 levels), so one text
    read two ways by two interpreters; every interpreter refuses past :data:`MAX_DEPTH` instead,
    before parsing."""
    depth, in_string, escaped = 0, False, False
    for ch in text:
        if in_string:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_string = False
        elif ch == '"':
            in_string = True
        elif ch in "[{":
            depth += 1
            if depth > limit:
                return True
        elif ch in "]}":
            depth -= 1
    return False


#: The most decimal digits an integer literal below the largest double (about 1.8e308) has.
DOUBLE_DIGITS = 309


def refuse_overflowing_int(literal: str) -> int:
    """A ``parse_int`` hook: an integer literal no double holds is refused. The digit count is
    read before ``int`` runs, so a 5000-digit literal is this refusal and not the interpreter's
    digit-limit ValueError, whatever PYTHONINTMAXSTRDIGITS says."""
    if len(literal.lstrip("-")) > DOUBLE_DIGITS:
        raise _refused(f"integer of {len(literal.lstrip('-'))} digits overflows a double")
    value = int(literal)
    try:
        float(value)
    except OverflowError:
        raise _refused(f"integer {literal} overflows a double") from None
    return value


def not_scalar_text(text: str) -> bool:
    """RFC 7493 section 2.1: a surrogate or a noncharacter code point is not I-JSON text."""
    return any(
        0xD800 <= (o := ord(ch)) <= 0xDFFF or 0xFDD0 <= o <= 0xFDEF or (o & 0xFFFE) == 0xFFFE
        for ch in text
    )


def scalar_text_throughout(value: Any) -> bool:
    """Every member name and every string in a parsed value is I-JSON text. ``json`` turns a lone
    surrogate escape into a lone surrogate, which Go's encoding/json reads as U+FFFD, so two
    names that differ only there are two names here and one name twice there."""
    stack = [value]
    while stack:
        item = stack.pop()
        if isinstance(item, dict):
            if any(not_scalar_text(k) for k in item):
                return False
            stack.extend(item.values())
        elif isinstance(item, list):
            stack.extend(item)
        elif isinstance(item, str) and not_scalar_text(item):
            return False
    return True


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


def nesting_depth(text: str) -> int:
    """The depth of ``corpusreaders/JSON-NESTING.md``, counted on the text before any parser runs.

    It is the largest number of arrays and objects open at one point. Outside a string ``[``
    or ``{`` opens a level and ``]`` or ``}`` closes one; a closer with no level open counts
    nothing. A string runs from a ``"`` outside a string to the next ``"`` no backslash takes,
    and a backslash takes the character after it. The scan stops one level past
    :data:`MAX_NESTING_DEPTH`. ``nestingDepth`` in ``corpusreaders/strictrecord.go`` is the Go
    twin, step for step; the structural characters are ASCII and no UTF-8 multi-byte sequence
    holds an ASCII byte, so counting code points here and bytes there counts the same.
    """
    depth = deepest = 0
    at: int | None = 0
    while at is not None and (mark := _NESTING_MARKS.search(text, at)) is not None:
        c, at = mark.group(), mark.end()
        if c == '"':
            at = _past_string(text, at)
        elif c in "[{":
            depth += 1
            if depth > deepest:
                deepest = depth
                if deepest > MAX_NESTING_DEPTH:
                    return deepest
        elif depth > 0:
            depth -= 1
    return deepest


def _past_string(text: str, at: int) -> int | None:
    """Where the string that opened just before ``at`` ends, or None when it never does."""
    while (mark := _STRING_MARKS.search(text, at)) is not None:
        if mark.group() == '"':
            return mark.end()
        at = mark.end() + 1  # a backslash takes the character after it
    return None


def loads_record(data: str | bytes | bytearray) -> Any:
    """Read a record's bytes the way ``decodeStrictJSON`` in ``corpusreaders/strictrecord.go`` does.

    Bytes must be UTF-8 (never the UTF-16 or UTF-32 :mod:`json` would detect on its own), the
    text may nest at most :data:`MAX_NESTING_DEPTH` deep, and the rest is :func:`loads` with no
    number hook: the double profile. The depth is refused before the parser runs, so neither the
    parser's own limit nor the interpreter's recursion limit decides a deeper record.
    """
    if isinstance(data, str):
        text = data
    else:
        try:
            text = bytes(data).decode("utf-8")
        except UnicodeDecodeError:
            raise NotStrictJson("the document is not valid UTF-8", "", 0) from None
    if nesting_depth(text) > MAX_NESTING_DEPTH:
        raise NotStrictJson(f"nesting-too-deep: more than {MAX_NESTING_DEPTH} levels", "", 0)
    return loads(text)


def load(fp: IO[str] | IO[bytes]) -> Any:
    """:func:`loads` over a file object's whole contents."""
    return loads(fp.read())


def loads_profiled(data: bytes | bytearray) -> Any:
    """Parse one JSON text under the two-rail byte profile (see the module docstring).

    The text must arrive as bytes: a reader that decoded it first has already chosen the
    encoding and the byte order mark policy this profile states. The rest is
    :func:`loads_record`: UTF-8 only, the nesting rule, the double profile of numbers, no
    repeated member and no lone surrogate. ``decodeProfiled`` in ``corpusreaders/strictjson.go``
    accepts exactly these bytes.
    """
    if not isinstance(data, (bytes, bytearray)):
        raise _refused("the profile reads bytes, not decoded text")
    return loads_record(data)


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
