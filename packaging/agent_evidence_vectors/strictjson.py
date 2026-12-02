"""The one JSON parser every reader in this package uses for bytes it did not write.

Python's ``json`` module reads things a JSON text may not carry, or that another reader reads
another way, and keeps going:

* ``NaN``, ``Infinity`` and ``-Infinity``, which RFC 8259 section 6 does not admit as numbers.
  A reader that compares ``amount > cap`` gets ``False`` for ``NaN``, so a record whose amount
  is ``NaN`` passes every cap a policy states.
* A finite literal too large for a double, such as ``1e999``, which ``float`` turns into
  ``inf``: the same value as ``Infinity`` under a spelling no constant hook sees.
* An object that repeats a member. ``json`` keeps the last one; a reader in another language
  may keep the first, and a signature covers the bytes, so the record one reader verified is
  not the record another reader judged.
* Bytes in UTF-16 or UTF-32, or UTF-8 behind a byte order mark, which ``json.loads`` detects
  and decodes; RFC 8259 section 8.1 requires UTF-8 without a mark.
* An escape naming half of a surrogate pair (``"\\ud800"``), which ``json`` keeps as a lone
  surrogate and Go's ``encoding/json`` replaces with U+FFFD, so two such member names are two
  members to one reader and one repeated member to the other.
* An integer literal whose conversion depends on the interpreter (CPython refuses more digits
  than ``sys.get_int_max_str_digits()``, which a variable of the environment sets), and
  nesting deep enough that whether it parses depends on the interpreter's stack.

A strict reader refuses all of them. :func:`loads` and :func:`load` raise
:class:`NotStrictJson` for them, and for anything else ``json`` refuses. It subclasses
``json.JSONDecodeError``, so every reader that already maps a parse failure to its own
malformed-input refusal maps these bytes to the same refusal without a second handler.

The profile's two bounds are explicit so that no reader's verdict rests on its runtime:
:data:`MAX_DEPTH` (128 arrays and objects open at once, the bound ``run_vectors.py`` and the Go
rail's ``aee/jcs.go`` already apply to I-JSON payloads) and :data:`MAX_INTEGER_DIGITS` (640, the
smallest limit CPython lets ``sys.set_int_max_str_digits`` set, so every configuration converts
every integer the profile admits).

The Go readers under ``corpusreaders/`` refuse the same bytes: ``strictProfile`` in
``corpusreaders/strictjson.go`` refuses text that is not UTF-8, a lone surrogate escape,
nesting past the same depth, an integer past the same length and a number that overflows a
double (``encoding/json`` with ``UseNumber`` keeps ``1e400`` as text and would not), and
``strictUnmarshal`` there refuses a repeated member. One table,
``corpusreaders/testdata/strict-json-profile.json``, holds both readers to the same answers.
"""

from __future__ import annotations

import json
import math
import struct
from collections.abc import Callable
from pathlib import Path
from typing import IO, Any

__all__ = [
    "MAX_DEPTH",
    "MAX_INTEGER_DIGITS",
    "NotStrictJson",
    "canonical",
    "load",
    "load_path",
    "loads",
    "refuse_constant",
    "refuse_repeated",
]


#: Arrays and objects open at once, counting the outermost value as one.
MAX_DEPTH = 128
#: Decimal digits in one integer literal, the sign not counted.
MAX_INTEGER_DIGITS = 640


class NotStrictJson(json.JSONDecodeError):
    """Bytes a strict reader refuses: not JSON, or JSON outside the strict profile."""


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


def _finite(convert: Callable[[str], Any] | None) -> Callable[[str], Any]:
    """A ``parse_float`` hook: a literal that overflows a double is refused, whatever the
    reader converts it to, since the Go readers refuse it whatever they keep. A reader's own
    hook runs first, so a reader that refuses every float keeps its own refusal."""

    def parse(literal: str) -> Any:
        value = float(literal) if convert is None else convert(literal)
        if not math.isfinite(float(literal)):
            raise _refused(f"number {literal[:40]} overflows to a non-finite value")
        return value

    return parse


def _bounded(convert: Callable[[str], Any] | None) -> Callable[[str], Any]:
    """A ``parse_int`` hook: the length is checked before any conversion, so no integer the
    profile admits meets the interpreter's own digit limit."""

    def parse(literal: str) -> Any:
        if len(literal) - literal.startswith("-") > MAX_INTEGER_DIGITS:
            raise _refused(f"integer past {MAX_INTEGER_DIGITS} digits")
        return int(literal) if convert is None else convert(literal)

    return parse


def _scalar(text: str) -> None:
    if not text.isascii():
        try:
            text.encode("utf-8")
        except UnicodeEncodeError:
            raise _refused("a string holds a lone surrogate") from None


def _refuse_outside_profile(value: Any) -> None:
    """Nesting past :data:`MAX_DEPTH` and a lone surrogate in any name or string, refused."""
    stack: list[tuple[Any, int]] = [(value, 1)]
    while stack:
        node, depth = stack.pop()
        if isinstance(node, str):
            _scalar(node)
        elif isinstance(node, dict | list):
            if depth > MAX_DEPTH:
                raise _refused(f"more than {MAX_DEPTH} arrays and objects open at once")
            if isinstance(node, dict):
                for key in node:
                    _scalar(key)
            children = node.values() if isinstance(node, dict) else node
            stack.extend((child, depth + 1) for child in children)


def _text(data: str | bytes | bytearray) -> str:
    """The JSON text: a str as it is, bytes as UTF-8 with no byte order mark and nothing
    json.loads would detect as UTF-16 or UTF-32."""
    if isinstance(data, str):
        return data
    try:
        return bytes(data).decode("utf-8")
    except UnicodeDecodeError as exc:
        raise NotStrictJson(f"not UTF-8 at byte {exc.start}: {exc.reason}", "", exc.start) from None


def loads(data: str | bytes | bytearray, *, parse_float: Any = None, parse_int: Any = None) -> Any:
    """Parse one JSON text, refusing what :mod:`json` lets through.

    ``parse_float`` and ``parse_int`` pass through for readers that keep numbers exact
    (``decimal.Decimal``); the profile's refusals cannot be turned off.
    """
    text = _text(data)
    try:
        value = json.loads(
            text,
            object_pairs_hook=refuse_repeated,
            parse_constant=refuse_constant,
            parse_float=_finite(parse_float),
            parse_int=_bounded(parse_int),
        )
    except NotStrictJson as exc:
        raise NotStrictJson(exc.msg, text, 0) from None
    except json.JSONDecodeError as exc:
        raise NotStrictJson(exc.msg, exc.doc, exc.pos) from None
    except (ValueError, RecursionError) as exc:
        # Nesting deeper than the interpreter's stack, or a conversion a reader's hook
        # refused: the same refusal, never a crash a caller has to expect.
        raise NotStrictJson(str(exc) or type(exc).__name__, text, 0) from None
    try:
        _refuse_outside_profile(value)
    except NotStrictJson as exc:
        raise NotStrictJson(exc.msg, text, 0) from None
    return value


def canonical(value: Any) -> str:
    """A tagged, language-neutral form of a decoded value, so two readers' readings of one
    text compare as strings.

    ``n`` is null, ``t`` and ``f`` the booleans, ``s:<hex of the UTF-8 bytes>`` a string,
    ``i:<decimal>`` an integer, ``d:<16 hex digits>`` a float by its IEEE-754 bits, ``[a,b]``
    an array and ``{k=v,...}`` an object with its members sorted by the UTF-8 bytes of their
    names. ``corpusreaders.strictCanonical`` is its Go twin.
    """
    if value is None:
        return "n"
    if value is True:
        return "t"
    if value is False:
        return "f"
    if isinstance(value, str):
        return "s:" + value.encode("utf-8", "surrogatepass").hex()
    if isinstance(value, int):
        return f"i:{value}"
    if isinstance(value, float):
        return "d:" + struct.pack(">d", value).hex()
    if isinstance(value, list):
        return "[" + ",".join(canonical(item) for item in value) + "]"
    if isinstance(value, dict):
        names = sorted(value, key=lambda name: name.encode("utf-8", "surrogatepass"))
        return "{" + ",".join(f"{canonical(name)}={canonical(value[name])}" for name in names) + "}"
    raise TypeError(f"no canonical form for a {type(value).__name__}")


def load(fp: IO[str] | IO[bytes]) -> Any:
    """:func:`loads` over a file object's whole contents."""
    return loads(fp.read())


def load_path(path: Path) -> Any:
    """:func:`loads` over a file's bytes. A file that is not UTF-8 is refused as
    :class:`NotStrictJson` like any other text outside the profile, never a
    ``UnicodeDecodeError`` from a ``read_text`` ahead of the parser."""
    return loads(path.read_bytes())
