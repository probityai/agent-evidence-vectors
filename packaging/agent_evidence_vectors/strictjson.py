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
``strictDecode`` there refuses a repeated member. One table,
``corpusreaders/testdata/strict-json-profile.json``, holds both readers to the same answers.

The Go lint ``strictdecode_lint_internal_test.go`` refuses any Go decode outside
``strictjson.go``; ``tests/test_strict_decode_lint.py`` refuses a Python ``json.loads``,
``json.load``, ``json.JSONDecoder`` or ``raw_decode`` under ``packaging/`` outside this module
(four parsers that own their number domain are named there, each with its reason, and a stale
entry fails). :func:`lenient` is the one lenient read, for the mutant paths that switch one
strict refusal off, and :class:`NestingTooDeep` is the refusal a reader names under a code of
its own when the depth bound is what refused. A reader's own rules stay its own: number
hooks run before the profile's number refusals, an object hook names a repeated member under
the reader's own refusal, and ``exempt`` leaves the repeats inside one top-level member to a
later rule of the reader (Go's ``strictDecodeExcept`` and ``strictDecodeExempt``).
A corpus parser that owns its number domain in json's parse hooks, with a lenient sweep that
admits an overflowing literal (``corpora/vectors-agent-decision/canonical.py``), is outside
this module, and its Go twin reads a token stream that leaves the number literals to it
(``newStrictTokenStreamOwnNumbers``).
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
    "WAIVED_MAX_DEPTH",
    "NestingTooDeep",
    "NotStrictJson",
    "canonical",
    "lenient",
    "load",
    "load_path",
    "loads",
    "refuse_constant",
    "refuse_repeated",
]


#: Arrays and objects open at once, counting the outermost value as one.
MAX_DEPTH = 128
#: The one other depth bound a read may name (``loads(..., max_depth=WAIVED_MAX_DEPTH)``), for
#: a member built to test a rail's own depth refusal. It lifts the depth bound alone: every other
#: refusal of the profile still holds past it. 512 sits below the headroom CPython's default
#: recursion limit leaves its C scanner; Go's ``strictWaivedMaxDepth`` is the same bound.
WAIVED_MAX_DEPTH = 512
#: Decimal digits in one integer literal, the sign not counted.
MAX_INTEGER_DIGITS = 640


class NotStrictJson(json.JSONDecodeError):
    """Bytes a strict reader refuses: not JSON, or JSON outside the strict profile."""


class NestingTooDeep(NotStrictJson):
    """Bytes nested past the depth bound: more arrays and objects open at once than the
    profile admits, or deeper than the interpreter's stack reads. A reader that names this
    refusal under a code of its own catches this class ahead of :class:`NotStrictJson`."""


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
    """A ``parse_int`` hook: with no reader hook the length is checked before any conversion,
    so no integer the profile admits meets the interpreter's own digit limit; a reader's hook
    runs first and the profile's bound holds after it."""

    def parse(literal: str) -> Any:
        digits = len(literal) - literal.startswith("-")
        if convert is not None:
            # A reader's own hook runs first, as _finite's does, so a reader that names an
            # integer past its own bound under a refusal of its own keeps that refusal.
            value = convert(literal)
            if digits > MAX_INTEGER_DIGITS:
                raise _refused(f"integer past {MAX_INTEGER_DIGITS} digits")
            return value
        if digits > MAX_INTEGER_DIGITS:
            raise _refused(f"integer past {MAX_INTEGER_DIGITS} digits")
        return int(literal)

    return parse


def _scalar(text: str) -> None:
    if not text.isascii():
        try:
            text.encode("utf-8")
        except UnicodeEncodeError:
            raise _refused("a string holds a lone surrogate") from None


class _Pairs(list):  # type: ignore[type-arg]
    """An object's members as the parser read them, in order and with any repeat kept, until
    the whole text has met the profile and :func:`_objects` makes the object."""


def _children(node: list[Any]) -> list[Any]:
    return [value for _, value in node] if isinstance(node, _Pairs) else node


def _refuse_outside_profile(value: Any, max_depth: int) -> None:
    """Nesting past ``max_depth`` and a lone surrogate in any name or string, refused."""
    stack: list[tuple[Any, int]] = [(value, 1)]
    while stack:
        node, depth = stack.pop()
        if isinstance(node, str):
            _scalar(node)
        elif isinstance(node, list):
            if depth > max_depth:
                raise NestingTooDeep(
                    f"more than {max_depth} arrays and objects open at once", "", 0
                )
            if isinstance(node, _Pairs):
                for key, _ in node:
                    _scalar(key)
            stack.extend((child, depth + 1) for child in _children(node))


def _exempt_nodes(value: Any, exempt: str | None) -> set[int]:
    """The arrays and objects inside the top-level member ``exempt``, by identity."""
    free: set[int] = set()
    if exempt is None or not isinstance(value, _Pairs):
        return free
    roots = [item for key, item in value if key == exempt and isinstance(item, list)]
    while roots:
        node = roots.pop()
        free.add(id(node))
        roots.extend(child for child in _children(node) if isinstance(child, list))
    return free


def _objects(
    value: Any, hook: Callable[[list[tuple[str, Any]]], Any] | None, exempt: str | None = None
) -> Any:
    """Every object in ``value`` made from its members, innermost first and in document order,
    the order in which :mod:`json` itself calls an ``object_pairs_hook``.

    A reader's own hook sees each object's members first, so a reader that names a repeated
    member under a refusal of its own keeps it (as the Go readers built on the strict token
    stream do); :func:`refuse_repeated` then refuses a repeat the hook let through. Every other
    refusal of the profile has held for the whole text before any hook runs, as Go's
    ``strictProfile`` scans the whole text before a reader reads a token.

    ``exempt`` names a member of a top-level object whose value is left to the reader's hook
    for repeated members (Go's ``strictDecodeExcept`` and ``strictDecodeExempt``): a reader
    that names a repeat inside it under a later rule of its own keeps that rule.
    """
    if not isinstance(value, list):
        return value
    built: dict[int, Any] = {}
    free = _exempt_nodes(value, exempt)

    def made(node: Any) -> Any:
        return built[id(node)] if isinstance(node, list) else node

    stack = [(value, iter(_children(value)))]
    while stack:
        node, pending = stack[-1]
        for child in pending:
            if isinstance(child, list):
                stack.append((child, iter(_children(child))))
                break
        else:
            stack.pop()
            if isinstance(node, _Pairs):
                pairs = [(key, made(item)) for key, item in node]
                if hook is None:
                    built[id(node)] = refuse_repeated(pairs)
                else:
                    built[id(node)] = hook(pairs)
                    if id(node) not in free:
                        refuse_repeated(pairs)
            else:
                built[id(node)] = [made(item) for item in node]
    return built[id(value)]


def _text(data: str | bytes | bytearray) -> str:
    """The JSON text: a str as it is, bytes as UTF-8 with no byte order mark and nothing
    json.loads would detect as UTF-16 or UTF-32."""
    if isinstance(data, str):
        return data
    try:
        return bytes(data).decode("utf-8")
    except UnicodeDecodeError as exc:
        raise NotStrictJson(f"not UTF-8 at byte {exc.start}: {exc.reason}", "", exc.start) from None


def loads(
    data: str | bytes | bytearray,
    *,
    parse_float: Any = None,
    parse_int: Any = None,
    object_pairs_hook: Callable[[list[tuple[str, Any]]], Any] | None = None,
    max_depth: int = MAX_DEPTH,
    exempt: str | None = None,
) -> Any:
    """Parse one JSON text, refusing what :mod:`json` lets through.

    ``parse_float`` and ``parse_int`` pass through for readers that keep numbers exact
    (``decimal.Decimal``) or refuse a kind of number; ``object_pairs_hook`` passes through for a
    reader that builds objects its own way or names a repeated member under its own refusal
    (see :func:`_objects`). The profile's refusals cannot be turned off: a hook only runs on a
    text the rest of the profile admits, and a repeated member the hook lets through is still
    refused. An exception a reader's own hook raises reaches the reader unchanged.

    ``max_depth`` is :data:`MAX_DEPTH` or :data:`WAIVED_MAX_DEPTH` and nothing else; any other
    value raises ``ValueError``, so a third bound cannot appear by accident.

    ``exempt`` names one member of a top-level object whose value's repeated members are the
    reader's ``object_pairs_hook``'s to judge (see :func:`_objects`); it needs that hook, and
    every other refusal of the profile still holds inside the member.
    """
    if max_depth not in (MAX_DEPTH, WAIVED_MAX_DEPTH):
        raise ValueError(f"depth bound {max_depth} is neither MAX_DEPTH nor WAIVED_MAX_DEPTH")
    if exempt is not None and object_pairs_hook is None:
        raise ValueError("exempt names a member whose repeats a reader's object_pairs_hook judges")
    text = _text(data)
    try:
        value = json.loads(
            text,
            object_pairs_hook=_Pairs,
            parse_constant=refuse_constant,
            parse_float=_finite(parse_float),
            parse_int=_bounded(parse_int),
        )
    except NotStrictJson as exc:
        raise type(exc)(exc.msg, text, 0) from None
    except json.JSONDecodeError as exc:
        raise NotStrictJson(exc.msg, exc.doc, exc.pos) from None
    except RecursionError:
        # Nesting deeper than the interpreter's stack: the depth refusal, never a crash a
        # caller has to expect.
        raise NestingTooDeep("nesting deeper than the interpreter reads", text, 0) from None
    except ValueError as exc:
        # A conversion a reader's own hook refused: the same refusal.
        raise NotStrictJson(str(exc) or type(exc).__name__, text, 0) from None
    try:
        _refuse_outside_profile(value, max_depth)
        return _objects(value, object_pairs_hook, exempt)
    except NotStrictJson as exc:
        raise type(exc)(exc.msg, text, 0) from None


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


def _deepest(text: str) -> int:
    """The most arrays and objects open at once in ``text``, read without parsing it, so the
    count never depends on the interpreter's stack. Brackets inside a string do not count; an
    unterminated string or an unbalanced bracket is left for the parser to refuse.
    ``run_vectors.py`` keeps its own copy (``_max_json_depth``) because the rail imports nothing
    from this package."""
    depth = deepest = 0
    in_string = escaped = False
    for char in text:
        if in_string:
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == '"':
                in_string = False
        elif char == '"':
            in_string = True
        elif char in "[{":
            depth += 1
            deepest = max(deepest, depth)
        elif char in "]}":
            depth -= 1
    return deepest


def lenient(data: str | bytes | bytearray) -> Any:
    """What a lenient reader makes of the bytes, for the mutant paths that switch one strict
    refusal off to show that refusal is load-bearing: invalid UTF-8 replaced, the last of a
    repeated member kept, ``NaN`` and an overflowing number admitted, and ``None`` where even
    that reader cannot read them: syntax, an integer past the interpreter's digit limit, or
    nesting past :data:`WAIVED_MAX_DEPTH`.

    The nesting bound is the profile's, not the interpreter's. CPython's own ``json`` reads
    about a thousand levels on 3.11, ten thousand on 3.12 and 3.13, and on 3.14 as many as the
    thread's stack holds, which ``ulimit -s`` sets; a lenient read that left the bound to the
    interpreter would give a mutant one answer on one host and another elsewhere. Every
    supported interpreter reads :data:`WAIVED_MAX_DEPTH` levels, so up to that bound the
    lenient reader reads what Python's ``json`` reads, and past it every host reads ``None``.

    No verifier calls it. A JSON ``null`` also reads as ``None``; a mutant that must tell the
    two apart reads the text itself."""
    text = data if isinstance(data, str) else bytes(data).decode("utf-8", "replace")
    if _deepest(text) > WAIVED_MAX_DEPTH:
        return None
    try:
        return json.loads(text)
    except (ValueError, RecursionError):
        # RecursionError: a caller already deep in its own stack on an interpreter that counts
        # frames (3.11); the same None as nesting past the bound.
        return None


def load(fp: IO[str] | IO[bytes]) -> Any:
    """:func:`loads` over a file object's whole contents."""
    return loads(fp.read())


def load_path(path: Path) -> Any:
    """:func:`loads` over a file's bytes. A file that is not UTF-8 is refused as
    :class:`NotStrictJson` like any other text outside the profile, never a
    ``UnicodeDecodeError`` from a ``read_text`` ahead of the parser."""
    return loads(path.read_bytes())
