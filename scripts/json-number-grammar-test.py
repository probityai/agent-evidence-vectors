#!/usr/bin/env python3
"""The JSON number grammar, and both strict readers held to it.

    python3 scripts/json-number-grammar-test.py           # refuse vectors or a reader that drifted
    python3 scripts/json-number-grammar-test.py --write   # rewrite the vectors
    python3 scripts/json-number-grammar-test.py --fuzz 100000 --seed 7 --out FILE

The grammar is corpusreaders/JSON-NUMBERS.md. This script is its reference: it decides
every number token by exact arithmetic on the token's digits, never by calling the parser it
is about to judge. From that reference it writes corpusreaders/testdata/json-number-vectors.json,
one row per token with the answer of each profile. The token is the row's ``lexeme``; the
field is not called ``token`` because secret scanners read a long value under that name as a
leaked credential:

  double   what a reader of the double profile makes of the token: ``i`` and the exact
           integer in decimal, ``f`` and the sixteen hex digits of the IEEE 754 double, or
           ``refused:`` and the reason
  kept     whether a reader of the token profile keeps the token (true for every token the
           grammar admits, whatever its size)

The Python reader packaging/agent_evidence_vectors/strictjson.py is held to every row here.
The Go readers are held to the same file by corpusreaders/strictrecord_test.go. Two readers
that each agree with one file agree with each other on it.

A list of tokens finds only what its writer thought of, so ``--fuzz`` draws documents from
the grammar and from one-edit breaks of it, checks the Python reader against the reference on
each, and writes them with their answers for the Go test to read (AEV_NUMBER_FUZZ names the
file). The draw is seeded, so a difference is reproduced by its seed. One small draw is
committed as corpusreaders/testdata/json-number-fuzz.jsonl and held like the vectors, so the Go
test compares documents on every run.

Exit 0 when everything holds; 1 with one line per difference.
"""

from __future__ import annotations

import argparse
import json
import random
import re
import struct
import sys
from collections.abc import Callable, Iterator
from fractions import Fraction
from pathlib import Path
from typing import Any

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO / "packaging"))

from agent_evidence_vectors import strictjson  # noqa: E402

VECTORS = REPO / "corpusreaders" / "testdata" / "json-number-vectors.json"
DRAW = REPO / "corpusreaders" / "testdata" / "json-number-fuzz.jsonl"

#: The draw that is committed beside the vectors, so the Go test compares documents on every
#: run and not only when a proof names a fresh draw: how many documents, and the seed.
COMMITTED_DRAW = (600, 20261128)

#: Section 1 of the grammar: RFC 8259 section 6 and nothing more. ``[0-9]`` is spelled out
#: because ``\d`` also matches digits of other scripts, which are not JSON.
NUMBER = re.compile(r"(-?)(0|[1-9][0-9]*)(?:\.([0-9]+))?(?:[eE]([+-]?[0-9]+))?")

#: Rule D2.
MAX_INTEGER_DIGITS = 4300

#: Rule D4: the smallest magnitude that rounds to infinity. It lies halfway between the
#: largest double and the next power of two, and a tie rounds to the even neighbour, which
#: is the power of two.
OVERFLOW = 2**1024 - 2**970

#: Rule D3: the largest magnitude that rounds to zero. It is half the smallest double, and
#: the tie rounds to the even neighbour, which is zero.
TINY = Fraction(1, 2**1075)

#: A value at or above 10**DECADES_UP is past OVERFLOW and one below 10**-DECADES_DOWN is
#: under TINY, so a token is decided from the place of its first digit, without writing out
#: a power of ten that no machine could hold.
DECADES_UP = 310
DECADES_DOWN = 330

NOT_A_NUMBER = "refused:not-a-number"
NOT_FINITE = "refused:number-not-finite"
TOO_LONG = "refused:integer-too-long"


def _int_of(digits: str) -> int:
    """The integer a run of ASCII digits writes, however long the run."""
    value = 0
    for start in range(0, len(digits), 500):
        chunk = digits[start : start + 500]
        value = value * 10 ** len(chunk) + int(chunk)
    return value


def _decimal(value: int) -> str:
    """An integer in decimal, however long, without the interpreter's digit limit."""
    if value < 0:
        return "-" + _decimal(-value)
    parts: list[str] = []
    while value >= 10**500:
        value, low = divmod(value, 10**500)
        parts.append(f"{low:0500d}")
    parts.append(str(value))
    return "".join(reversed(parts))


def _bits(value: float) -> str:
    return "f" + struct.pack(">d", value).hex()


def token_class(token: str) -> str:
    """Section 2: ``integer``, ``float`` or ``not-a-number``."""
    match = NUMBER.fullmatch(token)
    if match is None:
        return "not-a-number"
    return "integer" if match.group(3) is None and match.group(4) is None else "float"


def _magnitude(digits: str, exponent: int) -> Fraction | None:
    """``digits`` times ten to the ``exponent`` exactly; None when it is past every double."""
    digits = digits.lstrip("0")
    if not digits:
        return Fraction(0)
    first_place = len(digits) - 1 + exponent
    if first_place >= DECADES_UP:
        return None
    if first_place < -DECADES_DOWN:
        return Fraction(0)
    return _int_of(digits) * Fraction(10) ** exponent


def _float_answer(negative: bool, digits: str, exponent: int) -> str:
    """Rules D3 and D4 for a float token, by exact arithmetic."""
    magnitude = _magnitude(digits, exponent)
    if magnitude is None or magnitude >= OVERFLOW:
        return NOT_FINITE
    if magnitude <= TINY:
        return _bits(-0.0 if negative else 0.0)
    # Division of two integers is correctly rounded, and it shares no code with float(str),
    # which is how the reader under test converts the same token.
    value = magnitude.numerator / magnitude.denominator
    return _bits(-value if negative else value)


def double_answer(token: str) -> str:
    """What the double profile makes of one token (section 3 of the grammar)."""
    match = NUMBER.fullmatch(token)
    if match is None:
        return NOT_A_NUMBER
    sign, whole, fraction, exponent = match.groups()
    if fraction is None and exponent is None:
        if len(whole) > MAX_INTEGER_DIGITS:
            return TOO_LONG
        return "i" + _decimal(-_int_of(whole) if sign else _int_of(whole))
    fraction = fraction or ""
    return _float_answer(bool(sign), whole + fraction, int(exponent or "0") - len(fraction))


def dump(value: Any) -> str:
    """One spelling of a parsed value that keeps what the grammar decides: integers exact,
    doubles as their bits, text and member names as the hex of their UTF-8."""
    if value is None or isinstance(value, bool):
        return json.dumps(value)
    if isinstance(value, int):
        return "i" + _decimal(value)
    if isinstance(value, float):
        return _bits(value)
    if isinstance(value, str):
        return "s" + value.encode("utf-8").hex()
    if isinstance(value, list):
        return "[" + ",".join(dump(item) for item in value) + "]"
    members = sorted(value.items())
    return (
        "{" + ",".join(f"{name.encode('utf-8').hex()}:{dump(item)}" for name, item in members) + "}"
    )


def python_answer(doc: str) -> str:
    """What the Python reader of the double profile makes of a document."""
    try:
        return dump(strictjson.loads(doc))
    except strictjson.NotStrictJson as exc:
        for reason in (NOT_FINITE, TOO_LONG):
            if exc.msg.startswith(reason.removeprefix("refused:")):
                return reason
        return NOT_A_NUMBER


def python_keeps(doc: str) -> bool:
    """Whether the Python reader of the token profile keeps the one token of ``[token]``."""
    try:
        value = strictjson.loads(doc, parse_int=str, parse_float=str)
    except strictjson.NotStrictJson:
        return False
    return isinstance(value, list) and len(value) == 1 and doc == f"[{value[0]}]"


# --------------------------------------------------------------------------------------
# The tokens a person lists: every boundary the grammar names, from both sides.

_HALF_ULP_ABOVE_ONE = "1.00000000000000011102230246251565404236316680908203125"


def _boundary_tokens() -> Iterator[str]:
    yield from (
        "0",
        "-0",
        "0.0",
        "-0.0",
        "0e0",
        "0E+0",
        "-0e-0",
        "0e999999999999999999999",
        "0.000e-999999999999999999",
        "-0.0e999999999999999999999",
    )
    yield from (
        "1",
        "-1",
        "1.0",
        "1e0",
        "1E2",
        "1e+2",
        "1e-2",
        "1e007",
        "0.5",
        "-0.5",
        "0.1",
        "0.30000000000000004",
        "9007199254740993",
        "-9007199254740993",
        "123456789012345678901234567890",
        "1e21",
        "1E+21",
        "1e16",
    )
    # A tie between two doubles goes to the even one; one digit more breaks the tie.
    yield from (
        "9007199254740993.0",
        "9007199254740995.0",
        "9007199254740993.0000000000001",
        "9007199254740992.99999999999999999999",
        _HALF_ULP_ABOVE_ONE,
        _HALF_ULP_ABOVE_ONE + "0000000001",
        _HALF_ULP_ABOVE_ONE[:-1] + "4999999999",
    )
    # Rule D4, the edge of the largest double.
    edge = _decimal(OVERFLOW)
    below = _decimal(OVERFLOW - 1)
    yield from (
        "1.7976931348623157e308",
        "1.7976931348623158e308",
        "1.7976931348623159e308",
        "-1.7976931348623157e308",
        "-1.7976931348623159e308",
        "17976931348623158e292",
        "0.00017976931348623158e312",
        "1e308",
        "1e309",
        "-1e309",
        "1e400",
        "-1e400",
        "1E400",
        "1e+400",
        "1e999",
        "-1e999",
        "1.0e400",
        "10e399",
        "0.1e401",
    )
    yield from (
        edge,
        "-" + edge,
        edge + ".0",
        "-" + edge + ".0",
        edge + "e0",
        below + ".0",
        "-" + below + ".0",
        below + ".99999999999999999999",
        edge[0] + "." + edge[1:] + "e308",
        below[0] + "." + below[1:] + "e308",
    )
    # Rule D3, the edge of the smallest double: at or under half of it reads as zero.
    half = _decimal(5**1075)
    yield from (
        "5e-324",
        "4.9e-324",
        "4.9406564584124654e-324",
        "2.5e-324",
        "2e-324",
        "2.4703282292062327e-324",
        "2.4703282292062328e-324",
        "-2e-324",
        "-5e-324",
        "1e-400",
        "-1e-400",
        "1e-323",
        "2.2250738585072014e-308",
        "2.2250738585072011e-308",
        "2.2250738585072012e-308",
        half + "e-1075",
        "-" + half + "e-1075",
        _decimal(5**1075 + 1) + "e-1075",
        _decimal(5**1075 - 1) + "e-1075",
        "0." + "0" * 5000 + "1",
    )
    # An exponent no machine could expand is still decided at once.
    yield from (
        "1e99999999999999999999",
        "-1e99999999999999999999",
        "1e-99999999999999999999",
        "-1e-99999999999999999999",
        "0.0e-99999999999999999999",
    )
    # Rule D2, the longest integer token, and that only an integer token has a length rule.
    longest = "1" + "0" * (MAX_INTEGER_DIGITS - 1)
    yield from (
        longest,
        "-" + longest,
        "9" * MAX_INTEGER_DIGITS,
        longest + "0",
        "-" + longest + "0",
        "9" * (MAX_INTEGER_DIGITS + 1),
        longest + "0.0",
        longest + "0e-4300",
        longest + "0e0",
        "1" + "0" * 20000,
    )
    # Section 1: what is not a number.
    yield from (
        "NaN",
        "Infinity",
        "-Infinity",
        "+Infinity",
        "nan",
        "inf",
        "-inf",
        "Inf",
        "+1",
        "+0",
        "01",
        "-01",
        "00",
        "-00",
        "1.",
        "-1.",
        ".5",
        "-.5",
        "1e",
        "1E",
        "1e+",
        "1e-",
        "1.e1",
        "1.5.5",
        "1e5e5",
        "1e5.5",
        "0x10",
        "0X1p3",
        "1_000",
        "1__0",
        "--1",
        "-",
        "-e1",
        "e1",
        "1f",
        "1d",
        "1L",
        "1n",
        "0b1",
        "0o7",
        "1e0x1",
        "١",
        "1١",
        "１",
        "²",
        "1 ",
        "−1",
        "1​",
    )


def _row(token: str) -> dict[str, Any]:
    return {
        "lexeme": token,
        "class": token_class(token),
        "double": double_answer(token),
        "kept": token_class(token) != "not-a-number",
    }


# --------------------------------------------------------------------------------------
# The tokens nobody lists: drawn from the grammar, and broken by one edit.

_EDITS = ("+", ".", "e", "E", "-", "x", "_", "N", "a", "I", "n", "f", "0", "١", "０")


def _run(rng: random.Random, length: int) -> str:
    return "".join(rng.choice("0123456789") for _ in range(length))


def _whole(rng: random.Random) -> str:
    if rng.random() < 0.25:
        return "0"
    length = rng.choice((1, 1, 1, 2, 3, 5, 9, 16, 17, 18, 25, 40, 308, 309, 310))
    if rng.random() < 0.02:
        length = MAX_INTEGER_DIGITS + rng.choice((-2, -1, 0, 1, 2))
    return rng.choice("123456789") + _run(rng, length - 1)


def _exponent(rng: random.Random) -> str:
    kind = rng.random()
    if kind < 0.5:
        digits = str(rng.randint(0, 30))
    elif kind < 0.9:
        digits = str(rng.randint(280, 345))
    elif kind < 0.97:
        digits = str(rng.randint(346, 5000))
    else:
        digits = rng.choice("123456789") + _run(rng, rng.randint(5, 30))
    if rng.random() < 0.1:
        digits = "0" * rng.randint(1, 3) + digits
    return rng.choice("eE") + rng.choice(("", "", "+", "-", "-")) + digits


def _edge_token(rng: random.Random) -> str:
    """A float token within a few units of the last place of a rounding edge."""
    base = rng.choice((OVERFLOW, 2**53, 2**1024 - 2**971, 5**1075, 5**1074, 2**63))
    digits = _decimal(base + rng.randint(-3, 3))
    tail = _run(rng, rng.choice((0, 0, 1, 20)))
    shift = -1075 if base in (5**1075, 5**1074) else 0
    return rng.choice(("", "-")) + digits + "." + (tail or "0") + (f"e{shift}" if shift else "")


def grammar_token(rng: random.Random) -> str:
    """One token the grammar admits."""
    if rng.random() < 0.15:
        return _edge_token(rng)
    token = rng.choice(("", "", "-")) + _whole(rng)
    if rng.random() < 0.45:
        token += "." + _run(rng, rng.choice((1, 1, 2, 3, 15, 17, 30, 400)))
    if rng.random() < 0.55:
        token += _exponent(rng)
    return token


def broken_token(rng: random.Random) -> str:
    """A grammar token with one edit: a character put in, taken out or replaced. Most are no
    longer numbers; some still are, and the reference says which."""
    token = grammar_token(rng)
    at = rng.randrange(len(token) + 1)
    kind = rng.random()
    if kind < 0.4:
        token = token[:at] + rng.choice(_EDITS) + token[at:]
    elif kind < 0.7 and len(token) > 1:
        at = min(at, len(token) - 1)
        token = token[:at] + token[at + 1 :]
    else:
        at = min(at, len(token) - 1)
        token = token[:at] + rng.choice(_EDITS) + token[at + 1 :]
    return token


def _hexed(name: str) -> str:
    return name.encode("utf-8").hex()


def _nested_dump(a: str, b: str) -> str:
    inner = f"{{{_hexed('b')}:{b}}}"
    return f"{{{_hexed('a')}:[{a},{inner}],{_hexed('c')}:s{_hexed('1e999')}}}"


#: Documents that carry one or two tokens, and the dump each parses to given the dump of
#: each token. Whitespace is the four characters JSON allows and nothing else.
SHAPES: tuple[tuple[int, Callable[..., str], Callable[..., str]], ...] = (
    (1, lambda a: a, lambda a: a),
    (1, lambda a: f"[{a}]", lambda a: f"[{a}]"),
    (1, lambda a: f'{{"v":{a}}}', lambda a: f"{{{_hexed('v')}:{a}}}"),
    (1, lambda a: f" \t\r\n[ {a} ]\n", lambda a: f"[{a}]"),
    (2, lambda a, b: f"[{a},{b}]", lambda a, b: f"[{a},{b}]"),
    (2, lambda a, b: f'{{"a":[{a},{{"b":{b}}}],"c":"1e999"}}', lambda a, b: _nested_dump(a, b)),
)


def reference_answer(shape: int, tokens: tuple[str, ...]) -> tuple[str, str]:
    """A document of one shape over ``tokens``, and what the grammar says of it: its dump,
    or ``refused`` when the grammar refuses any token in it."""
    _, write, parsed = SHAPES[shape]
    answers = [double_answer(token) for token in tokens]
    doc = write(*tokens)
    if any(answer.startswith("refused:") for answer in answers):
        return doc, "refused"
    return doc, parsed(*answers)


def fuzz_documents(count: int, seed: int) -> Iterator[tuple[str, str]]:
    rng = random.Random(seed)
    for _ in range(count):
        shape = rng.randrange(len(SHAPES))
        draw = broken_token if rng.random() < 0.3 else grammar_token
        tokens = tuple(draw(rng) for _ in range(SHAPES[shape][0]))
        yield reference_answer(shape, tokens)


def _coarse(answer: str) -> str:
    """A document with two refused tokens is refused for whichever a reader meets first, so
    documents are compared on whether they are refused, and single tokens on the reason."""
    return "refused" if answer.startswith("refused") else answer


def draw(count: int, seed: int) -> tuple[str, int, list[str]]:
    """A draw as the text of its file, how many of its documents the grammar refuses, and
    every document the Python reader answers differently from the grammar."""
    refused = 0
    lines: list[str] = []
    failures: list[str] = []
    for doc, want in fuzz_documents(count, seed):
        got = _coarse(python_answer(doc))
        refused += want == "refused"
        if got != want:
            failures.append(
                f"seed {seed}: {doc[:120]!r}: the grammar says {want[:80]}, the "
                f"Python reader says {got[:80]}"
            )
        lines.append(json.dumps({"doc": doc, "want": want}, ensure_ascii=True))
    return "\n".join(lines) + "\n", refused, failures


def fuzz(count: int, seed: int, out: Path | None) -> int:
    text, refused, failures = draw(count, seed)
    for failure in failures[:20]:
        print(f"FAIL {failure}")
    if out is not None:
        out.write_text(text, encoding="ascii")
    print(
        f"number fuzz: seed {seed}, {count} documents, {refused} refused by the grammar, "
        f"{len(failures)} difference(s) between the grammar and the Python reader"
    )
    return 1 if failures else 0


# --------------------------------------------------------------------------------------


def build() -> dict[str, Any]:
    rng = random.Random(20261128)
    tokens = list(_boundary_tokens())
    tokens += [grammar_token(rng) for _ in range(300)]
    tokens += [broken_token(rng) for _ in range(200)]
    rows = [_row(token) for token in dict.fromkeys(tokens)]
    return {
        "about": (
            "Number tokens and what each profile of corpusreaders/JSON-NUMBERS.md makes of "
            "them. Written by scripts/json-number-grammar-test.py --write from the grammar's "
            "reference, which decides by exact arithmetic; the same script holds the Python "
            "reader to it and corpusreaders/strictrecord_test.go holds the Go readers to it. "
            "Never edit by hand."
        ),
        "max-integer-digits": MAX_INTEGER_DIGITS,
        "vectors": rows,
    }


def render(table: dict[str, Any]) -> str:
    return json.dumps(table, indent=1, ensure_ascii=True) + "\n"


def reader_differences(rows: list[dict[str, Any]]) -> list[str]:
    """Every row the Python reader answers differently, alone and inside a document."""
    out: list[str] = []
    for row in rows:
        token, want = row["lexeme"], row["double"]
        shown = token if len(token) <= 60 else f"{token[:40]}... ({len(token)} characters)"
        # A token that is no number is refused, and that is all the grammar says of it: a
        # reader that meets 1e400x may name the 1e400 before it meets the x.
        got = python_answer(token)
        if row["class"] == "not-a-number":
            got = NOT_A_NUMBER if got.startswith("refused:") else got
        if got != want:
            out.append(
                f"{shown!r}: the grammar says {want[:80]}, the double profile reads {got[:80]}"
            )
        for shape in (1, 2, 3):
            doc, expected = reference_answer(shape, (token,))
            if _coarse(python_answer(doc)) != expected:
                out.append(
                    f"{shown!r} in shape {shape}: the document reads differently from "
                    "the token alone"
                )
        if python_keeps(f"[{token}]") != row["kept"]:
            out.append(
                f"{shown!r}: the token profile keeps={not row['kept']}, the grammar says "
                f"{row['kept']}"
            )
    return out


def check() -> int:
    table = build()
    text = render(table)
    if not VECTORS.is_file():
        print(f"FAIL {VECTORS.relative_to(REPO)} is missing; run with --write")
        return 1
    failures = []
    if VECTORS.read_text(encoding="ascii") != text:
        failures.append("the committed vectors are not what --write would write from the grammar")
    failures += reader_differences(table["vectors"])
    drawn, _, differing = draw(*COMMITTED_DRAW)
    if not DRAW.is_file() or DRAW.read_text(encoding="ascii") != drawn:
        failures.append(f"{DRAW.relative_to(REPO)} is not the draw --write would write")
    failures += differing
    for failure in failures:
        print(f"FAIL {failure}")
    if failures:
        print(f"{len(failures)} difference(s)")
        return 1
    classes = [row["class"] for row in table["vectors"]]
    print(
        f"OK {len(classes)} tokens hold in both profiles: {classes.count('integer')} integer, "
        f"{classes.count('float')} float, {classes.count('not-a-number')} not a number; "
        f"the committed draw of {COMMITTED_DRAW[0]} documents holds"
    )
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Hold both strict readers to the number grammar.")
    parser.add_argument("--write", action="store_true", help="rewrite the vectors")
    parser.add_argument("--fuzz", type=int, default=0, metavar="N", help="draw N documents")
    parser.add_argument("--seed", type=int, default=1, help="the seed of the draw")
    parser.add_argument("--out", type=Path, help="with --fuzz: write the documents here")
    args = parser.parse_args()
    if args.fuzz:
        return fuzz(args.fuzz, args.seed, args.out)
    if args.write:
        table = build()
        VECTORS.parent.mkdir(parents=True, exist_ok=True)
        VECTORS.write_text(render(table), encoding="ascii")
        DRAW.write_text(draw(*COMMITTED_DRAW)[0], encoding="ascii")
        print(
            f"wrote {VECTORS.relative_to(REPO)}: {len(table['vectors'])} tokens, and "
            f"{DRAW.relative_to(REPO)}: {COMMITTED_DRAW[0]} documents"
        )
        return 0
    return check()


if __name__ == "__main__":
    raise SystemExit(main())
