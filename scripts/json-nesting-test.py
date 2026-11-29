#!/usr/bin/env python3
"""The JSON nesting rule, and both strict record readers held to it.

    python3 scripts/json-nesting-test.py           # refuse vectors or a reader that drifted
    python3 scripts/json-nesting-test.py --write   # rewrite the vectors and the committed draw
    python3 scripts/json-nesting-test.py --fuzz 20000 --seed 7 --out FILE

The rule is corpusreaders/JSON-NESTING.md: a record may nest its arrays and objects at most
128 deep, counted on the text before any parser runs. This script is its reference. A
document it writes is either built as a tree whose depth is known from how it was built, or
written by hand with its depth stated, or made from such a document by an edit that is
certain to leave text that is not JSON. The script never asks the reader it judges what the
depth is: it counts with ``reference_depth`` below, a second, separately written scan of the
same rule, and refuses itself when that scan and a built tree's depth disagree.

Each row of corpusreaders/testdata/json-nesting-vectors.json holds one document, as the hex
of its bytes (``hex``) or as a repeat (``repeat``: the hex of an opening unit, a count, the
hex of a core and the hex of a closing unit, for documents too deep to write out), the depth
the rule gives it (``depth``, which the scan reports at most one past the limit) and the
answer of a record reader:

  read                        the document is read
  refused:nesting-too-deep    the rule refuses it
  refused:not-json            something else refuses it (it is not UTF-8 or not JSON)

The Python reader ``strictjson.loads_record`` is held to every row. The Go reader
``decodeStrictJSON`` is held to the same file by corpusreaders/strictnesting_test.go. Two
readers that each agree with one file agree with each other on it. ``--fuzz`` draws documents
nobody listed, checks the Python reader on each, and writes them for the Go test to read
(AEV_NESTING_FUZZ names the file). One draw is committed as
corpusreaders/testdata/json-nesting-fuzz.jsonl, so the Go test compares a draw on every run.

Exit 0 when everything holds; 1 with one line per difference.
"""

from __future__ import annotations

import argparse
import json
import random
import sys
from collections.abc import Iterator
from pathlib import Path
from typing import Any

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO / "packaging"))

from agent_evidence_vectors import strictjson  # noqa: E402

VECTORS = REPO / "corpusreaders" / "testdata" / "json-nesting-vectors.json"
DRAW = REPO / "corpusreaders" / "testdata" / "json-nesting-fuzz.jsonl"

#: The rule's limit, written here and not read from the reader under test.
MAX_NESTING_DEPTH = 128

#: The draw committed beside the vectors: how many documents, and the seed.
COMMITTED_DRAW = (150, 20261129)

READ, TOO_DEEP, NOT_JSON = "read", "refused:nesting-too-deep", "refused:not-json"

#: Text that goes inside a JSON string. Each holds a character the scan must step over: a
#: bracket or brace, an escaped quote, an escaped backslash before the closing quote, an
#: escape that names a bracket or a quote, and characters of more than one UTF-8 byte.
STRING_BODIES = [
    "",
    "a",
    "[",
    "]",
    "{",
    "}",
    "[[[[",
    "}}}}",
    '\\"',
    '\\"[',
    "\\\\",
    "[\\\\",
    '\\\\\\"{',
    "\\u005b",
    "\\u007b",
    "\\u0022[",
    "\\u005c",
    "\\/",
    "\\n[",
    "\u00e9[",
    "\U0001f600{",
    "\u2028",
    '{\\"a\\":[1]}',
]
WHITESPACE = ["", "", "", " ", "\t", "\r", "\n", " \n\t"]


def answer_for(depth: int) -> str:
    return TOO_DEEP if depth > MAX_NESTING_DEPTH else READ


def reference_depth(data: bytes) -> int:
    """The rule of JSON-NESTING.md, counted one byte at a time with an explicit state.

    Written apart from the reader's scan on purpose (a byte loop with a state name, where the
    reader searches for marks), so a mistake in one is not copied into the other. It stops one
    level past the limit, as the readers do.
    """
    state, depth, deepest = "outside", 0, 0
    for byte in data:
        c = chr(byte)
        if state == "escape":
            state = "string"
        elif state == "string":
            if c == "\\":
                state = "escape"
            elif c == '"':
                state = "outside"
        elif c == '"':
            state = "string"
        elif c in "[{":
            depth += 1
            deepest = max(deepest, depth)
            if deepest > MAX_NESTING_DEPTH:
                return deepest
        elif c in "]}":
            depth = max(depth - 1, 0)
    return deepest


# ---------------------------------------------------------------- documents of known depth


def _ws(rng: random.Random) -> str:
    return rng.choice(WHITESPACE)


def _string(rng: random.Random) -> str:
    return '"' + rng.choice(STRING_BODIES) + '"'


def _scalar(rng: random.Random) -> str:
    return rng.choice([_string(rng), "0", "-7", "12", "1.5", "true", "false", "null", '"x"'])


def build(rng: random.Random, depth: int, side_depth: int = 2) -> str:
    """A JSON text whose arrays and objects nest exactly ``depth`` deep (0 is a scalar).

    One child of each container carries the rest of the depth; the others are shallower, so
    the depth is the length of that one path, known from the call and not from any scan.
    """
    if depth == 0:
        return _scalar(rng)
    children = [build(rng, depth - 1, side_depth)]
    for _ in range(rng.randrange(3) if rng.random() < 0.15 else 0):
        children.insert(
            rng.randrange(len(children) + 1),
            build(rng, rng.randrange(min(side_depth, depth - 1) + 1), 0),
        )
    if rng.random() < 0.5:
        inner = ("," + _ws(rng)).join(_ws(rng) + c + _ws(rng) for c in children)
        return "[" + _ws(rng) + inner + _ws(rng) + "]"
    # Each name starts with its own index, so no two decode to one name (``\\u005b`` and ``[``
    # would), which the strict reader refuses as a repeated member.
    names = [f"{i}{rng.choice(STRING_BODIES)}" for i in range(len(children))]
    members = [
        _ws(rng) + '"' + n + '"' + _ws(rng) + ":" + _ws(rng) + c
        for n, c in zip(names, children, strict=True)
    ]
    return "{" + ("," + _ws(rng)).join(members) + _ws(rng) + "}"


def broken(rng: random.Random, text: str) -> str:
    """``text`` changed by one edit that always leaves text that is not JSON."""
    edit = rng.randrange(5)
    if edit == 0:
        return "]" * rng.randrange(1, 300) + text  # closers with no level open
    if edit == 1:
        return text + "[" * rng.randrange(1, 200)  # data after the value, deep
    if edit == 2:
        return '["' + "[" * rng.randrange(1, 200) + text  # an unterminated string
    if edit == 3:
        return text + '"\\'  # a backslash at the end of a string that never closes
    return "\ufeff" + text  # a byte order mark, which JSON does not admit


def fuzz_documents(count: int, seed: int) -> Iterator[tuple[str, int, str]]:
    """``count`` documents with their depth and answer, drawn around the limit."""
    rng = random.Random(seed)
    for _ in range(count):
        depth = rng.choice([rng.randrange(0, 12), rng.randrange(120, 140), rng.randrange(126, 131)])
        text = build(rng, depth)
        data = text.encode("utf-8")
        if reference_depth(data) != min(depth, MAX_NESTING_DEPTH + 1):
            raise SystemExit(
                f"the reference scan gives {reference_depth(data)} for a tree built {depth} deep"
            )
        if rng.random() < 0.3:
            text = broken(rng, text)
            data = text.encode("utf-8")
            measured = reference_depth(data)
            yield data.hex(), measured, TOO_DEEP if measured > MAX_NESTING_DEPTH else NOT_JSON
        else:
            yield data.hex(), min(depth, MAX_NESTING_DEPTH + 1), answer_for(depth)


# ---------------------------------------------------------------- the hand-written rows


def _nest(depth: int, core: str = "0", kinds: str = "[") -> str:
    opens = "".join(kinds[i % len(kinds)] for i in range(depth))
    close = {"[": "]", "{": "}"}
    body = core
    for c in reversed(opens):
        body = c + body + close[c] if c == "[" else c + '"k":' + body + close[c]
    return body


def _row(text: str, depth: int, answer: str, note: str) -> dict[str, Any]:
    return {"hex": text.encode("utf-8").hex(), "depth": depth, "answer": answer, "note": note}


def _repeat(
    open_: str, count: int, core: str, close: str, answer: str, note: str
) -> dict[str, Any]:
    return {
        "repeat": {
            "open": open_.encode().hex(),
            "count": count,
            "core": core.encode().hex(),
            "close": close.encode().hex(),
        },
        "depth": min(count, MAX_NESTING_DEPTH + 1),
        "answer": answer,
        "note": note,
    }


def hand_rows() -> list[dict[str, Any]]:
    limit = MAX_NESTING_DEPTH
    rows = [
        _row("0", 0, READ, "a scalar has depth 0"),
        _row('"[[[["', 0, READ, "brackets inside a string do not count"),
        _row("[]", 1, READ, "an empty array is one level"),
        _row("{}", 1, READ, "an empty object is one level"),
        _row("[[]]", 2, READ, "two levels"),
        _row('{"a":[]}', 2, READ, "an array in an object"),
        _row("[[],[],[]]", 2, READ, "siblings at one level do not add up"),
        _row(
            "[" + ",".join(["[]"] * 300) + "]", 2, READ, "three hundred siblings, still two levels"
        ),
        _row(" [\t[\r\n[ ] ]\n] ", 3, READ, "whitespace between brackets"),
        _row(_nest(limit - 1), limit - 1, READ, "one below the limit"),
        _row(_nest(limit), limit, READ, "at the limit, arrays"),
        _row(_nest(limit, kinds="{"), limit, READ, "at the limit, objects"),
        _row(_nest(limit, kinds="[{"), limit, READ, "at the limit, arrays and objects in turn"),
        _row(_nest(limit, kinds="{["), limit, READ, "at the limit, objects and arrays in turn"),
        _row(_nest(limit + 1), limit + 1, TOO_DEEP, "one past the limit, arrays"),
        _row(_nest(limit + 1, kinds="{"), limit + 1, TOO_DEEP, "one past the limit, objects"),
        _row(_nest(limit + 1, kinds="[{"), limit + 1, TOO_DEEP, "one past the limit, mixed"),
        _row(
            _nest(limit, core='"[[[[[[[[]]]]]]]]"'),
            limit,
            READ,
            "at the limit with brackets inside the innermost string",
        ),
        _row(
            _nest(limit, core='"\\\\"'),
            limit,
            READ,
            "an escaped backslash before the closing quote",
        ),
        _row(
            _nest(limit, core='"\\"]]]]"'),
            limit,
            READ,
            "an escaped quote, then closers, inside a string",
        ),
        _row(
            _nest(limit, core='"\\u005b\\u007b"'),
            limit,
            READ,
            "escapes that name a bracket and a brace",
        ),
        _row(
            _nest(limit, core='"\u00e9\U0001f600["'),
            limit,
            READ,
            "characters of two and four UTF-8 bytes",
        ),
        _row(
            "[" * limit + "]" * limit + "[" * limit + "]" * limit,
            limit,
            NOT_JSON,
            "two values of depth 128 one after the other: the deepest point, not the opens",
        ),
        _row(
            "]" * 200 + _nest(limit + 1),
            limit + 1,
            TOO_DEEP,
            "closers with no level open do not hide the levels after them",
        ),
        _row(
            "}" * 5 + _nest(limit), limit, NOT_JSON, "closers first, then a document at the limit"
        ),
        _row("[]" + "[" * (limit + 1), limit + 1, TOO_DEEP, "data after the value, past the limit"),
        _row('["' + "[" * 300, 1, NOT_JSON, "an unterminated string holds every bracket after it"),
        _row(_nest(limit) + '"\\', limit, NOT_JSON, "a backslash at the end of the text"),
        _row(
            "\ufeff" + _nest(limit + 1),
            limit + 1,
            TOO_DEEP,
            "a byte order mark, then past the limit",
        ),
        _row("\ufeff[]", 1, NOT_JSON, "a byte order mark is not JSON"),
        _row(
            '[1,{"a":1,"a":2}]', 2, NOT_JSON, "a repeated member under the limit is still refused"
        ),
        _row(
            _nest(limit, core="1e400"),
            limit,
            NOT_JSON,
            "a number the double profile refuses, at the limit",
        ),
        _row(
            _nest(limit + 1, core="1e400"),
            limit + 1,
            TOO_DEEP,
            "the depth is refused before the number",
        ),
        _repeat("[", 10000, "0", "]", TOO_DEEP, "Go's encoding/json stops at 10000 levels"),
        _repeat("[", 10001, "0", "]", TOO_DEEP, "one past Go's encoding/json"),
        _repeat('{"k":', 100000, "0", "}", TOO_DEEP, "past every parser of both languages"),
        _repeat("[", 1000000, "", "", TOO_DEEP, "a million opens and nothing else"),
    ]
    rows.append(
        {
            "hex": ('["\xff' + "[" * 200).encode("latin-1").hex(),
            "depth": 1,
            "answer": NOT_JSON,
            "note": "bytes that are not UTF-8 are refused before the depth is counted",
        }
    )
    rows.append(
        {
            "hex": (b'"\xed\xa0\x80"' + b"[" * 200).hex(),
            "depth": 129,
            "answer": NOT_JSON,
            "note": "the UTF-8 form of a surrogate is not UTF-8",
        }
    )
    return rows


def _hex_field(row: dict[str, Any], key: str) -> bytes:
    value = row.get(key)
    if not isinstance(value, str):
        raise ValueError(f"vector row {row!r}: {key!r} must be a hex string")
    return bytes.fromhex(value)


def document(row: dict[str, Any]) -> bytes:
    """The bytes a vector row describes: ``hex`` itself, or ``repeat`` built out.

    The vectors file is read as JSON, so every field is checked for its shape here, at the
    boundary, before any arithmetic on it: a row of another shape raises ``ValueError``.
    """
    if "hex" in row:
        return _hex_field(row, "hex")
    repeat = row.get("repeat")
    if not isinstance(repeat, dict):
        raise ValueError(f"vector row {row!r}: it needs 'hex' or a 'repeat' object")
    count = repeat.get("count")
    if not isinstance(count, int) or isinstance(count, bool) or count < 0:
        raise ValueError(f"vector row {row!r}: 'count' must be an integer of 0 or more")
    return (
        _hex_field(repeat, "open") * count
        + _hex_field(repeat, "core")
        + _hex_field(repeat, "close") * count
    )


# ---------------------------------------------------------------- holding the Python reader


def python_answer(data: bytes) -> str:
    try:
        strictjson.loads_record(data)
    except strictjson.NotStrictJson as exc:
        return TOO_DEEP if exc.msg.startswith("nesting-too-deep") else NOT_JSON
    return READ


def row_differences(rows: list[dict[str, Any]]) -> list[str]:
    out = []
    for index, row in enumerate(rows):
        data = document(row)
        label = row.get("note", f"row {index}")
        text: str | None
        try:
            text = data.decode("utf-8")
        except UnicodeDecodeError:
            text = None
        if text is not None and reference_depth(data) != row["depth"]:
            out.append(
                f"{label}: the reference counts {reference_depth(data)}, the row {row['depth']}"
            )
        if text is not None and strictjson.nesting_depth(text) != row["depth"]:
            out.append(
                f"{label}: strictjson.nesting_depth gives {strictjson.nesting_depth(text)}, "
                f"the row says {row['depth']}"
            )
        got = python_answer(data)
        if got != row["answer"]:
            out.append(
                f"{label}: strictjson.loads_record answers {got}, the row says {row['answer']}"
            )
    return out


def draw_rows(count: int, seed: int) -> list[dict[str, Any]]:
    return [{"hex": h, "depth": d, "answer": a} for h, d, a in fuzz_documents(count, seed)]


def build_table() -> dict[str, Any]:
    return {
        "rule": "corpusreaders/JSON-NESTING.md",
        "max-nesting-depth": MAX_NESTING_DEPTH,
        "written-by": "scripts/json-nesting-test.py --write",
        "vectors": hand_rows(),
    }


def render(table: dict[str, Any]) -> str:
    return json.dumps(table, indent=1, ensure_ascii=True) + "\n"


def render_draw(rows: list[dict[str, Any]]) -> str:
    return "".join(json.dumps(r, sort_keys=True) + "\n" for r in rows)


def check() -> int:
    problems = []
    if strictjson.MAX_NESTING_DEPTH != MAX_NESTING_DEPTH:
        problems.append(
            f"strictjson reads {strictjson.MAX_NESTING_DEPTH} levels, the rule {MAX_NESTING_DEPTH}"
        )
    table = build_table()
    if not VECTORS.exists() or VECTORS.read_text(encoding="utf-8") != render(table):
        problems.append(
            f"{VECTORS.relative_to(REPO)} is not what the reference writes; run --write"
        )
    if not DRAW.exists() or DRAW.read_text(encoding="utf-8") != render_draw(
        draw_rows(*COMMITTED_DRAW)
    ):
        problems.append(f"{DRAW.relative_to(REPO)} is not the committed draw; run --write")
    problems += row_differences(table["vectors"])
    problems += row_differences(draw_rows(*COMMITTED_DRAW))
    for line in problems:
        print(line)
    if problems:
        return 1
    print(f"OK {len(table['vectors'])} rows and {COMMITTED_DRAW[0]} drawn documents hold")
    return 0


def fuzz(count: int, seed: int, out: Path | None) -> int:
    rows = draw_rows(count, seed)
    problems = row_differences(rows)
    for line in problems[:40]:
        print(line)
    if out is not None:
        out.write_text(render_draw(rows), encoding="utf-8")
    refused = sum(r["answer"] != READ for r in rows)
    print(
        f"nesting fuzz seed {seed}: {count} documents, {refused} refused, "
        f"{len(problems)} differences"
    )
    return 1 if problems else 0


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Hold both strict record readers to the nesting rule."
    )
    parser.add_argument(
        "--write", action="store_true", help="rewrite the vectors and the committed draw"
    )
    parser.add_argument("--fuzz", type=int, default=0, metavar="N", help="draw N documents")
    parser.add_argument("--seed", type=int, default=1, help="the seed of the draw")
    parser.add_argument("--out", type=Path, help="with --fuzz: write the documents here")
    args = parser.parse_args()
    if args.write:
        VECTORS.write_text(render(build_table()), encoding="utf-8")
        DRAW.write_text(render_draw(draw_rows(*COMMITTED_DRAW)), encoding="utf-8")
        return check()
    if args.fuzz:
        return fuzz(args.fuzz, args.seed, args.out)
    return check()


if __name__ == "__main__":
    raise SystemExit(main())
