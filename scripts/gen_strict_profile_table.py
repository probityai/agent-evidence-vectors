"""Write the tables that hold the Go readers to CPython's reading of JSON, from CPython itself.

    python3 scripts/gen_strict_profile_table.py --write    write every table
    python3 scripts/gen_strict_profile_table.py --check    exit 1 when a committed table is stale

``corpusreaders/testdata/number-semantics.json`` holds number literals and pairs of them with
CPython's answers: whether the value is an int, what ``float()`` makes of it (or that it raises
OverflowError), and ``==`` and ``<`` between two values. ``corpusreaders/pynumber.go`` is held to
it by ``pynumber_internal_test.go``. Every answer is computed here by the interpreter that runs
this script, so the table is CPython's, never a hand-written belief about it.
"""

from __future__ import annotations

import gzip
import json
import random
import struct
import sys
from pathlib import Path
from typing import Any

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "packaging"))

from agent_evidence_vectors import strictjson  # noqa: E402

NUMBERS = REPO / "corpusreaders" / "testdata" / "number-semantics.json"
PROFILE = REPO / "corpusreaders" / "testdata" / "strict-json-profile.json"
FUZZ = REPO / "corpusreaders" / "testdata" / "strict-json-fuzz.jsonl.gz"
BS = chr(92)
FUZZ_SEED = 20261202
FUZZ_CASES = 3000

#: Rows the profile table owes beyond its hand-written ones: name, text, why.
OWED_ROWS = [
    ("array of one 309-digit integer", "[" + "9" * 309 + "]", "309 digits is past a double"),
    ("array of one 640-digit integer", "[" + "9" * 640 + "]", "the longest integer admitted"),
    ("member of 400 digits", '{"a":' + "9" * 400 + "}", "an integer reads exactly"),
    ("integers around 2^53", "[9007199254740993, 9007199254740992]", "exact, not doubles"),
    ("one and one point zero", "[1, 1.0]", "an int and a float stay two kinds"),
    ("signed zeros", "[-0, 0, -0.0, 0.0]", "-0 is the integer 0, -0.0 a float"),
    ("one e two and a hundred", "[1e2, 100]", "a float and an int stay two kinds"),
    ("true and one", "[true, 1]", "a boolean is not an integer in a canonical form"),
    ("smallest subnormal", "[2.5e-324]", "a float that rounds to the smallest subnormal"),
    ("largest double", "[1.7976931348623157e308]", "the largest finite double"),
    ("fraction past a double", "[123456789012345678901234567890.5]", "a float, rounded"),
]  # fmt: skip

_P53 = 2**53
_MAX_DOUBLE_INT = 2**1024 - 2**970

#: Literals as a JSON text spells them: the neighbours of 2^53, 2^63 and 2^64, the largest
#: double and the integers that round to it or past it, the overflow tie, a 309-digit integer,
#: the profile's 640-digit bound, the float spellings of the same values, and the booleans.
LITERALS = [
    "0", "-0", "1", "-1", "2",
    str(_P53 - 1), str(_P53), str(_P53 + 1), str(-(_P53 + 1)),
    str(2**63 - 1), str(2**63), str(2**64),
    str(_MAX_DOUBLE_INT), str(_MAX_DOUBLE_INT + 2**969 - 1), str(_MAX_DOUBLE_INT + 2**969),
    str(2**1024), "9" * 309, "-" + "9" * 309, "9" * 640,
    "0.0", "-0.0", "1.0", "1e2", "1E2", "100.0", "2.5", "0.1",
    "9007199254740992.0", "9007199254740993.0", "9007199254740993e0",
    "1.7976931348623157e308", "2.5e-324", "5e-324", "1e-400",
    "123456789012345678901234567890.5",
    "true", "false",
]  # fmt: skip


def _bits(value: float) -> str:
    return struct.pack(">d", value).hex()


def numbers_table() -> dict[str, Any]:
    values = {text: strictjson.loads(text) for text in LITERALS}
    rows = []
    for text, value in values.items():
        row: dict[str, Any] = {"literal": text}
        if isinstance(value, bool):
            row["kind"] = "bool"
        else:
            row["kind"] = "int" if isinstance(value, int) else "float"
            try:
                row["float"] = _bits(float(value))
            except OverflowError:
                row["float"] = None
        rows.append(row)
    pairs = []
    for a in LITERALS:
        for b in LITERALS:
            va, vb = values[a], values[b]
            pair: dict[str, Any] = {"a": a, "b": b, "eq": va == vb}
            if not isinstance(va, bool) and not isinstance(vb, bool):
                pair["lt"] = va < vb
            pairs.append(pair)
    return {
        "about": (
            "CPython's reading of JSON number literals, written by "
            "scripts/gen_strict_profile_table.py from the interpreter that ran it: per literal "
            "its kind (int, float, bool) and float() as IEEE-754 bits (null: OverflowError); "
            "per pair == and, for two numbers, <. Held by corpusreaders/pynumber_internal_test.go."
        ),
        "python": sys.version.split()[0],
        "values": rows,
        "pairs": pairs,
    }


def _render(table: dict[str, Any]) -> str:
    body = {k: v for k, v in table.items() if k != "python"}
    return json.dumps(body, indent=1, sort_keys=True) + "\n"


def _outcome(data: bytes) -> tuple[bool, str | None]:
    """Whether strictjson.loads admits the bytes, and the canonical form of what it reads."""
    try:
        return True, strictjson.canonical(strictjson.loads(data))
    except strictjson.NotStrictJson:
        return False, None


def profile_table() -> dict[str, Any]:
    """The committed table with the owed rows added and every admitted row's value written."""
    table = json.loads(PROFILE.read_text(encoding="utf-8"))
    have = {case["name"] for case in table["cases"]}
    for name, text, why in OWED_ROWS:
        if name not in have:
            row = {"name": name, "hex": text.encode().hex(), "accepted": True, "why": why}
            table["cases"].append({**row, "depth_waived_accepted": True})
    for case in table["cases"]:
        data = bytes.fromhex(case["hex"])
        admitted, value = _outcome(data)
        if admitted != case["accepted"]:
            raise SystemExit(f"{case['name']}: the table says accepted={case['accepted']}, "
                             f"strictjson.loads says {admitted}")
        try:
            strictjson.loads(data, max_depth=strictjson.WAIVED_MAX_DEPTH)
            waived = True
        except strictjson.NotStrictJson:
            waived = False
        if waived != case["depth_waived_accepted"]:
            raise SystemExit(f"{case['name']}: depth_waived_accepted disagrees with the reader")
        if value is None:
            case.pop("value", None)
        else:
            case["value"] = value
    return table


def _literal(rng: random.Random) -> str:
    kind = rng.randrange(9)
    if kind == 0:
        return str(rng.randrange(-1000, 1000))
    if kind == 1:
        digits = rng.choice([1, 15, 16, 17, 18, 19, 20, 309, 310, 400, 639, 640, 641, 700])
        return rng.choice(["", "-"]) + str(rng.randrange(1, 10)) + "".join(
            rng.choice("0123456789") for _ in range(digits - 1)
        )
    if kind == 2:
        return str(rng.choice([2**53, 2**63, 2**64]) + rng.randrange(-2, 3))
    if kind == 3:
        return rng.choice(["1.0", "-0.0", "0.5", "2.5e-324", "1e-400", "123456789.123456789"])
    if kind == 4:
        return rng.choice(["1e308", "1.7976931348623157e308", "1.7976931348623158e308",
                           "1.7976931348623159e308", "1.8e308", "1e400", "-1e999", "1E+309"])
    if kind == 5:
        return f"{rng.randrange(1, 10)}e{rng.randrange(-400, 400)}"
    if kind == 6:
        return rng.choice(["true", "false", "null"])
    if kind == 7:
        escaped = [BS + "u00e9", BS + "ud800", BS + "ud83d" + BS + "ude00", BS + "udc00x"]
        return '"' + rng.choice(["", "a", *escaped]) + '"'
    return rng.choice(["NaN", "Infinity", "-Infinity"]) if rng.randrange(8) == 0 else "1"


def _text(rng: random.Random, depth: int) -> str:
    if rng.randrange(40) == 0:  # nesting well past the bounds, now and then
        chain = rng.choice([120, 128, 129, 130, 200, 511, 512, 513, 600])
        return "[" * chain + _literal(rng) + "]" * chain
    if depth > 3 or rng.randrange(3) == 0:
        return _literal(rng)
    if rng.randrange(2):
        return "[" + ",".join(_text(rng, depth + 1) for _ in range(rng.randrange(4))) + "]"
    pool = ["a", "b", "c", BS + "u0061", BS + "ud800"]
    names = [rng.choice(pool) for _ in range(rng.randrange(4))]
    return "{" + ",".join(f'"{n}":{_text(rng, depth + 1)}' for n in names) + "}"


def fuzz_lines() -> list[str]:
    rng = random.Random(FUZZ_SEED)
    lines = []
    for _ in range(FUZZ_CASES):
        data = _text(rng, 0).encode()
        admitted, value = _outcome(data)
        lines.append(json.dumps({"hex": data.hex(), "value": value if admitted else None}))
    return lines


def _fuzz_text() -> bytes:
    return ("\n".join(fuzz_lines()) + "\n").encode()


def _fuzz_bytes() -> bytes:
    # mtime 0 keeps the gzip bytes the same on every run. The header's operating-system byte
    # (offset 9) is 3 (Unix) before CPython 3.14 and 255 (unknown) from it, so it is pinned.
    blob = bytearray(gzip.compress(_fuzz_text(), mtime=0))
    blob[9] = 0xFF
    return bytes(blob)


def _fuzz_is_current() -> bool:
    """Whether the committed file holds the lines the generator writes.

    The check compares the decompressed lines, never the compressed bytes: the deflate stream
    is the zlib build's, which differs between interpreters, and nothing reads it but a
    decompressor.
    """
    if not FUZZ.exists():
        return False
    try:
        return gzip.decompress(FUZZ.read_bytes()) == _fuzz_text()
    except (OSError, EOFError):
        return False


TABLES = {NUMBERS: numbers_table}


def main(argv: list[str]) -> int:
    if argv not in (["--write"], ["--check"]):
        print(__doc__)
        return 2
    stale = []
    for path, build in {**TABLES, PROFILE: profile_table}.items():
        text = _render(build()) if path != PROFILE else json.dumps(build(), indent=2) + "\n"
        if argv == ["--write"]:
            path.write_text(text, encoding="utf-8")
        elif not path.exists() or path.read_text(encoding="utf-8") != text:
            stale.append(path.relative_to(REPO).as_posix())
    if argv == ["--write"]:
        FUZZ.write_bytes(_fuzz_bytes())
    elif not _fuzz_is_current():
        stale.append(FUZZ.relative_to(REPO).as_posix())
    for name in stale:
        print(f"stale: {name}; run scripts/gen_strict_profile_table.py --write")
    return 1 if stale else 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
