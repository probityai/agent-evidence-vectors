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

import json
import struct
import sys
from pathlib import Path
from typing import Any

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "packaging"))

from agent_evidence_vectors import strictjson  # noqa: E402

NUMBERS = REPO / "corpusreaders" / "testdata" / "number-semantics.json"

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


TABLES = {NUMBERS: numbers_table}


def main(argv: list[str]) -> int:
    if argv not in (["--write"], ["--check"]):
        print(__doc__)
        return 2
    stale = []
    for path, build in TABLES.items():
        text = _render(build())
        if argv == ["--write"]:
            path.write_text(text, encoding="utf-8")
        elif not path.exists() or path.read_text(encoding="utf-8") != text:
            stale.append(path.relative_to(REPO).as_posix())
    for name in stale:
        print(f"stale: {name}; run scripts/gen_strict_profile_table.py --write")
    return 1 if stale else 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
