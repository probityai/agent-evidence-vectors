"""Join the Python and Go halves of one census written by census.py and cmd/census.

    python3 scripts/census/census_join.py CENSUS

Prints the agreement counts per pair of line kinds and one line per disagreement, and exits 1
when the two languages read any file, payload or network spelling differently:

* PARSE and GOPARSE: the same admission for every file;
* PYVALUE and GOVALUE: the same canonical value for every file both admit;
* PAYLOAD and GOPAYLOAD: the same decision and reason for every verification-fee payload;
* NETWORK and GONETWORK: the same identifier for every spelling and column.
"""

from __future__ import annotations

import sys
from collections import Counter
from pathlib import Path

_PAIRS = (
    ("PARSE", "GOPARSE", 2),
    ("PYVALUE", "GOVALUE", 2),
    ("PAYLOAD", "GOPAYLOAD", 2),
    ("NETWORK", "GONETWORK", 3),
)


def _read(census: dict[tuple[str, ...], str] | str | Path) -> dict[tuple[str, ...], str]:
    if isinstance(census, dict):
        return census
    out: dict[tuple[str, ...], str] = {}
    widths = {kind: width for py, go, width in _PAIRS for kind in (py, go)}
    for line in Path(census).read_text(encoding="utf-8", errors="replace").splitlines():
        fields = line.split(" ")
        width = widths.get(fields[0])
        if width is not None and len(fields) > width:
            out[tuple(fields[:width])] = " ".join(fields[width:])
    return out


def join(census: dict[tuple[str, ...], str] | str | Path) -> list[str]:
    """One line per disagreement between the two languages."""
    lines = _read(census)
    red: list[str] = []
    for py, go, _ in _PAIRS:
        py_keys = {k[1:]: v for k, v in lines.items() if k[0] == py}
        go_keys = {k[1:]: v for k, v in lines.items() if k[0] == go}
        for key in sorted(set(py_keys) | set(go_keys)):
            if py == "PYVALUE" and (key not in py_keys or key not in go_keys):
                continue  # a value is read only where both admit; PARSE compares admission
            if py_keys.get(key) != go_keys.get(key):
                said = f"python {py_keys.get(key)} go {go_keys.get(key)}"
                red.append(f"{py}/{go} {' '.join(key)}: {said}")
    return red


def counts(census: dict[tuple[str, ...], str]) -> dict[str, Counter[tuple[str | None, str | None]]]:
    out: dict[str, Counter[tuple[str | None, str | None]]] = {}
    for py, go, _ in _PAIRS:
        py_keys = {k[1:]: v for k, v in census.items() if k[0] == py}
        go_keys = {k[1:]: v for k, v in census.items() if k[0] == go}
        values = py == "PYVALUE"
        out[f"{py}/{go}"] = Counter(
            (
                "value" if values and k in py_keys else py_keys.get(k),
                "value" if values and k in go_keys else go_keys.get(k),
            )
            for k in set(py_keys) | set(go_keys)
        )
    return out


def main(argv: list[str]) -> int:
    if len(argv) != 1:
        print(__doc__)
        return 2
    census = _read(argv[0])
    for pair, tally in counts(census).items():
        print(pair, sum(tally.values()), dict(sorted(tally.items(), key=str)))
    red = join(census)
    for line in red:
        print("DIFF", line)
    print(f"JOIN {'agree' if not red else 'differ'} differences={len(red)}")
    return 1 if red else 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
