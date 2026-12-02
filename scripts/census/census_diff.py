"""Compare two censuses written by census.py and cmd/census.

    python3 scripts/census/census_diff.py BASE AFTER [--rules]

Prints every key whose reading changed, grouped by line kind. With ``--rules`` it also
applies the acceptance rules of a reader change, and exits 1 when one is broken:

1. PARSE and GOPARSE: no existing file changes admission.
2. PYVALUE and GOVALUE agree on every file both languages admit in AFTER.
3. READER: no existing member's Python verdict changes; new members are listed.
4. GOREADER: every change is listed for its explanation (it is a reading, not a verdict this
   tool can grade), and so is a new member.
5. PAYLOAD and GOPAYLOAD agree on every payload in AFTER; the changed payloads are listed.
6. NETWORK and GONETWORK: no existing reading changes, and the two agree in AFTER.
"""

from __future__ import annotations

import sys
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from census_join import join  # noqa: E402

Key = tuple[str, ...]

_WIDTH = {
    "PARSE": 2,
    "GOPARSE": 2,
    "PYVALUE": 2,
    "GOVALUE": 2,
    "READER": 3,
    "GOREADER": 3,
    "PAYLOAD": 2,
    "GOPAYLOAD": 2,
    "NETWORK": 3,
    "GONETWORK": 3,
}


def load(path: str | Path) -> dict[Key, str]:
    """Every census line as (kind, key fields...) -> the rest of the line."""
    out: dict[Key, str] = {}
    for line in Path(path).read_text(encoding="utf-8", errors="replace").splitlines():
        fields = line.split(" ")
        width = _WIDTH.get(fields[0])
        if width is None or len(fields) <= width:
            continue
        out[tuple(fields[:width])] = " ".join(fields[width:])
    return out


Change = tuple[Key, str | None, str | None]


def changes(base: dict[Key, str], after: dict[Key, str]) -> list[Change]:
    keys = sorted(set(base) | set(after))
    return [(k, base.get(k), after.get(k)) for k in keys if base.get(k) != after.get(k)]


def rules(base: dict[Key, str], after: dict[Key, str]) -> list[str]:
    """The broken acceptance rules, one line each; empty when every rule holds."""
    red: list[str] = []
    for key, was, now in changes(base, after):
        kind = key[0]
        if kind in ("PARSE", "GOPARSE", "READER", "NETWORK", "GONETWORK") and was is not None:
            red.append(f"rule {_RULE[kind]}: {' '.join(key)}: {was} -> {now}")
    red.extend(f"rule {line}" for line in join(after))
    return red


_RULE = {"PARSE": 1, "GOPARSE": 1, "READER": 3, "NETWORK": 6, "GONETWORK": 6}


def main(argv: list[str]) -> int:
    with_rules = "--rules" in argv
    paths = [a for a in argv if a != "--rules"]
    if len(paths) != 2:
        print(__doc__)
        return 2
    base, after = load(paths[0]), load(paths[1])
    changed = changes(base, after)
    print("keys", len(base), len(after))
    print("changed", len(changed), dict(sorted(Counter(k[0] for k, _, _ in changed).items())))
    for key, was, now in changed:
        print(" ".join(key), ":", was, "->", now)
    if not with_rules:
        return 0
    red = rules(base, after)
    for line in red:
        print("RED", line)
    print(f"RULES {'ok' if not red else 'red'} broken={len(red)}")
    return 1 if red else 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
