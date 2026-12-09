"""The DNS-AID RRset rule, as an oracle: one SVCB record per published agent protocol.

    python3 corpora/vectors-dns-aid-rrset-v01/check_vectors.py <case.json>
        judge one member; the last stdout line is the rail report; exit 0 valid, 1 invalid
    python3 corpora/vectors-dns-aid-rrset-v01/check_vectors.py
        judge every member against MANIFEST.json; exit 0 when all agree

A record's agent protocol is its `proto` value when that member is present (the
newer draft's shape: alpn carries the transports), even when it is empty, and
otherwise every alpn token that is not a transport (the earlier draft's example
records: alpn=mcp,h2,h3). Each of the two is a comma-separated string or a list
of strings (RFC 9460 7.1.1 defines alpn as a list of ids), and alpn is read
whenever it is present, so a malformed alpn beside a proto is refused too. A
string is split on commas only and an empty token names nothing; a space stays
part of a token, so "mcp, h2" names mcp and " h2", two protocols. Tokens compare
exactly: "MCP" is not mcp, and "H2" is no transport. A repeat is a second name:
"mcp,mcp" and ["mcp", "mcp"] name two protocols, while the published list is a
set, so a published ["mcp", "mcp"] is the one protocol mcp. Any other shape, a
published list that is not strings, a published name that is empty, or a member
file that is not strict I-JSON is rrset-malformed: a verdict, never an exception.
Strict I-JSON refuses a name repeated exactly or under Unicode simple case
folding, as Go's strings.EqualFold compares, read from one table written from
Go's unicode.SimpleFold (so the long s and the Kelvin sign fold but the sharp s
is never ss), NaN, Infinity, a number that overflows a double, and a lone
surrogate or a noncharacter in a name or a string: Go reads a lone surrogate
escape as U+FFFD, so "z\\ud800" and "z\\udc00" are one name twice there. A
conforming RRset has exactly one record per published protocol and no record
that names none or two. Reading the raw alpn string as the protocol set, which
an earlier oracle did, fails both drafts' own example RRsets; the controls here
hold them.
"""

from __future__ import annotations

import json
import sys
from collections import Counter
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "packaging"))
from agent_evidence_vectors import simplefold, strictjson  # noqa: E402

ROOT = Path(__file__).resolve().parent
TRANSPORTS = {"h2", "h3", "http/1.1", "h2c"}


class Malformed(Exception):
    """A member shape the rule cannot be read over: the verdict is rrset-malformed."""


def tokens(value: Any) -> list[str]:
    if isinstance(value, str):
        return [p for p in value.split(",") if p]
    if isinstance(value, list) and all(isinstance(p, str) for p in value):
        return [p for p in value if p]
    raise Malformed(f"{value!r} is neither a comma-separated string nor a list of strings")


def agent_protocols(record: Any) -> list[str]:
    if not isinstance(record, dict) or not isinstance(record.get("params", {}), dict):
        raise Malformed("a record is not an object with a params object")
    params = record.get("params", {})
    alpn = tokens(params["alpn"]) if "alpn" in params else []  # read, and so shape-checked
    if "proto" in params:
        return tokens(params["proto"])
    return [p for p in alpn if p not in TRANSPORTS]


#: A name as encoding/json matches it to a struct field: Unicode SIMPLE case folding, one
#: character for one (Go's strings.EqualFold), from the table Go writes from
#: unicode.SimpleFold, never from this interpreter's Unicode database.
simple_fold = simplefold.simple_fold


def _no_folded_repeat(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    """A name given twice in one object under Unicode case folding ("alpn" and "ALPN", the
    long s U+017F beside s): a case-folding last-wins reader (a Go struct decode) reads
    the second, this reader the exact name, so the two would judge two RRsets."""
    seen: dict[str, str] = {}
    for name, _ in pairs:
        if simple_fold(name) in seen:
            raise Malformed(f"names {seen[simple_fold(name)]!r} and then {name!r}")
        seen[simple_fold(name)] = name
    return dict(pairs)


def load_case(raw: bytes) -> Any:
    """The member file read strictly: a name repeated exactly or in another letter case,
    NaN, Infinity, a number that overflows a double, a lone surrogate or a noncharacter, bytes
    that are not UTF-8 or nesting too deep for the parser come back as Malformed, never a
    crash."""
    try:
        text = raw.decode("utf-8")
        if strictjson.too_deep(text):  # one bound on every interpreter
            return Malformed(f"nests deeper than {strictjson.MAX_DEPTH}")
        case = strictjson.loads(text)
        json.loads(
            text,
            object_pairs_hook=_no_folded_repeat,
            parse_constant=strictjson.refuse_constant,
            parse_int=strictjson.refuse_overflowing_int,
        )
    except (UnicodeDecodeError, strictjson.NotStrictJson, ValueError, RecursionError) as exc:
        return Malformed(str(exc))
    except Malformed as exc:
        return exc
    if not strictjson.scalar_text_throughout(case):
        return Malformed("a name or string holds a lone surrogate or a noncharacter (RFC 7493 2.1)")
    return case


def findings(case: dict[str, Any]) -> list[str]:
    codes: set[str] = set()
    per = [agent_protocols(r) for r in case.get("rrset") or []]
    if any(len(p) == 0 for p in per):
        codes.add("record-names-no-protocol")
    if any(len(p) > 1 for p in per):
        codes.add("record-names-two-protocols")
    counts = Counter(p[0] for p in per if len(p) == 1)
    published = set(case.get("published") or [])
    if any(n > 1 for n in counts.values()):
        codes.add("protocol-record-duplicated")
    if published - set(counts) - {q for p in per if len(p) > 1 for q in p}:
        codes.add("protocol-record-missing")
    if set(counts) - published:
        codes.add("protocol-record-unexpected")
    return sorted(codes)


def report(case: Any) -> dict[str, Any]:
    malformed = {"codes": ["rrset-malformed"], "verdict": "invalid"}
    if not isinstance(case, dict) or not isinstance(case.get("rrset"), list):
        return malformed
    published = case.get("published", [])
    if not isinstance(published, list) or not all(isinstance(p, str) and p for p in published):
        return malformed  # an empty published name names no protocol a record could carry
    try:
        codes = findings(case)
    except Malformed:
        return malformed
    return {"codes": codes, "verdict": "invalid" if codes else "valid"}


def main(argv: list[str]) -> int:
    if argv:
        try:
            raw = Path(argv[0]).read_bytes()
        except OSError as exc:  # no member to judge: neither valid nor invalid
            print(f"cannot read {argv[0]}: {exc.strerror or exc}", file=sys.stderr)
            return 2
        rep = report(load_case(raw))
        print(json.dumps(rep, sort_keys=True))
        return 0 if rep["verdict"] == "valid" else 1
    manifest = strictjson.loads((ROOT / "MANIFEST.json").read_text(encoding="utf-8"))
    bad = 0
    for entry in manifest["vectors"]:
        got = report(load_case((ROOT / entry["file"]).read_bytes()))
        want = {k: entry["expected"][k] for k in ("codes", "verdict")}
        if got != want:
            bad += 1
            print(f"FAIL {entry['id']}: {got}, manifest {want}")
    print(
        f"{len(manifest['vectors']) - bad} of {len(manifest['vectors'])} members behave as "
        "MANIFEST.json declares"
    )
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
