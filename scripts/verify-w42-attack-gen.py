"""Write the differential fixtures the Go attack test reads.

Run from the repository root: ``python scripts/verify-w42-attack-gen.py <outdir>``.
It writes keys.jsonl, sigs.jsonl and records.jsonl. Each line carries what the Python
reference reader answers; corpusreaders/verify_w42_attack_test.go asks the Go readers
the same question and fails on any difference.

A record line carries the record's exact bytes as hex, never as a JSON string: a string
cannot carry invalid UTF-8, a UTF-8-encoded surrogate or a UTF-16 document, and the Go
side's JSON decoder would rewrite a lone surrogate escape before the reader saw it. The
answer is the reader's own bytes-to-decision entry (``decide_bytes``), the function
``verify`` calls after it reads a file; the Go test calls the Go twin of that entry. So
neither half of the harness decodes a record by itself, and a change to either reader's
front end reaches the comparison. This file parses corpus members with :mod:`json` only
to build mutants of them; no answer comes from that parse.
"""

from __future__ import annotations

import copy
import functools
import hashlib
import importlib.util
import json
import random
import sys
import unicodedata
from collections.abc import Callable, Iterator
from pathlib import Path
from types import ModuleType
from typing import Any, TextIO

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "packaging"))
import run_vectors as rail  # noqa: E402
from agent_evidence_vectors import assurancelevels as al  # noqa: E402
from agent_evidence_vectors import destexchange as de  # noqa: E402
from agent_evidence_vectors import holderbound as hb  # noqa: E402
from agent_evidence_vectors import strictjson  # noqa: E402

Json = Any  # a decoded JSON value: dict, list, str, int, float, bool or None
Path_ = tuple[str | int, ...]
Edit = Callable[[dict[str, Any], dict[str, Any]], None]
Point = tuple[int, int, int, int]

rail.ed25519_verify = functools.lru_cache(maxsize=None)(rail.ed25519_verify)

CAP_PLAIN = 260
CAP_DEEP = 160


def load(name: str, path: Path) -> ModuleType:
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise ImportError(f"cannot load {path}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


hb_gen = load("hb_gen", ROOT / "corpora/vectors-holder-bound-credential/gen_vectors.py")
de_gen = load("de_gen", ROOT / "corpora/vectors-destination-narrowed-exchange/gen_vectors.py")
DE_TRUST = de.load_trust(ROOT / "corpora/vectors-destination-narrowed-exchange/TRUST.json")

SCALARS: list[Json] = [
    None,
    0,
    1,
    -1,
    10**30,
    -(10**30),
    1.5,
    1.0,
    True,
    False,
    "",
    " ",
    "x",
    [],
    {},
    "0",
    "é",
]
STRING_EDITS: list[Callable[[str], str]] = [
    lambda s: s + " ",
    lambda s: " " + s,
    lambda s: s + " ",
    lambda s: " " + s,
    lambda s: s + "\x1c",
    lambda s: s + "\x85",
    lambda s: s + "\n",
    lambda s: s.upper(),
    lambda s: s.swapcase(),
    lambda s: s[:-1],
    lambda s: s + "A",
    lambda s: unicodedata.normalize("NFD", s + "é"),
    lambda s: s.replace("a", "а", 1),
]


def paths(node: Json, prefix: Path_ = ()) -> Iterator[Path_]:
    yield prefix
    if isinstance(node, dict):
        for k, v in node.items():
            yield from paths(v, prefix + (k,))
    elif isinstance(node, list):
        for i, v in enumerate(node):
            yield from paths(v, prefix + (i,))


def get(root: Json, path: Path_) -> Json:
    for p in path:
        root = root[p]
    return root


def put(root: Json, path: Path_, value: Json) -> Json:
    root = copy.deepcopy(root)
    if not path:
        return value
    parent = get(root, path[:-1])
    parent[path[-1]] = value
    return root


def delete(root: Json, path: Path_) -> Json:
    root = copy.deepcopy(root)
    parent = get(root, path[:-1])
    del parent[path[-1]]
    return root


def edits_for(node: Json) -> list[tuple[str, Json]]:
    out: list[tuple[str, Json]] = [("set", v) for v in SCALARS]
    if isinstance(node, str):
        out += [("set", f(node)) for f in STRING_EDITS]
    if isinstance(node, int) and not isinstance(node, bool):
        out += [
            ("set", node + 1),
            ("set", node - 1),
            ("set", -node),
            ("set", node + 10**20),
            ("set", float(node)),
        ]
    if isinstance(node, list) and node:
        out += [
            ("set", node[:-1]),
            ("set", node + [copy.deepcopy(node[0])]),
            ("set", list(reversed(node))),
        ]
    if isinstance(node, dict):
        out += [("set", {**node, "extra": 1})]
    return out


def mutants(record: Json, rng: random.Random, cap: int) -> Iterator[Json]:
    plan: list[tuple[Path_, tuple[str, Json]]] = []
    for path in paths(record):
        node = get(record, path)
        if path:
            plan.append((path, ("del", None)))
        for edit in edits_for(node):
            plan.append((path, edit))
    rng.shuffle(plan)
    for path, (kind, value) in plan[:cap]:
        try:
            yield delete(record, path) if kind == "del" else put(record, path, value)
        except (KeyError, IndexError, TypeError):
            continue


def compact(value: Json) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode()


def b64(data: bytes) -> str:
    return hb.b64url(data)


def unb64(text: str) -> bytes:
    return hb.unb64url(text) or b""


HOLDER_SEED = hashlib.sha256(b"holder-bound-credential/v1 test key holder").digest()


def resign(record: Json, index: int, edit: Edit) -> Json:
    """Decode presentation ``index``, mutate its header and claims, sign with the holder."""
    record = copy.deepcopy(record)
    proof = record["presentations"][index]["proof"]
    head = json.loads(unb64(proof["protected"]))
    body = json.loads(unb64(proof["payload"]))
    edit(head, body)
    protected, payload = b64(compact(head)), b64(compact(body))
    sig = rail.ed25519_sign(HOLDER_SEED, f"{protected}.{payload}".encode("ascii"))
    record["presentations"][index]["proof"] = {
        "protected": protected,
        "payload": payload,
        "signature": b64(sig),
    }
    return record


def judge(suite: str, body: bytes) -> dict[str, str]:
    """The Python reader's answer for one record's bytes, through the reader's own entry."""
    try:
        if suite == "hbc":
            return hb.decide_bytes(body)
        if suite == "ial":
            return al.decide_bytes(body)
        return de.decide_bytes(body, DE_TRUST)
    except Exception as exc:  # a crash is itself an answer the Go side must not match silently
        return {"decision": "PYCRASH", "reason": type(exc).__name__}


def emit(out: TextIO, suite: str, body: bytes, tag: str) -> None:
    answer = judge(suite, body)
    out.write(json.dumps({"suite": suite, "tag": tag, "hex": body.hex(), **answer}) + "\n")


# ---- key differential -------------------------------------------------------------------

P, L = rail._P, rail._L


def small_order_points() -> dict[bytes, Point]:
    found: dict[bytes, Point] = {}
    rng = random.Random("torsion")
    while len(found) < 8:
        y = rng.randrange(2, P)
        pt = rail._pt_decompress(y.to_bytes(32, "little"))
        if pt is None:
            continue
        t = rail._pt_mul(L, pt)
        found[rail._pt_compress(t)] = t
    return found


def signflip(raw: bytes) -> bytes:
    flipped = bytearray(raw)
    flipped[31] ^= 0x80
    return bytes(flipped)


def decompress(raw: bytes) -> Point:
    """The point ``raw`` encodes; the generator only decompresses keys it made, so a key
    that is not a point is a bug in this file."""
    point = rail._pt_decompress(raw)
    if point is None:
        raise ValueError(f"{raw.hex()} is not a point of the curve")
    return point


def honest_key_cases(torsion: dict[bytes, Point]) -> Iterator[tuple[bytes, str]]:
    for i in range(6):
        raw = rail.ed25519_public_key(hashlib.sha256(f"k{i}".encode()).digest())
        yield raw, "honest"
        yield signflip(raw), "honest-signflip"
        point = decompress(raw)
        for t in torsion.values():
            yield rail._pt_compress(rail._pt_add(point, t)), "mixed"
        for bit in range(0, 256, 17):
            mutated = bytearray(raw)
            mutated[bit // 8] ^= 1 << (bit % 8)
            yield bytes(mutated), f"bitflip-{bit}"


def edge_key_cases() -> Iterator[tuple[bytes, str]]:
    for y in [*range(0, 20), P - 1, P - 2, P - 19]:
        for sign in (0, 1):
            yield (y | (sign << 255)).to_bytes(32, "little"), f"y={y}"
            if y + P < (1 << 255):
                yield ((y + P) | (sign << 255)).to_bytes(32, "little"), f"y+p={y}"
    yield ((1 << 256) - 1).to_bytes(32, "little"), "all-ones"
    yield ((1 << 255) - 1).to_bytes(32, "little"), "2^255-1"
    yield bytes(32), "zero"
    yield bytes(31), "short"
    yield bytes(33), "long"


def key_cases() -> dict[bytes, str]:
    cases: dict[bytes, str] = {}
    torsion = small_order_points()
    for raw in torsion:
        cases.setdefault(raw, "torsion")
        cases.setdefault(signflip(raw), "torsion-signflip")
    for raw, tag in [*edge_key_cases(), *honest_key_cases(torsion)]:
        cases.setdefault(raw, tag)
    rng = random.Random("random-keys")
    for _ in range(600):
        cases.setdefault(rng.randbytes(32), "random")
    # points of the curve found by y scan, to hit both square-root branches and the sign bit
    for y in range(2, 200):
        for sign in (0, 1):
            cases.setdefault((y | (sign << 255)).to_bytes(32, "little"), f"scan-{y}")
    return cases


def write_keys(path: Path) -> None:
    with path.open("w") as out:
        for raw, tag in key_cases().items():
            line = {"hex": raw.hex(), "tag": tag, "ok": bool(hb._prime_order(raw))}
            out.write(json.dumps(line) + "\n")


def write_sigs(path: Path) -> None:
    seed = hashlib.sha256(b"sig-differential").digest()
    pub = rail.ed25519_public_key(seed)
    msg = b"message to sign"
    sig = rail.ed25519_sign(seed, msg)
    r, s = sig[:32], int.from_bytes(sig[32:], "little")
    cases = {"honest": (pub, msg, sig)}
    cases["s+L"] = (pub, msg, r + ((s + L) % (1 << 256)).to_bytes(32, "little"))
    cases["s+2L"] = (pub, msg, r + ((s + 2 * L) % (1 << 256)).to_bytes(32, "little"))
    cases["s=L"] = (pub, msg, r + L.to_bytes(32, "little"))
    cases["s=0"] = (pub, msg, r + bytes(32))
    cases["s-1"] = (pub, msg, r + ((s - 1) % L).to_bytes(32, "little"))
    cases["msg2"] = (pub, msg + b"!", sig)
    cases["short"] = (pub, msg, sig[:63])
    cases["long"] = (pub, msg, sig + b"\x00")
    ry = int.from_bytes(r, "little") & ((1 << 255) - 1)
    cases["R-signflip"] = (pub, msg, bytes(r[:31]) + bytes([r[31] ^ 0x80]) + sig[32:])
    cases["R-identity"] = (pub, msg, (1).to_bytes(32, "little") + sig[32:])
    cases["R-order2"] = (pub, msg, (P - 1).to_bytes(32, "little") + sig[32:])
    ry_p = (ry + P) if ry + P < (1 << 255) else ry
    cases["R-y+p"] = (pub, msg, ry_p.to_bytes(32, "little") + sig[32:])
    cases["zero-sig"] = (pub, msg, bytes(64))
    for t in small_order_points():
        moved = rail._pt_compress(rail._pt_add(decompress(r), decompress(t)))
        cases[f"R+T-{t.hex()[:6]}"] = (pub, msg, moved + sig[32:])
    for i in range(0, 256, 5):
        mutated = bytearray(sig)
        mutated[i // 8] ^= 1 << (i % 8)
        cases[f"sigbit-{i}"] = (pub, msg, bytes(mutated))
    with path.open("w") as out:
        for tag, (k, m, sg) in cases.items():
            out.write(
                json.dumps(
                    {
                        "tag": tag,
                        "key": k.hex(),
                        "msg": m.hex(),
                        "sig": sg.hex(),
                        "ok": bool(rail.ed25519_verify(k, m, sg)),
                    }
                )
                + "\n"
            )


# ---- record differential ----------------------------------------------------------------

ALGS: list[Json] = [
    None,
    5,
    True,
    ["none"],
    {},
    "none",
    "NONE",
    "nOnE",
    "None",
    "HS256",
    "hs256",
    "hS",
    "hß",
    "Hß256",
    "hſ256",
    "ſhs",
    "EdDSA",
    "eddsa",
    "EdDSA ",
    "ES256",
    "RS256",
    "",
    " none",
]
TYPS: list[Json] = [None, 5, "dpop+jwt", "DPoP+JWT", "dpop+jwt ", "JWT", ""]
WEAK = [
    (1).to_bytes(32, "little"),
    (P - 1).to_bytes(32, "little"),
    bytes(32),
    (P).to_bytes(32, "little"),
    (1 | (1 << 255)).to_bytes(32, "little"),
    ((P - 1) | (1 << 255)).to_bytes(32, "little"),
    (1 + P).to_bytes(32, "little"),
]


def head_set(key: str, value: Json) -> Edit:
    """Set a header member; None removes it."""

    def edit(head: dict[str, Any], _claims: dict[str, Any]) -> None:
        if value is None:
            head.pop(key, None)
        else:
            head[key] = value

    return edit


def claims_set(key: str, value: Json) -> Edit:
    """Set a claims member, None included (it becomes JSON null)."""

    def edit(_head: dict[str, Any], claims: dict[str, Any]) -> None:
        claims[key] = value

    return edit


def claims_drop(key: str) -> Edit:
    def edit(_head: dict[str, Any], claims: dict[str, Any]) -> None:
        claims.pop(key, None)

    return edit


def header_edits(holder: dict[str, str]) -> list[Edit]:
    x = holder["x"]
    edits = [head_set("alg", alg) for alg in ALGS] + [head_set("typ", typ) for typ in TYPS]
    edits += [head_set("jwk", {**holder, "x": b64(raw)}) for raw in WEAK]
    bad_x = [x + "=", x[:-1], x + "A", x.replace("-", "+"), x + "\n", " " + x, x.upper(), ""]
    edits += [head_set("jwk", {**holder, "x": v}) for v in bad_x]
    edits += [head_set("jwk", {**holder, extra: "AA"}) for extra in ("d", "p", "k", "kid")]
    edits += [
        head_set("crit", ["x"]),
        head_set("jwk", None),
        head_set("jwk", {**holder, "kty": "okp"}),
        head_set("jwk", {**holder, "crv": "ed25519"}),
    ]
    return edits


def claims_edits(base_at: int) -> list[Edit]:
    edits: list[Edit] = []
    for name in ("jti", "htm", "htu", "iat", "ath"):
        edits += [
            claims_set(name, v) for v in [*SCALARS, "POST ", "post", "https://x/?a=1", 10**30]
        ]
        edits.append(claims_drop(name))
    edits += [claims_set("iat", base_at + d) for d in (-61, -60, -59, 4, 5, 6, 0)]
    edits.append(claims_set("extra", 1))
    return edits


def hbc_targeted(record: Json, rng: random.Random) -> Iterator[Json]:
    if not record.get("presentations"):
        return
    heads = header_edits(hb_gen.jwk("holder")) + claims_edits(record["presentations"][0]["at"])
    rng.shuffle(heads)
    for edit in heads[:CAP_DEEP]:
        for index in range(len(record["presentations"])):
            try:
                yield resign(record, index, edit)
            except Exception:
                continue
            break


def raw_variants(text: str) -> Iterator[str]:
    """Texts the readers must refuse or read alike: not valid strict JSON in some way."""
    yield "﻿" + text
    yield " \n" + text + " \n"
    yield text + " x"
    yield text + text
    yield text.rstrip()[:-1] + ',"contractId":1}'
    yield text.replace("{", '{"a":1,"a":2,', 1)
    yield text.replace("{", '{"\\ud800":1,"\\ud801":2,', 1)
    yield text.replace("{", '{"a":NaN,', 1)
    yield text.replace("{", '{"a":1e999,', 1)
    yield text.replace("{", '{"a":-0,', 1)
    yield text.replace("{", '{"a":0.0,', 1)
    yield text.replace("{", '{"a":"\\u0000",', 1)
    yield text.replace("{", '{"é":1,"e\\u0301":2,', 1)
    yield text.replace("{", '{"b":[' * 1 + "[" * 300 + "]" * 300 + "],", 1)
    yield text.encode().decode("ascii", "ignore")[:-2]


def _deep_member(text: str, levels: int) -> str:
    """The member with ``"b":`` and ``levels`` nested arrays added after its first ``{``."""
    return text.replace("{", '{"b":' + "[" * levels + "]" * levels + ",", 1)


def byte_variants(text: str) -> Iterator[tuple[str, bytes]]:
    """Bytes at the edges of the front end, named by tag.

    The depth limit and one past it, whatever the member's own depth; bytes a str cannot
    carry (invalid UTF-8 and the UTF-8 form of a surrogate); the member in an encoding that
    :mod:`json` would detect on its own; and documents that are not an object.
    """
    own = strictjson.nesting_depth(text)
    for depth in (strictjson.MAX_NESTING_DEPTH, strictjson.MAX_NESTING_DEPTH + 1):
        deep = _deep_member(text, depth - 1)
        if strictjson.nesting_depth(deep) != max(own, depth):
            raise ValueError(f"the depth-{depth} variant is {strictjson.nesting_depth(deep)} deep")
        yield f"depth-{depth}", deep.encode("utf-8")
    body = text.encode("utf-8")
    at = body.index(b'"', body.index(b":")) + 1  # just inside the first string after a colon
    yield "byte-ff", body[:at] + b"\xff" + body[at:]
    yield "utf8-surrogate", body[:at] + b"\xed\xa0\x80" + body[at:]
    yield "utf16le-bom", b"\xff\xfe" + text.encode("utf-16-le")
    yield "utf16le", text.encode("utf-16-le")
    yield "utf16be", text.encode("utf-16-be")
    yield "utf16be-bom", b"\xfe\xff" + text.encode("utf-16-be")
    yield "utf32le-bom", b"\xff\xfe\x00\x00" + text.encode("utf-32-le")
    yield "utf32be-bom", b"\x00\x00\xfe\xff" + text.encode("utf-32-be")
    yield "utf32le", text.encode("utf-32-le")
    yield "array-wrapped", b"[" + body + b"]"
    yield "scalar", b"1"


def corpus_members(corpus: str) -> Iterator[tuple[str, bytes]]:
    """Each member's name and its record file's exact bytes."""
    base = ROOT / "corpora" / corpus / "cases"
    for case in sorted(base.iterdir()):
        yield case.name, (case / "record.json").read_bytes()


def dumps(value: Json) -> bytes:
    return json.dumps(value).encode("utf-8")


def resealed(record: Json, rng: random.Random) -> Iterator[tuple[int, Json]]:
    """dne mutants whose statements are sealed again, so they reach the checks past the seal,
    each with its index among all the drawn mutants (a skipped one keeps its number)."""
    for i, mutated in enumerate(mutants(record, rng, CAP_DEEP)):
        try:
            sealed = de_gen.seal(copy.deepcopy(mutated["statements"]))
        except Exception:  # a mutant the sealer cannot seal has no resealed form
            continue
        yield i, {**mutated, "statements": sealed}


def member_cases(suite: str, name: str, member: bytes) -> Iterator[tuple[str, bytes]]:
    text = member.decode("utf-8")
    record = json.loads(text)
    yield f"{name}:member", member
    rng = random.Random(f"{suite}:{name}")
    for i, mutated in enumerate(mutants(record, rng, CAP_PLAIN)):
        yield f"{name}:plain-{i}", dumps(mutated)
    for i, variant in enumerate(raw_variants(text)):
        yield f"{name}:raw-{i}", variant.encode("utf-8")
    for tag, body in byte_variants(text):
        yield f"{name}:{tag}", body
    if suite == "hbc":
        for i, mutated in enumerate(hbc_targeted(record, rng)):
            yield f"{name}:targeted-{i}", dumps(mutated)
    if suite == "dne":
        for i, mutated in resealed(record, rng):
            yield f"{name}:resealed-{i}", dumps(mutated)


def write_records(path: Path) -> None:
    """Write records.jsonl and records-count.json, the number of lines of each suite, which the
    Go test holds its own count to: a fixture cut short at a line boundary cannot pass."""
    suites = {
        "hbc": "vectors-holder-bound-credential",
        "ial": "vectors-identity-assurance",
        "dne": "vectors-destination-narrowed-exchange",
    }
    counts = dict.fromkeys(suites, 0)
    with path.open("w") as out:
        for suite, corpus in suites.items():
            for name, member in corpus_members(corpus):
                for tag, body in member_cases(suite, name, member):
                    emit(out, suite, body, tag)
                    counts[suite] += 1
    (path.parent / "records-count.json").write_text(json.dumps(counts, sort_keys=True) + "\n")


def main() -> int:
    out = Path(sys.argv[1])
    out.mkdir(parents=True, exist_ok=True)
    write_keys(out / "keys.jsonl")
    write_sigs(out / "sigs.jsonl")
    write_records(out / "records.jsonl")
    for name in ("keys", "sigs", "records"):
        print(name, sum(1 for _ in (out / f"{name}.jsonl").open()))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
