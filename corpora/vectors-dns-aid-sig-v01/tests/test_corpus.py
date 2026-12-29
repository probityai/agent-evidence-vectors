"""The DNS-AID sig corpus regenerates, two independent generators agree, and every check is forced.

uv run --extra dev pytest corpora/vectors-dns-aid-sig-v01/tests -q
"""

from __future__ import annotations

import base64
import copy
import functools
import hashlib
import importlib.util
import json
import os
import re
import subprocess
import sys
from collections.abc import Callable
from pathlib import Path
from types import ModuleType
from typing import Any
from urllib.parse import urlsplit

import pytest

HERE = Path(__file__).resolve().parents[1]


def _load(name: str, path: Path | None = None) -> ModuleType:
    spec = importlib.util.spec_from_file_location(
        name.replace("-", "_"), path or HERE / f"{name}.py"
    )
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


gen = _load("gen_vectors")
reader = _load("check_vectors")
#: The reader as it was before this corpus grew from 33 members (commit 0a3889e5), byte for byte.
BASE = _load("dns_aid_sig_base_reader", HERE / "tests" / "base_reader_0a3889e5.py")
BASE_BLOB = "b73dd0d93beee20006141a00506d59c0969a4d09"
MANIFEST = json.loads((HERE / "MANIFEST.json").read_text(encoding="utf-8"))
ENTRIES: dict[str, dict[str, Any]] = {e["id"]: e for e in MANIFEST["vectors"]}

R, RN, NOW = gen.RECORD, gen.RECORD_NO_REALM, gen.NOW
P = "/.well-known/dns-aid-jwks.json"
Case = dict[str, Any]


def _tree(root: Path) -> dict[str, bytes]:
    return {
        p.relative_to(root).as_posix(): p.read_bytes()
        for p in sorted(root.rglob("*"))
        if p.is_file() and p.suffix in (".json", ".md") and "tests" not in p.parts
    }


def test_regenerates_byte_for_byte(tmp_path: Path) -> None:
    gen.generate(tmp_path)
    assert _tree(tmp_path) == _tree(HERE)


def test_independent_generator_writes_the_same_members(tmp_path: Path) -> None:
    subprocess.run(
        [sys.executable, "-I", str(HERE / "gen_vectors_independent.py"), str(tmp_path)], check=True
    )
    ours = {k: v for k, v in _tree(HERE).items() if k.startswith("cases/")}
    assert {k: v for k, v in _tree(tmp_path).items() if k.startswith("cases/")} == ours
    assert len(ours) == len(MANIFEST["vectors"])


def test_every_member_behaves_as_declared() -> None:
    assert reader.self_check(HERE) == []


def test_every_code_and_decision_is_exercised() -> None:
    codes = {c for e in MANIFEST["vectors"] for c in e["expected"]["codes"]}
    decisions = {e["expected"]["decision"] for e in MANIFEST["vectors"]}
    assert decisions == {"agrees", "contradicted", "cannot-tell"}
    assert set(gen.CODES) - codes == set()


def test_cli_follows_the_rail_contract() -> None:
    for entry in MANIFEST["vectors"]:
        done = subprocess.run(
            [sys.executable, str(HERE / "check_vectors.py"), str(HERE / entry["file"])],
            capture_output=True,
            text=True,
        )
        line = json.loads(done.stdout.strip().splitlines()[-1])
        assert line["verdict"] == entry["expected"]["verdict"], entry["id"]
        assert done.returncode == (0 if line["verdict"] == "valid" else 1), entry["id"]


def test_a_flipped_expectation_turns_the_self_check_red(tmp_path: Path) -> None:
    gen.generate(tmp_path)
    manifest = json.loads((tmp_path / "MANIFEST.json").read_text(encoding="utf-8"))
    manifest["vectors"][0]["expected"]["verdict"] = "invalid"
    (tmp_path / "MANIFEST.json").write_text(json.dumps(manifest), encoding="utf-8")
    assert reader.self_check(tmp_path)


def _case(name: str) -> dict[str, Any]:
    return json.loads((HERE / "cases" / f"{name}.json").read_text(encoding="utf-8"))


#: Each lenient reading a real reader makes, the member that catches it, and how.
LENIENT = {
    "no key authority": (
        "foreign-key-no-provenance",
        lambda c: {
            **c,
            "key_authority": {
                "kind": "pin",
                "jwks_fingerprint": reader.jwks_fingerprint(c["jwks"]),
            },
        },
    ),
    "crit ignored": ("crit-unknown-extension", None),
    "non-canonical base64url accepted": ("signature-base64url-non-canonical", None),
}


@pytest.mark.parametrize("name", sorted(LENIENT))
def test_a_lenient_reading_is_caught(name: str, monkeypatch: pytest.MonkeyPatch) -> None:
    member, rewrite = LENIENT[name]
    case = _case(member)
    assert reader.report(case)["decision"] != "agrees"
    if rewrite is not None:
        assert reader.report(rewrite(copy.deepcopy(case)))["decision"] == "agrees"
    elif name == "crit ignored":
        monkeypatch.setattr(reader, "check_crit", lambda header: None)
        assert reader.report(case)["decision"] == "agrees"
    else:
        original = reader.ub64

        def lax(text: object, what: str) -> bytes:
            try:
                return original(text, what)
            except reader.Finding as finding:
                if finding.code != "base64url-non-canonical":
                    raise
                assert isinstance(text, str)
                return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))

        monkeypatch.setattr(reader, "ub64", lax)
        assert reader.report(case)["decision"] == "agrees"


def test_the_root_is_no_publishing_zone() -> None:
    assert not reader.within("a.example.com..", ".")
    assert not reader.within("a.example.com", "")
    assert reader.within("A.Example.COM.", "example.com")


# ---------------------------------------------------------------------------------------
# Helpers for the attack tests: every case goes through the member-file bytes, so the
# member file, the header and the payload are all read by the one loader.
# ---------------------------------------------------------------------------------------


def _report(case: Case) -> dict[str, Any]:
    return reader.report(reader.load_case(gen._json(case)))


def _codes(case: Case) -> list[str]:
    return _report(case)["codes"]


def _bytes_codes(raw: bytes) -> list[str]:
    return reader.report(reader.load_case(raw))["codes"]


def _signed(rec: Case, served: Case | None = None, **kw: Any) -> Case:
    return gen.member(served or rec, gen.compact("owner", gen.cjson(gen.payload(rec, **kw))))


def _good() -> Case:
    return gen.member(R, gen._good())


def _repin(case: Case) -> Case:
    fingerprint = reader.jwks_fingerprint(case["jwks"])
    assert fingerprint == gen.jwks_fingerprint(case["jwks"])
    case["key_authority"] = {"jwks_fingerprint": fingerprint, "kind": "pin"}
    return case


def _header(extra: bytes) -> Case:
    return gen._raw_header(b'{"alg":"ES256","kid":"k1","typ":"JWT",' + extra + b"}")


def _payload(extra: bytes) -> Case:
    return gen._payload_tail(b"," + extra)


GOOD_FILE = gen._json({**_good(), "case": "x"})


def _member_file(extra: bytes) -> bytes:
    return GOOD_FILE.replace(b"{\n", b"{\n " + extra + b",\n", 1)


def _url_case(url: Any, rec: Case = RN) -> Case:
    return gen.member(rec, gen.compact("owner", gen.cjson(gen.payload(rec))), url=url)


# ---------------------------------------------------------------------------------------
# encoding-case
# ---------------------------------------------------------------------------------------

FOLDS = {
    "kelvin": ("kchat.example.com", "Kchat.example.com", ["endpoint-mismatch"]),
    "long-s": ("schat.example.com", "ſchat.example.com", ["endpoint-mismatch"]),
    "dotless-i": ("ichat.example.com", "ıchat.example.com", ["endpoint-mismatch"]),
    "I-with-dot": ("ichat.example.com", "İchat.example.com", ["endpoint-mismatch"]),
    "fullwidth-c": ("chat.example.com", "ｃhat.example.com", ["endpoint-mismatch"]),
    "u-label-vs-a-label": (
        "xn--bcher-kva.example.com",
        "bücher.example.com",
        ["endpoint-mismatch"],
    ),
    "ascii-case": ("CHAT.example.com", "chat.EXAMPLE.com", []),
}


def test_names_compare_by_ascii_case_and_never_by_a_unicode_fold() -> None:
    for name, (signed, served, want) in FOLDS.items():
        case = gen._signed_as(gen.with_record(R, target=signed), gen.with_record(R, target=served))
        assert _codes(case) == want, name
    fqdn = gen.with_record(R, fqdn="_chat._a2a._agentſ.example.com")
    assert _codes(gen.member(fqdn, gen._good())) == ["endpoint-mismatch"]
    assert _codes(gen.member(gen.with_record(R, zone="EXAMPLE.COM."), gen._good())) == []
    assert _codes(gen.member(gen.with_record(R, zone="eｘample.com"), gen._good())) == [
        "zone-absent"
    ]
    assert _codes(_url_case("https://DNS-AID.Example.COM" + P)) == []
    for host in ("dns-aid.Kexample.com", "dns-aid．example.com"):
        assert _codes(_url_case(f"https://{host}{P}")) == ["jwks-host-not-zone"], host


def test_a_header_name_repeated_in_another_letter_case_is_refused() -> None:
    for extra in (b'"ALG":"none"', b'"Alg":"none"', b'"KID":"k0"', b'"Typ":"x"'):
        assert _codes(_header(extra)) == ["header-duplicate-member"], extra
    before = gen._raw_header(b'{"ALG":"none","alg":"ES256","kid":"k1","typ":"JWT"}')
    assert _codes(before) == ["header-duplicate-member"]


def test_a_payload_name_repeated_in_another_letter_case_is_refused() -> None:
    for extra in (b'"Target":"evil.example.net"', b'"FQDN":"x.evil.example"', b'"Port":1'):
        assert _codes(_payload(extra)) == ["payload-duplicate-member"], extra
    assert _codes(_payload(b'"n":{"a":1,"A":2}')) == ["payload-duplicate-member"]


#: Ruling 3: both readers fold names the way Go's strings.EqualFold does (simple folding,
#: measured with go1.26.8). Each pair is (first, second): a repeat, or two names.
FOLD_REPEATS = {
    "case and Case": ("case", "Case"),
    "case and the long s spelling": ("case", "ca\u017fe"),
    "s and the long s": ("s", "\u017f"),
    "k and the Kelvin sign": ("k", "\u212a"),
    "kid and the Kelvin sign spelling": ("kid", "\u212aid"),
    "the sharp s and the capital sharp s": ("\u00df", "\u1e9e"),
    "sigma and final sigma": ("\u03c3", "\u03c2"),
}
FOLD_DISTINCT = {
    "ss and the sharp s": ("ss", "\u00df"),
    "ss and the capital sharp s": ("ss", "\u1e9e"),
    "fi and the fi ligature": ("fi", "\ufb01"),
    "i and the dotless i": ("i", "\u0131"),
    "i and the I with dot": ("i", "\u0130"),
}


def _pair(first: str, second: str) -> bytes:
    """Two names in one object, every non-ASCII code point escaped as JSON text."""
    return (json.dumps("z" + first) + ":1," + json.dumps("z" + second) + ":2").encode()


def _fold_codes(first: str, second: str) -> tuple[list[str], list[str], list[str]]:
    """The codes of the header, the payload and the member file that carry the pair."""
    fragment = _pair(first, second)
    return (
        _codes(_header(fragment)),
        _codes(_payload(fragment)),
        _bytes_codes(_member_file(fragment)),
    )


REPEATED = (
    ["header-duplicate-member"],
    ["payload-duplicate-member"],
    ["member-duplicate-member"],
)


def _same_as_without_the_pair(first: str, second: str) -> None:
    """A pair that is two names changes nothing: the verdict and every code equal those of the
    same member without it (the good member, whose report is agrees with no code)."""
    without = {k: v for k, v in _report(_good()).items() if k != "detail"}
    assert without == {"codes": [], "decision": "agrees", "verdict": "valid"}
    fragment = _pair(first, second)
    for built in (
        _report(_header(fragment)),
        _report(_payload(fragment)),
        reader.report(reader.load_case(_member_file(fragment))),
    ):
        assert {k: v for k, v in built.items() if k != "detail"} == without, (first, second)


def test_a_long_s_name_repeat_is_refused_in_the_header_the_payload_and_the_member_file() -> None:
    for first, second in (("s", "\u017f"), ("case", "ca\u017fe"), ("sig", "\u017fig")):
        assert _fold_codes(first, second) == REPEATED, (first, second)
    # the real field case, named again with the long s, at the top of the member file
    assert _bytes_codes(_member_file('"ca\u017fe": "x"'.encode())) == ["member-duplicate-member"]
    assert _bytes_codes(_member_file(b'"ca\\u017fe": "x"')) == ["member-duplicate-member"]


def test_a_kelvin_sign_name_repeat_is_refused_in_the_header_the_payload_and_the_member_file() -> (
    None
):
    for first, second in (("k", "\u212a"), ("kid", "\u212aid")):
        assert _fold_codes(first, second) == REPEATED, (first, second)
    # the header's own kid, named again with the Kelvin sign
    assert _codes(_header(b'"\\u212aid":"k0"')) == ["header-duplicate-member"]
    # the key's own kid inside the member file's key set
    key_kid = GOOD_FILE.replace(b'"kid": "k1",', b'"kid": "k1",\n    "\\u212aid": "k2",', 1)
    assert key_kid != GOOD_FILE
    assert _bytes_codes(key_kid) == ["member-duplicate-member"]


def test_a_sharp_s_beside_ss_is_no_repeat_in_the_header_the_payload_and_the_member_file() -> None:
    for first, second in FOLD_DISTINCT.values():
        _same_as_without_the_pair(first, second)


def test_a_capital_sharp_s_repeats_a_sharp_s_in_the_header_the_payload_and_the_member_file() -> (
    None
):
    for first, second in (("\u00df", "\u1e9e"), ("\u03c3", "\u03c2"), ("\u03a3", "\u03c2")):
        assert _fold_codes(first, second) == REPEATED, (first, second)
    for name, (first, second) in FOLD_REPEATS.items():
        assert _fold_codes(first, second) == REPEATED, name


def _go_fold_table() -> tuple[dict[int, int], str]:
    sys.path.insert(0, str(HERE.parents[1] / "packaging"))
    from agent_evidence_vectors import simplefold_go  # noqa: PLC0415

    return simplefold_go.LEAST, simplefold_go.UNICODE_VERSION


def test_simple_fold_partitions_every_code_point_as_the_go_table_does() -> None:
    """The reader folds every code point to the least of its Go simple fold orbit, whatever
    Unicode version this interpreter carries: the table is written by Go (corpusreaders
    TestSimpleFoldTableIsGoSimpleFold), so a Go reader and this one call the same names one."""
    least, unicode_version = _go_fold_table()
    assert unicode_version == "15.0.0"  # Go 1.26; a Go upgrade regenerates the table and this pin
    wrong = [
        c
        for c in range(0x110000)
        if not 0xD800 <= c <= 0xDFFF and reader.fold(chr(c)) != chr(least.get(c, c))
    ]
    assert wrong == [], [f"U+{c:04X}" for c in wrong[:20]]
    # Unicode 16 joins these; Go 1.26 (Unicode 15.0.0) keeps them apart, so both readers do
    for first, second in (("\u0264", "\ua7cb"), ("\u019b", "\ua7dc"), ("\U00010d50", "\U00010d70")):
        _same_as_without_the_pair(first, second)
    for first, second in FOLD_REPEATS.values():
        assert reader.fold("z" + first) == reader.fold("z" + second), (first, second)
    for first, second in FOLD_DISTINCT.values():
        assert reader.fold("z" + first) != reader.fold("z" + second), (first, second)


def test_a_member_file_name_repeated_in_another_letter_case_is_refused() -> None:
    record = GOOD_FILE.replace(
        b'\n "sig":', b'\n "Record": {"target": "evil.example.net"},\n "sig":'
    )
    target = GOOD_FILE.replace(
        b'  "target": "chat.example.com",\n',
        b'  "target": "chat.example.com",\n  "Target": "evil.example.net",\n',
    )
    long_s = _member_file('"caſe": "x"'.encode())
    for raw in (record, target, long_s):
        assert raw != GOOD_FILE
        assert _bytes_codes(raw) == ["member-duplicate-member"]
    assert _bytes_codes(GOOD_FILE) == []


# ---------------------------------------------------------------------------------------
# whitespace-separators
# ---------------------------------------------------------------------------------------


def _respace(raw: bytes) -> bytes:
    """Every indentation space becomes a tab and every line ends in CRLF; no string changes."""
    tabbed = re.sub(rb"(?m)^( +)", lambda m: b"\t" * len(m.group(1)), raw)
    return tabbed.replace(b"\n", b"\r\n")


def test_a_respaced_member_file_or_payload_gives_the_same_verdict() -> None:
    for entry in MANIFEST["vectors"]:
        raw = (HERE / entry["file"]).read_bytes()
        assert _respace(raw) != raw
        assert _bytes_codes(_respace(raw)) == entry["expected"]["codes"], entry["id"]
    spaced = json.dumps(gen.payload(R), indent=2).replace("\n", "\r\n").encode()
    assert _report(gen.member(R, gen._crafted(spaced)))["decision"] == "agrees"
    header = b'{ "alg" : "ES256" ,\t"kid": "k1", "typ":"JWT" }'
    assert _report(gen._raw_header(header))["decision"] == "agrees"


# ---------------------------------------------------------------------------------------
# order-duplicates
# ---------------------------------------------------------------------------------------


def test_key_order_repeats_and_a_kid_naming_an_unusable_key_change_no_verdict() -> None:
    twice = _good()
    twice["jwks"]["keys"].append(copy.deepcopy(twice["jwks"]["keys"][0]))
    assert _codes(_repin(twice)) == []
    first = _good()
    first["jwks"]["keys"].append(gen.jwks("other")["keys"][0])
    second = copy.deepcopy(first)
    second["jwks"]["keys"].reverse()
    assert reader.jwks_fingerprint(first["jwks"]) == reader.jwks_fingerprint(second["jwks"])
    assert _codes(_repin(first)) == _codes(_repin(second)) == []
    hint = gen.member(
        R, gen.compact("owner", gen.cjson(gen.payload(R)), {**gen.HEADER, "kid": "k0"})
    )
    hint["jwks"]["keys"].insert(0, {**gen.jwks("owner")["keys"][0], "kid": "k0", "use": "enc"})
    assert _codes(_repin(hint)) == []
    for entry in MANIFEST["vectors"]:
        case = _case(entry["id"]) if entry["id"] not in gen.TEXT_EDITS else None
        if case is None or not isinstance(case.get("jwks"), dict):
            continue
        case["jwks"]["keys"].reverse()
        assert _codes(case) == entry["expected"]["codes"], entry["id"]


# ---------------------------------------------------------------------------------------
# limits-integer-time
# ---------------------------------------------------------------------------------------

LIMITS: dict[str, tuple[Callable[[], Case], list[str]]] = {
    "exp 2^53-1": (lambda: _signed(R, exp=2**53 - 1), []),
    "exp 2^53": (lambda: _signed(R, exp=2**53), ["payload-integer-required"]),
    "iat -(2^53-1)": (lambda: _signed(R, iat=-(2**53 - 1)), []),
    "iat -(2^53)": (lambda: _signed(R, iat=-(2**53)), ["payload-integer-required"]),
    "port 0 both": (lambda: _signed(gen.with_record(R, port=0)), []),
    "port 65535 both": (lambda: _signed(gen.with_record(R, port=65535)), []),
    "port -1 both": (lambda: _signed(gen.with_record(R, port=-1)), ["payload-integer-required"]),
    "port 65536 both": (
        lambda: _signed(gen.with_record(R, port=65536)),
        ["payload-integer-required"],
    ),
    "port 65536 payload only": (
        lambda: _signed(gen.with_record(R, port=65536), R),
        ["payload-integer-required"],
    ),
    "port 65536 record only": (
        lambda: _signed(R, gen.with_record(R, port=65536)),
        ["endpoint-mismatch"],
    ),
    "record port 443.0": (
        lambda: gen.member(gen.with_record(R, port=443.0), gen._good()),
        ["endpoint-mismatch"],
    ),
    "record port 2^53+443": (
        lambda: gen.member(gen.with_record(R, port=2**53 + 443), gen._good()),
        ["endpoint-mismatch"],
    ),
    # The window is read before the expiry: exp == iat is an empty window even when it is past.
    "exp == iat": (lambda: _signed(R, iat=NOW - 60, exp=NOW - 60), ["validity-window-inverted"]),
    "exp == now": (lambda: _signed(R, iat=NOW - 60, exp=NOW), ["expired"]),
    "exp == iat == now": (lambda: _signed(R, iat=NOW, exp=NOW), ["validity-window-inverted"]),
    "exp == now + 1": (lambda: _signed(R, iat=NOW - 60, exp=NOW + 1), []),
    "iat == now + skew": (lambda: _signed(R, iat=NOW + 300), []),
    "iat == now + skew + 1": (lambda: _signed(R, iat=NOW + 301), ["iat-in-future"]),
}


def test_integer_port_and_window_bounds_are_exact() -> None:
    for name, (build, want) in LIMITS.items():
        assert _codes(build()) == want, name


JWKS_PORTS = {
    "443": [],
    "65535": [],
    # Stated: a port of 0 and one with leading zeros are read as the number they spell, as a
    # WHATWG parser and urllib.parse both read them; neither names another host.
    "0": [],
    "00443": [],
    "65536": ["jwks-host-not-zone"],
    "99999": ["jwks-host-not-zone"],
    "100000": ["jwks-host-not-zone"],
    "": ["jwks-host-not-zone"],
}


def test_a_jwks_url_port_is_admitted_to_65535_and_refused_past_it() -> None:
    for port, want in JWKS_PORTS.items():
        url = f"https://dns-aid.example.com:{port}{P}"
        assert _codes(_url_case(url)) == want, url


# ---------------------------------------------------------------------------------------
# concurrency-crash
# ---------------------------------------------------------------------------------------

WRONG: list[Any] = [None, True, 5, 1.5, "x", [], {}, [1], {"x": 1}]
#: The code a member gets when one field holds a value of the wrong JSON type.
FIELD_CODES = {
    "record": {"member-malformed"},
    "jwks": {"member-malformed"},
    "sig": {"jws-malformed"},
    "jwks_url": {"jwks-host-not-zone"},
    "now": {"member-malformed"},
    "key_authority": {"member-malformed", "key-authority-absent", "key-authority-kind-unread"},
}


def _coded(rep: dict[str, Any]) -> bool:
    return rep["decision"] in ("contradicted", "cannot-tell") and len(rep["codes"]) == 1


def test_every_malformed_member_shape_is_a_verdict_never_a_crash() -> None:
    for field, codes in FIELD_CODES.items():
        for wrong in WRONG:
            if field == "now" and type(wrong) is int:
                continue  # 5 is a well-typed check time: its verdict is iat-in-future, below
            case = _good()
            case[field] = wrong
            rep = _report(case)
            assert _coded(rep) and rep["codes"][0] in codes, (field, wrong, rep)
    assert _codes({**_good(), "now": 5}) == ["iat-in-future"]
    for wrong in WRONG:
        keys, ops, kid = _good(), _good(), _header(b'"z":0')
        keys["jwks"]["keys"] = wrong
        ops["jwks"]["keys"][0]["key_ops"] = wrong
        assert _codes(keys) == ["key-unusable"], wrong
        assert _codes(ops) == ([] if wrong == ["verify"] else ["key-unusable"]), wrong
        header = {"alg": "ES256", "kid": wrong, "typ": "JWT"}
        kid = gen._raw_header(gen.cjson(header))
        assert _codes(kid) == ([] if isinstance(wrong, str) else ["jws-malformed"]), wrong
    deep = b"[" * 100000 + b"]" * 100000
    assert _bytes_codes(deep) == ["member-malformed"]
    assert _bytes_codes(b'{"x":"\xff"}') == ["member-malformed"]
    assert _codes(gen.member(R, gen._crafted(b'{"a":' + deep + b"}"))) == ["payload-not-object"]
    # one nesting bound on every interpreter: 3.11 refused deep text at its recursion limit and
    # 3.14 parsed 100000 levels, so the verdict of one payload depended on the interpreter
    bound = reader.strictjson.MAX_DEPTH
    for depth, want in ((bound - 1, ["payload-integer-required"]), (bound, ["payload-not-object"])):
        nested = b'{"a":' + b"[" * depth + b"]" * depth + b"}"
        assert _codes(gen.member(R, gen._crafted(nested))) == want, depth
    assert _bytes_codes(_member_file(b'"zz":' + b"[" * bound + b"]" * bound)) == [
        "member-malformed"
    ]
    assert _bytes_codes(_member_file(b'"zz":' + b"[" * (bound - 2) + b"]" * (bound - 2))) == []
    assert _codes(gen._raw_header(b'{"alg":"ES256","a":' + deep + b"}")) == ["jws-malformed"]
    assert _codes(gen.member(R, gen._crafted(b'{"a":"\xff"}'))) == ["payload-not-object"]


# ---------------------------------------------------------------------------------------
# dependency-failure and x-jwk-usability
# ---------------------------------------------------------------------------------------

P256_P = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF
OWNER_KEY = gen.jwks("owner")["keys"][0]
OWNER_X = base64.urlsafe_b64decode(OWNER_KEY["x"] + "=")
OWNER_Y = base64.urlsafe_b64decode(OWNER_KEY["y"] + "=")


def _beside_good(key: dict[str, Any]) -> Case:
    case = _good()
    case["jwks"]["keys"].insert(0, key)
    return _repin(case)


def _only(**changes: Any) -> Case:
    case = _good()
    case["jwks"]["keys"][0].update(changes)
    return _repin(case)


def test_a_key_the_curve_library_refuses_is_skipped_and_an_all_refused_set_is_key_unusable(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    refused = {
        "x equal to p": {"x": gen.b64u(P256_P.to_bytes(32, "big"))},
        "y equal to p": {"y": gen.b64u(P256_P.to_bytes(32, "big"))},
        "point off the curve": {
            "y": gen.b64u(((int.from_bytes(OWNER_Y, "big") + 1) % P256_P).to_bytes(32, "big"))
        },
    }
    for name, change in refused.items():
        assert _codes(_only(**change)) == ["key-unusable"], name
        other = {**gen.jwks("other")["keys"][0], **change, "kid": "k0"}
        assert _codes(_beside_good(other)) == [], name
    from cryptography.exceptions import UnsupportedAlgorithm

    real = reader.ec.EllipticCurvePublicNumbers

    class Refusing:
        def __init__(self, *args: Any) -> None:
            raise UnsupportedAlgorithm("the backend refuses this curve")

    monkeypatch.setattr(reader.ec, "EllipticCurvePublicNumbers", Refusing)
    assert _codes(_good()) == ["key-unusable"]
    monkeypatch.setattr(reader.ec, "EllipticCurvePublicNumbers", real)
    assert _codes(_good()) == []


JWK_FORMS: dict[str, dict[str, Any]] = {
    "x 31 octets": {"x": gen.b64u(OWNER_X[1:])},
    "x 33 octets": {"x": gen.b64u(b"\x00" + OWNER_X)},
    "y 31 octets": {"y": gen.b64u(OWNER_Y[1:])},
    "y 33 octets": {"y": gen.b64u(b"\x00" + OWNER_Y)},
    "key_ops the string verify": {"key_ops": "verify"},
    "key_ops empty": {"key_ops": []},
    "use SIG": {"use": "SIG"},
    "use null": {"use": None},
    "alg es256": {"alg": "es256"},
    "kty ec": {"kty": "ec"},
    "crv p-256": {"crv": "p-256"},
}


def test_a_jwk_is_used_only_when_every_member_admits_it() -> None:
    for name, change in JWK_FORMS.items():
        assert _codes(_only(**change)) == ["key-unusable"], name
        other = {**gen.jwks("other")["keys"][0], **change, "kid": "k0"}
        assert _codes(_beside_good(other)) == [], name
    for admitted in ({"use": "sig"}, {"key_ops": ["verify"]}, {"key_ops": ["sign", "verify"]}):
        assert _codes(_only(**admitted)) == [], admitted
    assert _codes(_only(alg="ES256")) == []


# ---------------------------------------------------------------------------------------
# x-lenient-json-forms: one loader for the header, the payload and the member file
# ---------------------------------------------------------------------------------------

#: The code each segment gives each kind of defect.
SEGMENT_CODES = {
    "header": {
        "duplicate": "header-duplicate-member",
        "non-finite": "header-non-finite-number",
        "text": "header-not-i-json",
    },
    "payload": {
        "duplicate": "payload-duplicate-member",
        "non-finite": "payload-non-finite-number",
        "text": "payload-not-i-json",
    },
    "member": {
        "duplicate": "member-duplicate-member",
        "non-finite": "member-non-finite-number",
        "text": "member-not-i-json",
    },
}
#: (one member's JSON text, the defect it carries or "" for none)
FORMS: dict[str, tuple[bytes, str]] = {
    "NaN": (b'"z":NaN', "non-finite"),
    "Infinity": (b'"z":Infinity', "non-finite"),
    "-Infinity": (b'"z":-Infinity', "non-finite"),
    "1e999": (b'"z":1e999', "non-finite"),
    "-1e999": (b'"z":-1e999', "non-finite"),
    "nested 1e400": (b'"z":{"z":1e400}', "non-finite"),
    "1e309 in an array": (b'"z":[1,2,1e309]', "non-finite"),
    "lone high surrogate": (b'"z":"\\ud800"', "text"),
    "lone low surrogate": (b'"z":"\\udc00"', "text"),
    "reversed pair": (b'"z":"\\udc00\\ud800"', "text"),
    "U+FDD0": ('"z":"﷐"'.encode(), "text"),
    "U+FDEF": ('"z":"﷯"'.encode(), "text"),
    "U+FFFE": ('"z":"￾"'.encode(), "text"),
    "U+1FFFF": ('"z":"\U0001ffff"'.encode(), "text"),
    "U+10FFFF": ('"z":"\U0010ffff"'.encode(), "text"),
    "U+FDD0 in a name": ('"﷐":1'.encode(), "text"),
    "surrogate in a name": (b'"\\ud800":1', "text"),
    "exact repeat": (b'"z":1,"z":2', "duplicate"),
    "repeat in another case": (b'"z":1,"Z":2', "duplicate"),
    "repeat under a Unicode fold": ('"s":1,"ſ":2'.encode(), "duplicate"),
    "valid pair": (b'"z":"\\ud83d\\ude00"', ""),
    "U+FFFD": ('"z":"�"'.encode(), ""),
    "finite 1e308": (b'"z":1e308', ""),
}


def _segment_codes(segment: str, fragment: bytes) -> list[str]:
    if segment == "header":
        return _codes(_header(fragment))
    if segment == "payload":
        return _codes(_payload(fragment))
    # Both letter cases are renamed, so "z" beside "Z" stays a folded repeat in the member file.
    return _bytes_codes(_member_file(fragment.replace(b'"z"', b'"zz"').replace(b'"Z"', b'"ZZ"')))


def test_every_i_json_defect_is_refused_in_the_header_the_payload_and_the_member_file() -> None:
    for segment, codes in SEGMENT_CODES.items():
        for name, (fragment, defect) in FORMS.items():
            want = [codes[defect]] if defect else []
            assert _segment_codes(segment, fragment) == want, (segment, name)
    strictjson = reader.strictjson
    for name, (fragment, _) in FORMS.items():
        raw = _member_file(fragment.replace(b'"z"', b'"zz"'))
        try:
            strictjson.loads(raw)
        except strictjson.NotStrictJson:
            assert _bytes_codes(raw), (
                name
            )  # the shared loader refuses at least what strictjson does


def _overflow_is_refused(fragment: bytes) -> None:
    assert _codes(_header(fragment)) == ["header-non-finite-number"]
    assert _codes(_payload(fragment)) == ["payload-non-finite-number"]


def test_a_positive_overflow_1e999_is_refused_in_the_header_and_the_payload() -> None:
    _overflow_is_refused(b'"z":1e999')
    assert ENTRIES["header-overflow-1e999"]["expected"]["codes"] == ["header-non-finite-number"]
    assert ENTRIES["payload-overflow-1e999"]["expected"]["codes"] == ["payload-non-finite-number"]


def test_a_negative_overflow_minus_1e999_is_refused_in_the_header_and_the_payload() -> None:
    _overflow_is_refused(b'"z":-1e999')


def test_an_overflow_1e400_inside_a_nested_object_is_refused_in_the_header_and_the_payload() -> (
    None
):
    _overflow_is_refused(b'"z":{"z":1e400}')


def test_an_overflow_1e309_inside_an_array_is_refused_in_the_header_and_the_payload() -> None:
    _overflow_is_refused(b'"z":[1,2,1e309]')


#: Integer literals no double holds: JSON.parse and every double reader read each as Infinity.
INTEGER_OVERFLOWS = {
    "1 and 400 zeros": b'"z":1' + b"0" * 400,
    "-1 and 400 zeros": b'"z":-1' + b"0" * 400,
    "2 and 308 zeros (2e308)": b'"z":2' + b"0" * 308,
    "nested in an object": b'"z":{"z":1' + b"0" * 400 + b"}",
    "in an array": b'"z":[1,2,1' + b"0" * 400 + b"]",
}


def test_an_integer_literal_that_overflows_a_double_is_refused_in_the_header_the_payload_and_the_member_file(  # noqa: E501
    tmp_path: Path,
) -> None:
    for segment, codes in SEGMENT_CODES.items():
        for name, fragment in INTEGER_OVERFLOWS.items():
            assert _segment_codes(segment, fragment) == [codes["non-finite"]], (segment, name)
        # 1e308 written as an integer is a double: admitted
        assert _segment_codes(segment, b'"z":1' + b"0" * 308) == [], segment
        assert _segment_codes(segment, b'"z":-1' + b"0" * 308) == [], segment
    # past the interpreter's digit limit the code is the same, whatever PYTHONINTMAXSTRDIGITS says
    raw = _member_file(b'"zz":1' + b"0" * 4400)
    assert _bytes_codes(raw) == ["member-non-finite-number"]
    member = tmp_path / "member-4401-digits.json"
    member.write_bytes(raw)
    for limit in (None, "0"):
        env = {k: v for k, v in os.environ.items() if k != "PYTHONINTMAXSTRDIGITS"}
        if limit is not None:
            env["PYTHONINTMAXSTRDIGITS"] = limit
        done = subprocess.run(
            [sys.executable, str(HERE / "check_vectors.py"), str(member)],
            capture_output=True,
            text=True,
            env=env,
        )
        line = json.loads(done.stdout.strip().splitlines()[-1])
        assert line["codes"] == ["member-non-finite-number"], (limit, line)
        assert done.returncode == 1, limit


def test_b64_is_b64_refused_with_or_without_crit() -> None:
    for header in (
        b'{"alg":"ES256","b64":false,"kid":"k1","typ":"JWT"}',
        b'{"alg":"ES256","b64":false,"crit":["b64"],"kid":"k1","typ":"JWT"}',
        b'{"alg":"ES256","b64":true,"crit":["b64"],"kid":"k1","typ":"JWT"}',
    ):
        assert _codes(gen._raw_header(header)) == ["b64-refused"], header
    # crit without b64 stays crit-refused
    crit = b'{"alg":"ES256","crit":["exp"],"exp":1,"kid":"k1","typ":"JWT"}'
    assert _codes(gen._raw_header(crit)) == ["crit-refused"]


def test_a_null_key_authority_reads_as_the_profile_states() -> None:
    """key_authority, when present, is an object: a present null is member-malformed; absent
    is key-authority-absent."""
    assert "key_authority, when present, is an object" in " ".join(
        gen.SPECIFICATION["profile"]["member"].split()
    )
    wrongs: tuple[Any, ...] = (None, "pin", 5, [], True)
    for wrong in wrongs:
        assert _codes({**_good(), "key_authority": wrong}) == ["member-malformed"], wrong
    absent = {k: v for k, v in _good().items() if k != "key_authority"}
    assert _codes(absent) == ["key-authority-absent"]


def test_an_empty_target_or_protocol_never_binds() -> None:
    empty_target = gen.with_record(R, target="")
    assert _codes(_signed(empty_target)) == ["endpoint-mismatch"]
    assert _codes(gen._signed_as(empty_target, gen.with_record(R, target="."))) == [
        "endpoint-mismatch"
    ]
    assert _codes(gen._signed_as(gen.with_record(R, target="."), empty_target)) == [
        "endpoint-mismatch"
    ]
    # a served proto "" against a signed alpn "": an empty protocol names nothing
    signed = gen.with_record(R, alpn="")
    assert _codes(gen._signed_as(signed, gen.with_record(R, proto=""))) == ["endpoint-mismatch"]
    assert _codes(_signed(signed)) == ["endpoint-mismatch"]
    profile = " ".join(gen.SPECIFICATION["profile"]["protocol"].split())
    assert "an empty fqdn, target or protocol never binds" in profile


def test_the_cli_exits_2_on_an_unreadable_path(tmp_path: Path) -> None:
    for path in (tmp_path / "absent.json", tmp_path):
        done = subprocess.run(
            [sys.executable, str(HERE / "check_vectors.py"), str(path)],
            capture_output=True,
            text=True,
        )
        assert done.returncode == 2, (path, done.stdout, done.stderr)
        assert "Traceback" not in done.stderr
        assert "cannot read" in done.stderr
        assert done.stdout == ""


def test_a_non_finite_number_and_a_non_i_json_string_get_codes_that_name_their_reason() -> None:
    by_reason = {
        "payload-nan-literal": "payload-non-finite-number",
        "payload-overflow-1e999": "payload-non-finite-number",
        "payload-lone-surrogate": "payload-not-i-json",
        "payload-noncharacter": "payload-not-i-json",
        "header-infinity-literal": "header-non-finite-number",
        "header-overflow-1e999": "header-non-finite-number",
        "header-lone-surrogate": "header-not-i-json",
        "header-b64-false": "b64-refused",
        "member-duplicate-target": "member-duplicate-member",
        "member-overflow-1e999": "member-non-finite-number",
        "member-lone-surrogate": "member-not-i-json",
        "member-now-float": "member-malformed",
    }
    for member, code in by_reason.items():
        assert ENTRIES[member]["expected"]["codes"] == [code], member
    carriers = {e["id"] for e in MANIFEST["vectors"] if e["expected"]["codes"] == ["jws-malformed"]}
    assert carriers == {"malformed-header-base64url"}
    source = (HERE / "check_vectors.py").read_text(encoding="utf-8")
    emitted = set(re.findall(r'Finding\(\s*"([a-z0-9-]+)"', source))
    emitted |= {code for codes in reader.SEGMENTS.values() for code in codes}
    assert emitted <= set(gen.CODES), emitted - set(gen.CODES)
    carried = {c for e in MANIFEST["vectors"] for c in e["expected"]["codes"]}
    assert set(gen.CODES) == carried


def test_the_checker_now_must_be_an_integer_and_a_bool_or_a_float_is_refused() -> None:
    for now in (True, False, NOW + 0.5, float(NOW), str(NOW), None, 2**53, [NOW]):
        case = {**_good(), "now": now}
        assert _codes(case) == ["member-malformed"], now
        assert reader.report(case)["codes"] == ["member-malformed"], now
    no_now = {k: v for k, v in _good().items() if k != "now"}
    assert _codes(no_now) == ["member-malformed"]
    assert _codes({**_good(), "now": NOW}) == []


# ---------------------------------------------------------------------------------------
# x-empty-proto-is-a-value
# ---------------------------------------------------------------------------------------


def test_a_present_proto_of_any_value_never_falls_back_to_alpn() -> None:
    for proto in ("", None, 5, [], ["a2a"], {"a": 1}, True):
        rec = gen.with_record(R, proto=proto)
        assert _codes(gen.member(rec, gen._good())) == ["endpoint-mismatch"], proto
    assert _codes(gen.member(gen.with_record(R, proto="a2a", alpn="h2"), gen._good())) == []
    assert _codes(_good()) == []  # proto absent: alpn a2a names the protocol
    for field in ("fqdn", "alpn", "target"):
        absent = {k: v for k, v in gen.payload(R).items() if k != field}
        assert _codes(gen.member(R, gen.compact("owner", gen.cjson(absent)))) == [
            "endpoint-mismatch"
        ], field
        for wrong in (5, None, ["a2a"], True):
            body = gen.cjson({**gen.payload(R), field: wrong})
            assert _codes(gen.member(R, gen.compact("owner", body))) == ["endpoint-mismatch"]


# ---------------------------------------------------------------------------------------
# x-url-host-forms: what Node's WHATWG URL parser (v24.19.0) reads as the host of each form,
# captured by running `new URL(u).hostname` (None: the parser refuses the URL). The checker
# admits a URL only when urllib.parse and this reading name one host, and it is dns-aid.<zone>
# or <zone>.
# ---------------------------------------------------------------------------------------

WHATWG: dict[str, str | None] = {
    "https://dns-aid.example.com" + P: "dns-aid.example.com",
    "https://example.com" + P: "example.com",
    "https://DNS-AID.EXAMPLE.COM" + P: "dns-aid.example.com",
    "HTTPS://dns-aid.example.com" + P: "dns-aid.example.com",
    "https://dns-aid.example.com." + P: "dns-aid.example.com.",
    "https://dns-aid.example.com:443" + P: "dns-aid.example.com",
    "https://dns-aid.example.com:65535" + P: "dns-aid.example.com",
    "https://dns-aid.example.com:0" + P: "dns-aid.example.com",
    "https://dns-aid.example.com:00443" + P: "dns-aid.example.com",
    "https://dns-aid.example.com:65536" + P: None,
    "https://dns-aid.example.com:99999" + P: None,
    "https://dns-aid.example.com:100000" + P: None,
    "https://dns-aid.example.com:" + P: "dns-aid.example.com",
    "https://dns-aid.example.com" + P + "?k=v": "dns-aid.example.com",
    "https://dns-aid.example.com/@evil.example": "dns-aid.example.com",
    "https://dns-aid.example.com?u=x@evil.example": "dns-aid.example.com",
    "https://evil.example\\@dns-aid.example.com" + P: "evil.example",
    "https://agent@dns-aid.example.com" + P: "dns-aid.example.com",
    "https://@dns-aid.example.com" + P: "dns-aid.example.com",
    "https://dns-aid.example.com\\@evil.example" + P: "dns-aid.example.com",
    "https://dns-aid.exa\tmple.com" + P: "dns-aid.example.com",
    "https://dns-aid.example.com" + P + "\n": "dns-aid.example.com",
    "https://dns-aid.exa\nmple.com" + P: "dns-aid.example.com",
    "https://dns-aid.example.com/a\rb": "dns-aid.example.com",
    "https://dns-aid.example.com" + P + "#x": "dns-aid.example.com",
    "https://dns-aid.example.com/a\\b": "dns-aid.example.com",
    "https://dns-aid..example.com" + P: "dns-aid..example.com",
    "https://.dns-aid.example.com" + P: ".dns-aid.example.com",
    "https://192.0.2.1" + P: "192.0.2.1",
    "https://[::1]" + P: "[::1]",
    "https://dns-aid%2Eexample.com" + P: "dns-aid.example.com",
    "https://dns-aid.example%2ecom" + P: "dns-aid.example.com",
    "https://dns-aid．example.com" + P: "dns-aid.example.com",
    "https://dns-aid.Kexample.com" + P: "dns-aid.kexample.com",
    "http://dns-aid.example.com" + P: "dns-aid.example.com",
}
#: The forms the checker admits: https in lower case, an LDH host, an optional port up to
#: 65535, an RFC 3986 path and query, and nothing a parser strips, decodes or folds.
ADMITTED = {
    "https://dns-aid.example.com" + P,
    "https://example.com" + P,
    "https://DNS-AID.EXAMPLE.COM" + P,
    "https://dns-aid.example.com." + P,
    "https://dns-aid.example.com:443" + P,
    "https://dns-aid.example.com:65535" + P,
    "https://dns-aid.example.com:0" + P,
    "https://dns-aid.example.com:00443" + P,
    "https://dns-aid.example.com" + P + "?k=v",
    "https://dns-aid.example.com/@evil.example",
    "https://dns-aid.example.com?u=x@evil.example",
}


def _one_host(url: str) -> str | None:
    """The host urllib.parse and the WHATWG reading agree on, compared as DNS names."""
    try:
        python = urlsplit(url).hostname
    except ValueError:
        return None
    whatwg = WHATWG[url]
    if python is None or whatwg is None or reader.norm(python) != reader.norm(whatwg):
        return None
    return reader.norm(python)


def test_the_jwks_url_language_reads_one_host_under_rfc3986_and_whatwg() -> None:
    allowed = {"dns-aid.example.com", "example.com"}
    for url in WHATWG:
        admitted = _codes(_url_case(url)) == []
        assert admitted == (url in ADMITTED), repr(url)
        if admitted:
            assert _one_host(url) in allowed, repr(url)


ENDS_IN_A_NUMBER = {
    "0x7f.0.0.1": True,
    "1": True,
    "example.0x10": True,
    "example.1": True,
    "example.0x": True,
    "example.0X1F": True,
    "example.010": True,
    "example.1.": True,
    "example.1a": False,
    "example.0xg": False,
    "example.com": False,
    "1.example": False,
}


def test_a_zone_whose_last_label_is_numeric_or_hex_is_refused_with_its_jwks_url() -> None:
    for host, want in ENDS_IN_A_NUMBER.items():
        assert reader.ends_in_a_number(host) is want, host
    for zone, url in (
        ("0x7f.0.0.1", "https://0x7f.0.0.1" + P),
        ("1", "https://1" + P),
        ("example.0x10", "https://dns-aid.example.0x10" + P),
        ("example.1", "https://example.1" + P),
    ):
        rec = gen.with_record(RN, fqdn="chat." + zone, target="chat." + zone, zone=zone)
        assert _codes(_url_case(url, rec)) == ["jwks-host-not-zone"], url
        assert _codes(_url_case(None, rec)) == [], zone  # the zone itself binds without a URL
    for zone in ("example.1a", "example.0xg"):
        rec = gen.with_record(RN, fqdn="chat." + zone, target="chat." + zone, zone=zone)
        assert _codes(_url_case(f"https://dns-aid.{zone}{P}", rec)) == [], zone
    entry = ENTRIES["jwks-url-host-ends-in-a-number"]
    assert entry["expected"]["codes"] == ["jwks-host-not-zone"]


# ---------------------------------------------------------------------------------------
# x-one-defect-per-reject: every reject is one defect away from an accept
# ---------------------------------------------------------------------------------------


def _run(out: list[str], check: Callable[[], Any]) -> Any:
    try:
        return check()
    except reader.Finding as finding:
        out.append(finding.code)
        return None


def _header_codes(case: Case, parts: list[str], header: dict[str, Any], out: list[str]) -> None:
    for check in (reader.check_crit, reader.check_b64, reader.check_alg):
        _run(out, functools.partial(check, header))
    keys = _run(out, lambda: reader.usable_keys(case, header))
    if header.get("alg") != "ES256":
        return  # the signature's form is the alg's: no ES256, nothing to measure
    signature = _run(out, lambda: reader.signature_bytes(parts))
    if keys and signature is not None:
        _run(out, lambda: reader.check_signature(parts, keys, signature))


def _payload_codes(case: Case, body: dict[str, Any], out: list[str]) -> None:
    record, now = case["record"], case["now"]
    _run(out, lambda: reader.check_validity(body, now))
    _run(out, lambda: reader.check_endpoint(body, record))
    _run(out, lambda: reader.check_svcb(body, record))
    _run(out, lambda: reader.check_iat(body, now))
    _run(out, lambda: reader.check_coverage(body))


def _all_codes(raw: bytes) -> list[str]:
    """Every check the reader makes, each run on its own (none stops another); a check that
    needs what an earlier one reads (a header, a payload, an alg) runs only when it was read."""
    case = reader.load_case(raw)
    if isinstance(case, reader.Finding):
        return [case.code]
    out: list[str] = []
    if _run(out, lambda: reader.check_member(case)) is None and out:
        return out
    parts = _run(out, lambda: reader.jws_parts(case))
    if parts:
        header = _run(out, lambda: reader.read_header(parts))
        body = _run(out, lambda: reader.read_payload(parts))
        if header is not None:
            _header_codes(case, parts, header, out)
        if body is not None:
            _payload_codes(case, body, out)
    for check in (reader.check_zone, reader.check_jwks_url, reader.check_key_authority):
        _run(out, functools.partial(check, case, case["record"]))
    return sorted(set(out))


def _foreign(label: str, url: str | None = gen.JWKS_URL) -> Case:
    sig = gen.compact(label, gen.cjson(gen.payload(RN)))
    return _repin(gen.member(RN, sig, label, url=url, authority=None))


#: Each reject with its one named defect removed (re-signed where the defect is signed).
TWINS: dict[str, Callable[[], Case]] = {
    "foreign-key-no-provenance": lambda: _foreign("attacker", url=None),
    "foreign-key-wrong-host": lambda: _signed(RN),
    "foreign-key-pinned-owner": lambda: _foreign("attacker"),
    "crit-unknown-extension": lambda: _signed(RN),
    "crit-empty-list": lambda: _signed(RN),
    "crit-names-registered-header": lambda: _signed(RN),
    "realm-empty-injected": lambda: _signed(RN),
    "realm-value-injected": lambda: _signed(RN),
    "bap-empty-injected": lambda: _signed(RN),
    "svcb1-field-boundary": lambda: _signed(gen.with_record(R, params={"cap": "u", "realm": "t"})),
    "svcb1-newline-in-signed-value": lambda: _signed(
        gen.with_record(R, params={"cap": "u\nrealm=t", "realm": None})
    ),
    "svcb1-covers-ipv4hint": lambda: _signed(gen.with_record(R, params={"ipv4hint": "192.0.2.66"})),
    "payload-nan-literal": lambda: _payload(b'"z":0'),
    "payload-overflow-1e999": lambda: _payload(b'"z":1'),
    "payload-lone-surrogate": lambda: _payload(b'"z":"\\ud83d\\ude00"'),
    "payload-noncharacter": lambda: _payload('"z":"�"'.encode()),
    "header-infinity-literal": lambda: gen._raw_header(
        b'{"alg":"ES256","kid":"k1","typ":"JWT","x":0}'
    ),
    "header-overflow-1e999": lambda: _header(b'"z":1'),
    "header-lone-surrogate": lambda: _header(b'"z":"\\ud83d\\ude00"'),
    "header-alg-repeated-in-capitals": lambda: gen._raw_header(gen.cjson(gen.HEADER)),
    "header-b64-false": lambda: gen._raw_header(gen.cjson(gen.HEADER)),
    "exp-beyond-safe-integer": lambda: _signed(R, exp=2**53 - 1),
    "port-out-of-range": lambda: _signed(gen.with_record(R, port=65535)),
    "validity-window-inverted": lambda: _signed(R, iat=NOW + 120, exp=NOW + 86400),
    "jwks-url-backslash-userinfo": lambda: _signed(RN),
    "jwks-url-userinfo": lambda: _signed(RN),
    "jwks-url-port-out-of-range": lambda: _url_case("https://dns-aid.example.com:65535" + P),
    "jwks-url-host-ends-in-a-number": lambda: _url_case(
        None,
        gen.with_record(RN, fqdn="chat.0x7f.0.0.1", target="chat.0x7f.0.0.1", zone="0x7f.0.0.1"),
    ),
    "target-kelvin-sign": lambda: _signed(gen.with_record(R, target="kchat.example.com")),
    "target-two-trailing-dots": lambda: gen.member(
        gen.with_record(R, target="chat.example.com."), gen._good()
    ),
    "record-proto-empty": lambda: gen.member(gen.with_record(R, proto="a2a"), gen._good()),
    "record-port-true": lambda: _signed(gen.with_record(R, port=1)),
    "jwk-use-enc": gen._jwk(use="sig"),
    "jwk-key-ops-derive": gen._jwk(key_ops=["verify"]),
    "jwk-alg-es384": gen._jwk(alg="ES256"),
}


def test_each_reject_differs_from_an_accept_by_its_one_named_defect() -> None:
    rejects = [e for e in MANIFEST["vectors"] if e["kind"] == "reject"]
    assert len(rejects) == MANIFEST["counts"]["reject"]
    for entry in rejects:
        raw = (HERE / entry["file"]).read_bytes()
        assert _all_codes(raw) == entry["expected"]["codes"], entry["id"]
        twin = TWINS.get(entry["id"], _good)()
        assert _report(twin)["decision"] == "agrees", (entry["id"], _report(twin))
    for entry in MANIFEST["vectors"]:
        if entry["kind"] == "accept":
            assert _all_codes((HERE / entry["file"]).read_bytes()) == [], entry["id"]


def test_jwk_x_33_bytes_carries_exactly_one_defect_with_the_pin_of_the_set_it_carries() -> None:
    raw = (HERE / "cases" / "jwk-x-33-bytes.json").read_bytes()
    case = json.loads(raw)
    x = base64.urlsafe_b64decode(case["jwks"]["keys"][0]["x"] + "=" * 3)
    assert len(x) == 33 and x[0] == 0 and x[1:] == OWNER_X
    assert case["key_authority"]["jwks_fingerprint"] == reader.jwks_fingerprint(case["jwks"])
    assert case["key_authority"]["jwks_fingerprint"] == gen.jwks_fingerprint(case["jwks"])
    assert _all_codes(raw) == ["key-unusable"]
    assert reader.report(reader.load_case(raw))["codes"] == ["key-unusable"]


def _good_header_segment() -> str:
    return gen._good().split(".")[0]


#: Ruling 2: the triples of 0a3889e5, as literals, and each member with its one defect removed.
OLDER_REJECTS: dict[str, tuple[dict[str, Any], Callable[[Case], Case]]] = {
    "foreign-key-wrong-host": (
        {"codes": ["jwks-host-not-zone"], "decision": "contradicted", "verdict": "invalid"},
        lambda c: {**c, "jwks_url": gen.JWKS_URL},
    ),
    "malformed-header-base64url": (
        {"codes": ["jws-malformed"], "decision": "contradicted", "verdict": "invalid"},
        lambda c: {**c, "sig": ".".join([_good_header_segment(), *c["sig"].split(".")[1:]])},
    ),
    "key-set-without-ec-key": (
        {"codes": ["key-unusable"], "decision": "cannot-tell", "verdict": "invalid"},
        lambda c: _repin({**c, "jwks": gen.jwks("owner")}),
    ),
}


def test_the_older_rejects_cut_to_one_defect_keep_their_id_verdict_and_code() -> None:
    for member, (expected, remove) in OLDER_REJECTS.items():
        entry = ENTRIES[member]
        assert entry["kind"] == "reject", member
        assert entry["expected"] == expected, member
        raw = (HERE / entry["file"]).read_bytes()
        assert _all_codes(raw) == expected["codes"], member
        rep = reader.report(reader.load_case(raw))
        assert {k: rep[k] for k in expected} == expected, member
        case = json.loads(raw)
        fixed = remove(copy.deepcopy(case))
        assert fixed != case, member
        changed = {k for k in fixed.keys() | case.keys() if fixed.get(k) != case.get(k)}
        assert len(changed - {"key_authority"}) == 1, (member, changed)
        assert _report(fixed)["decision"] == "agrees", (member, _report(fixed))
        assert _all_codes(gen._json(fixed)) == [], member


def _text(value: Any) -> str:
    """Every string of a JSON value, joined, with its whitespace collapsed."""
    if isinstance(value, dict):
        return " ".join(_text(v) for v in value.values())
    if isinstance(value, list):
        return " ".join(_text(v) for v in value)
    return " ".join(str(value).split())


def test_the_profile_text_and_the_readme_name_every_code_and_state_the_folding_rule() -> None:
    assert MANIFEST["specification"] == json.loads(json.dumps(gen.SPECIFICATION))
    profile = _text(MANIFEST["specification"])
    readme = (HERE / "README.md").read_text(encoding="utf-8")
    source = (HERE / "check_vectors.py").read_text(encoding="utf-8")
    emitted = set(re.findall(r'Finding\(\s*"([a-z0-9-]+)"', source))
    emitted |= {code for codes in reader.SEGMENTS.values() for code in codes}
    declared = {c for e in MANIFEST["vectors"] for c in e["expected"]["codes"]}
    assert emitted == set(gen.CODES) == declared
    for code in gen.CODES:
        assert re.search(rf"(?<![a-z0-9-]){re.escape(code)}(?![a-z0-9-])", profile), code
        assert f"`{code}`" in readme, code
    for phrase in (
        "simple case folding",
        "strings.EqualFold",
        "the long s U+017F",
        "the Kelvin sign U+212A",
        "ss beside the sharp s is not",
        "the sharp s beside the capital sharp s U+1E9E",
        "Go's unicode.SimpleFold",
    ):
        assert phrase in profile, phrase


# ---------------------------------------------------------------------------------------
# x-lenient-reading-admits-each-reject: the lenient reading each new reject names
# ---------------------------------------------------------------------------------------

BASE_IDS = set(
    """full-coverage-valid endpoint-only param-tamper-cap-sha256 endpoint-tamper-target expired
    wrong-key alg-none sig-bitflip svcb1-field-boundary dup-member-fqdn port-float iat-future
    foreign-key-no-provenance foreign-key-wrong-host foreign-key-pinned-owner
    owner-key-pinned-control crit-unknown-extension crit-empty-list crit-names-registered-header
    proto-field-agent-protocol malformed-header-base64url realm-empty-injected
    realm-value-injected bap-empty-injected svcb1-without-domain-prefix
    svcb1-newline-in-signed-value header-duplicate-alg signature-truncated key-set-without-ec-key
    payload-array record-without-zone key-authority-dnssec-chain
    signature-base64url-non-canonical""".split()
)


def _lax_key(k: Any) -> Any:
    """No use, key_ops, alg or coordinate-length filter: any decodable P-256 point."""
    try:
        x = int.from_bytes(base64.urlsafe_b64decode(k["x"] + "=" * (-len(k["x"]) % 4)), "big")
        y = int.from_bytes(base64.urlsafe_b64decode(k["y"] + "=" * (-len(k["y"]) % 4)), "big")
        return reader.ec.EllipticCurvePublicNumbers(x, y, reader.ec.SECP256R1()).public_key()
    except Exception:  # noqa: BLE001
        return None


class _UrlsplitShape:
    """urllib.parse's hostname, scheme https, the port and every other part ignored."""

    def match(self, url: str) -> Any:
        parts = urlsplit(url)
        host = parts.hostname if parts.scheme == "https" else None
        return None if host is None else _Host(host)


class _Host:
    def __init__(self, host: str) -> None:
        self.host = host

    def group(self, i: int) -> str | None:
        return self.host if i == 1 else None


def _dns_aid_params_only(params: dict[str, Any]) -> str:
    return BASE.svcb1({k: v for k, v in params.items() if k in gen.PARAMS_FULL})


#: lenient reading -> (the attributes it patches, the new rejects it admits)
LENIENT_READINGS: dict[str, tuple[dict[str, Any], set[str]]] = {
    "NaN, Infinity and an overflow read as numbers": (
        {"_constant": float, "_number": float},
        {
            "payload-nan-literal",
            "header-infinity-literal",
            "payload-overflow-1e999",
            "header-overflow-1e999",
            "member-overflow-1e999",
        },
    ),
    "surrogates and noncharacters admitted": (
        {"scalar_text_throughout": lambda value: True},
        {
            "payload-lone-surrogate",
            "payload-noncharacter",
            "header-lone-surrogate",
            "member-lone-surrogate",
        },
    ),
    "names compared exactly (no case fold)": (
        {"fold": lambda name: name},
        {
            "header-alg-repeated-in-capitals",
            "payload-target-repeated-in-capitals",
            "member-target-repeated-in-capitals",
        },
    ),
    "a repeated name read last-wins": ({"_object": dict}, {"member-duplicate-target"}),
    "any number is an integer (True == 1, 2^53, a float now)": (
        {"is_int": lambda v: isinstance(v, int | float)},
        {"exp-beyond-safe-integer", "record-port-true", "member-now-float"},
    ),
    "str.lower and rstrip('.')": (
        {"norm": lambda n: n.rstrip(".").lower() if isinstance(n, str) else None},
        {"target-kelvin-sign", "target-two-trailing-dots"},
    ),
    "urllib.parse hostname": (
        {"JWKS_URL": _UrlsplitShape()},
        {"jwks-url-backslash-userinfo", "jwks-url-userinfo", "jwks-url-port-out-of-range"},
    ),
    "a host ending in a number read as a name": (
        {"ends_in_a_number": lambda host: False},
        {"jwks-url-host-ends-in-a-number"},
    ),
    "no use, key_ops, alg or length filter": (
        {"signing_key": _lax_key},
        {"jwk-use-enc", "jwk-alg-es384", "jwk-x-33-bytes", "jwk-key-ops-derive"},
    ),
    "the base reader's endpoint and no window": (
        {
            "check_validity": lambda body, now: None,
            "check_endpoint": lambda body, record: BASE.check_endpoint(body, record, NOW),
        },
        {
            "record-proto-empty",
            "target-absent-both-sides",
            "validity-window-inverted",
            "port-out-of-range",
        },
    ),
    "svcb1 over the DNS-AID params only": (
        {"svcb1": _dns_aid_params_only},
        {"svcb1-covers-ipv4hint"},
    ),
    "b64 ignored": ({"check_b64": lambda header: None}, {"header-b64-false"}),
}

#: How the base reader (0a3889e5) reads each new reject: "refused" (some code, maybe another),
#: or "admitted" (agrees: a gap this change closes).
BASE_CLASS = {
    "payload-nan-literal": "refused",
    "header-infinity-literal": "refused",
    "payload-overflow-1e999": "admitted",
    "header-overflow-1e999": "admitted",
    "member-overflow-1e999": "refused",
    "payload-lone-surrogate": "admitted",
    "payload-noncharacter": "admitted",
    "header-lone-surrogate": "admitted",
    "member-lone-surrogate": "admitted",
    "header-alg-repeated-in-capitals": "admitted",
    "payload-target-repeated-in-capitals": "admitted",
    "member-target-repeated-in-capitals": "admitted",
    "member-duplicate-target": "refused",
    "exp-beyond-safe-integer": "admitted",
    "record-port-true": "admitted",
    "member-now-float": "admitted",
    "target-kelvin-sign": "admitted",
    "target-two-trailing-dots": "admitted",
    "jwks-url-backslash-userinfo": "admitted",
    "jwks-url-userinfo": "admitted",
    "jwks-url-port-out-of-range": "admitted",
    "jwks-url-host-ends-in-a-number": "admitted",
    "jwk-use-enc": "admitted",
    "jwk-key-ops-derive": "admitted",
    "jwk-alg-es384": "admitted",
    # Admitted once pinned to the set it carries: the base reader refused it only for the
    # stale pin, the second defect this member no longer carries.
    "jwk-x-33-bytes": "admitted",
    "record-proto-empty": "admitted",
    "target-absent-both-sides": "admitted",
    "validity-window-inverted": "admitted",
    "port-out-of-range": "admitted",
    "svcb1-covers-ipv4hint": "refused",
    "header-b64-false": "admitted",
}


def _base_class(raw: bytes) -> str:
    # The base reader read through the shared loader as it stood at 0a3889e5: repeated
    # members, constants and non-finite floats refused, nothing else. The shared loader has
    # since learned to refuse lone surrogates too, so it is not the base reading any more.
    sj = reader.strictjson
    try:
        case = json.loads(
            raw.decode("utf-8"),
            object_pairs_hook=sj.refuse_repeated,
            parse_constant=sj.refuse_constant,
            parse_float=sj._finite_float,
        )
    except (UnicodeDecodeError, ValueError):
        return "refused"
    return "admitted" if BASE.report(case)["decision"] == "agrees" else "refused"


def test_every_new_reject_is_admitted_by_the_lenient_reading_it_names(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    frozen = (HERE / "tests" / "base_reader_0a3889e5.py").read_bytes()
    assert hashlib.sha1(b"blob %d\0" % len(frozen) + frozen).hexdigest() == BASE_BLOB
    new = {e["id"] for e in MANIFEST["vectors"] if e["kind"] == "reject"} - BASE_IDS
    named = set().union(*(ids for _, ids in LENIENT_READINGS.values()))
    assert named == new == set(BASE_CLASS)
    for reading, (patches, ids) in LENIENT_READINGS.items():
        for member in sorted(ids):
            raw = (HERE / "cases" / f"{member}.json").read_bytes()
            assert reader.report(reader.load_case(raw))["decision"] != "agrees", member
            with monkeypatch.context() as patched:
                for name, value in patches.items():
                    patched.setattr(reader, name, value)
                rep = reader.report(reader.load_case(raw))
            assert rep["decision"] == "agrees", (reading, member, rep)
    for member, want in BASE_CLASS.items():
        assert _base_class((HERE / "cases" / f"{member}.json").read_bytes()) == want, member
