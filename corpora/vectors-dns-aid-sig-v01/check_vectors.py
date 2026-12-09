"""A reader for the DNS-AID `sig` binding, written from the profile in MANIFEST.json.

    python3 corpora/vectors-dns-aid-sig-v01/check_vectors.py <case.json>
        judge one member: the last stdout line is the rail report (verdict, codes,
        decision); exit 0 for valid (agrees), 1 for invalid
    python3 corpora/vectors-dns-aid-sig-v01/check_vectors.py
        judge every member and compare with MANIFEST.json; exit 0 when all agree

It imports nothing from the generators. Checks run in a fixed order and the first
that fails names the code, so a member carries exactly one. A malformed input is a
verdict (contradicted), never an exception. Without a key authority a valid
signature tops out at cannot-tell: the key set travels with the evidence, and a
signature only binds the record to whoever holds that key.
"""

from __future__ import annotations

import base64
import hashlib
import json
import math
import re
import sys
from pathlib import Path
from typing import Any, NamedTuple

from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "packaging"))
from agent_evidence_vectors import simplefold, strictjson  # noqa: E402

ROOT = Path(__file__).resolve().parent
SKEW = 300
B64URL = re.compile(r"\A[A-Za-z0-9_-]*\Z")
#: RFC 7493 section 2.2: an integer beyond this magnitude is not exact in every receiver.
SAFE_INTEGER = 2**53 - 1
#: The only JWKS URL shape read here: https, a host of LDH labels, an optional port, an
#: RFC 3986 path and query, and nothing else (no userinfo, no backslash, no fragment);
#: the port is checked to be at most 65535 where the host is read.
#: A WHATWG parser reads "https://evil\\@host/" as host evil, an RFC 3986 one as host.
JWKS_URL = re.compile(
    r"\Ahttps://([A-Za-z0-9.-]+)(?::([0-9]{1,5}))?(?:/[A-Za-z0-9._~!$&'()*+,;=:@%/-]*)?"
    r"(?:\?[A-Za-z0-9._~!$&'()*+,;=:@%/?-]*)?\Z"
)
REGISTERED_HEADERS = {
    "alg",
    "jku",
    "jwk",
    "kid",
    "x5u",
    "x5c",
    "x5t",
    "x5t#S256",
    "typ",
    "cty",
    "crit",
}
DECISION = {
    "key-unusable": "cannot-tell",
    "zone-absent": "cannot-tell",
    "key-authority-absent": "cannot-tell",
    "key-authority-kind-unread": "cannot-tell",
    "iat-in-future": "cannot-tell",
    "svcb-claim-absent": "cannot-tell",
}


class Finding(Exception):
    def __init__(self, code: str, detail: str) -> None:
        super().__init__(detail)
        self.code = code


def ub64(text: Any, what: str) -> bytes:
    if not isinstance(text, str) or not B64URL.match(text) or len(text) % 4 == 1:
        raise Finding("jws-malformed", f"{what} is not base64url")
    raw = base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))
    if base64.urlsafe_b64encode(raw).decode().rstrip("=") != text:
        raise Finding(
            "base64url-non-canonical", f"{what} is not the canonical base64url of its bytes"
        )
    return raw


#: RFC 7493 section 2.1, the shared loader's rule: a surrogate or a noncharacter code point
#: in a name or a string is not I-JSON text.
not_scalar_text = strictjson.not_scalar_text
scalar_text_throughout = strictjson.scalar_text_throughout


class Codes(NamedTuple):
    """The code each JSON text a member carries gives each way it is not I-JSON."""

    malformed: str
    duplicate: str
    non_finite: str
    not_i_json: str


#: One reader of JSON text, three texts: the protected header, the signed payload and the
#: member file itself.
SEGMENTS = {
    "header": Codes(
        "jws-malformed", "header-duplicate-member", "header-non-finite-number", "header-not-i-json"
    ),
    "payload": Codes(
        "payload-not-object",
        "payload-duplicate-member",
        "payload-non-finite-number",
        "payload-not-i-json",
    ),
    "member": Codes(
        "member-malformed",
        "member-duplicate-member",
        "member-non-finite-number",
        "member-not-i-json",
    ),
}


class _Refused(Exception):
    def __init__(self, kind: str, detail: str) -> None:
        super().__init__(detail)
        self.kind = kind


#: A name as encoding/json matches it to a struct field: Unicode SIMPLE case folding, one
#: character for one (Go's strings.EqualFold), read from the table Go writes from
#: unicode.SimpleFold, never from this interpreter's Unicode database. "ALG" is alg, the
#: long s U+017F is s and the Kelvin sign U+212A is k, but the sharp s is never "ss".
simple_fold = simplefold.simple_fold


def fold(name: str) -> str:
    """A name as a case-folding reader matches it: encoding/json gives a struct field the
    last member whose name equals it under simple case folding, so two such names in one
    object are two answers to one question."""
    return simple_fold(name)


def _object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    seen: dict[str, str] = {}
    for name, value in pairs:
        if fold(name) in seen:
            raise _Refused("duplicate", f"names {seen[fold(name)]!r} and then {name!r}")
        seen[fold(name)] = name
        out[name] = value
    return out


def _constant(name: str) -> Any:
    raise _Refused("non_finite", f"{name} is not a JSON number")


def _number(literal: str) -> float:
    """strictjson's finite-float rule: 1e999 is the Infinity literal under another spelling."""
    value = float(literal)
    if not math.isfinite(value):
        raise _Refused("non_finite", f"{literal} overflows to a non-finite value")
    return value


def _integer(literal: str) -> int:
    """An integer literal no double holds (1 and 400 zeros, 2 and 308 zeros) is Infinity to
    JSON.parse and every double reader. The digits are counted before int() runs, so the
    refusal does not wait on the interpreter's digit limit."""
    try:
        return strictjson.refuse_overflowing_int(literal)
    except strictjson.NotStrictJson as exc:
        raise _Refused("non_finite", exc.msg) from None


def i_json(raw: bytes, segment: str) -> Any:
    """The one reader of every JSON text a member carries (RFC 7493 I-JSON): a repeated
    name, a NaN or Infinity literal, a number (an integer too) that overflows a double, and a
    surrogate or
    noncharacter in a name or string each refuse the text, with the code of its segment.
    It refuses everything strictjson.loads refuses, by the same rules."""
    codes = SEGMENTS[segment]
    try:
        if strictjson.too_deep(raw.decode("utf-8")):  # one bound on every interpreter
            raise ValueError(f"nests deeper than {strictjson.MAX_DEPTH}")
        value = json.loads(
            raw.decode("utf-8"),
            object_pairs_hook=_object,
            parse_constant=_constant,
            parse_float=_number,
            parse_int=_integer,
        )
    except _Refused as refused:
        raise Finding(getattr(codes, refused.kind), f"{segment}: {refused}") from None
    except (ValueError, RecursionError) as exc:  # not UTF-8, not JSON, too deep: never a crash
        raise Finding(codes.malformed, f"{segment}: {type(exc).__name__}: {exc}") from None
    if not scalar_text_throughout(value):
        raise Finding(
            codes.not_i_json,
            f"{segment}: a name or string holds a surrogate or noncharacter (RFC 7493 2.1)",
        )
    return value


def strict_object(raw: bytes, what: str) -> dict[str, Any]:
    """The header or the payload: an I-JSON object."""
    value = i_json(raw, what)
    if not isinstance(value, dict):
        raise Finding(SEGMENTS[what].malformed, f"{what} is not an object")
    return value


def is_int(value: Any) -> bool:
    """A JSON integer within I-JSON's exact range; a bool is not one, though True == 1."""
    return (
        isinstance(value, int)
        and not isinstance(value, bool)
        and -SAFE_INTEGER <= value <= SAFE_INTEGER
    )


ASCII_LOWER = str.maketrans("ABCDEFGHIJKLMNOPQRSTUVWXYZ", "abcdefghijklmnopqrstuvwxyz")


def norm(name: Any) -> str | None:
    """A DNS name compared the way DNS compares it: ASCII case only (RFC 4343) and one
    optional root dot. str.lower() would fold the Kelvin sign to k and make a served
    target that resolves elsewhere equal the signed one."""
    if not isinstance(name, str):
        return None
    return name.removesuffix(".").translate(ASCII_LOWER)


def within(name: Any, zone: Any) -> bool:
    n, z = norm(name), norm(zone)
    # An empty name is the root, which is no publishing zone and contains no fqdn.
    if not n or not z:
        return False
    return n == z or n.endswith("." + z)


def svcb1(params: dict[str, Any]) -> str:
    covered = {k: v for k, v in params.items() if v is not None}
    raw = (
        b"svcb1:"
        + json.dumps(covered, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
    )
    return base64.urlsafe_b64encode(hashlib.sha256(raw).digest()).decode().rstrip("=")


def jwks_fingerprint(key_set: dict[str, Any]) -> str:
    lines = sorted(
        ":".join(str(k.get(f, "")) for f in ("kty", "crv", "x", "y", "n", "e"))
        for k in key_set.get("keys", [])
        if isinstance(k, dict)
    )
    return (
        base64.urlsafe_b64encode(hashlib.sha256("\n".join(lines).encode()).digest())
        .decode()
        .rstrip("=")
    )


def signing_key(k: Any) -> ec.EllipticCurvePublicKey | None:
    """The P-256 verification key a JWK holds, or None when it holds none.

    RFC 7517 section 5 says to ignore a JWK that is missing required members or whose
    values are out of range, so one bad key does not void the set. A key whose `use`
    is not sig (4.2), whose `key_ops` lack verify (4.3) or whose `alg` is not ES256
    (4.4) was published for something else, and RFC 7518 6.2.1.2 requires each
    coordinate to be the full 32 octets."""
    if not (isinstance(k, dict) and k.get("kty") == "EC" and k.get("crv") == "P-256"):
        return None
    if k.get("use", "sig") != "sig" or k.get("alg", "ES256") != "ES256":
        return None
    if "key_ops" in k and not (isinstance(k["key_ops"], list) and "verify" in k["key_ops"]):
        return None
    try:
        xb, yb = ub64(k.get("x"), "jwk x"), ub64(k.get("y"), "jwk y")
    except Finding:
        return None
    if len(xb) != 32 or len(yb) != 32:
        return None
    try:
        return ec.EllipticCurvePublicNumbers(
            int.from_bytes(xb, "big"), int.from_bytes(yb, "big"), ec.SECP256R1()
        ).public_key()
    except (ValueError, UnsupportedAlgorithm):  # off the curve, or a backend that refuses it
        return None


def keys_for(key_set: Any, kid: Any) -> list[ec.EllipticCurvePublicKey]:
    if not isinstance(key_set, dict) or not isinstance(key_set.get("keys"), list):
        return []
    usable = [(k, key) for k in key_set["keys"] if (key := signing_key(k)) is not None]
    if kid is not None:
        usable = [
            p for p in usable if p[0].get("kid") == kid
        ] or usable  # RFC 7515 4.1.4: kid is a hint
    return [key for _, key in usable]


def check_crit(header: dict[str, Any]) -> None:
    if "crit" not in header:
        return
    crit = header["crit"]
    if not isinstance(crit, list) or not crit:
        raise Finding("crit-refused", "RFC 7515 4.1.11: crit must be a non-empty list")
    if any(name in REGISTERED_HEADERS for name in crit):
        raise Finding(
            "crit-refused",
            "RFC 7515 4.1.11: crit names a header parameter the specification defines",
        )
    raise Finding(
        "crit-refused",
        f"RFC 7515 4.1.11: crit {crit!r} names an extension this reader does not support",
    )


def ends_in_a_number(host: str) -> bool:
    """The WHATWG URL standard's ends-in-a-number test: a host whose last label (after one
    root dot) is all digits, or 0x and hex digits, is read as an IPv4 address there, so
    https://0x7f.0.0.1/ fetches from 127.0.0.1 and https://1/ from 0.0.0.1."""
    labels = host.split(".")
    if labels[-1] == "" and len(labels) > 1:
        labels.pop()
    last = labels[-1]
    if last and all(c in "0123456789" for c in last):
        return True
    return last[:2] in ("0x", "0X") and all(c in "0123456789abcdefABCDEF" for c in last[2:])


def check_zone(case: dict[str, Any], record: dict[str, Any]) -> None:
    if record.get("zone") is None or not within(record.get("fqdn"), record.get("zone")):
        raise Finding("zone-absent", "no publishing zone that contains the fqdn")


def check_jwks_url(case: dict[str, Any], record: dict[str, Any]) -> None:
    if "jwks_url" not in case:  # absent: the key set came by another route; null is no URL
        return
    url, zone = case["jwks_url"], record.get("zone")
    shape = JWKS_URL.match(url) if isinstance(url, str) else None
    host = None
    if shape and int(shape.group(2) or 443) <= 65535 and not ends_in_a_number(shape.group(1)):
        host = norm(shape.group(1))
    if host is None or host not in (f"dns-aid.{norm(zone)}", norm(zone)):
        raise Finding(
            "jwks-host-not-zone",
            f"JWKS URL {url!r} is not https on dns-aid.{zone} or {zone} with no userinfo, "
            "backslash or fragment, and a host no URL parser reads as an IPv4 address",
        )


def check_key_authority(case: dict[str, Any], record: dict[str, Any]) -> None:
    zone = record.get("zone")
    authority = case.get("key_authority")
    fingerprint = jwks_fingerprint(case["jwks"])
    if authority is None:
        raise Finding(
            "key-authority-absent", f"nothing ties key set {fingerprint} to the owner of {zone}"
        )
    if authority.get("kind") != "pin":
        raise Finding(
            "key-authority-kind-unread",
            f"key authority kind {authority.get('kind')!r} is not read here",
        )
    if authority.get("jwks_fingerprint") != fingerprint:
        raise Finding(
            "key-set-not-pinned", "the supplied key set is not the one pinned for the zone"
        )


def jws_parts(case: dict[str, Any]) -> list[str]:
    parts = case["sig"].split(".") if isinstance(case.get("sig"), str) else []
    if len(parts) != 3:
        raise Finding("jws-malformed", "not a compact JWS")
    return parts


def read_header(parts: list[str]) -> dict[str, Any]:
    header = strict_object(ub64(parts[0], "header"), "header")
    if "kid" in header and not isinstance(header["kid"], str):
        raise Finding("jws-malformed", "RFC 7515 4.1.4: kid is a string")
    return header


def read_payload(parts: list[str]) -> dict[str, Any]:
    return strict_object(ub64(parts[1], "payload"), "payload")


def check_b64(header: dict[str, Any]) -> None:
    if "b64" in header:
        raise Finding(
            "b64-refused",
            "RFC 7797: b64 changes what is signed, and this profile defines no unencoded payload",
        )


def check_alg(header: dict[str, Any]) -> None:
    if header.get("alg") != "ES256":
        raise Finding("alg-not-es256", f"alg {header.get('alg')!r} is not ES256")


def signature_bytes(parts: list[str]) -> bytes:
    signature = ub64(parts[2], "signature")
    if len(signature) != 64:
        raise Finding("signature-length", "an ES256 signature is 64 bytes")
    return signature


def usable_keys(case: dict[str, Any], header: dict[str, Any]) -> list[ec.EllipticCurvePublicKey]:
    keys = keys_for(case.get("jwks"), header.get("kid"))
    if not keys:
        raise Finding("key-unusable", "no usable P-256 key in the key set")
    return keys


def verified_parts(case: dict[str, Any]) -> list[str]:
    """The three JWS parts, once the header is read and the signature verifies."""
    parts = jws_parts(case)
    header = read_header(parts)
    for check in (check_b64, check_crit, check_alg):  # b64 is b64-refused, crit or no crit
        check(header)
    signature = signature_bytes(parts)
    check_signature(parts, usable_keys(case, header), signature)
    return parts


def check_signature(
    parts: list[str], keys: list[ec.EllipticCurvePublicKey], signature: bytes
) -> None:
    der = encode_dss_signature(
        int.from_bytes(signature[:32], "big"), int.from_bytes(signature[32:], "big")
    )
    signing_input = f"{parts[0]}.{parts[1]}".encode("ascii")
    for key in keys:
        try:
            key.verify(der, signing_input, ec.ECDSA(hashes.SHA256()))
            return
        except InvalidSignature:
            continue
    raise Finding("signature-invalid", "the signature does not verify under any published key")


def check_validity(body: dict[str, Any], now: int) -> None:
    """The payload's integers, its validity window and its expiry."""
    for field in ("port", "iat", "exp"):
        if not is_int(body.get(field)):
            raise Finding(
                "payload-integer-required",
                f"{field} is not a JSON integer within I-JSON's exact range ({body.get(field)!r})",
            )
    if not 0 <= body["port"] <= 65535:
        raise Finding(
            "payload-integer-required", f"port {body['port']} is not a 16-bit port (RFC 9460 7.2)"
        )
    if body["exp"] <= body["iat"]:
        raise Finding("validity-window-inverted", "exp is at or before iat: the window is empty")
    if body["exp"] <= now:
        raise Finding("expired", "expired at the check time")


def check_endpoint(body: dict[str, Any], record: dict[str, Any]) -> None:
    """The endpoint the payload signs against the served record. A present proto names
    the agent protocol even when it is empty; only an absent one falls back to alpn. An empty
    fqdn, target or protocol names nothing (the root is no endpoint), so it never binds."""
    protocol = record["proto"] if "proto" in record else record.get("alpn")
    named = all(isinstance(body.get(f), str) for f in ("fqdn", "target", "alpn"))
    if not (
        named
        and norm(body["fqdn"])
        and norm(body["target"])
        and body["alpn"]
        and norm(body["fqdn"]) == norm(record.get("fqdn"))
        and norm(body["target"]) == norm(record.get("target"))
        and is_int(record.get("port"))  # True == 1 in Python, so a bool port would match 1
        and body["port"] == record.get("port")
        and body["alpn"] == protocol
    ):
        raise Finding("endpoint-mismatch", "the signed endpoint differs from the served record")


def check_svcb(body: dict[str, Any], record: dict[str, Any]) -> None:
    if "svcb" in body and body["svcb"] != svcb1(record.get("params") or {}):
        raise Finding("svcb1-digest-mismatch", "the svcb1 digest differs from the served params")


def check_iat(body: dict[str, Any], now: int) -> None:
    if is_int(body.get("iat")) and body["iat"] > now + SKEW:
        raise Finding("iat-in-future", "issued after the check time plus the skew")


def check_coverage(body: dict[str, Any]) -> None:
    if "svcb" not in body:
        raise Finding("svcb-claim-absent", "valid, endpoint only: the params are not attested")


def check_member(case: Any) -> None:
    """The member's own shape: a record object naming its owner name (fqdn) as a string, a
    key set object with its required keys member (RFC 7517 section 5), a check time that is
    a JSON integer (True is not 1, 1790000000.5 is no instant) and a key authority that,
    when present, is an object (null is not). A keys member of the wrong type is a key set
    with no usable key."""
    record = case.get("record") if isinstance(case, dict) else None
    key_set = case.get("jwks") if isinstance(case, dict) else None
    if not (
        isinstance(record, dict)
        and isinstance(record.get("fqdn"), str)
        and isinstance(key_set, dict)
        and "keys" in key_set
    ):
        raise Finding(
            "member-malformed", "the member is not a record naming its fqdn and a key set with keys"
        )
    if not is_int(case.get("now")):
        raise Finding("member-malformed", f"now {case.get('now')!r} is not a JSON integer")
    if "key_authority" in case and not isinstance(case["key_authority"], dict):
        raise Finding("member-malformed", "key_authority is present and not an object")


def judge(case: dict[str, Any]) -> tuple[str, str]:
    """(code, detail); code is the empty string for agrees."""
    check_member(case)
    record, now = case["record"], case["now"]
    body = read_payload(verified_parts(case))
    check_validity(body, now)
    check_endpoint(body, record)
    check_svcb(body, record)
    for check in (check_zone, check_jwks_url, check_key_authority):
        check(case, record)
    check_iat(body, now)
    check_coverage(body)
    return "", "ES256 valid, unexpired, endpoint and svcb1 bound, key set pinned for the zone"


def load_case(raw: bytes) -> Any:
    """A member file is I-JSON too: a case that names a record field twice binds one
    value in a first-wins reader and another in a last-wins one. A refused file comes
    back as its Finding, so it is judged like any other malformed member."""
    try:
        return i_json(raw, "member")
    except Finding as finding:
        return finding


def report(case: Any) -> dict[str, Any]:
    try:
        if isinstance(case, Finding):
            raise case
        code, detail = judge(case)
    except Finding as finding:
        code, detail = finding.code, str(finding)
    except Exception as exc:  # noqa: BLE001 - malformed input is a verdict, never a crash
        code, detail = "member-malformed", f"malformed: {type(exc).__name__}: {exc}"
    decision = "agrees" if not code else DECISION.get(code, "contradicted")
    return {
        "codes": [code] if code else [],
        "decision": decision,
        "detail": detail,
        "verdict": "valid" if not code else "invalid",
    }


def self_check(root: Path = ROOT) -> list[str]:
    manifest = strictjson.loads((root / "MANIFEST.json").read_text(encoding="utf-8"))
    problems = []
    for entry in manifest["vectors"]:
        got = report(load_case((root / entry["file"]).read_bytes()))
        want = entry["expected"]
        for field in ("verdict", "decision", "codes"):
            if got[field] != want[field]:
                problems.append(
                    f"{entry['id']}: {field} {got[field]!r}, manifest {want[field]!r} "
                    f"({got['detail']})"
                )
    return problems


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
    problems = self_check()
    for line in problems:
        print(f"FAIL {line}")
    count = len(strictjson.loads((ROOT / "MANIFEST.json").read_text(encoding="utf-8"))["vectors"])
    print(
        f"{count - len({p.split(':')[0] for p in problems})} of {count} members behave as "
        "MANIFEST.json declares"
    )
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
