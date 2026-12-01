"""Build the boundary and negative vectors for the signed catch-record rules.

Rules: ../../RULES.md. Each vector is the exact text of one envelope (base64 in
`envelope_b64`, so the bytes survive any JSON reader unchanged), signed with
the fixture key (ed25519 seed: the byte 0x2A repeated for the whole key), and carries:

  want   "accept" or "reject": the verdict of layers E, P and N.
  rules  the rules the vector breaks. A refusal must name one of them. An
         accept vector lists the rules it shows a reader must NOT over-apply.

The payloads are written by an RFC 8785 implementation that is not the crate
under test (the `rfc8785` package), and every signature by `cryptography`, so
the vectors do not take their verdicts from the code they check.

Output is deterministic (ed25519 signatures are deterministic).
Run: uv run --locked --extra dev python -I gen_vectors.py ../rule-vectors.json
"""

from __future__ import annotations

import base64
import hashlib
import json
import sys
from typing import Any

import rfc8785
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

CR = "application/vnd.probity.catch-record.v2+json"
POLICY = "catch-record-rules/1"
HEX = "a" * 64
BASE_OBJ: dict[str, Any] = {
    "aeeKind": "interception",
    "aeeMethod": "intercepted",
    "aeePayloadCommitment": [HEX],
    "aeeRunBinding": "0123456789abcdef" * 4,
    "file": "example/handler.go",
    "function": "Handle",
    "guest_pid": 4242,
    "layer": "policy.example",
    "line": 10,
    "payload_commitment": HEX,
    "payload_commitment_alg": "sha256",
    "timestamp": "2026-06-03T12:00:00Z",
    "violation_type": "EXAMPLE_BLOCKED",
}
BASE = rfc8785.dumps(BASE_OBJ)
KEYID = "fixture-key"
SAFE = 2**53 - 1

priv = Ed25519PrivateKey.from_private_bytes(bytes([0x2A] * 32))
PUB = priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)


def pae(t: str, body: bytes) -> bytes:
    tb = t.encode()
    return b"DSSEv1 %d %s %d %s" % (len(tb), tb, len(body), body)


def sig(payload: bytes, ptype: str = CR) -> bytes:
    return priv.sign(pae(ptype, payload))


def b64(b: bytes) -> str:
    return base64.b64encode(b).decode()


def entry(payload: bytes, ptype: str = CR) -> dict[str, Any]:
    return {"keyid": KEYID, "sig": b64(sig(payload, ptype))}


def text(obj: dict[str, Any]) -> bytes:
    """Compact JSON text of an envelope object, members in the order given."""
    return json.dumps(obj, separators=(",", ":"), ensure_ascii=False).encode()


def env(
    payload: bytes, sigs: list[dict[str, Any]] | None = None, ptype: str = CR
) -> bytes:
    if sigs is None:
        sigs = [entry(payload)]
    return text({"payload": b64(payload), "payloadType": ptype, "signatures": sigs})


def jcs_with(extra: dict[str, Any], drop: tuple[str, ...] = ()) -> bytes:
    o = {k: v for k, v in BASE_OBJ.items() if k not in drop}
    o.update(extra)
    return rfc8785.dumps(o)


def jcs_big(extra: dict[str, Any], n: int) -> bytes:
    """jcs_with for an integer rfc8785 refuses to write: the sentinel "@@INT@@"
    becomes the integer's decimal digits, the spelling RFC 8785 would give it."""
    out = jcs_with(extra).replace(b'"@@INT@@"', str(n).encode())
    assert str(n).encode() in out
    return out


def raw_with(member: str) -> bytes:
    """Insert one raw member text at the canonical position of its name, for a
    value with no canonical spelling (a float, -0, an exponent, a repeat)."""
    (key,) = json.loads("{" + member + "}").keys()
    parts = [f"{json.dumps(k)}:{rfc8785.dumps(v).decode()}" for k, v in BASE_OBJ.items()]
    i = sum(1 for k in BASE_OBJ if k < key)
    parts.insert(i, member)
    return ("{" + ",".join(parts) + "}").encode()


V: list[dict[str, Any]] = []


def add(vid: str, rules: list[str], want: str, envelope: bytes, note: str) -> None:
    assert want in ("accept", "reject")
    assert want == "accept" or rules, vid
    V.append(
        {
            "id": vid,
            "rules": rules,
            "want": want,
            "note": note,
            "envelope_b64": b64(envelope),
        }
    )


GOOD = env(BASE)
GOOD_SIG = b64(sig(BASE))

# ------------------------------------------------------------------ accept
add("a01_record", [], "accept", GOOD, "the base record, unchanged (control)")
add("a02_integer_max_safe", [], "accept", env(jcs_with({"line": SAFE})), "line = 2^53-1")
add("a03_integer_min_safe", [], "accept", env(jcs_with({"guest_pid": -SAFE})), "guest_pid = -(2^53-1)")
add(
    "a04_nested_object",
    [],
    "accept",
    env(jcs_with({"coverage": {"attributed": 2, "catches_seen": 3, "status": "ok"}})),
    "an object of integers and a string at depth 2",
)
add("a05_nested_integer_max_safe", [], "accept", env(jcs_with({"coverage": {"n": SAFE}})), "2^53-1 at depth 2")
add("a06_array_of_strings", [], "accept", env(jcs_with({"dst_host_answers": ["1.2.3.4", "::1"]})), "strings at depth 2")
add("a07_empty_array", [], "accept", env(jcs_with({"aeeObservedAttacks": []})), "an empty array")
add("a08_empty_object_member", [], "accept", env(jcs_with({"coverage": {}})), "an empty object at depth 2")
add(
    "a09_non_ascii_values",
    [],
    "accept",
    env(jcs_with({"file": "pkg/\u017f\u212a/\U0001f600.go"})),
    "U+017F, U+212A and a non-BMP character in a VALUE; N1 limits names only",
)
add(
    "a10_first_signature_good_second_other",
    [],
    "accept",
    env(BASE, [entry(BASE), {"keyid": KEYID, "sig": b64(bytes(64))}]),
    "only signatures[0] is verified; a well-formed second entry is not evaluated",
)
add("a11_raw_u2028_in_value", [], "accept", env(jcs_with({"function": "a\u2028b"})), "U+2028 is raw in RFC 8785")
add("a12_control_escape_in_value", [], "accept", env(jcs_with({"function": "a\u0001b"})), "RFC 8785 writes \\u0001")
add("a13_raw_del_in_value", [], "accept", env(jcs_with({"function": "a\u007fb"})), "DEL is raw in RFC 8785")
add("a14_booleans", [], "accept", env(jcs_with({"was_tls": True, "aeeStillArmed": False})), "booleans")
add("a15_min_payload", [], "accept", env(b"{}"), "the empty object passes E, P and N (R refuses it)")
add(
    "a16_name_printable_ascii_edges",
    [],
    "accept",
    env(jcs_with({" ": 1, "~": 2})),
    "U+0020 and U+007E are the ends of the allowed name range",
)
# Envelope-text accepts (E2 is about the text, so these spell the same envelope differently).
GE = json.loads(GOOD)
add(
    "a17_members_reordered",
    [],
    "accept",
    text({"signatures": GE["signatures"], "payloadType": CR, "payload": GE["payload"]}),
    "envelope members in another order",
)
add(
    "a18_escaped_member_name",
    [],
    "accept",
    GOOD.replace(b'"payloadType"', b'"payload\\u0054ype"'),
    "an escaped letter in a member name decodes to payloadType",
)
add(
    "a19_escaped_solidus_in_type",
    [],
    "accept",
    GOOD.replace(b"application/vnd", b"application\\/vnd"),
    "\\/ in payloadType decodes to the catch-record type",
)
add("a20_keyid_null", [], "accept", env(BASE, [{"keyid": None, "sig": GOOD_SIG}]), "keyid may be null")
add("a21_keyid_absent", [], "accept", env(BASE, [{"sig": GOOD_SIG}]), "keyid may be absent")
add("a22_whitespace_around", [], "accept", b" \t\r\n" + GOOD + b"\n", "JSON whitespace around the envelope")

# ------------------------------------------------------------------ reject: integers
add("r01_integer_above_max", ["P5"], "reject", env(jcs_big({"line": "@@INT@@"}, SAFE + 1)), "line = 2^53")
add("r02_integer_below_min", ["P5"], "reject", env(jcs_big({"guest_pid": "@@INT@@"}, -(SAFE + 1))), "-(2^53)")
add(
    "r03_nested_integer_above_max",
    ["P5"],
    "reject",
    env(jcs_big({"coverage": {"n": "@@INT@@"}}, SAFE + 1)),
    "2^53 at depth 2",
)
add("r04_array_integer_above_max", ["P5"], "reject", env(jcs_big({"x": ["@@INT@@"]}, SAFE + 1)), "2^53 in an array")
add("r05_long_integer", ["P5"], "reject", env(jcs_big({"line": "@@INT@@"}, 10**400)), "a 401-digit integer")
add("r06_nested_fraction", ["P4"], "reject", env(raw_with('"coverage":{"n":1.5}')), "a fraction at depth 2")
add("r07_integral_float", ["P3", "P4"], "reject", env(raw_with('"guest_src_port":443.0')), "443.0")
add("r08_exponent", ["P3", "P4"], "reject", env(raw_with('"guest_src_port":1e2')), "1e2")
add("r09_negative_zero", ["P3"], "reject", env(raw_with('"guest_src_port":-0')), "-0")
add("r10_array_fraction", ["P4"], "reject", env(raw_with('"x":[0.5]')), "a fraction in an array")
add("r11_huge_exponent", ["P4", "P5"], "reject", env(raw_with('"guest_src_port":1e400')), "1e400 has no finite double")

# ------------------------------------------------------------------ reject: value kinds and depth
add("r12_nested_null", ["P4"], "reject", env(jcs_with({"coverage": {"status": None}})), "null at depth 2")
add("r13_array_null", ["P4"], "reject", env(jcs_with({"x": [None]})), "null in an array")
add("r14_top_null", ["P4"], "reject", env(jcs_with({"dst_host": None})), "null at depth 1")
add("r15_depth3_object_in_object", ["P6"], "reject", env(jcs_with({"coverage": {"x": {"y": 1}}})), "depth 3")
add("r16_depth3_array_in_array", ["P6"], "reject", env(jcs_with({"x": [["a"]]})), "depth 3")
add("r17_depth3_object_in_array", ["P6"], "reject", env(jcs_with({"x": [{"a": 1}]})), "depth 3")
add("r18_depth3_empty", ["P6"], "reject", env(jcs_with({"x": [[]]})), "an empty array at depth 3")
add("r19_nested_duplicate_member", ["P3"], "reject", env(raw_with('"coverage":{"n":1,"n":2}')), "a repeat at depth 2")
add("r20_top_duplicate_member", ["P3"], "reject", env(raw_with('"line":11')), "line repeated at depth 1")
add("r21_payload_array", ["P2"], "reject", env(b'["a"]'), "the payload is an array")
add("r22_payload_string", ["P2"], "reject", env(b'"a"'), "the payload is a string")
add("r23_payload_null", ["P2", "P4"], "reject", env(b"null"), "the payload is null")
add("r24_payload_empty", ["P3"], "reject", env(b""), "the payload is empty")

# ------------------------------------------------------------------ reject: payload bytes
add("r25_trailing_space", ["P3"], "reject", env(BASE + b" "), "a byte after the object")
add("r26_leading_space", ["P3"], "reject", env(b" " + BASE), "a byte before the object")
add("r27_pretty_printed", ["P3"], "reject", env(json.dumps(BASE_OBJ, indent=1, sort_keys=True).encode()), "indented")
# BASE with its first two members swapped: aeeMethod before aeeKind.
SWAPPED = BASE.replace(b'"aeeKind":"interception","aeeMethod":"intercepted"', b'"aeeMethod":"intercepted","aeeKind":"interception"')
assert SWAPPED != BASE
add("r28_members_unsorted", ["P3"], "reject", env(SWAPPED), "two members out of RFC 8785 order")
add("r29_escaped_letter", ["P3"], "reject", env(BASE.replace(b'"Handle"', b'"H\\u0061ndle"')), "\\u0061 for a")
add("r30_escaped_solidus", ["P3"], "reject", env(BASE.replace(b"example/handler", b"example\\/handler")), "\\/")
LOWER = jcs_with({"function": "a\u001fb"})
assert b"\\u001f" in LOWER
add("r31_upper_hex_escape", ["P3"], "reject", env(LOWER.replace(b"\\u001f", b"\\u001F")), "\\u001F with an upper-case hex digit")
add("r32_lone_surrogate_escape", ["P1"], "reject", env(raw_with('"dst_host":"\\ud800"')), "an escaped lone surrogate")
add("r33_invalid_utf8", ["P1", "P3"], "reject", env(BASE.replace(b'"Handle"', b'"H\xffandle"')), "a byte that is not UTF-8")
add("r34_raw_control_char", ["P1", "P3"], "reject", env(BASE.replace(b'"Handle"', b'"H\x01andle"')), "a raw U+0001")
# U+FF61 sorts after U+1F600 by UTF-16 code unit (0xFF61 > 0xD83D) and before it by code
# point. RFC 8785 orders by UTF-16 code unit, so the code-point order is not canonical.
# The names are not ASCII either, and the walk for N1 runs before P3 (RULES.md, Order), so
# N1 answers. Once N1 holds every name is ASCII, where the two orders agree; r28 pins P3's
# member order on ASCII names.
names_cp = '{"\uff61":2,"\U0001f600":1}'
names_u16 = rfc8785.dumps({"\U0001f600": 1, "\uff61": 2}).decode()
assert names_u16 != names_cp
add("r35_code_point_member_order", ["N1", "P3"], "reject", env(names_cp.encode()), "non-ASCII members in code-point, not UTF-16, order; N1 answers first")

# ------------------------------------------------------------------ reject: member names
add("r36_name_long_s", ["N1"], "reject", env(jcs_with({"time\u017ftamp": "x"})), "U+017F in a name")
add("r37_name_kelvin", ["N1"], "reject", env(jcs_with({"\u212aind": "x"})), "U+212A in a name")
add("r38_name_non_bmp", ["N1"], "reject", env(jcs_with({"\U0001f600": 1})), "a non-BMP name")
add("r39_nested_name_non_ascii", ["N1"], "reject", env(jcs_with({"coverage": {"\u017f": 1}})), "U+017F at depth 2")
add("r40_name_control_char", ["N1"], "reject", env(jcs_with({"a\u0001": 1})), "a control character in a name")
add("r41_name_del", ["N1"], "reject", env(jcs_with({"a\u007f": 1})), "DEL in a name")
add("r42_name_nbsp", ["N1"], "reject", env(jcs_with({"a\u00a0": 1})), "U+00A0 in a name")

# ------------------------------------------------------------------ reject: signature (E3)
add(
    "r43_first_bad_second_good",
    ["E3"],
    "reject",
    env(BASE, [{"keyid": KEYID, "sig": b64(sig(BASE) + b"\x00")}, entry(BASE)]),
    "signatures[0] is 65 bytes; the good second entry does not count",
)
add(
    "r44_first_wrong_second_good",
    ["E3"],
    "reject",
    env(BASE, [{"keyid": KEYID, "sig": b64(bytes(64))}, entry(BASE)]),
    "signatures[0] is 64 zero bytes; the good second entry does not count",
)
add("r45_sig_63_bytes", ["E3"], "reject", env(BASE, [{"keyid": KEYID, "sig": b64(sig(BASE)[:63])}]), "63 bytes")
add("r46_sig_twice", ["E3"], "reject", env(BASE, [{"keyid": KEYID, "sig": b64(sig(BASE) * 2)}]), "128 bytes")
add(
    "r47_sig_other_payload",
    ["E3"],
    "reject",
    env(BASE, [{"keyid": KEYID, "sig": b64(sig(jcs_with({"line": 11})))}]),
    "a good signature over different bytes",
)
add(
    "r48_sig_over_payload_without_pae",
    ["E3"],
    "reject",
    env(BASE, [{"keyid": KEYID, "sig": b64(priv.sign(BASE))}]),
    "a signature over the raw payload instead of PAE",
)
other = Ed25519PrivateKey.from_private_bytes(bytes([0x2B] * 32))
add(
    "r49_sig_other_key",
    ["E3"],
    "reject",
    env(BASE, [{"keyid": KEYID, "sig": b64(other.sign(pae(CR, BASE)))}]),
    "a good signature under another key",
)
# A non-canonical S (S + L) for the same R: ed25519 malleability, refused by strict verification.
L = 2**252 + 27742317777372353535851937790883648493
s_good = sig(BASE)
s_int = int.from_bytes(s_good[32:], "little") + L
assert s_int < 2**256
add(
    "r50_sig_scalar_not_reduced",
    ["E3"],
    "reject",
    env(BASE, [{"keyid": KEYID, "sig": b64(s_good[:32] + s_int.to_bytes(32, "little"))}]),
    "S + L for a valid signature: the malleable twin",
)

# ------------------------------------------------------------------ reject: type (E1)
add(
    "r51_payload_type_v1",
    ["E1"],
    "reject",
    env(BASE, [entry(BASE, CR.replace("v2", "v1"))], CR.replace("v2", "v1")),
    "a good signature under another payload type",
)
add(
    "r52_payload_type_case",
    ["E1"],
    "reject",
    env(BASE, [entry(BASE, CR.upper())], CR.upper()),
    "the type in upper case",
)
add(
    "r53_payload_type_trailing_nul",
    ["E1"],
    "reject",
    env(BASE, [entry(BASE, CR + "\x00")], CR + "\x00"),
    "the type with a trailing U+0000",
)

# ------------------------------------------------------------------ reject: base64 (E4)
alpha = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
c = GOOD_SIG[-3]
assert alpha.index(c) & 1 == 0, "fixture signature's last symbol has a spare bit already set"
nonzero = GOOD_SIG[:-3] + alpha[alpha.index(c) | 1] + "=="
assert base64.b64decode(nonzero) == base64.b64decode(GOOD_SIG) and nonzero != GOOD_SIG
add("r54_sig_unpadded", ["E4"], "reject", env(BASE, [{"keyid": KEYID, "sig": GOOD_SIG.rstrip("=")}]), "no padding")
add("r55_sig_nonzero_pad_bits", ["E4"], "reject", env(BASE, [{"keyid": KEYID, "sig": nonzero}]), "spare bits set")
add("r56_sig_whitespace", ["E4"], "reject", env(BASE, [{"keyid": KEYID, "sig": GOOD_SIG[:20] + " " + GOOD_SIG[20:]}]), "a space")
add("r57_sig_newline", ["E4"], "reject", env(BASE, [{"keyid": KEYID, "sig": GOOD_SIG[:20] + "\n" + GOOD_SIG[20:]}]), "a line break")
add("r58_sig_extra_padding", ["E4"], "reject", env(BASE, [{"keyid": KEYID, "sig": GOOD_SIG + "=="}]), "extra padding")
urlsafe = base64.urlsafe_b64encode(sig(BASE)).decode()
assert urlsafe != GOOD_SIG, "fixture signature has no + or /; pick another base record"
add("r59_sig_urlsafe", ["E4"], "reject", env(BASE, [{"keyid": KEYID, "sig": urlsafe}]), "the URL-safe alphabet")
pl = GE["payload"]
# The payload's base64 in a second spelling: without its padding when it has one,
# with two extra pad characters when it has none.
pl_bad = pl.rstrip("=") if pl.endswith("=") else pl + "=="
assert pl_bad != pl
add("r60_payload_not_canonical_base64", ["E4"], "reject", GOOD.replace(pl.encode(), pl_bad.encode()), "payload base64 with wrong padding")
add(
    "r61_second_entry_bad_base64",
    ["E4"],
    "reject",
    env(BASE, [entry(BASE), {"keyid": KEYID, "sig": "!!"}]),
    "a malformed second entry refuses the envelope",
)

# ------------------------------------------------------------------ reject: envelope text (E2)
add("r62_unknown_member", ["E2"], "reject", GOOD[:-1] + b',"extra":1}', "an extra envelope member")
add("r63_batch_root_sibling", ["E2"], "reject", GOOD[:-1] + b',"batchRoot":"' + HEX.encode() + b'"}', "a per-record batchRoot")
add("r64_repeated_member", ["E2"], "reject", GOOD[:-1] + b',"payloadType":"' + CR.encode() + b'"}', "payloadType twice")
add(
    "r65_repeated_member_escaped",
    ["E2"],
    "reject",
    GOOD[:-1] + b',"payload\\u0054ype":"' + CR.encode() + b'"}',
    "payloadType twice, once spelled with an escape",
)
add("r66_missing_payload", ["E2"], "reject", text({"payloadType": CR, "signatures": GE["signatures"]}), "no payload")
add("r67_payload_number", ["E2"], "reject", text({"payload": 1, "payloadType": CR, "signatures": GE["signatures"]}), "payload not a string")
add("r68_signatures_object", ["E2"], "reject", text({"payload": pl, "payloadType": CR, "signatures": GE["signatures"][0]}), "signatures not an array")
add("r69_no_signatures", ["E2", "E3"], "reject", env(BASE, []), "an empty signatures array")
add("r70_entry_unknown_member", ["E2"], "reject", env(BASE, [{"keyid": KEYID, "sig": GOOD_SIG, "x": 1}]), "an extra entry member")
add("r71_entry_keyid_true", ["E2"], "reject", env(BASE, [{"keyid": True, "sig": GOOD_SIG}]), "keyid not a string")
add("r72_entry_sig_null", ["E2"], "reject", env(BASE, [{"keyid": KEYID, "sig": None}]), "sig null")
add("r73_entry_no_sig", ["E2"], "reject", env(BASE, [{"keyid": KEYID}]), "an entry without sig")
add("r74_entry_repeated_keyid", ["E2"], "reject", env(BASE, [{"keyid": KEYID, "sig": GOOD_SIG}]).replace(b'"keyid":', b'"keyid":"a","keyid":', 1), "keyid twice")
add("r75_entry_not_object", ["E2"], "reject", env(BASE, ["x"]), "an entry that is a string")  # type: ignore[list-item]
add("r76_too_many_signatures", ["E2"], "reject", env(BASE, [entry(BASE)] * 1025), "1025 entries")
add(
    "r77_deep_keyid",
    ["E2"],
    "reject",
    env(BASE).replace(b'"keyid":"' + KEYID.encode() + b'"', b'"keyid":' + b"[" * 100000 + b"]" * 100000),
    "100000 nested arrays in keyid",
)
add("r78_trailing_content", ["E2"], "reject", GOOD + b"{}", "a second value after the envelope")
add("r79_two_envelopes", ["E2"], "reject", GOOD + b"\n" + GOOD, "two envelopes")
add("r80_bom", ["E2"], "reject", b"\xef\xbb\xbf" + GOOD, "a UTF-8 byte-order mark")
add("r81_nbsp_between_tokens", ["E2"], "reject", GOOD.replace(b'{"payload"', b'{\xc2\xa0"payload"'), "U+00A0 is not JSON whitespace")
add("r82_raw_tab_in_keyid", ["E2"], "reject", GOOD.replace(KEYID.encode(), b"fixture\tkey"), "a raw tab in a string")
add("r83_lone_surrogate_keyid", ["E2"], "reject", GOOD.replace(KEYID.encode(), b"\\ud800"), "a lone surrogate escape in keyid")
add("r84_envelope_array", ["E2"], "reject", b"[" + GOOD + b"]", "the envelope is an array")
add("r85_envelope_empty", ["E2"], "reject", b"", "no bytes")
add("r86_type_case_member", ["E2"], "reject", GOOD.replace(b'"payloadType"', b'"PayloadType"'), "a member name differing in case only")

ids = [v["id"] for v in V]
assert len(set(ids)) == len(ids)
doc = {
    "comment": "Boundary and negative vectors for the signed catch-record rules (RULES.md). "
    "GENERATED by vectors/generate/gen_vectors.py; do not edit. `envelope_b64` is the exact envelope text. "
    "`want` is the verdict of layers E, P and N; a refusal must name one of `rules`.",
    "payloadType": CR,
    "policyVersion": POLICY,
    "publicKeyHex": PUB.hex(),
    "vectors": V,
}
out = json.dumps(doc, indent=1, sort_keys=True, ensure_ascii=True) + "\n"
with open(sys.argv[1], "w", encoding="ascii") as fh:
    fh.write(out)
print(
    "VECTORS",
    len(V),
    "accept",
    sum(v["want"] == "accept" for v in V),
    "sha256",
    hashlib.sha256(out.encode()).hexdigest(),
)
