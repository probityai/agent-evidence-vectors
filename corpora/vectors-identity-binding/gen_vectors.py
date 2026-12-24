"""Build the agent DID identity-binding cases byte-identically.

Every case is one DSSE envelope over an agent record whose subject is a DID,
the resolution fixtures a resolver would return for the DIDs it names (each a
version history of DID documents), and ``case.json`` naming them. The did:wba
documents follow the did:wba method specification of the Agent Network
Protocol, ``03-did-wba-method-design-specification.md`` at commit
``c6a467b4e690137d237d8068f2c60b48955dbaf6``: an Ed25519 ``Multikey`` binding
key under ``authentication``, a path DID whose last segment is ``e1_`` and the
RFC 7638 thumbprint of that key (Section 2.2.2), and ``deactivated`` with
``successorDid`` on a document superseded by a key change (Section 2.5).

Keys are Ed25519 seeds derived from published labels, so anyone can rebuild
every signature. They are test keys and protect nothing.
"""

from __future__ import annotations

import base64
import copy
import hashlib
import json
import sys
from pathlib import Path
from typing import Any, NamedTuple

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT.parents[1] / "packaging"))

import run_vectors as rail  # noqa: E402
from agent_evidence_vectors import ed25519key, strictb64  # noqa: E402
from agent_evidence_vectors import identitybinding as reader  # noqa: E402

SUITE = reader.SUITE
SEED_PREFIX = "agent-evidence-vectors/agent-did-identity-binding/v1/"
PAYLOAD_TYPE = "application/vnd.agent-evidence.agent-record+json"
WBA_SOURCE = {
    "repository": "https://github.com/agent-network-protocol/AgentNetworkProtocol",
    "file": "03-did-wba-method-design-specification.md",
    "commit": "c6a467b4e690137d237d8068f2c60b48955dbaf6",
}
B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
WBA_CONTEXT = ["https://www.w3.org/ns/did/v1", "https://w3id.org/security/data-integrity/v2",
               "https://w3id.org/security/multikey/v1"]
WEB_CONTEXT = ["https://www.w3.org/ns/did/v1", "https://w3id.org/security/suites/jws-2020/v1"]
JAN, MAR, APR, JUN, JUL = ("2026-01-05T09:00:00Z", "2026-03-10T12:00:00Z", "2026-04-02T08:00:00Z",
                           "2026-06-01T00:00:00Z", "2026-07-14T16:30:00Z")
FEB = "2026-02-16T10:00:00Z"
MAY = "2026-05-01T00:00:00Z"
# ``provenAt`` for a record anchored when it was signed: a transparency-log inclusion or a checked
# timestamp a minute after ``signedAt``.
ANCHORED = {MAR: "2026-03-10T12:01:00Z", JUL: "2026-07-14T16:31:00Z"}
# When each fixture's resolver last read the DID's current document: after every
# provenAt below, so only the cases that test the observation turn on it.
OBSERVED = "2026-08-01T00:00:00Z"


def _seed(label: str) -> bytes:
    return hashlib.sha256((SEED_PREFIX + label).encode()).digest()


def _public(label: str) -> bytes:
    """The public key of a labelled seed."""
    h = hashlib.sha512(_seed(label)).digest()
    a = int.from_bytes(h[:32], "little")
    a &= (1 << 254) - 8
    a |= 1 << 254
    return bytes(rail._pt_compress(rail._pt_mul(a, rail._B)))


def _b58encode(data: bytes) -> str:
    number = int.from_bytes(data, "big")
    out = ""
    while number:
        number, rest = divmod(number, 58)
        out = B58[rest] + out
    return "1" * (len(data) - len(data.lstrip(b"\x00"))) + out


def _multikey_raw(public: bytes) -> str:
    return "z" + _b58encode(reader.MULTIKEY_ED25519 + public)


def _multikey(label: str) -> str:
    return _multikey_raw(_public(label))


def _jwk_raw(public: bytes) -> dict[str, str]:
    """A JWK carrying 32 bytes as they are, whatever point (or none) they encode."""
    x = base64.urlsafe_b64encode(public).rstrip(b"=").decode()
    return {"crv": "Ed25519", "kty": "OKP", "x": x}


def _jwk(label: str) -> dict[str, str]:
    return _jwk_raw(_public(label))


# Ed25519 encodings no private key stands behind. A signature with R the identity and
# s = 0 verifies under every point of small order, so a document publishing one of these
# would bind records anyone can make. Each is written here as bytes, never derived from a
# seed: there is no private key for them, which is the point.
P = 2**255 - 19
IDENTITY = (1).to_bytes(32, "little")
IDENTITY_NONCANONICAL = (1 + P).to_bytes(32, "little")  # y = 1 + p, which reduces to 1
IDENTITY_NEGATIVE_ZERO = bytes([1] + [0] * 30 + [0x80])  # y = 1 with the sign bit, x = 0
ORDER_8 = bytes.fromhex("c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a")
KEYLESS_SIGNATURE = IDENTITY + bytes(32)  # R the identity, s = 0


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _json(value: object) -> bytes:
    return (json.dumps(value, indent=2, sort_keys=True, ensure_ascii=True) + "\n").encode()


def wba_did(path: str, label: str) -> str:
    return f"did:wba:agents.example.com:{path}:e1_{reader.jwk_thumbprint(_public(label))}"


WEB_ALICE = "did:web:agents.example.com:alice"
WEB_BOB = "did:web:agents.example.com:bob"
WBA_ALICE = wba_did("user:alice", "wba-alice")
WBA_ALICE_NEXT = wba_did("user:alice", "wba-alice-next")
WBA_CAROL = wba_did("user:carol", "wba-carol")
MALFORMED = "did:wba:agents.example.com/user/alice"


def web_document(did: str, keys: dict[str, str], authorised: tuple[str, ...],
                 invoke: tuple[str, ...] = ()) -> dict[str, Any]:
    """A did:web document whose keys are JsonWebKey methods."""
    doc: dict[str, Any] = {
        "@context": WEB_CONTEXT, "id": did,
        "verificationMethod": [{"controller": did, "id": f"{did}#{frag}",
                                "publicKeyJwk": _jwk(label), "type": "JsonWebKey"}
                               for frag, label in keys.items()],
        "authentication": [f"{did}#{frag}" for frag in authorised],
        "assertionMethod": [f"{did}#{frag}" for frag in authorised],
    }
    if invoke:
        doc["capabilityInvocation"] = [f"{did}#{frag}" for frag in invoke]
    return doc


def wba_document(did: str, label: str, **extra: Any) -> dict[str, Any]:
    """A did:wba document with one Ed25519 Multikey binding key."""
    key = f"{did}#key-1"
    return {"@context": WBA_CONTEXT, "id": did,
            "verificationMethod": [{"controller": did, "id": key,
                                    "publicKeyMultibase": _multikey(label),
                                    "type": "Multikey"}],
            "authentication": [key], "assertionMethod": [key], **extra}


def resolution(did: str, *versions: tuple[dict[str, Any], str],
               observed: str | None = OBSERVED) -> dict[str, Any]:
    """A resolution fixture; ``observed`` is when the resolver last read the
    current document, and None leaves it unstated."""
    out: dict[str, Any] = {"did": did}
    if observed is not None:
        out["observedAt"] = observed
    return {**out, "versions": [
        {"didDocument": doc, "didDocumentMetadata": {"updated": updated,
                                                     "versionId": str(i + 1)}}
        for i, (doc, updated) in enumerate(versions)]}


def keyless_envelope(subject: str, signed_at: str, keyid: str) -> bytes:
    """A DSSE envelope over the record whose signature is R the identity and s = 0, made
    with no key at all."""
    record = {"signedAt": signed_at, "statement": "Opened ticket 4411 in queue support.",
              "subject": {"id": subject}}
    payload = bytes(rail.jcs_dumps(record))
    return _json({"payload": base64.b64encode(payload).decode(), "payloadType": PAYLOAD_TYPE,
                  "signatures": [{"keyid": keyid,
                                  "sig": base64.b64encode(KEYLESS_SIGNATURE).decode()}]})


def envelope(subject: str, signed_at: str, keyid: str, label: str,
             statement: str = "Opened ticket 4411 in queue support.",
             served: str | None = None) -> bytes:
    """A DSSE envelope over the record. ``served`` replaces the payload after
    signing, as an edit made without the key must."""
    record = {"signedAt": signed_at, "statement": statement, "subject": {"id": subject}}
    payload = bytes(rail.jcs_dumps(record))
    sig = rail.ed25519_sign(_seed(label), rail.pae(PAYLOAD_TYPE, payload))
    if served is not None:
        payload = bytes(rail.jcs_dumps({**record, "statement": served}))
    return _json({"payload": base64.b64encode(payload).decode(), "payloadType": PAYLOAD_TYPE,
                  "signatures": [{"keyid": keyid, "sig": base64.b64encode(sig).decode()}]})


def with_key1(doc: dict[str, Any], jwk: dict[str, str] | None) -> dict[str, Any]:
    """``doc`` with key-1's key material replaced by ``jwk``, or removed when None; the
    method keeps its id and stays authorised."""
    out = copy.deepcopy(doc)
    for method in out["verificationMethod"]:
        if method["id"].endswith("#key-1"):
            if jwk is None:
                del method["publicKeyJwk"]
            else:
                method["publicKeyJwk"] = jwk
    return out


ALICE_KEY1 = web_document(WEB_ALICE, {"key-1": "web-alice"}, ("key-1",))
MALFORMED_JWK = {"crv": "Ed25519", "kty": "OKP", "x": "!!"}
ROTATED_JWK = _jwk("web-alice-rotated")


def newest_first(fixture: dict[str, Any]) -> dict[str, Any]:
    """The same history with its versions listed newest first: the order a resolver lists
    versions in is not evidence, so it must decide nothing."""
    out = copy.deepcopy(fixture)
    out["versions"].reverse()
    return out


def alice_reencoded() -> dict[str, Any]:
    """Alice's key-1 in January as a JWK, then in April the same key as a Multikey."""
    later = copy.deepcopy(ALICE_KEY1)
    for method in later["verificationMethod"]:
        if method["id"].endswith("#key-1"):
            del method["publicKeyJwk"]
            method["type"] = "Multikey"
            method["publicKeyMultibase"] = _multikey("web-alice")
    return resolution(WEB_ALICE, (ALICE_KEY1, JAN), (later, APR))


def alice_keyless(public: bytes) -> dict[str, Any]:
    """Alice's history with one version whose key-1 is the given 32 bytes."""
    return resolution(WEB_ALICE, (with_key1(ALICE_KEY1, _jwk_raw(public)), JAN))


WBA_IDENTITY = f"did:wba:agents.example.com:user:alice:e1_{reader.jwk_thumbprint(IDENTITY)}"


def wba_identity_point() -> dict[str, Any]:
    """A did:wba path DID whose e1_ segment is the thumbprint of the identity point, and
    whose document gives key-1 that point as a Multikey."""
    doc = wba_document(WBA_IDENTITY, "wba-alice")
    doc["verificationMethod"][0]["publicKeyMultibase"] = _multikey_raw(IDENTITY)
    return resolution(WBA_IDENTITY, (doc, JAN))


def _integer_x() -> tuple[int, bytes]:
    """The first JSON integer whose 43 decimal digits are unpadded base64url of 32 bytes the
    key rule accepts, and those bytes. A reader that turns a JWK ``x`` into text reads it as
    a key; ``x`` is a JSON string (RFC 7517, RFC 8037), so it names no key."""
    for n in range(10**6):
        core = str(10**41 + n)
        for last in "048":
            try:
                raw = strictb64.url(core + last)
            except ValueError:
                continue
            if len(raw) == 32 and ed25519key.acceptable(raw):
                return int(core + last), raw
    raise ValueError("no integer decodes to a key")


INTEGER_X, INTEGER_X_KEY = _integer_x()
INTEGER_JWK = {"crv": "Ed25519", "kty": "OKP", "x": INTEGER_X}


def wba_integer_x() -> tuple[str, dict[str, Any]]:
    """A did:wba DID whose e1_ segment is the thumbprint of a key whose JWK ``x`` is a JSON
    integer, and its document: key-1 is the honest binding key, key-2 the integer-x key."""
    did = f"did:wba:agents.example.com:user:mallory:e1_{reader.jwk_thumbprint(INTEGER_X_KEY)}"
    doc = wba_document(did, "wba-alice")
    doc["verificationMethod"].append({"controller": did, "id": f"{did}#key-2",
                                      "publicKeyJwk": INTEGER_JWK, "type": "Multikey"})
    doc["authentication"].append(f"{did}#key-2")
    return did, resolution(did, (doc, JAN))


def web_integer_x() -> dict[str, Any]:
    """Alice's history: key-1 holds an integer ``x`` in January and an ``x`` that decodes to
    nothing in April, so no key is held at signing or at any version through the proof."""
    first = with_key1(ALICE_KEY1, INTEGER_JWK)
    return resolution(WEB_ALICE, (first, JAN),
                      (with_key1(ALICE_KEY1, {**INTEGER_JWK, "x": "!!"}), APR))


def alice_then(updated: str, jwk: dict[str, str] | None) -> dict[str, Any]:
    """Alice's history: key-1 in January, then a version at ``updated`` that keeps key-1
    authorised under the key material ``jwk`` (none when None)."""
    return resolution(WEB_ALICE, (ALICE_KEY1, JAN), (with_key1(ALICE_KEY1, jwk), updated))


WBA_INTEGER_X, WBA_INTEGER_X_RESOLUTION = wba_integer_x()
ALICE_WEB = resolution(WEB_ALICE, (web_document(WEB_ALICE, {"key-1": "web-alice",
                                                             "key-2": "web-alice-invoke"},
                                                ("key-1",), ("key-2",)), JAN))
ALICE_WEB_ROTATING = resolution(
    WEB_ALICE, (web_document(WEB_ALICE, {"key-1": "web-alice"}, ("key-1",)), JAN),
    (web_document(WEB_ALICE, {"key-3": "web-alice-rotated"}, ("key-3",)), JUN))
BOB_WEB = resolution(WEB_BOB, (web_document(WEB_BOB, {"key-1": "web-bob"}, ("key-1",)), JAN))
ALICE_WBA = resolution(WBA_ALICE, (wba_document(WBA_ALICE, "wba-alice"), JAN))
ALICE_WBA_SUPERSEDED = resolution(
    WBA_ALICE, (wba_document(WBA_ALICE, "wba-alice"), JAN),
    (wba_document(WBA_ALICE, "wba-alice", deactivated=True, successorDid=WBA_ALICE_NEXT), JUN))
# A document served under Alice's path DID that lists another key. The path's
# e1_ segment is the thumbprint of Alice's key, so the binding refuses it.
ALICE_WBA_SUBSTITUTED = resolution(WBA_ALICE, (wba_document(WBA_ALICE, "wba-mallory"), JAN))

# The nine checks, in the reader's order. A case states only the checks whose
# status is not ``verified``; the generator writes every check's status into the
# manifest, so the per-check statuses are written here by hand, never read back
# from the reader under test.
CHECK_NAMES = ("did_syntax", "signer_is_subject", "resolution", "signing_time",
               "history_observed", "binding_fingerprint", "key_held", "key_authorized",
               "signature")
# With no resolution fixture, every check that reads the DID document is not run.
UNRESOLVED = {"resolution": "unavailable", "history_observed": "not_checked",
              "binding_fingerprint": "not_checked", "key_held": "not_checked",
              "key_authorized": "not_checked", "signature": "not_checked"}


class Case(NamedTuple):
    """One member: id, DID method, envelope, resolutions, expected decision and
    reason, whether the signature verifies under the named key, the edit,
    ``provenAt`` (None when the case states none), and the status of every check
    that is not ``verified``."""

    name: str
    method: str
    envelope: bytes
    resolutions: dict[str, dict[str, Any]]
    decision: str
    reason: str
    signed: bool
    edit: str
    proven: str | None
    checks: dict[str, str]


def cases() -> list[Case]:
    """Every case, in manifest order."""
    alice1 = f"{WEB_ALICE}#key-1"
    alice2 = f"{WEB_ALICE}#key-2"
    wba1 = f"{WBA_ALICE}#key-1"
    carol1 = f"{WBA_CAROL}#key-1"
    altered = "Closed ticket 4411 without a reply."
    return [
        Case("web-verified", "web", envelope(WEB_ALICE, MAR, alice1, "web-alice"),
             {"alice": ALICE_WEB}, "verified", "subject_bound", True,
             "control: did:web subject, signed by a key its document authorises", ANCHORED[MAR],
             {}),
        Case("wba-verified", "wba", envelope(WBA_ALICE, JUL, wba1, "wba-alice"),
             {"alice": ALICE_WBA}, "verified", "subject_bound", True,
             "control: did:wba path DID, signed by the binding key its e1_ segment names",
             ANCHORED[JUL], {}),
        Case("web-signed-before-rotation", "web", envelope(WEB_ALICE, MAR, alice1, "web-alice"),
             {"alice": ALICE_WEB_ROTATING}, "verified", "subject_bound", True,
             "control: signed in March and proven to exist in April by a key rotated out in "
             "June; the key held from signing through proof", APR, {}),
        Case("key-not-in-authentication", "web",
             envelope(WEB_ALICE, MAR, alice2, "web-alice-invoke"),
             {"alice": ALICE_WEB}, "rejected", "key_not_authorized", True,
             "signed by a key the document lists only under capabilityInvocation", ANCHORED[MAR],
             {"key_authorized": "failed"}),
        Case("key-absent-from-document", "web",
             envelope(WEB_ALICE, MAR, f"{WEB_ALICE}#key-9", "web-mallory"),
             {"alice": ALICE_WEB}, "rejected", "key_not_authorized", False,
             "signed by a key the subject's document does not carry, under a keyid it invented",
             ANCHORED[MAR], {"key_authorized": "failed", "signature": "failed"}),
        Case("did-unresolvable", "wba", envelope(WBA_CAROL, JUL, carol1, "wba-carol"),
             {}, "not_established", "did_unresolvable", False,
             "no DID document is supplied for the subject, so the binding cannot be checked "
             "either way", ANCHORED[JUL], UNRESOLVED),
        Case("web-key-rotated-out", "web", envelope(WEB_ALICE, JUL, alice1, "web-alice"),
             {"alice": ALICE_WEB_ROTATING}, "rejected", "key_rotated_out", True,
             "signed in July by a key the June version of the document no longer carries",
             ANCHORED[JUL], {"key_held": "failed", "key_authorized": "failed"}),
        Case("wba-deactivated-before-signing", "wba", envelope(WBA_ALICE, JUL, wba1, "wba-alice"),
             {"alice": ALICE_WBA_SUPERSEDED}, "rejected", "key_rotated_out", True,
             "signed in July by the binding key of a did:wba DID deactivated in June, with "
             "successorDid naming the DID of the new key", ANCHORED[JUL], {"key_held": "failed"}),
        Case("subject-swap", "web", envelope(WEB_BOB, MAR, alice1, "web-alice"),
             {"alice": ALICE_WEB, "bob": BOB_WEB}, "rejected", "signer_not_subject", True,
             "Alice's key signs a record whose subject is Bob; both documents resolve",
             ANCHORED[MAR], {"signer_is_subject": "failed"}),
        Case("did-malformed", "wba", envelope(MALFORMED, JUL, f"{MALFORMED}#key-1", "wba-alice"),
             {}, "rejected", "did_malformed", False,
             "the subject uses slashes where the did:wba syntax requires colons", ANCHORED[JUL],
             {"did_syntax": "failed", **UNRESOLVED}),
        Case("wba-fingerprint-mismatch", "wba", envelope(WBA_ALICE, JUL, wba1, "wba-mallory"),
             {"alice": ALICE_WBA_SUBSTITUTED}, "rejected", "binding_fingerprint_mismatch", True,
             "a document served under Alice's path DID lists another key, which signed",
             ANCHORED[JUL], {"binding_fingerprint": "failed"}),
        Case("payload-altered", "web",
             envelope(WEB_ALICE, MAR, alice1, "web-alice", served=altered),
             {"alice": ALICE_WEB}, "rejected", "signature_invalid", False,
             "the record's statement was changed after signing", ANCHORED[MAR],
             {"signature": "failed"}),
        Case("web-backdated-after-rotation", "web", envelope(WEB_ALICE, MAR, alice1, "web-alice"),
             {"alice": ALICE_WEB_ROTATING}, "rejected", "key_rotated_out", True,
             "says it was signed in March, but first proven to exist in July, after the June "
             "version dropped the key: indistinguishable from a signature backdated by its "
             "holder", JUL, {"key_held": "failed"}),
        Case("wba-deactivated-after-signing", "wba", envelope(WBA_ALICE, MAR, wba1, "wba-alice"),
             {"alice": ALICE_WBA_SUPERSEDED}, "rejected", "key_rotated_out", True,
             "signed in March, but first proven to exist in July, after the DID was "
             "deactivated in June", JUL, {"key_held": "failed"}),
        Case("web-signing-time-unproven", "web", envelope(WEB_ALICE, MAR, alice1, "web-alice"),
             {"alice": ALICE_WEB}, "not_established", "signing_time_unproven", True,
             "the verifier states no time at which it can prove the record existed, so only the "
             "signer's word dates it and the key cannot be shown to have held", None,
             {"signing_time": "unavailable", "history_observed": "not_checked",
              "key_held": "not_checked"}),
        Case("web-history-observed-before-transfer", "web",
             envelope(WEB_ALICE, JUL, alice1, "web-alice"),
             {"alice": resolution(WEB_ALICE, (web_document(WEB_ALICE, {"key-1": "web-alice"},
                                                           ("key-1",)), JAN), observed=JAN)},
             "not_established", "history_unobserved", True,
             "the domain passed to another registrant in June and the former holder, who kept "
             "the key, signed in July; the history the verifier holds was last observed in "
             "January, so it cannot show the key still held when the record was proven",
             ANCHORED[JUL], {"history_observed": "unavailable"}),
        Case("web-history-observed-unstated", "web", envelope(WEB_ALICE, MAR, alice1, "web-alice"),
             {"alice": resolution(WEB_ALICE, (web_document(WEB_ALICE, {"key-1": "web-alice"},
                                                           ("key-1",)), JAN), observed=None)},
             "not_established", "history_unobserved", True,
             "the fixture does not say when its resolver last read the document; an unstated "
             "observation is never a clean pass", ANCHORED[MAR],
             {"history_observed": "unavailable"}),
        Case("web-history-observed-at-proof", "web", envelope(WEB_ALICE, JUL, alice1, "web-alice"),
             {"alice": resolution(WEB_ALICE, (web_document(WEB_ALICE, {"key-1": "web-alice"},
                                                           ("key-1",)), JAN),
                                  observed=ANCHORED[JUL])},
             "verified", "subject_bound", True,
             "control: the history was observed at the moment the record was proven to exist",
             ANCHORED[JUL], {}),
        Case("web-proven-at-signing", "web", envelope(WEB_ALICE, MAR, alice1, "web-alice"),
             {"alice": ALICE_WEB}, "verified", "subject_bound", True,
             "control: proven at the very instant it says it was signed; a signing time equal "
             "to the proven time is not after it", MAR, {}),
        Case("web-forward-dated", "web", envelope(WEB_ALICE, JUL, alice1, "web-alice"),
             {"alice": ALICE_WEB}, "rejected", "signed_after_proven", True,
             "says it was signed in July, but was proven to exist in March: the signer's date "
             "is refuted", ANCHORED[MAR], {"signing_time": "failed"}),
        # A check that cannot run never hides a refutation the inputs still allow:
        # each member below pairs a could-not-check with a later failure.
        Case("unresolvable-signer-not-subject", "web",
             envelope(WEB_BOB, MAR, carol1, "wba-carol"),
             {"bob": BOB_WEB}, "rejected", "signer_not_subject", False,
             "a key of another DID, whose document is not supplied, signs a record about Bob",
             ANCHORED[MAR], {"signer_is_subject": "failed", **UNRESOLVED}),
        Case("unresolvable-signed-after-proven", "wba",
             envelope(WBA_CAROL, JUL, carol1, "wba-carol"),
             {}, "rejected", "signed_after_proven", False,
             "no DID document is supplied, and the record says it was signed in July but was "
             "proven to exist in March", ANCHORED[MAR], {"signing_time": "failed", **UNRESOLVED}),
        Case("unobserved-key-rotated-out", "web", envelope(WEB_ALICE, JUL, alice1, "web-alice"),
             {"alice": resolution(WEB_ALICE,
                                  (web_document(WEB_ALICE, {"key-1": "web-alice"},
                                                ("key-1",)), JAN),
                                  (web_document(WEB_ALICE, {"key-3": "web-alice-rotated"},
                                                ("key-3",)), JUN), observed=None)},
             "rejected", "key_rotated_out", True,
             "the fixture does not say when it was observed, but the history it does hold "
             "already shows the key rotated out in June, before the July signature",
             ANCHORED[JUL], {"history_observed": "unavailable", "key_held": "failed",
                             "key_authorized": "failed"}),
        Case("unproven-time-key-not-authorized", "web",
             envelope(WEB_ALICE, MAR, alice2, "web-alice-invoke"),
             {"alice": ALICE_WEB}, "rejected", "key_not_authorized", True,
             "no proven time is stated, and the signing key is one the document lists only "
             "under capabilityInvocation", None,
             {"signing_time": "unavailable", "history_observed": "not_checked",
              "key_held": "not_checked", "key_authorized": "failed"}),
        Case("unobserved-payload-altered", "web",
             envelope(WEB_ALICE, MAR, alice1, "web-alice", served=altered),
             {"alice": resolution(WEB_ALICE, (web_document(WEB_ALICE, {"key-1": "web-alice"},
                                                           ("key-1",)), JAN), observed=JAN)},
             "rejected", "signature_invalid", False,
             "the history was last observed before the record was proven, and the statement "
             "was changed after signing", ANCHORED[MAR],
             {"history_observed": "unavailable", "signature": "failed"}),
        # The signature is checked under the key of the newest version that names keyid
        # and took effect no later than provenAt. A version after the proof is an event
        # this corpus does not decide on; an older key never stands in for a newer one.
        Case("web-key-removed-after-proof", "web", envelope(WEB_ALICE, MAR, alice1, "web-alice"),
             {"alice": alice_then(JUN, None)}, "verified", "subject_bound", True,
             "control: proven in March; a June version keeps key-1 authorised with no key "
             "material, which is after the proof and never read", ANCHORED[MAR], {}),
        Case("web-key-malformed-after-proof", "web",
             envelope(WEB_ALICE, MAR, alice1, "web-alice"),
             {"alice": alice_then(JUN, MALFORMED_JWK)}, "verified", "subject_bound", True,
             "control: proven in March; a June version gives key-1 key material that does "
             "not decode, after the proof", ANCHORED[MAR], {}),
        Case("web-key-replaced-after-proof", "web", envelope(WEB_ALICE, MAR, alice1, "web-alice"),
             {"alice": alice_then(JUN, _jwk("web-alice-rotated"))}, "verified",
             "subject_bound", True,
             "control: proven in March; a June version gives key-1 another valid key, after "
             "the proof", ANCHORED[MAR], {}),
        Case("web-key-removed-before-signing", "web",
             envelope(WEB_ALICE, MAR, alice1, "web-alice"),
             {"alice": alice_then(FEB, None)}, "rejected", "signature_invalid", False,
             "a February version keeps key-1 authorised with no key material; the January "
             "key is never read in its place", ANCHORED[MAR], {"signature": "failed"}),
        Case("web-key-replaced-before-proof", "web",
             envelope(WEB_ALICE, MAR, alice1, "web-alice"),
             {"alice": alice_then(APR, ROTATED_JWK)}, "rejected",
             "key_rotated_out", False,
             "signed in March and first proven in June; an April version gives key-1 another "
             "key, so the key did not hold from signing through the proof, and the key keyid "
             "names when the record was proven did not sign it", JUN,
             {"key_held": "failed", "signature": "failed"}),
        # The history is a set of dated versions: listing it newest first decides nothing.
        Case("web-key-history-newest-first", "web",
             envelope(WEB_ALICE, MAR, alice1, "web-alice"),
             {"alice": newest_first(alice_then(APR, ROTATED_JWK))}, "rejected",
             "key_rotated_out", False,
             "web-key-replaced-before-proof with its versions listed newest first; the versions "
             "are ordered by when they took effect, never by their place in the list", JUN,
             {"key_held": "failed", "signature": "failed"}),
        Case("web-key-removed-history-newest-first", "web",
             envelope(WEB_ALICE, MAR, alice1, "web-alice"),
             {"alice": newest_first(alice_then(FEB, None))}, "rejected", "signature_invalid",
             False,
             "web-key-removed-before-signing with its versions listed newest first; the "
             "February version is still the one in effect", ANCHORED[MAR],
             {"signature": "failed"}),
        # The key material must hold from signing through the proof, not only the key id.
        Case("web-key-replaced-signed-with-new-backdated", "web",
             envelope(WEB_ALICE, MAR, alice1, "web-alice-rotated"),
             {"alice": alice_then(APR, ROTATED_JWK)}, "rejected", "key_rotated_out", True,
             "signed with the key key-1 was given in April, but dated March, when key-1 was "
             "another key: the signature verifies and the signing date is provably false",
             JUN, {"key_held": "failed"}),
        Case("web-key-replaced-signed-with-new-after", "web",
             envelope(WEB_ALICE, MAY, alice1, "web-alice-rotated"),
             {"alice": alice_then(APR, ROTATED_JWK)}, "verified", "subject_bound", True,
             "control: signed in May with the key key-1 was given in April, and proven in June",
             JUN, {}),
        Case("web-key-replaced-at-proof", "web", envelope(WEB_ALICE, MAR, alice1, "web-alice"),
             {"alice": alice_then(ANCHORED[MAR], ROTATED_JWK)}, "rejected", "key_rotated_out",
             False,
             "key-1 is given another key at the very instant the record is proven: a version "
             "taking effect at provenAt is in the span the key must hold through",
             ANCHORED[MAR], {"key_held": "failed", "signature": "failed"}),
        Case("web-key-reencoded-before-proof", "web",
             envelope(WEB_ALICE, MAR, alice1, "web-alice"),
             {"alice": alice_reencoded()}, "verified", "subject_bound", True,
             "control: an April version writes the same key-1 as a Multikey instead of a JWK; "
             "key material is compared as decoded bytes, so nothing changed", JUN, {}),
        # Without provenAt the record may have been made at any time up to now, so only the
        # newest key counts, and a key since replaced proves nothing.
        Case("unproven-time-key-replaced-since", "web",
             envelope(WEB_ALICE, MAR, alice1, "web-alice"),
             {"alice": alice_then(APR, ROTATED_JWK)}, "rejected", "signature_invalid", False,
             "no proven time is stated, and the record is signed with the January key that an "
             "April version replaced", None,
             {"signing_time": "unavailable", "history_observed": "not_checked",
              "key_held": "not_checked", "signature": "failed"}),
        Case("unproven-time-signed-with-later-key", "web",
             envelope(WEB_ALICE, MAR, alice1, "web-alice-rotated"),
             {"alice": alice_then(APR, ROTATED_JWK)}, "not_established",
             "signing_time_unproven", True,
             "no proven time is stated; the record is signed with the April key and dated "
             "March, and without a proof time the span the key held through has no end", None,
             {"signing_time": "unavailable", "history_observed": "not_checked",
              "key_held": "not_checked"}),
        # Keys no private key stands behind, signed with R the identity and s = 0.
        Case("web-key-identity-point", "web", keyless_envelope(WEB_ALICE, MAR, alice1),
             {"alice": alice_keyless(IDENTITY)}, "rejected", "signature_invalid", False,
             "key-1 is the identity point, under which a signature made with no key verifies; "
             "a key of small order names no key", ANCHORED[MAR], {"signature": "failed"}),
        Case("web-key-noncanonical-identity", "web", keyless_envelope(WEB_ALICE, MAR, alice1),
             {"alice": alice_keyless(IDENTITY_NONCANONICAL)}, "rejected", "signature_invalid",
             False,
             "key-1 is the identity point written with y = 1 + p, a non-canonical encoding "
             "one Ed25519 library accepts and another refuses", ANCHORED[MAR],
             {"signature": "failed"}),
        Case("web-key-negative-zero-identity", "web", keyless_envelope(WEB_ALICE, MAR, alice1),
             {"alice": alice_keyless(IDENTITY_NEGATIVE_ZERO)}, "rejected", "signature_invalid",
             False,
             "key-1 is the identity point written with the sign bit set on x = 0, a "
             "non-canonical encoding", ANCHORED[MAR], {"signature": "failed"}),
        Case("web-key-order-8", "web", keyless_envelope(WEB_ALICE, MAR, alice1),
             {"alice": alice_keyless(ORDER_8)}, "rejected", "signature_invalid", False,
             "key-1 is a point of order 8, under which a signature made with no key verifies",
             ANCHORED[MAR], {"signature": "failed"}),
        Case("wba-key-identity-point", "wba",
             keyless_envelope(WBA_IDENTITY, MAR, f"{WBA_IDENTITY}#key-1"),
             {"alice": wba_identity_point()}, "rejected", "binding_fingerprint_mismatch", False,
             "a did:wba path DID whose e1_ segment is the thumbprint of the identity point: "
             "the binding names a key no one holds, so it binds nothing", ANCHORED[MAR],
             {"binding_fingerprint": "failed", "signature": "failed"}),
        Case("wba-key-integer-x", "wba", envelope(WBA_INTEGER_X, JUL, f"{WBA_INTEGER_X}#key-1",
                                                   "wba-alice"),
             {"alice": WBA_INTEGER_X_RESOLUTION}, "rejected", "binding_fingerprint_mismatch",
             True,
             "a did:wba path DID whose e1_ segment is the thumbprint of a key written with a JSON "
             "integer x, beside the honest key that signed: x is a string, so the integer is no "
             "key and the binding names nothing", ANCHORED[JUL], {"binding_fingerprint": "failed"}),
        Case("web-key-integer-x-undecodable-before-proof", "web",
             envelope(WEB_ALICE, MAR, alice1, "web-alice"),
             {"alice": web_integer_x()}, "rejected", "signature_invalid", False,
             "key-1 holds a JSON integer x when signed and an x that decodes to nothing in April: "
             "no key held from signing through the proof, and the signature has no key to verify "
             "under", JUN, {"signature": "failed"}),
    ]


def corpus_digest(manifest: dict[str, Any], root: str) -> str:
    """Recompute the digest from the committed files, not their declared hashes."""
    base = Path(root)
    entries = []
    for entry in manifest["vectors"]:
        directory = base / entry["path"]
        declared = entry["files"]
        if {p.name for p in directory.iterdir() if p.is_file()} != set(declared):
            raise ValueError(f"{entry['id']}: file set changed")
        files = {name: _sha((directory / name).read_bytes()) for name in declared}
        if files != declared:
            raise ValueError(f"{entry['id']}: file digest mismatch")
        entries.append({**entry, "files": files})
    return _sha(_json(entries))


def generate(root: Path = ROOT) -> dict[str, Any]:
    """Write every case and the manifest, and return the manifest."""
    entries: list[dict[str, Any]] = []
    for name, method, env, resolutions, decision, reason, signed, edit, proven, stated in cases():
        directory = root / "cases" / name
        directory.mkdir(parents=True, exist_ok=True)
        case = {"envelope": "envelope.json",
                "resolutions": {res["did"]: f"did-{label}.json"
                                for label, res in sorted(resolutions.items())},
                "schema_version": "agent-did-identity-binding-case/v2"}
        if proven is not None:
            case["provenAt"] = proven
        files = {"case.json": _json(case), "envelope.json": env}
        files.update({f"did-{label}.json": _json(res) for label, res in resolutions.items()})
        for filename, data in files.items():
            (directory / filename).write_bytes(data)
        unknown = set(stated) - set(CHECK_NAMES)
        if unknown:
            raise ValueError(f"{name}: unknown checks {sorted(unknown)}")
        entries.append({
            "checks": {check: stated.get(check, "verified") for check in CHECK_NAMES},
            "didMethod": method, "edit": edit,
            "expected": {"decision": decision, "reason": reason},
            "files": {key: _sha(value) for key, value in sorted(files.items())},
            "id": name, "path": f"cases/{name}", "signatureVerifies": signed,
        })
    manifest: dict[str, Any] = {
        "corpusDigest": _sha(_json(entries)), "didWbaSource": WBA_SOURCE, "suite": SUITE,
        "verifierContract": ("verifier case.json --json; exit 0 verified, 1 rejected, "
                             "2 not_established, 2 invalid input with no decision"),
        "vectors": entries,
    }
    verdict_words = [entry["expected"]["decision"] for entry in entries]
    manifest["counts"] = {word: verdict_words.count(word) for word in sorted(set(verdict_words))}
    import sys
    from pathlib import Path as _Path

    sys.path.insert(0, str(_Path(__file__).resolve().parent.parent))
    from comparison_declarations import declared
    manifest = declared(manifest)
    (root / "MANIFEST.json").write_bytes(_json(manifest))
    return manifest


if __name__ == "__main__":
    generate()
