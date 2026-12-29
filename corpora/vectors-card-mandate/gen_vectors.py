"""Build the card mandate cases byte-identically.

    uv run --extra generators python corpora/vectors-card-mandate/gen_vectors.py

Every case is what a facilitator holds when it settles a card authorization
under the x402 ``auth-capture`` card binding (x402-foundation/x402, branch
``feat/auth-capture-card`` at the commit in ``SOURCE``), with the optional
``payload.mandate`` the follow-up draft proposes: the facilitator's
``/supported`` entry and the issuer keys it pins, the payment requirements, the
client payload, the references it can resolve, the instant of the authorize
settle and, where the case is about a capture, the capture.

Each refusal departs from an accepted case by one edit, named in ``edit``, at
the boundary of its check: one minor unit over the limit, one nanosecond after
the expiry, a merchant one byte away, a digest one bit away. The expected
answer of every case is written here by hand; the readers in
``packaging/agent_evidence_vectors/cardmandate.py`` and
``corpusreaders/cardmandate.go`` derive their own and must agree with it.

TEST KEYS ONLY. Each seed is the SHA-256 of a public label, so anyone can
re-derive the private key. The merchant, PSP and token names are synthetic.
"""

from __future__ import annotations

import hashlib
import importlib.util
import sys
from pathlib import Path
from typing import Any, NamedTuple

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT.parents[1] / "packaging"))

from agent_evidence_vectors import cardmandate as reader  # noqa: E402
from agent_evidence_vectors import strictb64  # noqa: E402


def _load_digest() -> Any:
    """The preimage module, loaded by path. It imports only the standard library, so a
    reader who installed nothing can recompute the digest."""
    spec = importlib.util.spec_from_file_location("card_mandate_digest", ROOT / "digest.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


_digest = _load_digest()
_sha = _digest.sha256_hex
_json = _digest.canonical_json
corpus_digest = _digest.corpus_digest

SUITE = reader.SUITE
SOURCE = {
    "repository": "https://github.com/x402-foundation/x402",
    "branch": "feat/auth-capture-card",
    "commit": "f458d9e5194a747b7c27693721d7302ea303da65",
    "file": "specs/schemes/auth-capture/scheme_auth_capture_card.md",
}
MANDATE_TYPE = "urn:example:card-mandate:ed25519-jcs:v1"
OTHER_TYPE = "urn:example:card-mandate:other-format:v1"
PSP = "examplepsp"
PAY_TO = "acct_1CardMandateTest"
REFERENCE = "urn:example:mandate-reference:7f3a"
# Sub-microsecond, so a reader that drops nanoseconds misjudges the boundary cases.
EXPIRES = "2026-12-01T13:00:00.0000005Z"


def _key(label: str) -> Ed25519PrivateKey:
    return Ed25519PrivateKey.from_private_bytes(hashlib.sha256(label.encode()).digest())


ISSUER = _key("card-mandate/v1 test issuer")
STRANGER = _key("card-mandate/v1 test stranger")


def _public(key: Ed25519PrivateKey) -> bytes:
    return key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)


ISSUER_KEYID = _sha(_public(ISSUER))


def mandate_record(**changes: Any) -> dict[str, Any]:
    record: dict[str, Any] = {
        "expiresAt": EXPIRES,
        "holder": "did:example:shopping-agent",
        "issuer": "did:example:card-issuer",
        "limit": {"amount": "5000", "currency": "USD"},
        "mandateId": "mandate-0001",
        "merchants": [{"payTo": PAY_TO, "psp": PSP}],
    }
    record.update(changes)
    return record


def evidence(record: dict[str, Any], signer: Ed25519PrivateKey = ISSUER) -> dict[str, Any]:
    signature = signer.sign(reader.canonical(record))
    return {"keyid": ISSUER_KEYID, "record": record, "signature": reader.b64url(signature)}


def flip_one_bit(digest: str) -> str:
    raw = bytearray(strictb64.url(digest))
    raw[0] ^= 0x01
    return reader.b64url(bytes(raw))


def case(
    *,
    record: dict[str, Any] | None = None,
    signer: Ed25519PrivateKey = ISSUER,
    amount: str | int = "4000",
    pay_to: str = PAY_TO,
    authorize_at: str = "2026-12-01T12:00:00Z",
    capture: dict[str, str] | None = None,
    mandate_type: str = MANDATE_TYPE,
    by_reference: str | None = None,
    digest: str | None = None,
    drop: str | None = None,
) -> dict[str, Any]:
    """One case; every argument is a departure from the accepted case."""
    record = record or mandate_record()
    signed = evidence(record, signer)
    mandate: dict[str, Any] = {
        "digest": digest or reader.record_digest(record),
        "evidence": signed if by_reference is None else REFERENCE,
        "type": mandate_type,
    }
    if drop is not None:
        del mandate[drop]
    body: dict[str, Any] = {
        "authorizeAt": authorize_at,
        "capture": capture or {"amount": "3650", "at": "2026-12-01T12:20:00Z"},
        "facilitator": {
            "issuerKeys": [{"keyid": ISSUER_KEYID, "publicKey": reader.b64url(_public(ISSUER))}],
            "supported": {
                "extra": {"mandateTypes": [MANDATE_TYPE], "psps": [PSP]},
                "network": "card:visa",
                "scheme": "auth-capture",
                "x402Version": 2,
            },
        },
        "payload": {
            "mandate": mandate,
            "paymentId": "pay_7d5d747be160e280504c099d984bcfe0",
            "token": "pm_test_card_mandate",
        },
        "requirements": {
            "amount": amount,
            "asset": "USD",
            "extra": {"paymentFlow": "escrow", "psp": PSP},
            "maxTimeoutSeconds": 900,
            "network": "card:visa",
            "payTo": pay_to,
            "scheme": "auth-capture",
        },
    }
    if by_reference is not None:
        entry: dict[str, Any] = {"status": by_reference}
        if by_reference == "resolved":
            entry["evidence"] = signed
        else:
            entry["detail"] = "the resolver answered with a timeout"
        body["references"] = {REFERENCE: entry}
    return body


class Case(NamedTuple):
    id: str
    body: dict[str, Any]
    decision: str
    reason: str
    twin: str | None
    edit: str


ACCEPTED = "accept-within-limits"
BASE_DIGEST = reader.record_digest(mandate_record())


def cases() -> list[Case]:
    ok = (reader.ACCEPT, reader.AUTHORIZED)
    return [
        Case(
            ACCEPTED,
            case(),
            *ok,
            None,
            "control: the mandate covers the merchant, the hold and the capture, "
            "and the hold is placed before the expiry",
        ),
        Case(
            "accept-reference-resolved",
            case(by_reference="resolved"),
            *ok,
            None,
            "control: evidence is a reference the facilitator resolves to the signed record",
        ),
        Case(
            "accept-amount-at-limit",
            case(amount="5000", capture={"amount": "5000", "at": "2026-12-01T12:20:00Z"}),
            *ok,
            None,
            "control: the hold and the capture equal the limit exactly",
        ),
        Case(
            "accept-last-nanosecond",
            case(authorize_at="2026-12-01T13:00:00.000000499Z"),
            *ok,
            None,
            "control: the hold is placed one nanosecond before the expiry",
        ),
        Case(
            "accept-capture-after-mandate-expiry",
            case(capture={"amount": "4000", "at": "2026-12-01T14:00:00Z"}),
            *ok,
            None,
            "control: the hold is inside the mandate and the capture, at the hold's amount, "
            "comes one hour after the mandate expired; a capture is judged against the hold",
        ),
        Case(
            "type-unlisted",
            case(mandate_type=OTHER_TYPE),
            reader.REFUSE,
            "card_mandate_unsupported",
            ACCEPTED,
            "the facilitator's /supported entry lists another mandate type",
        ),
        Case(
            "reference-unresolved",
            case(by_reference="unavailable"),
            reader.RETRY,
            reader.UNAVAILABLE,
            "accept-reference-resolved",
            "the reference does not resolve yet: the resolver timed out, so the answer is "
            "retry, never accept",
        ),
        Case(
            "issuer-signature-other-key",
            case(signer=STRANGER),
            reader.REFUSE,
            "card_mandate_invalid",
            ACCEPTED,
            "the record bytes are intact and the signature is by a key the facilitator does "
            "not pin, under the pinned key's id",
        ),
        Case(
            "digest-one-bit",
            case(digest=flip_one_bit(BASE_DIGEST)),
            reader.REFUSE,
            "card_mandate_digest_mismatch",
            ACCEPTED,
            "payload.mandate.digest differs from the record's digest in one bit",
        ),
        Case(
            "merchant-one-byte",
            case(pay_to=PAY_TO[:-1] + "u"),
            reader.REFUSE,
            "card_mandate_merchant_mismatch",
            ACCEPTED,
            "payTo differs from the mandated merchant in its last byte",
        ),
        Case(
            "amount-one-unit-over",
            case(amount="5001", capture={"amount": "5001", "at": "2026-12-01T12:20:00Z"}),
            reader.REFUSE,
            "card_mandate_exceeded",
            "accept-amount-at-limit",
            "the hold is one minor unit over the limit, so a capture of it would be too",
        ),
        Case(
            "currency-differs",
            case(record=mandate_record(limit={"amount": "5000", "currency": "EUR"})),
            reader.REFUSE,
            "card_mandate_exceeded",
            ACCEPTED,
            "the limit is in EUR and the requirement in USD",
        ),
        Case(
            "authorized-at-expiry",
            case(authorize_at="2026-12-01T08:00:00.000000500-05:00"),
            reader.REFUSE,
            "card_mandate_expired",
            "accept-last-nanosecond",
            "the hold is placed at the expiry instant, written in another zone",
        ),
        Case(
            "authorized-one-nanosecond-after",
            case(authorize_at="2026-12-01T13:00:00.000000501Z"),
            reader.REFUSE,
            "card_mandate_expired",
            "accept-last-nanosecond",
            "the hold is placed one nanosecond after the expiry",
        ),
        Case(
            "capture-over-hold",
            case(capture={"amount": "4001", "at": "2026-12-01T12:20:00Z"}),
            reader.REFUSE,
            "capture_exceeds_authorization",
            "accept-capture-after-mandate-expiry",
            "the capture is one minor unit over the hold and still under the mandate's limit",
        ),
        Case(
            "order-digest-before-limit",
            case(amount="5001", digest=flip_one_bit(BASE_DIGEST)),
            reader.REFUSE,
            "card_mandate_digest_mismatch",
            ACCEPTED,
            "the digest is one bit off and the hold is over the limit: the earlier check is named",
        ),
        Case(
            "malformed-amount-number",
            case(amount=4000),
            reader.UNREADABLE,
            reader.MALFORMED,
            ACCEPTED,
            "the requirement's amount is a JSON number, not a decimal string",
        ),
        Case(
            "malformed-digest-absent",
            case(drop="digest"),
            reader.UNREADABLE,
            reader.MALFORMED,
            ACCEPTED,
            "payload.mandate carries no digest",
        ),
    ]


def generate(root: Path = ROOT) -> dict[str, Any]:
    """Write every case and the manifest, and return the manifest."""
    entries = []
    for item in cases():
        directory = root / "cases" / item.id
        directory.mkdir(parents=True, exist_ok=True)
        data = _json(item.body)
        (directory / "case.json").write_bytes(data)
        entry: dict[str, Any] = {
            "edit": item.edit,
            "expected": {"decision": item.decision, "reason": item.reason},
            "files": {"case.json": _sha(data)},
            "id": item.id,
            "path": f"cases/{item.id}",
        }
        if item.twin is not None:
            entry["twin"] = item.twin
        entries.append(entry)
    decisions = [entry["expected"]["decision"] for entry in entries]
    manifest = {
        "checks": list(reader.CHECKS),
        "corpusDigest": _sha(_json(entries)),
        "counts": {word: decisions.count(word) for word in sorted(set(decisions))},
        "mandateType": MANDATE_TYPE,
        "source": SOURCE,
        "suite": SUITE,
        "vectors": entries,
        "verifierContract": (
            "verifier case.json --json; exit 0 accept, 1 refuse, 75 retry, 65 unreadable"
        ),
    }
    import sys
    from pathlib import Path as _Path

    sys.path.insert(0, str(_Path(__file__).resolve().parent.parent))
    from comparison_declarations import declared
    manifest = declared(manifest)
    (root / "MANIFEST.json").write_bytes(_json(manifest))
    return manifest


if __name__ == "__main__":
    generate()
