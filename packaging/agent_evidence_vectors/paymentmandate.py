"""Agent payment mandate: the reference reader for the `agent-payment-mandate/v1` corpus.

A dispute evidence pack for an agent-initiated payment is judged from its own record: the
mandate the user signed, the credential the agent presented, the charge that ran, and the
receipt that binds them. The reader verifies the issuer's Ed25519 signature on the mandate, the
mandated agent's proof over the charge, and the settlement witness's Ed25519 signature on the
receipt. The issuer and witness keys, and the dates each issuer key was valid, come from the
relying party's pinned policy; the agent comes from the issuer-signed terms (the mandate names
the one agent it delegates to). A key, a key history or a policy the record carries for itself
is never read. It recomputes the mandate digest and the execution digest rather than trusting
the fields that claim them, and refuses a charge that leaves the mandate in amount, currency,
merchant, rail, time or token, a charge run by an agent the mandate does not name, a mandate
signed under a key that was unknown, not yet valid, rotated out or revoked, a single-use
mandate settled more than once, and an evidence pack whose post-checkout actions are not all
recorded.

A post-checkout action may be shown by an uploaded file. ``post_checkout.evidence`` lists, for an
action, the file's name, its SHA-256 and its size, the mandate digest and the execution digest the
file is joined to, and optionally a merchant's Ed25519 signature over those three. The file sits
beside ``case.json``. The reader reads it once, never through a link, and refuses a file that is
absent, a file whose length or SHA-256 is not the one the record names, an entry joined to another
mandate or another payment, and a signature from a key the relying party's policy does not pin or
that does not verify. Without a merchant signature nobody vouches for the file: a holder who
replaces the file and its digest together cannot be told from the honest record. Accepted claims
that the chain holds and that every file supplied is the file the record names; it does not claim
that anything was delivered.

Every limit a holder could loosen lives in the signed terms: whether the mandate is single-use,
which rails it may be spent on, when it was issued and when it expires, which agent may use it,
and which post-checkout actions must be recorded, and which must carry file evidence. Unsigned
parts of the record may add to them and never relax them. The signing time is the signed
``issued_at``. A revoked key's holder can
sign any ``issued_at``, so a revoked key is also judged at the charge the settlement witness
signed: a mandate charged at or after the revocation is refused.

An x402 record (scheme ``x402-exact-evm-eip3009``) carries the facilitator request verbatim
in x402 v2 field names: the payment requirements the resource server issued and the payment
payload the agent's wallet signed. The mandate names the agent by its wallet address, and the
agent's proof is the EIP-3009 ``TransferWithAuthorization`` signature: the reader recomputes its
EIP-712 digest under the requirement's token domain and recovers the signer from the signature
itself; an unsigned field naming a signer is never read. It then holds the signed authorization
to the requirement and to the mandate, the settled transfer and the nonce the token contract
consumed to the authorization, and the facilitator's settlement response to the settled
transfer. The charge time is the block time, under the witness signature like the rest.

A record whose shape could be read two ways is refused before anything else is judged: a
duplicate member, an amount that is not a positive JSON integer, a timestamp that is not an
RFC 3339 date-time with a zone, or a missing limit.

A pack (``agent-payment-mandate-pack/v1``) holds several records. Each is judged alone, and the
pack is refused when one single-use mandate or token settled in more than one of them, which is
how a charge replayed across rails shows: each rail's witness honestly counts its own first use.

Every rule below is a refusal code. A record is accepted only when none of the
rules fires; a rejected record names the first rule that fired, in the order
listed in ``RULES``. A rule that cannot be evaluated fires. The fixtures are
synthetic: no real merchant, patient, account or server appears in any of them.

External-verifier contract: ``<verifier> <case-dir>/case.json --json --policy <policy.json>``
prints one JSON object carrying ``decision`` and ``reason``, and exits 0 for ``accepted`` and 1
for ``rejected``. The policy is the relying party's trust root (issuer keys with their validity
dates, and witness keys); the corpus publishes the one its synthetic keys need as
``policy.json``.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shlex
import stat
import subprocess
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from . import evmsig, strictjson
from .w3cintake import ed25519_verify

SUITE = "agent-payment-mandate/v1"
PACK_SCHEMA = "agent-payment-mandate-pack/v1"
ACCEPTED, REJECTED = "accepted", "rejected"
EXIT_FOR = {ACCEPTED: 0, REJECTED: 1}
ACCEPT_REASON = "mandate_chain_holds"
MALFORMED = "record_malformed"
X402_SCHEME = "x402-exact-evm-eip3009"
X402_RAIL = "x402"
# Every pattern ends at the end of the text (\Z, never $, which also matches before a final newline)
# and spells its digits [0-9] (\d also matches digits of other scripts): the Go reader's patterns
# are exactly these, and a value one reader folds and the other refuses is a split decision.
HEX64 = re.compile(r"^[0-9a-f]{64}\Z")
HEX128 = re.compile(r"^[0-9a-f]{128}\Z")
RFC3339 = re.compile(
    r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{1,9})?(Z|[+-][0-9]{2}:[0-9]{2})\Z"
)
_ADDRESS = re.compile(r"^0x[0-9a-fA-F]{40}\Z")
_NONCE = re.compile(r"^0x[0-9a-fA-F]{64}\Z")
_SIGNATURE = re.compile(r"^0x[0-9a-fA-F]{130}\Z")
_DECIMAL = re.compile(r"^(0|[1-9][0-9]*)\Z")
# A file name beside case.json: one path segment, lower case, no leading dot, at most 100 long.
EVIDENCE_NAME = re.compile(r"^[a-z0-9][a-z0-9._-]{0,99}\Z")
CASE_FILE = "case.json"
MAX_FILE_SIZE = 2**53 - 1
MANDATE_DOMAIN = b"agent-payment-mandate/v1:mandate:"
RECEIPT_DOMAIN = b"agent-payment-mandate/v1:receipt:"
AGENT_DOMAIN = b"agent-payment-mandate/v1:agent:"
DELIVERY_DOMAIN = b"agent-payment-mandate/v1 delivery evidence\n"
_HERE = Path(__file__).resolve().parent
ROOT = (
    _HERE / "corpora" / "vectors-agent-payment-mandate"
    if (_HERE / "corpora").exists()
    else _HERE.parents[1] / "corpora" / "vectors-agent-payment-mandate"
)

Record = dict[str, Any]
Policy = dict[str, Any]
Check = Callable[[Record, Policy], bool]


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _json(value: object) -> bytes:
    return (json.dumps(value, indent=2, sort_keys=True, ensure_ascii=True) + "\n").encode()


def canon(value: object) -> bytes:
    """The bytes a digest in a record is taken over."""
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()


def digest_of(value: object) -> str:
    return _sha(canon(value))


def _get(record: Any, path: str) -> Any:
    node: Any = record
    for part in path.split("."):
        if not isinstance(node, dict) or part not in node:
            return None
        node = node[part]
    return node


def _time(value: Any) -> datetime | None:
    """An RFC 3339 date-time with a zone, as an aware datetime; anything else is None."""
    if not isinstance(value, str) or not RFC3339.match(value):
        return None
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None


def _whole(value: Any) -> int | None:
    return value if isinstance(value, int) and not isinstance(value, bool) else None


def _positive_int(value: Any) -> bool:
    whole = _whole(value)
    return whole is not None and whole > 0


def _str_list(value: Any) -> bool:
    return isinstance(value, list) and all(isinstance(item, str) for item in value)


def _decimal(value: Any) -> int | None:
    return int(value) if isinstance(value, str) and _DECIMAL.match(value) else None


def _is_x402(r: Record) -> bool:
    return r.get("scheme") == X402_SCHEME


def _x(r: Record, path: str) -> Any:
    return _get(r, "credential.facilitator_request." + path)


def _same_address(a: Any, b: Any) -> bool:
    """EVM addresses compare as 20 bytes; the EIP-55 letter case is an encoding."""
    return (
        isinstance(a, str) and isinstance(b, str) and bool(_ADDRESS.match(a))
        and a.lower() == b.lower() and bool(_ADDRESS.match(b))
    )  # fmt: skip


def _charged_at(r: Record) -> datetime | None:
    """When the charge ran, as the witness-signed execution states it."""
    if not _is_x402(r):
        return _time(_get(r, "execution.executed_at"))
    block = _whole(_get(r, "execution.block_timestamp"))
    if block is None:
        return None
    try:
        return datetime.fromtimestamp(block, tz=UTC)
    except (OverflowError, OSError, ValueError):
        return None


def default_policy(root: Path | None = None) -> Policy:
    """The relying-party policy the corpus publishes for its synthetic keys."""
    loaded: Policy = strictjson.loads(((root or ROOT) / "policy.json").read_text(encoding="utf-8"))
    return loaded


# --- shape -----------------------------------------------------------------------------


def _signed_limits_ok(terms: Any) -> bool:
    """The limits every profile's signed terms must state, each in its one form."""
    return (
        isinstance(terms, dict)
        and _positive_int(terms.get("max_amount_minor"))
        and _time(terms.get("issued_at")) is not None
        and _time(terms.get("expires_at")) is not None
        and _str_list(terms.get("rails"))
        and bool(terms.get("rails"))
        and isinstance(terms.get("single_use"), bool)
        and _str_list(terms.get("post_checkout_required"))
        and _str_list(terms.get("post_checkout_evidence_required"))
    )


def _card_shape_ok(r: Record) -> bool:
    terms = _get(r, "mandate.terms")
    agent = _get(r, "mandate.terms.agent")
    return (
        _positive_int(_get(r, "execution.amount_minor"))
        and _time(_get(r, "execution.executed_at")) is not None
        and isinstance(agent, dict)
        and isinstance(agent.get("key_id"), str)
        and bool(HEX64.match(str(agent.get("public_key", ""))))
        and isinstance(_get(r, "execution.agent_key_id"), str)
        and isinstance(_get(r, "execution.rail"), str)
        and (not terms.get("single_use") or _positive_int(_get(r, "receipt.token_use_seq")))
    )


def _x402_shape_ok(r: Record) -> bool:
    address = _get(r, "mandate.terms.agent.address")
    return (
        isinstance(address, str)
        and bool(_ADDRESS.match(address))
        and _whole(_get(r, "execution.block_timestamp")) is not None
    )


def _only_members(value: Any, required: set[str], optional: frozenset[str] = frozenset()) -> bool:
    """An object with every required member, no member beyond the optional ones."""
    return isinstance(value, dict) and required <= set(value) <= required | optional


def _hex(value: Any, pattern: re.Pattern[str]) -> bool:
    return isinstance(value, str) and pattern.match(value) is not None


def _evidence_file_ok(file: Any) -> bool:
    if not _only_members(file, {"name", "sha256", "size", "media_type"}):
        return False
    size, name = _whole(file["size"]), file["name"]
    return (
        isinstance(name, str)
        and EVIDENCE_NAME.match(name) is not None
        and name != CASE_FILE
        and _hex(file["sha256"], HEX64)
        and size is not None
        and 0 < size <= MAX_FILE_SIZE
        and isinstance(file["media_type"], str)
    )


def _evidence_signature_ok(sig: Any) -> bool:
    return (
        _only_members(sig, {"alg", "key_id", "value"})
        and sig["alg"] == "ed25519"
        and isinstance(sig["key_id"], str)
        and _hex(sig["value"], HEX128)
    )


def _evidence_entry_ok(entry: Any) -> bool:
    return (
        _only_members(entry, {"action", "file", "binds"}, frozenset({"merchant_signature"}))
        and isinstance(entry["action"], str)
        and _evidence_file_ok(entry["file"])
        and _only_members(entry["binds"], {"mandate_digest", "execution_digest"})
        and _hex(entry["binds"]["mandate_digest"], HEX64)
        and _hex(entry["binds"]["execution_digest"], HEX64)
        and (
            "merchant_signature" not in entry or _evidence_signature_ok(entry["merchant_signature"])
        )
    )


def _evidence_shape_ok(r: Record) -> bool:
    """post_checkout.evidence and evidence_required, when present, each in their one form."""
    post_checkout = r.get("post_checkout")
    if not isinstance(post_checkout, dict):
        return True
    if "evidence_required" in post_checkout and not _str_list(post_checkout["evidence_required"]):
        return False
    if "evidence" not in post_checkout:
        return True
    entries, recorded = post_checkout["evidence"], post_checkout.get("recorded")
    if not isinstance(entries, list) or not all(_evidence_entry_ok(e) for e in entries):
        return False
    actions = [e["action"] for e in entries]
    return len(set(actions)) == len(actions) and (
        not actions or (_str_list(recorded) and set(actions) <= set(recorded))
    )


def _malformed(r: Record, _policy: Policy) -> bool:
    if not _signed_limits_ok(_get(r, "mandate.terms")):
        return True
    shape_ok = _x402_shape_ok(r) if _is_x402(r) else _card_shape_ok(r)
    return not (shape_ok and _evidence_shape_ok(r))


# --- the mandate's signature and its key ------------------------------------------------


def _verifies(key_hex: Any, sig: Any, message: bytes) -> bool:
    if not isinstance(key_hex, str) or not HEX64.match(key_hex) or not isinstance(sig, dict):
        return False
    value = str(sig.get("value", ""))
    if not HEX128.match(value):
        return False
    return ed25519_verify(bytes.fromhex(key_hex), message, bytes.fromhex(value))


def mandate_message(r: Record) -> bytes:
    """What the issuer signs: the mandate digest, domain-separated."""
    return MANDATE_DOMAIN + str(_get(r, "mandate.digest")).encode("ascii", "replace")


def agent_message(r: Record) -> bytes:
    """What the mandated agent signs: the mandate digest and the charge it ran."""
    execution = _get(r, "execution")
    body = (
        {k: v for k, v in execution.items() if k != "agent_signature"}
        if isinstance(execution, dict)
        else {}
    )
    digest = str(_get(r, "mandate.digest")).encode("ascii", "replace")
    return AGENT_DOMAIN + digest + b":" + canon(body)


def receipt_message(r: Record) -> bytes:
    """What the settlement witness signs: the receipt minus its signature, domain-separated."""
    receipt = _get(r, "receipt")
    if not isinstance(receipt, dict):
        return RECEIPT_DOMAIN + canon({})
    body = {k: v for k, v in receipt.items() if k != "signature"}
    return RECEIPT_DOMAIN + canon(body)


def _issuer_key(r: Record, policy: Policy) -> Any:
    """The policy's entry for the key the mandate signature names; None when it pins none."""
    keys = policy.get("issuer_keys")
    sig = _get(r, "mandate.signature")
    if not isinstance(keys, dict) or not isinstance(sig, dict):
        return None
    return keys.get(sig.get("key_id"))


def _unsigned(r: Record, _policy: Policy) -> bool:
    sig = _get(r, "mandate.signature")
    return not (
        isinstance(sig, dict) and sig.get("key_id") and HEX128.match(str(sig.get("value", "")))
    )


def _key_unknown(r: Record, policy: Policy) -> bool:
    return not isinstance(_issuer_key(r, policy), dict)


def _mandate_signature_invalid(r: Record, policy: Policy) -> bool:
    entry = _issuer_key(r, policy)
    return not _verifies(
        entry.get("public_key") if isinstance(entry, dict) else None,
        _get(r, "mandate.signature"),
        mandate_message(r),
    )


def _digest_mismatch(r: Record, _policy: Policy) -> bool:
    return bool(_get(r, "mandate.digest") != digest_of(_get(r, "mandate.terms")))


def _key_date(r: Record, policy: Policy, field: str) -> tuple[bool, datetime | None]:
    """(stated, date) for one validity date of the signing key; a null date is not stated."""
    entry = _issuer_key(r, policy)
    value = entry.get(field) if isinstance(entry, dict) else None
    return value is not None, _time(value)


def _key_not_yet_valid(r: Record, policy: Policy) -> bool:
    signed = _time(_get(r, "mandate.terms.issued_at"))
    _stated, since = _key_date(r, policy, "valid_from")
    return signed is None or since is None or signed < since


def _key_rotated_out(r: Record, policy: Policy) -> bool:
    signed = _time(_get(r, "mandate.terms.issued_at"))
    stated, until = _key_date(r, policy, "valid_until")
    if not stated:
        return False
    return signed is None or until is None or signed >= until


def _key_revoked(r: Record, policy: Policy) -> bool:
    """Revoked at or before the signed issue time, or at or before the witnessed charge."""
    stated, revoked = _key_date(r, policy, "revoked_effective_from")
    if not stated:
        return False
    signed, charged = _time(_get(r, "mandate.terms.issued_at")), _charged_at(r)
    if revoked is None or signed is None or charged is None:
        return True
    return revoked <= signed or revoked <= charged


# --- the charge against the terms -------------------------------------------------------


def _not_bound(r: Record, _policy: Policy) -> bool:
    return bool(_get(r, "credential.mandate_digest") != _get(r, "mandate.digest"))


def _credential_widens(r: Record, _policy: Policy) -> bool:
    """The unsigned credential may not relax the signed single-use term."""
    return bool(_get(r, "credential.single_use") != _get(r, "mandate.terms.single_use"))


def _before_mandate(r: Record, _policy: Policy) -> bool:
    issued, ran = _time(_get(r, "mandate.terms.issued_at")), _charged_at(r)
    return issued is None or ran is None or ran < issued


def _expired(r: Record, _policy: Policy) -> bool:
    ran, ends = _charged_at(r), _time(_get(r, "mandate.terms.expires_at"))
    return ran is None or ends is None or ran > ends


def _over_limit(r: Record, _policy: Policy) -> bool:
    amount, ceiling = _get(r, "execution.amount_minor"), _get(r, "mandate.terms.max_amount_minor")
    if not all(isinstance(v, (int, float)) and not isinstance(v, bool) for v in (amount, ceiling)):
        return True
    return bool(amount > ceiling)


def _x_over_limit(r: Record, _policy: Policy) -> bool:
    value = _decimal(_x(r, "paymentPayload.payload.authorization.value"))
    ceiling = _whole(_get(r, "mandate.terms.max_amount_minor"))
    return value is None or ceiling is None or value > ceiling


def _currency(r: Record, _policy: Policy) -> bool:
    return bool(_get(r, "execution.currency") != _get(r, "mandate.terms.currency"))


def _x_currency(r: Record, _policy: Policy) -> bool:
    required = _x(r, "paymentRequirements.asset")
    return not (
        _same_address(_x(r, "paymentPayload.accepted.asset"), required)
        and _same_address(required, _get(r, "mandate.terms.currency"))
    )


def _merchant(r: Record, _policy: Policy) -> bool:
    return bool(_get(r, "execution.merchant") != _get(r, "mandate.terms.merchant"))


def _x_merchant(r: Record, _policy: Policy) -> bool:
    pay_to = _x(r, "paymentRequirements.payTo")
    return not (
        _same_address(_x(r, "paymentPayload.payload.authorization.to"), pay_to)
        and _same_address(_x(r, "paymentPayload.accepted.payTo"), pay_to)
        and _same_address(pay_to, _get(r, "mandate.terms.merchant"))
    )


def _rail(r: Record, _policy: Policy) -> bool:
    rails = _get(r, "mandate.terms.rails")
    return not isinstance(rails, list) or _get(r, "execution.rail") not in rails


def _x_rail(r: Record, _policy: Policy) -> bool:
    rails = _get(r, "mandate.terms.rails")
    return not isinstance(rails, list) or X402_RAIL not in rails


def _x_network(r: Record, _policy: Policy) -> bool:
    required = _x(r, "paymentRequirements.network")
    return not (
        isinstance(required, str)
        and _x(r, "paymentPayload.accepted.network") == required
        and _get(r, "mandate.terms.network") == required
    )


def _x_not_offer_amount(r: Record, _policy: Policy) -> bool:
    required = _decimal(_x(r, "paymentRequirements.amount"))
    return (
        required is None
        or _decimal(_x(r, "paymentPayload.payload.authorization.value")) != required
        or _decimal(_x(r, "paymentPayload.accepted.amount")) != required
    )


def _x_outside_window(r: Record, _policy: Policy) -> bool:
    """EIP-3009 settles only when validAfter < block time < validBefore, both strict."""
    settled = _whole(_get(r, "execution.block_timestamp"))
    after = _decimal(_x(r, "paymentPayload.payload.authorization.validAfter"))
    before = _decimal(_x(r, "paymentPayload.payload.authorization.validBefore"))
    return settled is None or after is None or before is None or not after < settled < before


# --- the agent ---------------------------------------------------------------------------


def _other_agent(r: Record, _policy: Policy) -> bool:
    """The charge was run by an agent the mandate does not name; delegation ends there."""
    return bool(_get(r, "execution.agent_key_id") != _get(r, "mandate.terms.agent.key_id"))


def _x_other_agent(r: Record, _policy: Policy) -> bool:
    return not _same_address(
        _x(r, "paymentPayload.payload.authorization.from"), _get(r, "mandate.terms.agent.address")
    )


def _x_signature(r: Record) -> bytes | None:
    text = _x(r, "paymentPayload.payload.signature")
    return bytes.fromhex(text[2:]) if isinstance(text, str) and _SIGNATURE.match(text) else None


def _x_not_canonical(r: Record, _policy: Policy) -> bool:
    signature = _x_signature(r)
    return signature is None or not evmsig.is_low_s(signature)


def _agent_proof_invalid(r: Record, _policy: Policy) -> bool:
    sig = _get(r, "execution.agent_signature")
    agent = _get(r, "mandate.terms.agent")
    if not isinstance(sig, dict) or not isinstance(agent, dict):
        return True
    if sig.get("key_id") != agent.get("key_id"):
        return True
    return not _verifies(agent.get("public_key"), sig, agent_message(r))


def _x_signer(r: Record) -> str | None:
    """The address the signature recovers to under the requirement's token domain."""
    authorization = _x(r, "paymentPayload.payload.authorization")
    signature = _x_signature(r)
    if not isinstance(authorization, dict) or signature is None:
        return None
    try:
        digest = evmsig.eip3009_digest(
            authorization,
            _x(r, "paymentRequirements.network"),
            _x(r, "paymentRequirements.asset"),
            _x(r, "paymentRequirements.extra.name"),
            _x(r, "paymentRequirements.extra.version"),
        )
    except ValueError:
        return None
    return evmsig.recover(digest, signature)


def _x_agent_proof_invalid(r: Record, _policy: Policy) -> bool:
    return not _same_address(_x_signer(r), _x(r, "paymentPayload.payload.authorization.from"))


# --- the token, the settlement and the receipt ------------------------------------------


def _token_mismatch(r: Record, _policy: Policy) -> bool:
    return bool(_get(r, "execution.token_id") != _get(r, "credential.token_id"))


def _x_other_nonce(r: Record, _policy: Policy) -> bool:
    nonce = _x(r, "paymentPayload.payload.authorization.nonce")
    used = _get(r, "execution.authorization_used.nonce")
    return not (
        _same_address(
            _get(r, "execution.authorization_used.authorizer"),
            _x(r, "paymentPayload.payload.authorization.from"),
        )
        and isinstance(nonce, str) and bool(_NONCE.match(nonce))
        and isinstance(used, str) and used.lower() == nonce.lower()
    )  # fmt: skip


def _x_transfer_differs(r: Record, _policy: Policy) -> bool:
    auth = "paymentPayload.payload.authorization."
    value = _decimal(_x(r, auth + "value"))
    return not (
        _same_address(_get(r, "execution.transfer.from"), _x(r, auth + "from"))
        and _same_address(_get(r, "execution.transfer.to"), _x(r, auth + "to"))
        and value is not None
        and _decimal(_get(r, "execution.transfer.value")) == value
        and _same_address(_get(r, "execution.asset"), _x(r, "paymentRequirements.asset"))
        and _get(r, "execution.network") == _x(r, "paymentRequirements.network")
    )


def _replayed(r: Record, _policy: Policy) -> bool:
    """A single-use mandate settles once: token not consumed, and the witness counted use 1."""
    if not _get(r, "mandate.terms.single_use"):
        return False
    consumed = _get(r, "credential.consumed_token_ids") or []
    return _get(r, "execution.token_id") in consumed or _get(r, "receipt.token_use_seq") != 1


def _x_replayed(r: Record, _policy: Policy) -> bool:
    nonce = str(_x(r, "paymentPayload.payload.authorization.nonce")).lower()
    return nonce in {str(n).lower() for n in (_get(r, "execution.nonces_used_before") or [])}


def _receipt_unbound(r: Record, _policy: Policy) -> bool:
    return bool(
        _get(r, "receipt.mandate_digest") != _get(r, "mandate.digest")
        or _get(r, "receipt.execution_digest") != digest_of(_get(r, "execution"))
    )


def _x_receipt_unbound(r: Record, policy: Policy) -> bool:
    response = _get(r, "receipt.settlement_response")
    if _receipt_unbound(r, policy) or not isinstance(response, dict):
        return True
    amount = response.get("amount")
    return not (
        response.get("success") is True
        and response.get("transaction") == _get(r, "execution.transaction")
        and response.get("network") == _get(r, "execution.network")
        and _same_address(response.get("payer"), _x(r, "paymentPayload.payload.authorization.from"))
        and (amount is None or _decimal(amount) == _decimal(_get(r, "execution.transfer.value")))
    )


def _receipt_signer_not_witness(r: Record, policy: Policy) -> bool:
    sig = _get(r, "receipt.signature")
    witnesses = policy.get("witness_keys")
    return not (
        isinstance(sig, dict) and isinstance(witnesses, dict) and sig.get("key_id") in witnesses
    )


def _receipt_signature_invalid(r: Record, policy: Policy) -> bool:
    witnesses = policy.get("witness_keys")
    sig = _get(r, "receipt.signature")
    if not isinstance(witnesses, dict) or not isinstance(sig, dict):
        return True
    return not _verifies(witnesses.get(sig.get("key_id")), sig, receipt_message(r))


def _post_checkout_missing(r: Record, _policy: Policy) -> bool:
    """Required actions are the signed terms' list plus any the record adds; never fewer."""
    signed = _get(r, "mandate.terms.post_checkout_required")
    required = set(signed if isinstance(signed, list) else []) | set(
        _get(r, "post_checkout.required") or []
    )
    return not required <= set(_get(r, "post_checkout.recorded") or [])


def _never(_r: Record, _policy: Policy) -> bool:
    return False


# --- the uploaded file a post-checkout action is shown by --------------------------------

# The bytes of each file the record names, by file name; None when the file cannot be read as a
# regular file beside the case. Read once per record, so every rule below judges the same bytes.
Files = dict[str, bytes | None]
DeliveryCheck = Callable[[Record, Policy, Files], bool]


def _entries(r: Record) -> list[Record]:
    """The evidence entries of a record, as far as they are objects."""
    listed = _get(r, "post_checkout.evidence")
    return [e for e in listed if isinstance(e, dict)] if isinstance(listed, list) else []


def _required_evidence(r: Record) -> set[str]:
    """Actions that must carry a file: the signed list plus any the record adds; never fewer."""
    signed = _get(r, "mandate.terms.post_checkout_evidence_required")
    added = _get(r, "post_checkout.evidence_required")
    return set(signed if isinstance(signed, list) else []) | set(
        added if isinstance(added, list) else []
    )


def _file_name(entry: Record) -> str:
    name = _get(entry, "file.name")
    return name if isinstance(name, str) else ""


def _read_regular_file(case_dir: Path | None, name: str, limit: int) -> bytes | None:
    """At most ``limit`` bytes of a regular file of the case directory, else None.

    The name is held to the grammar here, whatever the shape rule did, so no name leaves the
    directory. A link is never followed: the file is checked by lstat, opened without following
    one, and checked again on the open descriptor against the first look. One read supplies the
    length and the hash, so a file replaced after it is read changes nothing.
    """
    if case_dir is None or EVIDENCE_NAME.match(name) is None or name == CASE_FILE:
        return None
    path = case_dir / name
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        before = os.lstat(path)
        if not stat.S_ISREG(before.st_mode):
            return None
        descriptor = os.open(path, flags)
    except OSError:
        return None
    try:
        opened = os.fstat(descriptor)
        if not stat.S_ISREG(opened.st_mode) or not os.path.samestat(before, opened):
            return None
        chunks: list[bytes] = []
        remaining = limit
        while remaining > 0:
            chunk = os.read(descriptor, min(remaining, 1 << 20))
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        return b"".join(chunks)
    except OSError:
        return None
    finally:
        os.close(descriptor)


def _read_files(r: Record, case_dir: Path | None) -> Files:
    """Every file the record's evidence names, each read once and no further than its size + 1."""
    files: Files = {}
    for entry in _entries(r):
        size = _whole(_get(entry, "file.size"))
        limit = size + 1 if size is not None and 0 < size <= MAX_FILE_SIZE else 0
        name = _file_name(entry)
        if name not in files:
            files[name] = _read_regular_file(case_dir, name, limit)
    return files


def _delivery_missing(r: Record, _policy: Policy, files: Files) -> bool:
    entries = _entries(r)
    shown = {e.get("action") for e in entries}
    if not _required_evidence(r) <= shown:
        return True
    return any(files.get(_file_name(e)) is None for e in entries)


def _delivery_not_bound(r: Record, _policy: Policy, _files: Files) -> bool:
    return any(
        _get(e, "binds.mandate_digest") != _get(r, "mandate.digest")
        or _get(e, "binds.execution_digest") != _get(r, "receipt.execution_digest")
        for e in _entries(r)
    )


def _delivery_digest_mismatch(r: Record, _policy: Policy, files: Files) -> bool:
    for entry in _entries(r):
        data = files.get(_file_name(entry))
        size = _whole(_get(entry, "file.size"))
        if data is None or size is None or len(data) != size:
            return True
        if _sha(data) != _get(entry, "file.sha256"):
            return True
    return False


def _delivery_signer_unknown(r: Record, policy: Policy, _files: Files) -> bool:
    keys = policy.get("merchant_keys")
    return any(
        "merchant_signature" in e
        and not (isinstance(keys, dict) and _get(e, "merchant_signature.key_id") in keys)
        for e in _entries(r)
    )


def delivery_message(mandate_digest: str, execution_digest: str, file_sha256: str) -> bytes:
    """What a merchant signs: this file, joined to this mandate and this payment."""
    return DELIVERY_DOMAIN + f"{mandate_digest}:{execution_digest}:{file_sha256}".encode(
        "ascii", "replace"
    )


def _delivery_signature_invalid(r: Record, policy: Policy, _files: Files) -> bool:
    keys = policy.get("merchant_keys")
    for entry in _entries(r):
        if "merchant_signature" not in entry:
            continue
        sig = entry["merchant_signature"]
        message = delivery_message(
            str(_get(entry, "binds.mandate_digest")),
            str(_get(entry, "binds.execution_digest")),
            str(_get(entry, "file.sha256")),
        )
        key = (
            keys.get(sig.get("key_id"))
            if isinstance(keys, dict) and isinstance(sig, dict)
            else None
        )
        if not _verifies(key, sig, message):
            return True
    return False


# (code, check for the AP2, Verifiable Intent and shared-token records, check for x402)
PROFILE_CHECKS: tuple[tuple[str, Check, Check], ...] = (
    (MALFORMED, _malformed, _malformed),
    ("mandate_unsigned", _unsigned, _unsigned),
    ("signing_key_unknown", _key_unknown, _key_unknown),
    ("mandate_signature_invalid", _mandate_signature_invalid, _mandate_signature_invalid),
    ("mandate_digest_mismatch", _digest_mismatch, _digest_mismatch),
    ("signing_key_not_yet_valid", _key_not_yet_valid, _key_not_yet_valid),
    ("signing_key_rotated_out", _key_rotated_out, _key_rotated_out),
    ("signing_key_revoked", _key_revoked, _key_revoked),
    ("credential_not_bound_to_mandate", _not_bound, _not_bound),
    ("credential_widens_mandate", _credential_widens, _never),
    ("charge_before_mandate", _before_mandate, _before_mandate),
    ("mandate_expired", _expired, _expired),
    ("amount_over_limit", _over_limit, _x_over_limit),
    ("currency_mismatch", _currency, _x_currency),
    ("merchant_mismatch", _merchant, _x_merchant),
    ("rail_not_mandated", _rail, _x_rail),
    ("network_mismatch", _never, _x_network),
    ("amount_not_offer_amount", _never, _x_not_offer_amount),
    ("authorization_outside_validity_window", _never, _x_outside_window),
    ("agent_not_the_mandated_agent", _other_agent, _x_other_agent),
    ("signature_not_canonical", _never, _x_not_canonical),
    ("agent_proof_invalid", _agent_proof_invalid, _x_agent_proof_invalid),
    ("token_not_the_executed_token", _token_mismatch, _x_other_nonce),
    ("settlement_not_the_authorization", _never, _x_transfer_differs),
    ("single_use_token_replayed", _replayed, _x_replayed),
    ("receipt_not_bound_to_execution", _receipt_unbound, _x_receipt_unbound),
    ("receipt_signer_not_witness", _receipt_signer_not_witness, _receipt_signer_not_witness),
    ("receipt_signature_invalid", _receipt_signature_invalid, _receipt_signature_invalid),
    ("post_checkout_action_missing", _post_checkout_missing, _post_checkout_missing),
)

# (code, check) for the rules that read the uploaded files; they follow every rule above
DELIVERY_CHECKS: tuple[tuple[str, DeliveryCheck], ...] = (
    ("delivery_evidence_missing", _delivery_missing),
    ("delivery_evidence_not_bound", _delivery_not_bound),
    ("delivery_evidence_digest_mismatch", _delivery_digest_mismatch),
    ("delivery_signer_unknown", _delivery_signer_unknown),
    ("delivery_signature_invalid", _delivery_signature_invalid),
)

PACK_RULE = "mandate_spent_twice"
RULES = (
    *(code for code, _, _ in PROFILE_CHECKS),
    *(code for code, _ in DELIVERY_CHECKS),
    PACK_RULE,
)


def _token_of(r: Record) -> str:
    """The single-use token a record spends: the token id, or the x402 authorization nonce."""
    if _is_x402(r):
        return str(_x(r, "paymentPayload.payload.authorization.nonce")).lower()
    return str(_get(r, "execution.token_id"))


def _spent_twice(records: list[Any]) -> bool:
    """One single-use mandate, or one single-use token, settled in two records of the pack."""
    seen: set[tuple[str, str]] = set()
    for r in records:
        if not _get(r, "mandate.terms.single_use"):
            continue
        for key in (("mandate", str(_get(r, "mandate.digest"))), ("token", _token_of(r))):
            if key in seen:
                return True
            seen.add(key)
    return False


def _decide_one(
    record: Any, skip: frozenset[str], trusted: Policy, case_dir: Path | None
) -> dict[str, str]:
    if not isinstance(record, dict):
        return {"decision": REJECTED, "reason": MALFORMED}
    x402 = _is_x402(record)
    for code, card, chain in PROFILE_CHECKS:
        if code in skip:
            continue
        try:
            fired = (chain if x402 else card)(record, trusted)
        except (TypeError, ValueError, AttributeError):
            fired = True
        if fired:
            return {"decision": REJECTED, "reason": code}
    files = _read_files(record, case_dir)
    for code, delivery in DELIVERY_CHECKS:
        if code in skip:
            continue
        try:
            fired = delivery(record, trusted, files)
        except (TypeError, ValueError, AttributeError):
            fired = True
        if fired:
            return {"decision": REJECTED, "reason": code}
    return {"decision": ACCEPTED, "reason": ACCEPT_REASON}


def decide(
    record: Any,
    skip: frozenset[str] = frozenset(),
    policy: Policy | None = None,
    case_dir: Path | None = None,
) -> dict[str, str]:
    """The reference reader's decision: the first rule that fires, else accepted.

    ``policy`` is the relying party's trust root; when omitted, the corpus's published policy.
    A ``policy`` or ``key_history`` member inside the record is never read: the producer cannot
    pick its own keys or their dates. A pack is judged member by member, then for a single-use
    mandate settled twice. ``case_dir`` is the directory holding the uploaded files the record
    names; with none, a record that names or requires a file is refused for lack of it.
    """
    trusted = default_policy() if policy is None else policy
    if isinstance(record, dict) and record.get("schema") == PACK_SCHEMA:
        members = record.get("records")
        if not isinstance(members, list) or len(members) < 2:
            return {"decision": REJECTED, "reason": MALFORMED}
        for member in members:
            answer = _decide_one(member, skip, trusted, case_dir)
            if answer["decision"] == REJECTED:
                return answer
        if PACK_RULE not in skip and _spent_twice(members):
            return {"decision": REJECTED, "reason": PACK_RULE}
        return {"decision": ACCEPTED, "reason": ACCEPT_REASON}
    return _decide_one(record, skip, trusted, case_dir)


def verify(
    case_path: Path,
    skip: frozenset[str] = frozenset(),
    policy: Policy | None = None,
) -> dict[str, str]:
    """Judge one case file, and the files beside it; bytes a strict parser refuses are malformed."""
    text = case_path.read_text(encoding="utf-8")
    try:
        record = strictjson.loads(text)
    except strictjson.NotStrictJson:
        if MALFORMED not in skip:
            return {"decision": REJECTED, "reason": MALFORMED}
        record = json.loads(text)
    return decide(record, skip, policy, case_path.parent)


def _fixture_error(directory: Path, entry: dict[str, Any]) -> str | None:
    files = entry["files"]
    actual = {path.name for path in directory.iterdir() if path.is_file()}
    if actual != set(files):
        return "file set changed"
    if any(_sha((directory / name).read_bytes()) != digest for name, digest in files.items()):
        return "fixture digest mismatch"
    return None


def _validated_entries(root: Path) -> tuple[list[dict[str, Any]], str | None]:
    manifest = strictjson.loads((root / "MANIFEST.json").read_text(encoding="utf-8"))
    entries = manifest["vectors"]
    if _sha(_json(entries)) != manifest["corpusDigest"]:
        return [], "manifest digest mismatch"
    if manifest.get("suite") != SUITE:
        return [], "unexpected suite"
    ids = {entry["id"] for entry in entries}
    if not entries or len(ids) != len(entries):
        return [], "empty or duplicate vector identifiers"
    if any(entry.get("path") != f"cases/{entry['id']}" for entry in entries):
        return [], "case path does not match identifier"
    actual_dirs = {p.name for p in (root / "cases").iterdir() if p.is_dir()}
    if actual_dirs != ids:
        return [], "case directories do not match manifest"
    by_id = {entry["id"]: entry for entry in entries}
    for entry in entries:
        if entry["expected"]["decision"] != REJECTED:
            continue
        twin = by_id.get(entry.get("twin", ""))
        if twin is None or twin["expected"]["decision"] != ACCEPTED:
            return [], f"{entry['id']}: a rejected member must name an accepted twin"
        if entry["expected"]["reason"] not in RULES:
            return [], f"{entry['id']}: refusal code is not a rule this reader applies"
    return entries, None


def _external_answer(
    command: list[str], case_path: Path, policy_path: Path
) -> tuple[bool, dict[str, Any] | str]:
    try:
        result = subprocess.run(
            [*command, str(case_path), "--json", "--policy", str(policy_path)],
            capture_output=True,
            text=True,
            timeout=90,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        return False, f"verifier did not run: {exc}"
    try:
        answer = strictjson.loads(result.stdout)
        observed = {key: answer[key] for key in ("decision", "reason")}
    except (ValueError, KeyError, TypeError):
        return True, f"verifier returned no decision (exit {result.returncode})"
    if EXIT_FOR.get(str(observed["decision"])) != result.returncode:
        return True, f"exit {result.returncode} disagrees with decision {observed['decision']}"
    return True, observed


def check(
    verifier: str | list[str] | None = None,
    root: Path = ROOT,
    skip: frozenset[str] = frozenset(),
) -> tuple[int, list[str]]:
    """Check every case through the named verifier or the reference reader.

    Returns the number of cases answered and every disagreement.
    """
    try:
        entries, manifest_error = _validated_entries(root)
    except (OSError, ValueError, KeyError, TypeError) as exc:
        return 0, [f"invalid corpus: {exc}"]
    if manifest_error:
        return 0, [manifest_error]
    command = shlex.split(verifier) if isinstance(verifier, str) else verifier
    if command is not None and not command:
        return 0, ["verifier command is empty"]
    errors: list[str] = []
    answered = 0
    for entry in entries:
        name, directory = entry["id"], root / entry["path"]
        fixture_error = _fixture_error(directory, entry)
        if fixture_error:
            errors.append(f"{name}: {fixture_error}")
            continue
        observed: dict[str, Any] | str
        if command is None:
            ran, observed = True, verify(directory / "case.json", skip, default_policy(root))
        else:
            ran, observed = _external_answer(command, directory / "case.json", root / "policy.json")
        answered += int(ran)
        if isinstance(observed, str):
            errors.append(f"{name}: {observed}")
        elif observed != entry["expected"]:
            errors.append(f"{name}: expected {entry['expected']}, got {observed}")
    return answered, errors


def run(root: str, verifier: list[str] | None, report_path: str, rail_note: str) -> int:
    """Judge the corpus and write the report the package's other suites write."""
    directory = Path(root)
    answered, errors = check(verifier, directory)
    try:
        manifest = strictjson.loads((directory / "MANIFEST.json").read_text(encoding="utf-8"))
        total = len(manifest["vectors"])
    except (OSError, ValueError, KeyError, TypeError):
        manifest, total = {}, 0
    for error in errors:
        print(error)
    rail = "reference reader" if verifier is None else shlex.join(verifier)
    print(f"{SUITE}: {rail} answered {answered} of {total} cases, {len(errors)} disagreements")
    if not answered or not total:
        print("no report written: no case was answered")
        return 2
    report = {
        "suite": SUITE,
        "rail": "own-reader" if verifier is None else "external",
        "verifier": {"command": verifier, "vectorsExecuted": answered, "note": rail_note},
        "corpusDigest": manifest["corpusDigest"],
        "totals": {
            "vectors": total,
            "conform": total - len(errors),
            "fail": len(errors),
            "suiteRefusals": 0,
        },
        "failures": errors,
    }
    Path(report_path).write_text(
        json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    return 1 if errors or answered != total else 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=(__doc__ or SUITE).splitlines()[0])
    parser.add_argument("case", nargs="?", help="judge one case.json with the reference reader")
    parser.add_argument("--json", action="store_true", help="print the decision as JSON")
    parser.add_argument("--verifier", help="run every case through this verifier instead")
    parser.add_argument(
        "--policy", help="the relying party's trust root (default: the corpus policy.json)"
    )
    args = parser.parse_args(argv)
    if args.case:
        policy = (
            strictjson.loads(Path(args.policy).read_text(encoding="utf-8")) if args.policy else None
        )
        answer = verify(Path(args.case), policy=policy)
        print(
            json.dumps(answer, sort_keys=True)
            if args.json
            else f"{answer['decision']} {answer['reason']}"
        )
        return EXIT_FOR[answer["decision"]]
    answered, errors = check(args.verifier)
    for error in errors:
        print(error)
    total = len(strictjson.loads((ROOT / "MANIFEST.json").read_text(encoding="utf-8"))["vectors"])
    print(f"answered {answered} of {total} cases")
    return 1 if errors or answered != total else 0


if __name__ == "__main__":
    raise SystemExit(main())
