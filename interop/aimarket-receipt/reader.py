"""Map an x402 offer and receipt, plus the chain, onto the consumption terms of section 5.9.

The inputs are one signed offer (the ``offer-receipt`` extension of an x402 402 answer), one
signed receipt (the same extension on the paid answer), the unsigned settlement response
that carries the receipt, and a recorded observation of the chain for the named transaction.
Nothing is fetched here. The reader answers with the approved terms the signed offer gives
(``requested``, ``asset``, ``payee``), the settled terms read from the chain
(``settled.source`` is the literal ``chain``), the payer as evidence with no member, and the
refusals the mapping implies.

What each record can and cannot show:

* The signed offer shows what was approved. It names no payer.
* The signed receipt shows a payer, a network and a resource, and that the service signed
  them. It names no amount and, on the route the first capture came from, no transaction.
* The transaction hash sits beside the receipt, unsigned. The chain, not the hash's place in
  the answer, is the evidence for what moved.

So the offer and the receipt meet only on ``resourceUrl`` and ``network``, and the receipt and
the transaction only on the payer. A payment of the same payer, asset and payee on another
call can satisfy every check here that a signed record can support; the ``nonce`` axis is
the one input that would separate them, and it is unsigned (the nonce the 402 carries) and
evaluated only when the caller supplies it.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
import re
import sys
from pathlib import Path
from typing import Any, NoReturn

import rfc8785
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT.parents[1] / "packaging"))
from agent_evidence_vectors import evmsig  # noqa: E402

EXTENSION = "offer-receipt"
TRANSFER_TOPIC = "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef"
AUTHORIZATION_USED_TOPIC = "0x98de503528ee59b575ef0c0a2576a82497bfc029a5685b209e9ec333479b10a5"
IJSON_LIMIT = 2**53
SCHEMES = ("exact", "upto")
OFFER_REQUIRED = ("version", "resourceUrl", "scheme", "network", "asset", "payTo", "amount")
OFFER_OPTIONAL = ("validUntil",)
RECEIPT_REQUIRED = ("version", "network", "resourceUrl", "payer", "issuedAt")
RECEIPT_OPTIONAL = ("transaction",)
AXES = (
    "offer_signature",
    "receipt_signature",
    "link",
    "terms",
    "transaction",
    "chain_observation",
    "transfer",
    "settled_vs_approved",
    "timing",
    "nonce",
)

_B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
_ADDRESS = re.compile(r"0x[0-9a-fA-F]{40}\Z")
_HASH = re.compile(r"0x[0-9a-fA-F]{64}\Z")
_HEXQ = re.compile(r"0x[0-9a-fA-F]+\Z")
_DIGITS = re.compile(r"(0|[1-9][0-9]*)\Z")
_EIP155 = re.compile(r"eip155:(0|[1-9][0-9]*)\Z")
_B64URL = re.compile(r"[A-Za-z0-9_-]+\Z")


class Refusal(Exception):
    """A stable refusal: ``code`` names the rule, ``detail`` the offending input."""

    def __init__(self, code: str, detail: str = "") -> None:
        super().__init__(f"{code}: {detail}" if detail else code)
        self.code = code
        self.detail = detail


def refuse(code: str, detail: str = "") -> NoReturn:
    raise Refusal(code, detail)


# -- strict encodings ------------------------------------------------------------------


def b64url_decode(text: Any, code: str) -> bytes:
    """Canonical unpadded base64url, nonempty."""
    if not isinstance(text, str) or not _B64URL.fullmatch(text):
        refuse(code, "invalid base64url")
    try:
        raw = base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))
    except (ValueError, binascii.Error):
        refuse(code, "invalid base64url")
    if base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii") != text:
        refuse(code, "noncanonical base64url")
    return raw


def _unique(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in pairs:
        if key in out:
            refuse("json_duplicate_member", key)
        out[key] = value
    return out


def _no_float(text: str) -> NoReturn:
    refuse("json_float", text)


def _no_constant(text: str) -> NoReturn:
    refuse("json_constant", text)


def load_json(raw: bytes, code: str) -> Any:
    """One JSON value: duplicate members, floats and NaN/Infinity are refused."""
    try:
        return json.loads(
            raw.decode("utf-8"),
            object_pairs_hook=_unique,
            parse_float=_no_float,
            parse_constant=_no_constant,
        )
    except Refusal:
        raise
    except (ValueError, UnicodeDecodeError, RecursionError):
        refuse(code, "not JSON")


def base58_decode(text: str) -> bytes:
    n = 0
    for char in text:
        index = _B58.find(char)
        if index < 0:
            refuse("kid_invalid", "not base58btc")
        n = n * 58 + index
    body = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return b"\x00" * (len(text) - len(text.lstrip("1"))) + body


def base58_encode(data: bytes) -> str:
    n = int.from_bytes(data, "big")
    out = ""
    while n:
        n, rest = divmod(n, 58)
        out = _B58[rest] + out
    return "1" * (len(data) - len(data.lstrip(b"\x00"))) + out


def did_key(public_key: bytes) -> str:
    """did:key for an Ed25519 key: multicodec 0xed01, base58btc, ``z`` prefix."""
    return "did:key:z" + base58_encode(b"\xed\x01" + public_key)


def key_of_kid(kid: Any) -> bytes:
    """The 32-byte Ed25519 key a ``did:key`` URL names; its fragment must repeat the key."""
    if not isinstance(kid, str) or kid.count("#") != 1:
        refuse("kid_invalid", "not a did:key URL")
    did, fragment = kid.split("#")
    if not did.startswith("did:key:z") or fragment != did.removeprefix("did:key:"):
        refuse("kid_invalid", "not a did:key URL")
    raw = base58_decode(did.removeprefix("did:key:z"))
    if len(raw) != 34 or raw[:2] != b"\xed\x01":
        refuse("kid_invalid", "not an Ed25519 did:key")
    if did_key(raw[2:]) != did:
        refuse("kid_invalid", "noncanonical did:key")
    return raw[2:]


# -- JWS -------------------------------------------------------------------------------


def read_jws(token: Any, role: str) -> tuple[dict[str, Any], bytes, dict[str, Any]]:
    """Compact JWS, EdDSA, over the canonical bytes of an object payload.

    Returns the header, the verifying key and the payload. The signature is checked here;
    whether the key is the service's is the caller's selection, checked by ``authorize``.
    """
    sig_code = f"{role}_signature_invalid"
    if not isinstance(token, str) or token.count(".") != 2:
        refuse(f"{role}_not_jws", "expected three compact parts")
    h64, p64, s64 = token.split(".")
    header = load_json(b64url_decode(h64, f"{role}_not_jws"), f"{role}_not_jws")
    payload_bytes = b64url_decode(p64, f"{role}_not_jws")
    signature = b64url_decode(s64, f"{role}_not_jws")
    if not isinstance(header, dict) or set(header) != {"alg", "kid"}:
        refuse(f"{role}_header", "the header carries exactly alg and kid")
    if header["alg"] != "EdDSA":
        refuse(f"{role}_header", "alg must be EdDSA")
    key = key_of_kid(header["kid"])
    payload = load_json(payload_bytes, f"{role}_payload")
    if not isinstance(payload, dict):
        refuse(f"{role}_payload", "not an object")
    try:
        canonical = rfc8785.dumps(payload)
    except (ValueError, TypeError, OverflowError):
        refuse(f"{role}_payload", "not canonicalizable")
    if canonical != payload_bytes:
        refuse(f"{role}_payload_noncanonical", "payload bytes are not RFC 8785")
    if len(signature) != 64:
        refuse(sig_code, "signature is not 64 bytes")
    try:
        Ed25519PublicKey.from_public_bytes(key).verify(signature, f"{h64}.{p64}".encode("ascii"))
    except (InvalidSignature, ValueError):
        refuse(sig_code, "Ed25519 verification failed")
    return header, key, payload


def origin_of(url: Any) -> str:
    """The https origin of a resource URL."""
    if not isinstance(url, str):
        refuse("resource_invalid", "not a string")
    match = re.fullmatch(r"(https://[a-z0-9.-]+(?::[0-9]{1,5})?)(/[^\s#]*)?", url)
    if match is None:
        refuse("resource_invalid", "not an https URL with a lowercase host")
    return match.group(1)


def authorize(key: bytes, origin: str, selection: dict[str, Any], role: str) -> str:
    """The selected entry naming this key for this origin. Signer authorization is the
    caller's selection: the extension leaves its mechanism open, and no key URL is fetched."""
    entry = (selection.get("origins") or {}).get(origin)
    if not isinstance(entry, dict):
        refuse(f"{role}_origin_unselected", origin)
    for candidate in entry.get("keys") or []:
        selected = base64.b64decode(candidate["public_key_b64"], validate=True)
        if candidate["did"] != did_key(selected):
            refuse("selection_invalid", "did and key disagree")
        if selected == key:
            return str(candidate["role"])
    refuse(f"{role}_signer_unselected", did_key(key))


# -- addresses and numbers -------------------------------------------------------------


def address(value: Any, code: str) -> str:
    """A 20-byte EVM address in its EIP-55 form. A mixed-case spelling must be the checksum."""
    if not isinstance(value, str) or not _ADDRESS.fullmatch(value):
        refuse(code, "not a 20-byte hex address")
    plain = value[2:]
    checked = evmsig.checksum(value)
    if plain != plain.lower() and plain != plain.upper() and value != checked:
        refuse("address_checksum_invalid", value)
    return str(checked)


def uint(value: Any, code: str) -> int:
    """A decimal string with no sign, no leading zero, no exponent, below 2**53."""
    if not isinstance(value, str) or not _DIGITS.fullmatch(value):
        refuse(code, "not a canonical decimal integer")
    number = int(value)
    if number >= IJSON_LIMIT:
        refuse("amount_unrepresentable", value)
    return number


def hex_int(value: Any, code: str) -> int:
    if not isinstance(value, str) or not _HEXQ.fullmatch(value):
        refuse(code, "not a hex quantity")
    return int(value, 16)


def strict_int(value: Any, code: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0 or value >= IJSON_LIMIT:
        refuse(code, "not a non-negative integer")
    return value


# -- the signed records ----------------------------------------------------------------


def read_offer(token: Any) -> tuple[bytes, dict[str, Any]]:
    _, key, offer = read_jws(token, "offer")
    members = set(offer)
    if not set(OFFER_REQUIRED) <= members or members - set(OFFER_REQUIRED) - set(OFFER_OPTIONAL):
        refuse("offer_fields", "the offer carries its required members and no other")
    if offer["version"] != 1 or isinstance(offer["version"], bool):
        refuse("offer_fields", "version must be 1")
    for name in OFFER_REQUIRED[1:]:
        if not isinstance(offer[name], str) or not offer[name]:
            refuse("offer_fields", f"{name} must be a nonempty string")
    if "validUntil" in offer:
        strict_int(offer["validUntil"], "offer_fields")
    return key, offer


def read_receipt(token: Any) -> tuple[bytes, dict[str, Any]]:
    _, key, receipt = read_jws(token, "receipt")
    members = set(receipt)
    if not set(RECEIPT_REQUIRED) <= members or members - set(RECEIPT_REQUIRED) - set(
        RECEIPT_OPTIONAL
    ):
        refuse("receipt_fields", "the receipt carries its required members and no other")
    if receipt["version"] != 1 or isinstance(receipt["version"], bool):
        refuse("receipt_fields", "version must be 1")
    for name in ("network", "resourceUrl", "payer"):
        if not isinstance(receipt[name], str) or not receipt[name]:
            refuse("receipt_fields", f"{name} must be a nonempty string")
    strict_int(receipt["issuedAt"], "receipt_fields")
    if "transaction" in receipt and not isinstance(receipt["transaction"], str):
        refuse("receipt_fields", "transaction must be a string")
    return key, receipt


def terms_of(offer: dict[str, Any]) -> dict[str, Any]:
    """The approved terms of one signed offer, in the shapes the record carries."""
    if offer["scheme"] not in SCHEMES:
        refuse("scheme_unsupported", offer["scheme"])
    if not _EIP155.fullmatch(offer["network"]):
        refuse("network_unsupported", offer["network"])
    if offer["asset"] == "native":
        refuse("asset_native_unsupported", "the settled asset is a token contract here")
    token = address(offer["asset"], "asset_invalid")
    payee = address(offer["payTo"], "payee_invalid")
    return {
        "scheme": offer["scheme"],
        "network": offer["network"],
        "requested": uint(offer["amount"], "amount_invalid"),
        "token": token,
        "payee_address": payee,
        "asset": {"id": f"{offer['network']}/erc20:{token}", "decimals": None},
        "payee": hashlib.sha256(f"{offer['network']}:{payee}".encode()).hexdigest(),
    }


# -- the chain -------------------------------------------------------------------------


def _topic_address(topic: Any) -> str:
    if not isinstance(topic, str) or not re.fullmatch(r"0x[0-9a-fA-F]{64}", topic):
        refuse("chain_log_malformed", "topic is not 32 bytes")
    if topic[2:26].strip("0"):
        refuse("chain_log_malformed", "topic is not a padded address")
    return "0x" + topic[26:].lower()


def read_chain(chain: Any, tx_hash: str, network: str) -> dict[str, Any]:
    """The checks a recorded observation must pass before any term is read from it."""
    if not isinstance(chain, dict):
        refuse("chain_observation_invalid", "not an object")
    tx = chain.get("eth_getTransactionByHash")
    rcpt = chain.get("eth_getTransactionReceipt")
    block = chain.get("eth_getBlockByNumber")
    if not all(isinstance(part, dict) for part in (tx, rcpt, block)):
        refuse("chain_observation_invalid", "transaction, receipt and block are all required")
    assert isinstance(tx, dict) and isinstance(rcpt, dict) and isinstance(block, dict)
    want = tx_hash.lower()
    if (
        str(tx.get("hash", "")).lower() != want
        or str(rcpt.get("transactionHash", "")).lower() != want
    ):
        refuse("chain_hash_differs", "the observation is not for the named transaction")
    chain_id = hex_int(tx.get("chainId"), "chain_observation_invalid")
    if f"eip155:{chain_id}" != network:
        refuse("chain_network_differs", f"eip155:{chain_id}")
    if hex_int(rcpt.get("status"), "chain_observation_invalid") != 1:
        refuse("chain_status_failed", str(rcpt.get("status")))
    number = hex_int(rcpt.get("blockNumber"), "chain_observation_invalid")
    if (
        hex_int(block.get("number"), "chain_observation_invalid") != number
        or str(block.get("hash", "")).lower() != str(rcpt.get("blockHash", "")).lower()
        or str(tx.get("blockHash", "")).lower() != str(rcpt.get("blockHash", "")).lower()
    ):
        refuse("chain_block_differs", "transaction, receipt and block name different blocks")
    logs = rcpt.get("logs")
    if not isinstance(logs, list):
        refuse("chain_observation_invalid", "logs is not a list")
    return {
        "logs": logs,
        "block_time": hex_int(block.get("timestamp"), "chain_observation_invalid"),
        "block_number": number,
        "decimals": chain.get("decimals") or {},
    }


def transfers_of(logs: list[Any], want_hash: str) -> list[dict[str, Any]]:
    """ERC-20 shaped Transfer logs of the transaction: three topics and one 32-byte word."""
    found = []
    for log in logs:
        if not isinstance(log, dict) or log.get("removed") is True:
            refuse("chain_log_malformed", "removed or non-object log")
        if str(log.get("transactionHash", "")).lower() != want_hash:
            refuse("chain_log_malformed", "log of another transaction")
        topics = log.get("topics")
        if not isinstance(topics, list) or not topics or str(topics[0]).lower() != TRANSFER_TOPIC:
            continue
        data = log.get("data")
        if (
            len(topics) != 3
            or not isinstance(data, str)
            or not re.fullmatch(r"0x[0-9a-fA-F]{64}", data)
        ):
            continue
        found.append(
            {
                "contract": address(log.get("address"), "chain_log_malformed").lower(),
                "from": _topic_address(topics[1]),
                "to": _topic_address(topics[2]),
                "amount": int(data, 16),
            }
        )
    return found


def authorization_nonces(logs: list[Any], contract: str, authorizer: str) -> list[str]:
    """Nonces of EIP-3009 AuthorizationUsed events the asset contract emitted for the payer."""
    nonces = []
    for log in logs:
        topics = log.get("topics") if isinstance(log, dict) else None
        if (
            isinstance(topics, list)
            and len(topics) == 3
            and str(topics[0]).lower() == AUTHORIZATION_USED_TOPIC
            and str(log.get("address", "")).lower() == contract
            and _topic_address(topics[1]) == authorizer
        ):
            nonces.append(str(topics[2]).lower())
    return nonces


# -- the mapping -----------------------------------------------------------------------

LIMITS = (
    "the chain observation is the caller's recording of an RPC answer; "
    "this reader does not prove the RPC honest",
    "the offer and the receipt meet only on resourceUrl and network, "
    "and the receipt and the transaction only on the payer",
    "the signed receipt names no amount, so what moved is read from the chain alone",
)
_FAILED: Any = object()


class _Case:
    """One read: the axes, the refusals and the evidence collected so far."""

    def __init__(self) -> None:
        self.axes = {name: "not_evaluated" for name in AXES}
        self.refusals: list[dict[str, str]] = []
        self.evidence: dict[str, Any] = {"limits": list(LIMITS)}

    def fail(self, axis: str, error: Refusal) -> None:
        self.axes[axis] = "fail"
        self.refusals.append({"axis": axis, "code": error.code, "detail": error.detail})

    def attempt(self, axis: str, step: Any, *args: Any) -> Any:
        """Run one step; a refusal fails the axis and yields ``_FAILED``."""
        try:
            value = step(*args)
        except Refusal as error:
            self.fail(axis, error)
            return _FAILED
        self.axes[axis] = "pass"
        return value


def _link(
    offer: dict[str, Any],
    receipt: dict[str, Any],
    keys: tuple[bytes, bytes],
    selection: dict[str, Any],
    evidence: dict[str, Any],
) -> None:
    """Offer and receipt name one resource and network, and each key is selected for it."""
    origin = origin_of(offer["resourceUrl"])
    if origin_of(receipt["resourceUrl"]) != origin:
        refuse("link_origin_differs", receipt["resourceUrl"])
    if offer["resourceUrl"] != receipt["resourceUrl"]:
        refuse("link_resource_differs", receipt["resourceUrl"])
    if offer["network"] != receipt["network"]:
        refuse("link_network_differs", receipt["network"])
    evidence["offer_signer"] = authorize(keys[0], origin, selection, "offer")
    evidence["receipt_signer"] = authorize(keys[1], origin, selection, "receipt")


def read(
    offer_jws: Any,
    receipt_jws: Any,
    settlement: Any,
    chain: Any,
    selection: dict[str, Any],
    *,
    challenge_nonce: str | None = None,
) -> dict[str, Any]:
    """Map one offer, one receipt and the chain onto the consumption terms.

    Returns ``verdict`` (``mapped`` or ``refused``), ``refusals`` in axis order, one status
    per axis (``pass``, ``fail`` or ``not_evaluated``), ``evidence``, and ``consumption``
    (only when mapped): ``requested``, ``asset``, ``payee`` and ``settled`` in the shapes
    of the record. ``settled`` is absent from the answer when the terms could not be read.
    """
    case = _Case()
    offer = case.attempt("offer_signature", read_offer, offer_jws)
    receipt = case.attempt("receipt_signature", read_receipt, receipt_jws)
    terms = _FAILED if offer is _FAILED else case.attempt("terms", terms_of, offer[1])
    if offer is not _FAILED and receipt is not _FAILED:
        keys = (offer[0], receipt[0])
        case.attempt("link", _link, offer[1], receipt[1], keys, selection, case.evidence)
    if terms is not _FAILED and receipt is not _FAILED and case.axes["link"] == "pass":
        _settle(case, offer[1], receipt[1], terms, settlement, chain, challenge_nonce)

    verdict = "refused" if case.refusals else "mapped"
    answer: dict[str, Any] = {
        "verdict": verdict,
        "refusals": case.refusals,
        "axes": case.axes,
        "evidence": case.evidence,
    }
    consumption = case.evidence.pop("_consumption", None)
    if verdict == "mapped":
        answer["consumption"] = consumption
    return answer


def _hashes_of(
    settlement: dict[str, Any], receipt: dict[str, Any]
) -> tuple[str | None, str | None]:
    """The unsigned and the signed hash, each absent or a 32-byte hex string, and equal if both."""
    unsigned, signed = settlement.get("transaction"), receipt.get("transaction")
    for name, value in (("unsigned", unsigned), ("signed", signed)):
        if value is not None and not isinstance(value, str):
            refuse("transaction_malformed", f"{name} transaction is not a string")
    unsigned, signed = unsigned or None, signed or None
    for value in (unsigned, signed):
        if value is not None and not _HASH.fullmatch(value):
            refuse("transaction_malformed", str(value))
    if unsigned and signed and unsigned.lower() != signed.lower():
        refuse("transaction_differs", "the signed receipt and the response name different hashes")
    return unsigned, signed


def _transaction_of(
    settlement: Any, receipt: dict[str, Any], terms: dict[str, Any]
) -> tuple[str | None, str, int | None]:
    """The named hash, how it is bound, and a zero settlement's amount.

    The hash is the unsigned ``transaction`` of the settlement response, or the signed
    receipt's own when it carries one; where both exist they must agree. No hash is a valid
    reading only for a settlement of 0: a zero-priced offer, or an ``upto`` permit the
    response says settled at 0. Any other amount without a hash is refused.
    """
    if settlement is not None and not isinstance(settlement, dict):
        refuse("settlement_invalid", "not an object")
    settlement = settlement or {}
    if settlement.get("success") is False:
        refuse("settlement_unsuccessful", "the response says success false")
    unsigned, signed = _hashes_of(settlement, receipt)
    payer = settlement.get("payer")
    if payer is not None and (
        not isinstance(payer, str) or payer.lower() != str(receipt["payer"]).lower()
    ):
        refuse("payer_differs", "the unsigned response names another payer than the signed receipt")
    named = unsigned or signed
    if named:
        return named.lower(), "signed-receipt" if signed else "unsigned", None
    zero_upto = terms["scheme"] == "upto" and settlement.get("amount") == "0"
    if terms["requested"] == 0 or zero_upto:
        return None, "none", 0
    refuse("transaction_absent", "a nonzero amount settled with no transaction named")


def _payer_transfer(observation: dict[str, Any], tx_hash: str, payer: str) -> dict[str, Any]:
    """The one ERC-20 transfer of the transaction that moves from the receipt's payer."""
    moved = transfers_of(observation["logs"], tx_hash)
    if not moved:
        refuse("transfer_none", "no ERC-20 Transfer log in the transaction")
    from_payer = [t for t in moved if t["from"] == payer.lower()]
    if not from_payer:
        refuse("payer_differs", "no transfer in the transaction moves from the receipt's payer")
    if len(from_payer) > 1:
        refuse("transfer_ambiguous", "several transfers move from the payer")
    return from_payer[0]


def _chain_terms(
    case: _Case, chain: Any, tx_hash: str, terms: dict[str, Any], payer: str
) -> tuple[dict[str, Any], int | None, dict[str, Any]] | None:
    """What the chain shows moved: the transfer, its token's decimals, the observation."""
    observation = case.attempt("chain_observation", read_chain, chain, tx_hash, terms["network"])
    if observation is _FAILED:
        return None
    observed = case.attempt("transfer", _payer_transfer, observation, tx_hash, payer)
    if observed is _FAILED:
        return None
    case.evidence["chain"] = {
        "transaction": tx_hash,
        "block_number": observation["block_number"],
        "block_time": observation["block_time"],
        "moved": {k: observed[k] for k in ("contract", "from", "to", "amount")},
    }
    case.evidence["authorization_nonces"] = authorization_nonces(
        observation["logs"], observed["contract"], payer.lower()
    )
    decimals = _decimal_count(observation["decimals"].get(observed["contract"]))
    return observed, decimals, observation


def _differences(
    observed: dict[str, Any], terms: dict[str, Any], decimals: int | None
) -> list[Refusal]:
    """Where the settled terms depart from the approved ones (CS44, CS45, CS46)."""
    token, payee = terms["token"].lower(), terms["payee_address"].lower()
    problems = []
    if observed["contract"] != token:
        problems.append(Refusal("asset_differs", f"{observed['contract']} moved, {token} approved"))
    if observed["to"] != payee:
        problems.append(Refusal("payee_differs", f"{observed['to']} received, {payee} approved"))
    if observed["amount"] > terms["requested"]:
        problems.append(
            Refusal("amount_exceeds", f"{observed['amount']} moved, {terms['requested']} approved")
        )
    if decimals is None:
        problems.append(Refusal("decimals_unread", terms["token"]))
    return problems


def _settle(
    case: _Case,
    offer: dict[str, Any],
    receipt: dict[str, Any],
    terms: dict[str, Any],
    settlement: Any,
    chain: Any,
    challenge_nonce: str | None,
) -> None:
    payer = case.attempt("transaction", address, receipt["payer"], "payer_invalid")
    if payer is _FAILED:
        return
    case.evidence["payer"] = {
        "account": f"{terms['network']}:{payer}",
        "source": "signed-receipt",
        "member": None,
    }
    named = case.attempt("transaction", _transaction_of, settlement, receipt, terms)
    if named is _FAILED:
        return
    tx_hash, binding, zero = named
    case.evidence["transaction_binding"] = binding
    if zero is None:
        found = _chain_terms(case, chain, tx_hash, terms, payer)
        if found is None:
            return
        observed, decimals, _ = found
    else:
        token = terms["token"].lower()
        observed = {"amount": 0, "contract": token, "to": terms["payee_address"].lower()}
        decimals = _decimals(chain, token)
        case.axes["chain_observation"] = case.axes["transfer"] = "pass"
        case.evidence["zero_settlement"] = (
            "no transaction; the authorization stays unspent until its deadline"
        )
    problems = _differences(observed, terms, decimals)
    for problem in problems:
        case.axes["settled_vs_approved"] = "fail"
        case.fail("settled_vs_approved", problem)
    if problems:
        return
    case.axes["settled_vs_approved"] = "pass"
    if zero is None:
        _timing(case.axes, case.refusals, offer, receipt, case.evidence["chain"]["block_time"])
        _nonce(case.axes, case.refusals, case.evidence, challenge_nonce)
    if case.refusals:
        return
    case.evidence["_consumption"] = _consumption(terms, observed, decimals, tx_hash)


def _consumption(
    terms: dict[str, Any], observed: dict[str, Any], decimals: int | None, tx_hash: str | None
) -> dict[str, Any]:
    """The approved terms and the settled terms, in the shapes the record carries."""
    network = terms["network"]
    return {
        "requested": terms["requested"],
        "asset": {"id": terms["asset"]["id"], "decimals": decimals},
        "payee": terms["payee"],
        "settled": {
            "amount": observed["amount"],
            "asset": {
                "id": f"{network}/erc20:{evmsig.checksum(observed['contract'])}",
                "decimals": decimals,
            },
            "payee": hashlib.sha256(
                f"{network}:{evmsig.checksum(observed['to'])}".encode()
            ).hexdigest(),
            "source": "chain",
            "transaction": tx_hash or "",
        },
    }


def _decimal_count(value: Any) -> int | None:
    if value is None:
        return None
    try:
        count = hex_int(value, "decimals_unread")
    except Refusal:
        return None
    return count if count <= 255 else None


def _decimals(chain: Any, contract: str) -> int | None:
    table = chain.get("decimals") if isinstance(chain, dict) else None
    return _decimal_count(table.get(contract)) if isinstance(table, dict) else None


def _timing(
    axes: dict[str, str],
    refusals: list[dict[str, str]],
    offer: dict[str, Any],
    receipt: dict[str, Any],
    block_time: int,
) -> None:
    """A receipt is issued after the payment it answers, and an offer is paid before it expires."""
    problems = []
    if block_time > receipt["issuedAt"]:
        problems.append(
            Refusal(
                "paid_after_receipt",
                f"block time {block_time} is after issuedAt {receipt['issuedAt']}",
            )
        )
    valid_until = offer.get("validUntil", 0)
    if valid_until and block_time > valid_until:
        problems.append(
            Refusal(
                "paid_after_offer_expiry",
                f"block time {block_time} is after validUntil {valid_until}",
            )
        )
    if problems:
        axes["timing"] = "fail"
        for problem in problems:
            refusals.append({"axis": "timing", "code": problem.code, "detail": problem.detail})
    else:
        axes["timing"] = "pass"


def _nonce(
    axes: dict[str, str],
    refusals: list[dict[str, str]],
    evidence: dict[str, Any],
    challenge_nonce: str | None,
) -> None:
    """The one input that separates two payments of one payer, payee and asset: the nonce the
    402 carried, which the payer signed into the EIP-3009 authorization. It is unsigned in
    every record read here, so it is evaluated only when the caller supplies it."""
    if challenge_nonce is None:
        axes["nonce"] = "not_evaluated"
        return
    if not isinstance(challenge_nonce, str) or not re.fullmatch(
        r"0x[0-9a-fA-F]{64}", challenge_nonce
    ):
        axes["nonce"] = "fail"
        refusals.append({"axis": "nonce", "code": "nonce_invalid", "detail": str(challenge_nonce)})
        return
    if challenge_nonce.lower() in evidence["authorization_nonces"]:
        axes["nonce"] = "pass"
    else:
        axes["nonce"] = "fail"
        refusals.append(
            {
                "axis": "nonce",
                "code": "nonce_unmatched",
                "detail": "no AuthorizationUsed event carries the 402's nonce",
            }
        )


# -- helpers for callers ---------------------------------------------------------------


def offers_of(payment_required: Any) -> list[str]:
    """The signed offers (JWS strings) of a decoded 402 body or ``PAYMENT-REQUIRED`` header."""
    info = (((payment_required or {}).get("extensions") or {}).get(EXTENSION) or {}).get(
        "info"
    ) or {}
    return [o["signature"] for o in info.get("offers") or [] if o.get("format") == "jws"]


def receipt_of(settlement: Any) -> str | None:
    """The signed receipt (JWS string) in a decoded settlement response."""
    info = (((settlement or {}).get("extensions") or {}).get(EXTENSION) or {}).get("info") or {}
    receipt = info.get("receipt") or {}
    return receipt.get("signature") if receipt.get("format") == "jws" else None
