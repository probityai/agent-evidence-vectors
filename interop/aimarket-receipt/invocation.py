"""Read native AI Market invocation receipts with a caller-selected Ed25519 key.

This offline profile covers the v1 and v2 examples named in the source lock.
Verification binds an invocation outcome. Neither the price nor the success
bit establishes a transfer. See reader.py for the separate x402 mapping.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
from dataclasses import dataclass
from typing import Any, Literal, NoReturn, TypedDict

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

TEXT = ("nonce", "product_id", "capability_id", "timestamp")
BASE = {*TEXT, "price_usd", "latency_ms", "success", "signature"}
EXTRA = (
    "type",
    "channel_id",
    "category",
    "plugin",
    "reason",
    "verify_score",
    "delivery_reasons",
    "trace_id",
    "refunded",
)


class Invocation(TypedDict):
    """Verified invocation fields, retaining the exact price token."""

    version: int
    success: bool
    price_usd: str
    settlement: Literal["not established"]


@dataclass(frozen=True)
class _Number:
    """Preserve a JSON number's spelling and distinguish it from quoted text."""

    text: str


def _members(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    record = dict(pairs)
    if len(record) != len(pairs):
        raise ValueError("duplicate receipt member")
    return record


def _nonfinite(_: str) -> NoReturn:
    raise ValueError("expected finite JSON numbers")


def _receipt(raw: bytes) -> dict[str, Any]:
    record = json.loads(
        raw.decode("utf-8"),
        parse_int=_Number,
        parse_float=_Number,
        parse_constant=_nonfinite,
        object_pairs_hook=_members,
    )
    if not isinstance(record, dict):
        raise ValueError("expected receipt object")
    if record.keys() - BASE - set(EXTRA):
        raise ValueError("unexpected receipt fields")
    for name in TEXT:
        if not isinstance(record.get(name), str) or not record[name]:
            raise ValueError(f"expected nonempty {name}")
    return record


def _version(signature: dict[str, Any], record: dict[str, Any]) -> int:
    if "version" in signature:
        if signature["version"] != _Number("2"):
            raise ValueError("unsupported signature version")
        return 2
    uncovered = sorted(name for name in EXTRA if record.get(name) is not None)
    if uncovered:
        raise ValueError("unsigned fields: " + ", ".join(uncovered))
    return 1


def _signature(record: dict[str, Any]) -> tuple[int, bytes]:
    signature = record.get("signature")
    if not isinstance(signature, dict):
        raise ValueError("expected signature object")
    value = signature.get("value")
    if (
        signature.keys() - {"algorithm", "value", "version"}
        or signature.get("algorithm") != "ed25519"
        or not isinstance(value, str)
    ):
        raise ValueError("unsupported signature format")
    try:
        decoded = base64.b64decode(value, validate=True)
    except (ValueError, binascii.Error) as exc:
        raise ValueError("invalid signature encoding") from exc
    return _version(signature, record), decoded


def _extension_digest(raw: bytes) -> str:
    # Section 7.3.4 serializes the extension as compact JSON with sorted keys.
    # Only the base price and latency use number tokens copied from the wire.
    record = json.loads(raw)
    fields = {name: record.get(name) for name in EXTRA}
    data = json.dumps(
        fields, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False
    )
    return hashlib.sha256(data.encode("utf-8")).hexdigest()


def _number(record: dict[str, Any], name: str) -> str:
    value = record.get(name)
    if not isinstance(value, _Number):
        raise ValueError(f"expected numeric {name}")
    return value.text


def read_invocation(raw: bytes, key: Ed25519PublicKey) -> Invocation:
    """Verify an invocation from the protocol's pinned-key example profile.

    Parameters
    ----------
    raw
        Original UTF-8 receipt JSON. Parsing and reprinting price or latency
        before this call can change the signed bytes.
    key
        Signer's public key selected independently by the caller. The key in
        the conformance tests is only for those published examples.

    Returns
    -------
    Invocation
        The signed version, reported outcome and price token. A verified
        rejection has a false success bit and carries no proof of settlement.

    Raises
    ------
    ValueError
        For malformed or unsupported input, including unsigned v2 fields.
    cryptography.exceptions.InvalidSignature
        If the selected key does not verify the signed bytes.

    Notes
    -----
    This is a signature and field interoperability check. It makes no
    freshness, signer authority, or transaction decision.
    """
    record = _receipt(raw)
    version, signature = _signature(record)
    success = record.get("success", False)
    if not isinstance(success, bool):
        raise ValueError("expected boolean success")
    price = _number(record, "price_usd")
    record.setdefault("latency_ms", _Number("0"))
    latency = _number(record, "latency_ms")
    canonical = (
        f"nonce:{record['nonce']}|product_id:{record['product_id']}"
        f"|capability_id:{record['capability_id']}|price_usd:{price}"
        f"|timestamp:{record['timestamp']}|success:{int(success)}|latency_ms:{latency}"
    )
    if version == 2:
        canonical += "|v:2|fields:" + _extension_digest(raw)
    key.verify(signature, canonical.encode("utf-8"))
    return Invocation(
        version=version, success=success, price_usd=price, settlement="not established"
    )
