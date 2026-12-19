"""Synthetic signed controls: one deterministic service key, and a builder for a whole case.

``build`` returns the offer, the receipt, the unsigned settlement response, a chain
observation and the selection that make one clean paid call; every keyword changes one thing,
so a test names the single difference between a mapped case and its refusal.
"""

from __future__ import annotations

import base64
import copy
import sys
from pathlib import Path
from typing import Any

import rfc8785
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
import reader  # noqa: E402

evmsig = reader.evmsig

KEY = Ed25519PrivateKey.from_private_bytes(bytes(range(32)))
OTHER_KEY = Ed25519PrivateKey.from_private_bytes(bytes(range(1, 33)))
ORIGIN = "https://pay.example"
RESOURCE = ORIGIN + "/invoke"
NETWORK = "eip155:8453"
TOKEN = evmsig.checksum("0x" + "a1" * 20)
OTHER_TOKEN = evmsig.checksum("0x" + "a2" * 20)
PAYEE = evmsig.checksum("0x" + "12" * 20)
OTHER_PAYEE = evmsig.checksum("0x" + "13" * 20)
PAYER = evmsig.checksum("0x" + "ab" * 20)
OTHER_PAYER = evmsig.checksum("0x" + "ac" * 20)
TX = "0x" + "5e" * 32
OTHER_TX = "0x" + "5f" * 32
NONCE = "0x" + "77" * 32
BLOCK_TIME = 1_800_000_000
ISSUED_AT = 1_800_000_100
VALID_UNTIL = 1_800_000_900


def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def public_key(key: Ed25519PrivateKey) -> bytes:
    return key.public_key().public_bytes_raw()


def kid_of(key: Ed25519PrivateKey) -> str:
    did = reader.did_key(public_key(key))
    return f"{did}#{did.removeprefix('did:key:')}"


def sign(
    payload: dict[str, Any],
    key: Ed25519PrivateKey = KEY,
    header: dict[str, Any] | None = None,
    payload_bytes: bytes | None = None,
) -> str:
    head = header if header is not None else {"alg": "EdDSA", "kid": kid_of(key)}
    h64 = b64url(rfc8785.dumps(head))
    p64 = b64url(payload_bytes if payload_bytes is not None else rfc8785.dumps(payload))
    return f"{h64}.{p64}." + b64url(key.sign(f"{h64}.{p64}".encode("ascii")))


def selection(key: Ed25519PrivateKey = KEY) -> dict[str, Any]:
    return {
        "origins": {
            ORIGIN: {
                "keys": [
                    {
                        "role": "hub",
                        "did": reader.did_key(public_key(key)),
                        "public_key_b64": base64.b64encode(public_key(key)).decode(),
                    }
                ]
            }
        }
    }


def word(address: str) -> str:
    return "0x" + "0" * 24 + address.removeprefix("0x").lower()


def transfer_log(
    contract: str, sender: str, to: str, amount: int, tx: str = TX, index: int = 1
) -> dict[str, Any]:
    return {
        "address": contract.lower(),
        "topics": [reader.TRANSFER_TOPIC, word(sender), word(to)],
        "data": "0x" + amount.to_bytes(32, "big").hex(),
        "blockHash": "0x" + "bb" * 32,
        "blockNumber": "0x10",
        "transactionHash": tx,
        "logIndex": hex(index),
        "removed": False,
    }


def authorization_log(contract: str, payer: str, nonce: str, tx: str = TX) -> dict[str, Any]:
    return {
        "address": contract.lower(),
        "topics": [reader.AUTHORIZATION_USED_TOPIC, word(payer), nonce],
        "data": "0x",
        "blockHash": "0x" + "bb" * 32,
        "blockNumber": "0x10",
        "transactionHash": tx,
        "logIndex": "0x0",
        "removed": False,
    }


def observation(
    logs: list[dict[str, Any]], tx: str = TX, chain_id: str = "0x2105"
) -> dict[str, Any]:
    return {
        "eth_getTransactionByHash": {
            "hash": tx,
            "chainId": chain_id,
            "blockHash": "0x" + "bb" * 32,
        },
        "eth_getTransactionReceipt": {
            "transactionHash": tx,
            "status": "0x1",
            "blockNumber": "0x10",
            "blockHash": "0x" + "bb" * 32,
            "logs": logs,
        },
        "eth_getBlockByNumber": {
            "number": "0x10",
            "hash": "0x" + "bb" * 32,
            "timestamp": hex(BLOCK_TIME),
        },
        "decimals": {
            TOKEN.lower(): "0x" + "0" * 63 + "6",
            OTHER_TOKEN.lower(): "0x" + "0" * 63 + "6",
        },
    }


def build(
    *,
    offer: dict[str, Any] | None = None,
    receipt: dict[str, Any] | None = None,
    paid: int = 2000,
    sender: str = PAYER,
    to: str = PAYEE,
    contract: str = TOKEN,
    settlement: dict[str, Any] | None = None,
    extra_logs: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """A clean paid call: 2000 units offered, 2000 moved, payer and payee as approved."""
    offer_payload = {
        "version": 1,
        "resourceUrl": RESOURCE,
        "scheme": "exact",
        "network": NETWORK,
        "asset": TOKEN,
        "payTo": PAYEE,
        "amount": "2000",
        "validUntil": VALID_UNTIL,
    }
    offer_payload.update(offer or {})
    receipt_payload = {
        "version": 1,
        "network": NETWORK,
        "resourceUrl": RESOURCE,
        "payer": PAYER,
        "issuedAt": ISSUED_AT,
    }
    receipt_payload.update(receipt or {})
    logs = [authorization_log(contract, sender, NONCE), transfer_log(contract, sender, to, paid)]
    logs += extra_logs or []
    response = {"success": True, "transaction": TX, "payer": PAYER}
    response.update(settlement or {})
    return {
        "offer_jws": sign(offer_payload),
        "receipt_jws": sign(receipt_payload),
        "settlement": response,
        "chain": observation(logs),
        "selection": selection(),
        "offer_payload": offer_payload,
        "receipt_payload": receipt_payload,
    }


def read(world: dict[str, Any], **keywords: Any) -> dict[str, Any]:
    return reader.read(
        world["offer_jws"],
        world["receipt_jws"],
        world["settlement"],
        world["chain"],
        world["selection"],
        **keywords,
    )


def codes(answer: dict[str, Any]) -> list[str]:
    return [item["code"] for item in answer["refusals"]]


def with_chain(world: dict[str, Any], edit: Any) -> dict[str, Any]:
    changed = copy.deepcopy(world)
    edit(changed["chain"])
    return changed
