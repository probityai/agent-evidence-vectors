"""Record the two observations the reader consumes: a 402 and a chain read.

    python capture.py chain --rpc https://mainnet.base.org --tx 0x... --out chain.json
    python capture.py challenge --url https://host/path --body '{"k": "v"}' --out challenge.json

The reader never fetches. This script is how a recording is made; the recording is then the
fixture. It sends no payment and no credential: the challenge call is an unpaid POST, and the
chain read uses four public JSON-RPC methods.
"""

from __future__ import annotations

import argparse
import datetime
import json
import re
import sys
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

TRANSFER_TOPIC = "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef"
DECIMALS_SELECTOR = "0x313ce567"
CEILING = 1 << 20
HEADERS = {"content-type": "application/json", "user-agent": "evidence-capture/1"}
HASH = re.compile(r"0x[0-9a-fA-F]{64}\Z")


def now() -> str:
    return datetime.datetime.now(datetime.UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def rpc(url: str, method: str, params: list[Any]) -> Any:
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).encode()
    request = urllib.request.Request(url, data=body, headers=HEADERS)
    with urllib.request.urlopen(request, timeout=30) as response:  # noqa: S310
        answer = json.loads(response.read(CEILING))
    if "result" not in answer or answer["result"] is None:
        raise SystemExit(f"{method}: no result: {answer.get('error')}")
    return answer["result"]


def chain_observation(url: str, tx_hash: str) -> dict[str, Any]:
    if not HASH.fullmatch(tx_hash):
        raise SystemExit("--tx must be a 32-byte hex hash")
    tx = rpc(url, "eth_getTransactionByHash", [tx_hash])
    receipt = rpc(url, "eth_getTransactionReceipt", [tx_hash])
    block = rpc(url, "eth_getBlockByNumber", [receipt["blockNumber"], False])
    contracts = sorted(
        {
            log["address"].lower()
            for log in receipt["logs"]
            if log["topics"] and log["topics"][0].lower() == TRANSFER_TOPIC
        }
    )
    decimals = {
        contract: rpc(url, "eth_call", [{"to": contract, "data": DECIMALS_SELECTOR}, "latest"])
        for contract in contracts
    }
    return {
        "recorded": {"rpc": url, "read_at": now()},
        "eth_getTransactionByHash": tx,
        "eth_getTransactionReceipt": receipt,
        "eth_getBlockByNumber": {k: block[k] for k in ("number", "hash", "timestamp")},
        "decimals": decimals,
    }


def challenge(url: str, body: str) -> dict[str, Any]:
    request = urllib.request.Request(url, data=body.encode(), headers=HEADERS, method="POST")
    try:
        response = urllib.request.urlopen(request, timeout=30)  # noqa: S310
    except urllib.error.HTTPError as error:
        response = error
    raw = response.read(CEILING)
    headers = {k.lower(): v for k, v in response.headers.items()}
    return {
        "recorded": {"url": url, "read_at": now(), "request_body": json.loads(body)},
        "status": response.status if hasattr(response, "status") else response.code,
        "headers": {k: headers[k] for k in ("payment-required", "x-payment-nonce") if k in headers},
        "body": json.loads(raw),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=(__doc__ or "").splitlines()[0])
    sub = parser.add_subparsers(dest="command", required=True)
    chain = sub.add_parser("chain")
    chain.add_argument("--rpc", required=True)
    chain.add_argument("--tx", required=True)
    chain.add_argument("--out", type=Path, required=True)
    chal = sub.add_parser("challenge")
    chal.add_argument("--url", required=True)
    chal.add_argument("--body", required=True)
    chal.add_argument("--out", type=Path, required=True)
    args = parser.parse_args(argv)
    if args.out.exists():
        print(f"refusing to overwrite {args.out}", file=sys.stderr)
        return 2
    result = (
        chain_observation(args.rpc, args.tx)
        if args.command == "chain"
        else challenge(args.url, args.body)
    )
    args.out.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
