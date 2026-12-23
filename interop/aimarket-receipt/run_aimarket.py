"""Read the recorded cases and print one report.

    python run_aimarket.py > report.json

The cases are files under ``fixtures/``: nothing is fetched. ``recorded-run.json`` is the
output of this script at the commit that wrote it; ``python run_aimarket.py --check`` exits 1
when a fresh run no longer equals it.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

import reader

ROOT = Path(__file__).resolve().parent
REAL = ROOT / "fixtures" / "real"
RECORDED = ROOT / "recorded-run.json"


def load(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def real_cases() -> list[dict[str, Any]]:
    """The recorded cases. Each names the files it joins; none is the original 402 of the
    30 Nov payment, whose signed offer the capture does not hold (see README)."""
    selection = load(ROOT / "selection.json")
    offer = reader.offers_of(load(REAL / "challenge-hub-invoke-2026-12-12.json")["body"])[0]
    settlement = load(REAL / "settlement-reconstructed-7818f7ba.json")
    receipt = reader.receipt_of(settlement)
    chain = load(REAL / "chain-7818f7ba.json")
    other = load(REAL / "chain-a4e32ab7.json")
    swapped = {
        **settlement,
        "transaction": "0xa4e32ab705a9f8bd4c31af7cde40d606b6593221654d9e9bc3df0d1f71a6988b",
    }
    return [
        {
            "id": "real-30-nov-payment",
            "joins": [
                "challenge-hub-invoke-2026-12-12.json (offer: same route and terms, signed 12 Dec)",
                "settlement-reconstructed-7818f7ba.json (receipt signed 30 Nov; hash unsigned)",
                "chain-7818f7ba.json",
            ],
            "answer": reader.read(offer, receipt, settlement, chain, selection),
        },
        {
            "id": "real-other-payment-same-payer-payee-asset",
            "joins": [
                "the same offer and receipt",
                "chain-a4e32ab7.json (1000 units, same payer and payee, a later call)",
            ],
            "answer": reader.read(offer, receipt, swapped, other, selection),
        },
    ]


def offer_terms() -> list[dict[str, Any]]:
    """The approved terms of each recorded 402, from the signed offer alone: the hub's own route
    and the stock x402 route, each signed by its own selected key. No payment is read here."""
    selection = load(ROOT / "selection.json")
    terms = []
    for name in (
        "challenge-hub-invoke-2026-12-12.json",
        "challenge-gateway-weather-now-2026-12-12.json",
    ):
        offer = reader.offers_of(load(REAL / name)["body"])[0]
        key, payload = reader.read_offer(offer)
        approved = reader.terms_of(payload)
        terms.append(
            {
                "file": name,
                "signer": reader.authorize(
                    key, reader.origin_of(payload["resourceUrl"]), selection, "offer"
                ),
                "resourceUrl": payload["resourceUrl"],
                "requested": approved["requested"],
                "asset": approved["asset"]["id"],
                "payee": approved["payee"],
                "validUntil": payload["validUntil"],
            }
        )
    return terms


def report() -> dict[str, Any]:
    return {"cases": real_cases(), "offers": offer_terms()}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=(__doc__ or "").splitlines()[0])
    parser.add_argument(
        "--check", action="store_true", help="exit 1 when the recorded run is stale"
    )
    args = parser.parse_args(argv)
    rendered = json.dumps(report(), indent=2, sort_keys=True) + "\n"
    if args.check:
        stale = rendered != RECORDED.read_text(encoding="utf-8")
        print("recorded-run: stale" if stale else "recorded-run: current")
        return 1 if stale else 0
    sys.stdout.write(rendered)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
