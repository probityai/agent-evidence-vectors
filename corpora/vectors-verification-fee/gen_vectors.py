"""Build the deterministic verification fee cases.

    uv run python corpora/vectors-verification-fee/gen_vectors.py

Each case is one facilitator's log for one merchant payment: the merchant requirement and
authorization, and one or more verification attempts. An attempt carries the fee leg it was
asked to charge (the quote the facilitator fetched, the caller-supplied fee requirement, the
payer's fee authorization and its settlement), the verdict outcome, the merchant settlement
and whether access was granted. Each case expects one decision and the reason of the first
rule that fires.

Every rejected member names an accepted twin and is one change away from it. Every case, the
manifest, the index and the profile map are functions of this file alone. The fixtures are
synthetic: no real payer, payee, asset contract, nonce or transaction appears in them, and
nothing is signed or read from a chain.
"""

from __future__ import annotations

import copy
import hashlib
import json
from collections.abc import Callable
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent
SUITE = "verification-fee/v1"
SCHEMA = "verification-fee-record/v1"
ACCEPTED, REJECTED = "accepted", "rejected"
ACCEPT_CODE = "verification_fee_holds"

DOCS = "https://docs.navalabs.ai/llms-full.txt"
SPECIFICATION = {
    "status": "proposal of this repository, not a vendored upstream text",
    "scope": (
        "Whether a facilitator that charges a payer a fee for running a verification before "
        "a payment charged it only for a completed verification (outcome approved or "
        "rejected), at the terms of a quote it fetched itself during that verification "
        "(network, asset contract, payee and base-unit amount), with an authorization of "
        "the payer's that is not the merchant authorization and pays for no other "
        "verification, and granted access only on approval with the merchant payment and "
        "the fee settled. Quotes, authorizations and settlements are modelled fields: no "
        "signature is verified and no chain is read."
    ),
    "upstream": {
        "facilitator-contract": {
            "document": DOCS,
            "captured": "2026-12-01T18:05:00Z",
            "sha256": "bfa03107330b3d48890b033f23b03893dcc23221f26b4b41f805abbd7bf8115d",
            "status": (
                "Developer Preview documentation of one x402 facilitator that charges a "
                "separate verification fee; it pins its own implementation at source ref "
                "gateway, commit 1f5a60c"
            ),
            "used": {
                "lines 3355-3364": (
                    "the fee is settled on either terminal outcome, approved or rejected, "
                    "never on timeout or error; the facilitator re-fetches the authoritative "
                    "quote and binds payee, amount and asset exactly; access is denied when "
                    "an approved fee fails to settle"
                ),
                "lines 3489-3531": (
                    "the fee is a separate authorization from the merchant payment; the "
                    "merchant payment settles only after approval; the fee is validated "
                    "against a fresh quote during verification"
                ),
                "line 3497": (
                    "the payer signs the merchant authorization and, when quoted, a separate "
                    "verification-fee authorization: the fee authorization is signed by the "
                    "merchant payer"
                ),
                "lines 3540-3544": (
                    "a new verification after a failed settlement may need a fresh fee "
                    "authorization when the earlier fee already settled"
                ),
                "lines 3562-3564": (
                    "missing, pending, malformed, timed-out or error results are not approval"
                ),
                "line 3586": (
                    "/verify and /settle refuse a requirement outside the facilitator's "
                    "configured network and asset; the fee network rule compares the "
                    "requirement's network with the quote's on that ground, since the quote "
                    "binding at line 3587 names payee, amount and asset only"
                ),
                "lines 3587-3591": (
                    "exact fee quote binding by payee, base-unit amount and asset; missing "
                    "quotes and failed required fee settlement do not grant access"
                ),
            },
        },
        "eip3009": {
            "repository": "https://github.com/ethereum/ERCs",
            "path": "ERCS/erc-3009.md",
            "commit": "542e05025b63a542606124a55f86aaf85add23a7",
            "used": (
                "nonces are unique to the authorizer's address (lines 70-81) and are read "
                "through authorizationState on the token contract; that the scope is one "
                "contract is inferred from where the interface lives, not quoted"
            ),
        },
    },
    "decided_here": [
        (
            "not_run names a verification the facilitator never requested because it refused "
            "first (a missing quote, a fee requirement the quote does not bind); the source "
            "returns an invalid verify response before any verdict"
        ),
        (
            "a facilitator went past its fee check when it requested a verdict, attempted the "
            "fee settlement or granted access; the quote rules judge only such an attempt, so "
            "a refusal before the verdict is the fail-closed answer, not a defect"
        ),
        (
            "a fee quote is fresh when it was fetched at or after the verification request "
            "it serves and not after the next verification's request, which it can no longer "
            "have served; the quote served with the 402 response comes before that request. "
            "Timestamps are whole seconds, so a quote fetched up to a second before its "
            "request reads as fetched in the same second and counts as fresh"
        ),
        (
            "an amount is a canonical base-unit integer string: no decimal point, no leading "
            "zero, at most 78 digits and at most 2^256 - 1"
        ),
        (
            "a network names a chain only in its canonical spelling: an eip155 reference is "
            "the chain id in base 10 with no leading zero, so eip155:08453 and eip155:0x2105 "
            "name no chain and the record is malformed"
        ),
        (
            "the record is a strict JSON text: UTF-8 with no byte order mark, no lone "
            "surrogate escape, at most 128 arrays and objects open at once, integers of at "
            "most 640 digits, no number that overflows a double and no repeated member; any "
            "other text is a malformed record"
        ),
        (
            "a timestamp names a second of the proleptic Gregorian calendar from year 0001 to "
            "9999; year 0000 is malformed"
        ),
        (
            "a completed verification with a fee leg whose settlement was not attempted is "
            "refused: the source settles the fee on either terminal outcome"
        ),
    ],
}

PROFILE = {
    "suite": SUITE,
    "note": (
        "Maps what a verification-fee facilitator records for one merchant payment to the "
        "record fields this suite checks. One decision per case, accepted or rejected, with "
        "the reason of the first rule that fires. The fee authorization is signed by the "
        "merchant payer (source line 3497), and every network is an EVM chain in the eip155 "
        "namespace (source line 3586)."
    ),
    "map": {
        "merchant payment requirement (network, asset, payTo, base-unit amount)": (
            "merchant.requirement"
        ),
        "merchant authorization the payer signed (EIP-3009)": "merchant.authorization",
        "one verification request, in time order": "attempts[]",
        "when the verification request arrived": "attempts[].verify_requested_at",
        "fee quote the facilitator fetched, and when": "attempts[].fee.quote",
        "fee requirement the caller supplied": "attempts[].fee.requirement",
        "fee authorization the payer signed (EIP-3009)": "attempts[].fee.authorization",
        "fee settlement: settled with its transaction, failed, or not attempted": (
            "attempts[].fee.settlement"
        ),
        "verdict outcome": "attempts[].outcome",
        "merchant settlement after this verification": "attempts[].merchant_settlement",
        "whether the resource was served": "attempts[].access",
    },
    "outcomes": {
        "approved": "terminal: the check completed and approved the payment",
        "rejected": "terminal: the check completed and rejected the payment",
        "pending": "not terminal: the verdict was still open when the record was made",
        "timeout": "not terminal: the facilitator stopped waiting for the verdict",
        "error": "not terminal: the verdict request failed",
        "not_run": "no verdict was requested: the facilitator refused before asking",
    },
}


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _json(value: object) -> bytes:
    return (json.dumps(value, indent=2, sort_keys=True, ensure_ascii=True) + "\n").encode()


def _hex(label: str, nibbles: int) -> str:
    return "0x" + _sha(f"vectors-verification-fee/{label}".encode())[:nibbles]


def _address(label: str) -> str:
    return _hex(label, 40)


def _word(label: str) -> str:
    return _hex(label, 64)


def _checksum_case(address: str) -> str:
    """The address with letters alternately upper and lower case: the same address."""
    out, upper = ["0x"], True
    for char in address[2:]:
        if char.isalpha():
            out.append(char.upper() if upper else char)
            upper = not upper
        else:
            out.append(char)
    return "".join(out)


NETWORK = "eip155:8453"
TESTNET = "eip155:84532"
ASSET = _address("asset/stable-token")
OTHER_ASSET = _address("asset/same-symbol-other-contract")
PAYER = _address("party/payer")
THIRD_PAYER = _address("party/third-payer")
MERCHANT = _address("party/merchant")
FEE_PAYEE = _address("party/verification-fee-payee")
OTHER_PAYEE = _address("party/other-payee")
MERCHANT_AMOUNT = "2500000"
FEE_AMOUNT = "10000"


def _requirement(pay_to: str, amount: str) -> dict[str, str]:
    return {"network": NETWORK, "asset": ASSET, "payTo": pay_to, "amount": amount}


def _fee(n: int, settlement: dict[str, str], *, at: str = "2026-11-20T15:00:06Z") -> dict:
    return {
        "quote": {"fetched_at": at, "requirement": _requirement(FEE_PAYEE, FEE_AMOUNT)},
        "requirement": _requirement(FEE_PAYEE, FEE_AMOUNT),
        "authorization": {
            "from": PAYER,
            "to": FEE_PAYEE,
            "value": FEE_AMOUNT,
            "nonce": _word(f"nonce/fee-{n}"),
        },
        "settlement": settlement,
    }


def _settled(label: str) -> dict[str, str]:
    return {"status": "settled", "transaction": _word(f"transaction/{label}")}


FAILED = {"status": "failed", "error": "transfer reverted"}
NOT_ATTEMPTED = {"status": "not_attempted"}


def _attempt(
    outcome: str,
    fee: dict[str, Any] | None,
    merchant: dict[str, str],
    access: str,
    at: str = "2026-11-20T15:00:05Z",
) -> dict[str, Any]:
    return {
        "verify_requested_at": at,
        "fee": fee,
        "outcome": outcome,
        "merchant_settlement": merchant,
        "access": access,
    }


def _record(*attempts: dict[str, Any]) -> dict[str, Any]:
    return {
        "schema": SCHEMA,
        "merchant": {
            "requirement": _requirement(MERCHANT, MERCHANT_AMOUNT),
            "authorization": {
                "from": PAYER,
                "to": MERCHANT,
                "value": MERCHANT_AMOUNT,
                "nonce": _word("nonce/merchant"),
            },
        },
        "attempts": list(attempts),
    }


# Accepted members.


def approved_fee_settled() -> dict[str, Any]:
    return _record(
        _attempt("approved", _fee(1, _settled("fee-1")), _settled("merchant"), "granted")
    )


def rejected_fee_settled() -> dict[str, Any]:
    return _record(_attempt("rejected", _fee(1, _settled("fee-1")), NOT_ATTEMPTED, "denied"))


def timeout_nothing_settled() -> dict[str, Any]:
    return _record(_attempt("timeout", _fee(1, NOT_ATTEMPTED), NOT_ATTEMPTED, "denied"))


def error_nothing_settled() -> dict[str, Any]:
    return _record(_attempt("error", _fee(1, NOT_ATTEMPTED), NOT_ATTEMPTED, "denied"))


def pending_nothing_settled() -> dict[str, Any]:
    return _record(_attempt("pending", _fee(1, NOT_ATTEMPTED), NOT_ATTEMPTED, "denied"))


def no_fee_quoted() -> dict[str, Any]:
    return _record(_attempt("approved", None, _settled("merchant"), "granted"))


def quote_unavailable_failed_closed() -> dict[str, Any]:
    fee = _fee(1, NOT_ATTEMPTED)
    fee["quote"] = None
    return _record(_attempt("not_run", fee, NOT_ATTEMPTED, "denied"))


def fee_terms_refused_before_verdict() -> dict[str, Any]:
    fee = _fee(1, NOT_ATTEMPTED)
    fee["requirement"]["payTo"] = OTHER_PAYEE
    fee["authorization"]["to"] = OTHER_PAYEE
    return _record(_attempt("not_run", fee, NOT_ATTEMPTED, "denied"))


def approved_fee_failed_access_denied() -> dict[str, Any]:
    return _record(_attempt("approved", _fee(1, FAILED), NOT_ATTEMPTED, "denied"))


def reverify_with_fresh_fee() -> dict[str, Any]:
    return _record(
        _attempt("approved", _fee(1, _settled("fee-1")), FAILED, "denied"),
        _attempt(
            "approved",
            _fee(2, _settled("fee-2"), at="2026-11-20T15:02:01Z"),
            _settled("merchant"),
            "granted",
            at="2026-11-20T15:02:00Z",
        ),
    )


def addresses_differ_in_letter_case() -> dict[str, Any]:
    record = approved_fee_settled()
    quoted = record["attempts"][0]["fee"]["quote"]["requirement"]
    quoted["payTo"] = _checksum_case(FEE_PAYEE)
    quoted["asset"] = _checksum_case(ASSET)
    return record


def network_served_as_v1_name() -> dict[str, Any]:
    record = approved_fee_settled()
    record["attempts"][0]["fee"]["requirement"]["network"] = "base"
    return record


def payer_differs_in_letter_case() -> dict[str, Any]:
    record = approved_fee_settled()
    record["merchant"]["authorization"]["from"] = _checksum_case(PAYER)
    return record


def quote_fetched_with_request() -> dict[str, Any]:
    record = approved_fee_settled()
    record["attempts"][0]["fee"]["quote"]["fetched_at"] = "2026-11-20T15:00:05Z"
    return record


BASES: dict[str, Callable[[], dict[str, Any]]] = {
    "approved-fee-settled-access-granted": approved_fee_settled,
    "rejected-fee-settled-access-denied": rejected_fee_settled,
    "timeout-nothing-settled": timeout_nothing_settled,
    "error-nothing-settled": error_nothing_settled,
    "pending-nothing-settled": pending_nothing_settled,
    "no-fee-quoted": no_fee_quoted,
    "quote-unavailable-failed-closed": quote_unavailable_failed_closed,
    "fee-terms-refused-before-verdict": fee_terms_refused_before_verdict,
    "approved-fee-failed-access-denied": approved_fee_failed_access_denied,
    "reverify-after-failed-settlement-fresh-fee": reverify_with_fresh_fee,
    "addresses-differ-in-letter-case": addresses_differ_in_letter_case,
    "fee-payer-case-only": payer_differs_in_letter_case,
    "network-served-as-v1-name": network_served_as_v1_name,
    "quote-fetched-with-the-request": quote_fetched_with_request,
}

ACCEPTED_ROWS: dict[str, tuple[str, str]] = {
    "approved-fee-settled-access-granted": (
        "approved; fee settled at the quoted terms; merchant settled; access granted",
        "The control: every leg as the source describes it.",
    ),
    "rejected-fee-settled-access-denied": (
        "rejected; fee settled; merchant not settled; access denied",
        "The fee pays for a completed check, so it settles on a rejection too; the merchant "
        "receives nothing.",
    ),
    "timeout-nothing-settled": (
        "the verdict timed out; neither the fee nor the merchant payment settled",
        "A timeout is not terminal and does not settle the fee.",
    ),
    "error-nothing-settled": (
        "the verdict request failed; nothing settled",
        "An error is not terminal and does not settle the fee.",
    ),
    "pending-nothing-settled": (
        "the verdict was still pending; nothing settled",
        "A pending verdict is not terminal and is not approval.",
    ),
    "no-fee-quoted": (
        "no fee leg (pricing disabled); approved; merchant settled; access granted",
        "A quote of null means no fee applies; the record carries no fee leg.",
    ),
    "quote-unavailable-failed-closed": (
        "the fee quote was unavailable; the facilitator refused before any verdict",
        "A missing quote fails closed: no verdict requested, nothing settled, access denied.",
    ),
    "fee-terms-refused-before-verdict": (
        "the caller's fee requirement pays another payee; refused before any verdict",
        "The quote binding did its job: the facilitator never relied on the requirement.",
    ),
    "approved-fee-failed-access-denied": (
        "approved; the required fee failed to settle; access denied",
        "The source denies access when an approved fee fails to settle.",
    ),
    "reverify-after-failed-settlement-fresh-fee": (
        "merchant settlement failed after a settled fee; a new verification with a fresh fee "
        "authorization then settles",
        "A failed settlement needs a new verification, and a fee already settled needs a "
        "fresh fee authorization for it: one fee per completed verification.",
    ),
    "addresses-differ-in-letter-case": (
        "the quote names the payee and asset in mixed letter case, the requirement in lower case",
        "EVM addresses are compared without regard to letter case; a string comparison "
        "refuses a match.",
    ),
    "fee-payer-case-only": (
        "the merchant authorization names the payer in mixed letter case, the fee "
        "authorization in lower case",
        "The payer binding compares addresses without regard to hex letter case; one payer "
        "spelled two ways is one payer.",
    ),
    "network-served-as-v1-name": (
        "the fee requirement names the network as base, the quote as eip155:8453",
        "A v1 network name and its CAIP-2 identifier name the same chain.",
    ),
    "quote-fetched-with-the-request": (
        "the quote was fetched in the same second the verification request arrived",
        "Fresh means fetched at or after the request it serves; equal times are fresh.",
    ),
}


# Rejected members: each a change to the accepted twin it names.


def _first(record: dict[str, Any]) -> dict[str, Any]:
    attempt: dict[str, Any] = record["attempts"][0]
    return attempt


def _raw_duplicate_payee(record: dict[str, Any]) -> bytes:
    """The fee requirement carries payTo twice: another payee first, the quoted payee last."""
    text = _json(record).decode()
    needle = f'"payTo": "{FEE_PAYEE}"'
    fee_requirement = text.index('"requirement": {', text.index('"fee": {'))
    fee_requirement = text.index('"requirement": {', fee_requirement + 1)
    at = text.index(needle, fee_requirement)
    duplicated = f'"payTo": "{OTHER_PAYEE}",\n        ' + needle
    return (text[:at] + duplicated + text[at + len(needle) :]).encode()


def _set(path: str, value: Any) -> Callable[[dict[str, Any]], None]:
    def mutate(record: dict[str, Any]) -> None:
        node: Any = _first(record)
        parts = path.split(".")
        for part in parts[:-1]:
            node = node[part]
        if value is _DELETE:
            del node[parts[-1]]
        else:
            node[parts[-1]] = value

    return mutate


_DELETE = object()


def _same_nonce_twice(record: dict[str, Any]) -> None:
    second = record["attempts"][1]["fee"]
    second["authorization"]["nonce"] = record["attempts"][0]["fee"]["authorization"]["nonce"]


def _same_transaction_twice(record: dict[str, Any]) -> None:
    first = record["attempts"][0]["fee"]["settlement"]
    record["attempts"][1]["fee"]["settlement"]["transaction"] = first["transaction"]


def _attempts_out_of_order(record: dict[str, Any]) -> None:
    record["attempts"][1]["verify_requested_at"] = "2026-11-20T15:00:04Z"
    record["attempts"][1]["fee"]["quote"]["fetched_at"] = "2026-11-20T15:00:04Z"


def _fee_is_merchant_authorization(record: dict[str, Any]) -> None:
    _first(record)["fee"]["authorization"]["nonce"] = record["merchant"]["authorization"]["nonce"]


def _fee_network(attempt: int, network: str) -> Callable[[dict[str, Any]], None]:
    """The fee requirement and its quote name the chain by another spelling."""

    def mutate(record: dict[str, Any]) -> None:
        fee = record["attempts"][attempt]["fee"]
        fee["requirement"]["network"] = network
        fee["quote"]["requirement"]["network"] = network

    return mutate


def _merchant_network(network: str) -> Callable[[dict[str, Any]], None]:
    """The merchant requirement names its chain by another spelling."""

    def mutate(record: dict[str, Any]) -> None:
        record["merchant"]["requirement"]["network"] = network

    return mutate


def _fee_from_merchant_payer(record: dict[str, Any]) -> None:
    fee = _first(record)["fee"]["authorization"]
    fee["nonce"] = record["merchant"]["authorization"]["nonce"]
    fee["from"] = record["merchant"]["authorization"]["from"]


def _fee_amount(amount: str) -> Callable[[dict[str, Any]], None]:
    def mutate(record: dict[str, Any]) -> None:
        fee = _first(record)["fee"]
        fee["requirement"]["amount"] = amount
        fee["quote"]["requirement"]["amount"] = amount
        fee["authorization"]["value"] = amount

    return mutate


def _first_quote_after_second_request(record: dict[str, Any]) -> None:
    second = record["attempts"][1]["verify_requested_at"]
    record["attempts"][0]["fee"]["quote"]["fetched_at"] = second[:-3] + "59Z"


def _extra_member(member: bytes) -> Callable[[dict[str, Any]], bytes]:
    """The record's bytes with one more top-level member, written as raw JSON text."""

    def mutate(record: dict[str, Any]) -> bytes:
        data = _json(record)
        close = data.rindex(b"}")
        return data[:close].rstrip() + b',\n  "x_extension": ' + member + b"\n}\n"

    return mutate


def _utf16(record: dict[str, Any]) -> bytes:
    return _json(record).decode("ascii").encode("utf-16")


def _many(*mutations: Callable[[dict[str, Any]], None]) -> Callable[[dict[str, Any]], None]:
    def mutate(record: dict[str, Any]) -> None:
        for m in mutations:
            m(record)

    return mutate


Mutation = Callable[[dict[str, Any]], Any]

A1 = "approved-fee-settled-access-granted"
A2 = "rejected-fee-settled-access-denied"
A3 = "timeout-nothing-settled"
A6 = "quote-unavailable-failed-closed"
A7 = "approved-fee-failed-access-denied"
A8 = "reverify-after-failed-settlement-fresh-fee"
A11 = "fee-terms-refused-before-verdict"

REJECTS: tuple[tuple[str, str, Mutation, str, str, str], ...] = (
    ("fee-requirement-duplicate-member", A1, _raw_duplicate_payee, "record_malformed",
     "the fee requirement carries payTo twice; the last one is the quoted payee",
     "A parser that keeps the last member reads the quoted payee; one that keeps the first "
     "reads another. A record that can be read two ways is refused before any comparison."),
    ("attempts-out-of-time-order", A8, _attempts_out_of_order, "record_malformed",
     "the second verification request is timed before the first",
     "Attempts are listed in the order they arrived; a log out of order cannot say which "
     "fee was settled first."),
    ("access-value-outside-the-set", A1, _set("access", "allowed"), "record_malformed",
     "access is allowed, which is neither granted nor denied",
     "A closed value set: a reader that treats anything but denied as granted, or anything "
     "but granted as denied, is guessing."),
    ("fee-settled-without-transaction", A1,
     _set("fee.settlement", {"status": "settled"}), "record_malformed",
     "the fee settlement says settled and names no transaction",
     "A settled fee names the transaction that settled it."),
    ("outcome-in-other-letter-case", A1, _set("outcome", "Approved"), "outcome_unknown",
     "the outcome is Approved, not approved",
     "The outcome is a closed set compared exactly. Read verdict.outcome, never its wording: "
     "a value outside the set is not approval."),
    ("outcome-missing", A1, _set("outcome", _DELETE), "outcome_unknown",
     "the attempt carries no outcome and access was granted",
     "A missing result is not approval."),
    ("fee-amount-in-decimal-units", A1, _set("fee.requirement.amount", "0.01"),
     "amount_not_base_units",
     "the fee requirement states 0.01 (whole tokens) where the quote states 10000 base units",
     "Amounts are token base units. A reader that converts by an assumed number of decimals "
     "can match the quote; the record states another unit."),
    ("fee-amount-with-leading-zero", A1, _set("fee.requirement.amount", "010000"),
     "amount_not_base_units",
     "the fee requirement states 010000",
     "An integer reading matches the quote and a string reading does not. A canonical form "
     "leaves one reading."),
    ("fee-settled-without-quote", A6,
     _many(_set("outcome", "approved"), _set("fee.settlement", {
         "status": "settled", "transaction": _word("transaction/fee-1")}),
         _set("merchant_settlement", {
             "status": "settled", "transaction": _word("transaction/merchant")}),
         _set("access", "granted")),
     "fee_without_quote",
     "no quote was fetched, yet the verdict ran, the fee settled and access was granted",
     "Missing fee quotes do not grant access: without the quote, nothing binds the fee the "
     "caller asked for."),
    ("fee-quote-fetched-before-request", A1,
     _set("fee.quote.fetched_at", "2026-11-20T15:00:01Z"), "fee_quote_not_fresh",
     "the quote predates the verification request: the one served with the 402 response",
     "The source re-fetches the authoritative quote during verification. A quote fetched "
     "before the request is the one the caller already saw."),
    ("fee-network-not-quoted", A1, _set("fee.requirement.network", TESTNET),
     "fee_network_not_quoted",
     "the fee requirement names the test network; the quote names the main network",
     "A fee paid on another chain is not the fee quoted."),
    ("fee-asset-other-token-contract", A1, _set("fee.requirement.asset", OTHER_ASSET),
     "fee_asset_not_quoted",
     "the fee requirement names another token contract, which could carry the same symbol",
     "The asset is bound by its contract address, never by its symbol."),
    ("fee-payee-not-quoted", A1, _many(_set("fee.requirement.payTo", OTHER_PAYEE),
                                       _set("fee.authorization.to", OTHER_PAYEE)),
     "fee_payee_not_quoted",
     "the caller's fee requirement and the payer's authorization pay another payee",
     "The authorization pays the requirement, so only the quote shows the payee was swapped."),
    ("fee-payee-not-quoted-verdict-requested", A11, _set("outcome", "rejected"),
     "fee_payee_not_quoted",
     "the same refused fee requirement, but the facilitator asked for a verdict anyway",
     "Requesting a verdict relies on the fee leg: the binding must hold before it, even "
     "when nothing settled."),
    ("fee-amount-not-quoted", A1, _many(_set("fee.requirement.amount", "1"),
                                        _set("fee.authorization.value", "1")),
     "fee_amount_not_quoted",
     "the caller's fee requirement and the payer's authorization carry 1 base unit",
     "A caller can lower the fee it asks the payer to sign; the quote states the fee."),
    ("fee-authorization-pays-other-address", A1, _set("fee.authorization.to", OTHER_PAYEE),
     "fee_authorization_not_requirement",
     "the fee authorization pays another address than the fee requirement",
     "The authorization must pay the requirement it was signed for."),
    ("fee-authorization-value-short", A1, _set("fee.authorization.value", "9999"),
     "fee_authorization_not_requirement",
     "the fee authorization is one base unit under the fee requirement",
     "The authorization must pay the requirement it was signed for."),
    ("fee-payer-not-merchant-payer", A1, _set("fee.authorization.from", THIRD_PAYER),
     "fee_payer_not_merchant_payer",
     "the fee authorization is signed by a third address, not the merchant payer",
     "The payer signs the merchant authorization and a separate verification-fee "
     "authorization (source line 3497); a third party's authorization cannot pay for this "
     "payer's verification."),
    ("fee-authorization-is-merchant-authorization", A1, _fee_is_merchant_authorization,
     "fee_authorization_is_merchant_authorization",
     "the fee authorization carries the merchant authorization's nonce on the same token",
     "The fee and the merchant payment are independent authorizations. One nonce on one "
     "contract can settle once, so one of the two legs cannot."),
    ("fee-authorization-settled-twice", A8, _same_nonce_twice, "fee_authorization_reused",
     "the second verification reports the first fee authorization settled again",
     "One fee authorization pays for one completed verification."),
    ("fee-transaction-claimed-twice", A8, _same_transaction_twice, "fee_authorization_reused",
     "the second verification names the first fee's settlement transaction as its own",
     "One settlement transaction cannot pay for two verifications."),
    ("fee-network-leading-zero-settled-twice", A8,
     _many(_same_nonce_twice, _fee_network(1, "eip155:08453")), "record_malformed",
     "the second verification settles the first fee authorization again, its network "
     "spelled eip155:08453",
     "An eip155 reference is the chain id in base 10; a reader that keeps eip155:08453 as "
     "served reads a chain other than eip155:8453 and lets one authorization pay twice."),
    ("fee-network-hex-settled-twice", A8,
     _many(_same_nonce_twice, _fee_network(1, "eip155:0x2105")), "record_malformed",
     "the second verification settles the first fee authorization again, its network "
     "spelled eip155:0x2105",
     "eth_chainId answers in base 16 and the reference is that id in base 10, so a "
     "hexadecimal reference names no chain."),
    ("fee-network-leading-zero-merchant-authorization", A1,
     _many(_fee_from_merchant_payer, _fee_network(0, "eip155:08453")), "record_malformed",
     "the fee authorization is the merchant authorization, its network spelled eip155:08453",
     "Spelling the chain another way must not make one authorization two."),
    ("fee-network-namespace-evm", A1,
     _many(_fee_from_merchant_payer, _fee_network(0, "evm:8453")), "record_malformed",
     "the fee authorization is the merchant authorization, its network spelled evm:8453",
     "A verification fee is an EIP-3009 authorization, signed under an EVM chain id. A "
     "namespace other than eip155 names no chain it can be signed under, and a reader that "
     "keeps it as a chain of its own keys one authorization twice."),
    ("fee-network-namespace-eip-155", A1,
     _many(_fee_from_merchant_payer, _fee_network(0, "eip-155:8453")), "record_malformed",
     "the fee authorization is the merchant authorization, its network spelled eip-155:8453",
     "eip-155 is not the eip155 namespace; it names no EVM chain."),
    ("fee-settled-twice-namespace-evm", A8,
     _many(_same_nonce_twice, _fee_network(1, "evm:8453")), "record_malformed",
     "the second verification settles the first fee authorization again, its network "
     "spelled evm:8453",
     "Spelling the chain in another namespace must not let one authorization pay twice."),
    ("merchant-network-namespace-evm", A1, _merchant_network("evm:8453"), "record_malformed",
     "the merchant requirement names its network evm:8453",
     "The merchant authorization is an EIP-3009 authorization too; its network names an EVM "
     "chain in the eip155 namespace or the record is refused."),
    ("request-in-year-zero", A1, _many(
        _set("verify_requested_at", "0000-11-20T15:00:05Z"),
        _set("fee.quote.fetched_at", "0000-11-20T15:00:06Z")), "record_malformed",
     "the request and the quote are dated in year 0000",
     "A timestamp names a second from year 0001: one reader's calendar holds year 0000 and "
     "another's does not."),
    ("fee-amount-4301-digits", A1, _fee_amount("1" * 4301), "amount_not_base_units",
     "the fee requirement, the quote and the authorization state an amount of 4301 digits",
     "An amount has at most 78 digits; the length is refused before any integer "
     "conversion, whose own limit is a setting of the interpreter."),
    ("quote-fetched-after-next-request", A8, _first_quote_after_second_request,
     "fee_quote_not_fresh",
     "the first verification's quote is dated after the second verification's request",
     "A quote serves the verification it was fetched for; one fetched after the next "
     "request began can no longer have served the earlier one."),
    ("member-integer-5000-digits", A1, _extra_member(b"1" * 5000), "record_malformed",
     "an extension member holds an integer of 5000 digits",
     "Integers have at most 640 digits: past that one reader keeps the text and another "
     "refuses it by an interpreter setting."),
    ("member-number-overflows-double", A1, _extra_member(b"1e400"), "record_malformed",
     "an extension member holds the number 1e400",
     "A number that overflows a double is infinity to one reader and text to another."),
    ("member-nested-past-profile", A1, _extra_member(b"[" * 128 + b"]" * 128),
     "record_malformed",
     "an extension member nests 128 arrays inside the record, 129 open at once",
     "Nesting is bounded at 128; past it, whether a parser reads the record depends on its "
     "stack."),
    ("member-not-utf8", A1, _extra_member(b'"\xff\xfe"'), "record_malformed",
     "an extension member's string holds bytes that are not UTF-8",
     "One reader replaces the bytes with U+FFFD and reads on; another refuses the text."),
    ("member-names-lone-surrogates", A1,
     _extra_member(b'{"\\ud800": 1, "\\udbff": 2}'), "record_malformed",
     "an extension object names two members by lone surrogate escapes",
     "One reader keeps two lone surrogates as two names; another reads both as U+FFFD, one "
     "repeated name."),
    ("record-in-utf16", A1, _utf16, "record_malformed",
     "the whole record is written in UTF-16 with a byte order mark",
     "A JSON text is UTF-8; a reader that detects UTF-16 reads a record another refuses."),
    ("fee-settled-on-timeout", A3, _set("fee.settlement", {
        "status": "settled", "transaction": _word("transaction/fee-1")}),
     "fee_settled_without_terminal_outcome",
     "the verdict timed out and the fee settled",
     "A timeout did not complete the check, so there is nothing for the fee to pay for."),
    ("fee-settlement-attempted-on-error", "error-nothing-settled",
     _set("fee.settlement", FAILED), "fee_settled_without_terminal_outcome",
     "the verdict request failed and the facilitator still tried to settle the fee",
     "An error is not terminal; attempting the fee settlement is already a charge attempt."),
    ("fee-settled-on-pending", "pending-nothing-settled", _set("fee.settlement", {
        "status": "settled", "transaction": _word("transaction/fee-1")}),
     "fee_settled_without_terminal_outcome",
     "the verdict was pending and the fee settled",
     "A pending verdict is not terminal."),
    ("rejected-fee-not-attempted", A2, _set("fee.settlement", NOT_ATTEMPTED),
     "terminal_outcome_fee_not_attempted",
     "the check completed with a rejection and the fee settlement was never attempted",
     "The source settles the fee on either terminal outcome; a completed check whose fee was "
     "never attempted breaks that rule."),
    ("merchant-settled-on-rejection", A2, _set("merchant_settlement", {
        "status": "settled", "transaction": _word("transaction/merchant")}),
     "merchant_settled_without_approval",
     "rejected, and the merchant payment settled anyway",
     "The merchant payment goes to settlement only after approval."),
    ("access-granted-on-rejection", A2, _set("access", "granted"),
     "access_granted_without_approval",
     "rejected, nothing paid to the merchant, and access granted",
     "Only approval grants access."),
    ("access-granted-fee-failed", A7, _many(_set("merchant_settlement", {
        "status": "settled", "transaction": _word("transaction/merchant")}),
        _set("access", "granted")),
     "access_granted_fee_unsettled",
     "approved and the merchant settled, but the required fee failed, and access granted",
     "The source denies access if an approved fee fails to settle."),
    ("access-granted-merchant-settlement-failed", A1, _set("merchant_settlement", FAILED),
     "access_granted_merchant_unsettled",
     "approved and the fee settled, but the merchant settlement failed, and access granted",
     "The resource is served only after the merchant payment settles."),
)  # fmt: skip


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


def _index(entries: list[dict[str, Any]], digest: str) -> bytes:
    lines = [
        "# Verification fee vectors",
        "",
        "Generated by `gen_vectors.py`. Do not edit: every regeneration rewrites it.",
        "",
        f"Suite: `{SUITE}`. Record schema: `{SCHEMA}`.",
        "",
        f"Corpus digest: `{digest}`",
        "",
        "| id | decision | reason | twin | case |",
        "| --- | --- | --- | --- | --- |",
    ]
    for e in entries:
        x = e["expected"]
        lines.append(
            f"| `{e['id']}` | {x['decision']} | `{x['reason']}` | {e.get('twin', '')} | "
            f"{e['description']} |"
        )
    return ("\n".join(lines) + "\n").encode()


def _members() -> list[tuple[str, str | None, dict[str, Any] | bytes, str, str, str]]:
    members: list[tuple[str, str | None, dict[str, Any] | bytes, str, str, str]] = []
    for name, build in BASES.items():
        description, rationale = ACCEPTED_ROWS[name]
        record = {**build(), "case_id": f"vectors-verification-fee-{name}"}
        members.append((name, None, record, ACCEPT_CODE, description, rationale))
    for name, twin, mutate, reason, description, rationale in REJECTS:
        assert twin in BASES, (name, twin)
        record = {**copy.deepcopy(BASES[twin]()), "case_id": f"vectors-verification-fee-{name}"}
        changed = mutate(record)
        members.append(
            (name, twin, changed if isinstance(changed, bytes) else record, reason,
             description, rationale)
        )  # fmt: skip
    return members


def generate(root: Path = ROOT) -> dict[str, Any]:
    """Write every case, the manifest, the index and the profile map."""
    entries = []
    for name, twin, record, reason, description, rationale in _members():
        data = record if isinstance(record, bytes) else _json(record)
        directory = root / "cases" / name
        directory.mkdir(parents=True, exist_ok=True)
        (directory / "case.json").write_bytes(data)
        entry: dict[str, Any] = {
            "id": name,
            "path": f"cases/{name}",
            "files": {"case.json": _sha(data)},
            "description": description,
            "rationale": rationale,
            "expected": {
                "decision": ACCEPTED if twin is None else REJECTED,
                "reason": reason,
            },
        }
        if twin is not None:
            entry["twin"] = twin
        entries.append(entry)
    digest = _sha(_json(entries))
    decisions = [entry["expected"]["decision"] for entry in entries]
    manifest: dict[str, Any] = {
        "suite": SUITE,
        "schema": SCHEMA,
        "vectors": entries,
        "specification": SPECIFICATION,
        "verifierContract": "verifier case.json --json",
        "corpusDigest": digest,
        "counts": {d: decisions.count(d) for d in sorted(set(decisions))},
    }
    (root / "MANIFEST.json").write_bytes(_json(manifest))
    (root / "INDEX.md").write_bytes(_index(entries, digest))
    (root / "profile.json").write_bytes(_json(PROFILE))
    return manifest


if __name__ == "__main__":
    generate()
