"""Build the payment-chain-join cases byte-identically.

Every case is one payment's chain: an approval, an execution receipt, a settlement record
and an outcome record. In every case each record is valid on its own terms; each denied
case carries one defect, in a join between records, built so the check it names is the
first that fails. Each allowed case is a control that keeps a verifier from denying
everything. Every member is synthetic: parties, orders and amounts are fixed labelled
values, and no member records a real payment.
"""

from __future__ import annotations

import copy
import hashlib
import json
import shutil
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT.parents[1] / "packaging"))

from agent_evidence_vectors import paymentchainjoin as reader  # noqa: E402

SUITE = reader.SUITE
T0 = datetime(2026, 12, 1, 9, 0, 0, tzinfo=UTC)
SUBJECT = "payment:order-7731"
PAYEE = "payee-acme"


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _json(value: object) -> bytes:
    return (json.dumps(value, indent=2, sort_keys=True, ensure_ascii=True) + "\n").encode()


def ts(seconds: float) -> str:
    return (T0 + timedelta(seconds=seconds)).strftime("%Y-%m-%dT%H:%M:%SZ")


def eur(units: int, *, scale: int = 2, code: str = "EUR") -> dict[str, Any]:
    """An amount of whole ``units`` of ``code``, written at ``scale`` decimal places."""
    return {"assetCode": code, "assetScale": scale, "value": str(units * 10 ** scale)}


def cents(value: int, *, code: str = "EUR") -> dict[str, Any]:
    """An amount of ``value`` hundredths of ``code``."""
    return {"assetCode": code, "assetScale": 2, "value": str(value)}


def build(name: str, *, claim: str = "settled", outcome: bool = True,
          approval: dict[str, Any] | None = None, execution: dict[str, Any] | None = None,
          settlement: dict[str, Any] | None = None, final: dict[str, Any] | None = None,
          **top: Any) -> dict[str, Any]:
    """One chain. Each record is built from the one it cites, then edited by its own edits."""
    approved = {"approvalId": "approval-7731", "approvedAt": ts(0), "approver": "approver-1",
                "limit": eur(120), "payee": PAYEE, "subject": SUBJECT}
    approved.update(approval or {})
    executed = {"amount": eur(120), "approvalDigest": reader.digest(approved),
                "executedAt": ts(60), "payee": PAYEE, "receiptId": "receipt-7731",
                "subject": SUBJECT}
    executed.update(execution or {})
    settled = {
        "executionDigest": reader.digest(executed), "settlementId": "settlement-7731",
        "subject": SUBJECT, "terms": {"amount": eur(120)},
        "payeeObserved": {"observedAt": ts(180), "receiveFee": cents(0, code="EUR"),
                          "received": eur(120), "status": "settled"},
        "payerObserved": {"amount": eur(120), "observedAt": ts(120), "status": "settled"},
    }
    settled.update(settlement or {})
    decided = {"amount": eur(120), "approvalDigest": reader.digest(approved),
               "assertedAt": ts(300), "outcome": "settled", "outcomeId": "outcome-7731",
               "receiptDigest": reader.digest(executed), "settlingParty": "processor-1",
               "subject": SUBJECT}
    decided.update(final or {})
    record: dict[str, Any] = {
        "approval": approved, "claim": {"state": claim}, "contractId": reader.CONTRACT_ID,
        "execution": executed, "recordId": f"record-{name}", "settlement": settled,
    }
    if outcome:
        record["outcome"] = decided
    record.update(top)
    return {key: value for key, value in record.items() if value is not None}


Case = tuple[str, dict[str, Any], str, str, str]


def _other(label: str) -> str:
    return "sha256:" + _sha(label.encode("ascii"))


def cases() -> list[Case]:
    """Every case: id, record, decision, reason, and what it shows."""
    ok = reader.ALLOWED_REASON
    unknown = reader.CONTRACT_ID.replace("/predicate/v1/", "/contract/v0/")
    over = {"amount": eur(150)}
    return [
        ("allow-consistent-120-eur-chain", build("allow-consistent-120-eur-chain"),
         "allow", ok, "control: 120 EUR approved, 120 EUR paid, 120 EUR settled and 120 EUR "
         "settled by the outcome, one subject and one payee, in order"),
        ("allow-payment-under-the-limit",
         build("allow-payment-under-the-limit", approval={"limit": eur(150)}),
         "allow", ok, "control: the approval allows up to 150 EUR and the agent paid 120 EUR, "
         "which every later record states"),
        ("allow-settlement-receive-fee",
         build("allow-settlement-receive-fee", settlement={"payeeObserved": {
             "observedAt": ts(180), "receiveFee": cents(150), "received": cents(11850),
             "status": "settled"}}),
         "allow", ok, "control: the payee received 118.50 EUR after a 1.50 EUR fee, so the "
         "payer's 120 EUR equals received plus fee"),
        ("allow-settlement-scale-differs",
         build("allow-settlement-scale-differs", settlement={
             "terms": {"amount": eur(120, scale=3)},
             "payerObserved": {"amount": eur(120, scale=3), "observedAt": ts(120),
                               "status": "settled"}}),
         "allow", ok, "control: the settlement counts 120 EUR at three decimal places, which "
         "equals 120 EUR at two"),
        ("allow-outcome-partially-settled-less",
         build("allow-outcome-partially-settled-less",
               final={"amount": eur(70), "outcome": "partially_settled"}),
         "allow", ok, "control: the outcome partially settled 70 EUR of the 120 EUR"),
        ("allow-no-outcome-not-established",
         build("allow-no-outcome-not-established", claim="not_established", outcome=False),
         "allow", ok, "control: no outcome record exists and the chain claims nothing "
         "was settled"),
        ("reject-contract-id-missing", build("reject-contract-id-missing", contractId=None),
         "deny", "contract_id_missing", "the chain names no contract"),
        ("reject-contract-id-unknown", build("reject-contract-id-unknown", contractId=unknown),
         "deny", "contract_id_unknown", "the chain names a contract version that does not exist"),
        ("reject-settlement-fee-does-not-add-up",
         build("reject-settlement-fee-does-not-add-up", settlement={"payeeObserved": {
             "observedAt": ts(180), "receiveFee": cents(150), "received": cents(11900),
             "status": "settled"}}),
         "deny", "record_invalid", "the settlement record fails its own amount rule: the payer "
         "sent 120 EUR and the payee received 119.00 EUR plus a 1.50 EUR fee"),
        ("reject-execution-cites-other-approval",
         build("reject-execution-cites-other-approval",
               execution={"approvalDigest": _other("another approval")}),
         "deny", "link_digest_mismatch", "the execution receipt cites an approval whose digest "
         "is not this approval's"),
        ("reject-settlement-cites-other-execution",
         build("reject-settlement-cites-other-execution",
               settlement={"executionDigest": _other("another receipt")}),
         "deny", "link_digest_mismatch", "the settlement record cites an execution receipt "
         "whose digest is not this one's"),
        ("reject-outcome-cites-other-receipt",
         build("reject-outcome-cites-other-receipt",
               final={"receiptDigest": _other("another receipt")}),
         "deny", "link_digest_mismatch", "the outcome record answers a receipt whose digest "
         "is not this execution receipt's"),
        ("reject-settlement-other-subject",
         build("reject-settlement-other-subject",
               settlement={"subject": "payment:order-9902"}),
         "deny", "subject_mismatch", "the settlement record names another payment, though it "
         "cites this receipt"),
        ("reject-outcome-other-subject",
         build("reject-outcome-other-subject", final={"subject": "payment:order-9902"}),
         "deny", "subject_mismatch", "the outcome record names another payment"),
        ("reject-execution-other-payee",
         build("reject-execution-other-payee", execution={"payee": "payee-other"}),
         "deny", "subject_mismatch", "the agent paid a party the approval did not name"),
        ("reject-settlement-other-currency",
         build("reject-settlement-other-currency", settlement={
             "terms": {"amount": eur(120, code="USD")},
             "payeeObserved": {"observedAt": ts(180), "receiveFee": cents(0, code="USD"),
                               "received": eur(120, code="USD"), "status": "settled"},
             "payerObserved": {"amount": eur(120, code="USD"), "observedAt": ts(120),
                               "status": "settled"}}),
         "deny", "currency_mismatch", "the settlement is consistent in USD, and the approval "
         "and the payment are in EUR"),
        ("reject-outcome-other-currency",
         build("reject-outcome-other-currency", final={"amount": eur(120, code="GBP")}),
         "deny", "currency_mismatch", "the outcome states 120 in GBP, and the rest of the "
         "chain is in EUR"),
        ("reject-payment-exceeds-approval",
         build("reject-payment-exceeds-approval", execution=over, settlement={
             "terms": {"amount": eur(150)},
             "payeeObserved": {"observedAt": ts(180), "receiveFee": cents(0),
                               "received": eur(150), "status": "settled"},
             "payerObserved": {"amount": eur(150), "observedAt": ts(120),
                               "status": "settled"}}, final=over),
         "deny", "execution_exceeds_approval", "an approval for 120 EUR, then 150 EUR paid, "
         "settled and settled by the outcome, every later record agreeing with the payment"),
        ("reject-settlement-amount-below-payment",
         build("reject-settlement-amount-below-payment", settlement={
             "payeeObserved": {"observedAt": ts(180), "receiveFee": cents(0),
                               "received": eur(100), "status": "settled"},
             "payerObserved": {"amount": eur(100), "observedAt": ts(120),
                               "status": "settled"}}),
         "deny", "settlement_amount_differs", "the receipt says 120 EUR was paid and both "
         "settlement legs agree on 100 EUR"),
        ("reject-settlement-amount-above-payment",
         build("reject-settlement-amount-above-payment", approval={"limit": eur(150)},
               settlement={
                   "payeeObserved": {"observedAt": ts(180), "receiveFee": cents(0),
                                     "received": eur(150), "status": "settled"},
                   "payerObserved": {"amount": eur(150), "observedAt": ts(120),
                                     "status": "settled"}}),
         "deny", "settlement_amount_differs", "the receipt says 120 EUR was paid, both "
         "settlement legs agree on 150 EUR, and the approval allows it"),
        ("reject-settlement-terms-differ-from-payment",
         build("reject-settlement-terms-differ-from-payment",
               approval={"limit": eur(150)}, settlement={"terms": {"amount": eur(150)}}),
         "deny", "settlement_amount_differs", "both settlement legs agree on the 120 EUR paid "
         "and the terms leg they answer says 150 EUR"),
        ("reject-outcome-settles-more-than-settlement",
         build("reject-outcome-settles-more-than-settlement", approval={"limit": eur(150)},
               final={"amount": eur(150)}),
         "deny", "outcome_amount_differs", "the outcome settled 150 EUR against a settlement "
         "of 120 EUR, inside the approval's limit"),
        ("reject-outcome-settles-less-than-settlement",
         build("reject-outcome-settles-less-than-settlement", final={"amount": eur(100)}),
         "deny", "outcome_amount_differs", "the outcome is settled in full and states 100 EUR "
         "against a settlement of 120 EUR"),
        ("reject-outcome-partially-settles-more",
         build("reject-outcome-partially-settles-more", approval={"limit": eur(150)},
               final={"amount": eur(150), "outcome": "partially_settled"}),
         "deny", "outcome_amount_differs", "the outcome is partially settled and states more "
         "than the settlement"),
        ("reject-execution-before-approval",
         build("reject-execution-before-approval", approval={"approvedAt": ts(90)}),
         "deny", "execution_before_approval", "the agent paid at 09:01 and the approval is "
         "dated 09:01:30"),
        ("reject-settlement-before-execution",
         build("reject-settlement-before-execution", settlement={
             "payerObserved": {"amount": eur(120), "observedAt": ts(30), "status": "settled"}}),
         "deny", "settlement_before_execution", "the payer's system reports the settlement "
         "before the receipt says the payment was made"),
        ("reject-outcome-before-settlement",
         build("reject-outcome-before-settlement", final={"assertedAt": ts(150)}),
         "deny", "outcome_before_settlement", "the outcome is asserted before the payee's "
         "system reports the settlement"),
        ("reject-settled-claim-without-outcome",
         build("reject-settled-claim-without-outcome", outcome=False),
         "deny", "outcome_not_proven", "the chain claims the payment settled and carries no "
         "outcome record"),
    ]


def corpus_digest(manifest: dict[str, Any], root: str) -> str:
    """Recompute the digest from the committed files, not their declared hashes."""
    base_dir = Path(root)
    entries = []
    for entry in manifest["vectors"]:
        directory = base_dir / entry["path"]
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
    if (root / "cases").exists():
        shutil.rmtree(root / "cases")
    entries = []
    for name, body, decision, reason, edit in cases():
        directory = root / "cases" / name
        directory.mkdir(parents=True)
        data = _json(copy.deepcopy(body))
        (directory / "record.json").write_bytes(data)
        expected = {"decision": decision, "reason": reason}
        observed = reader.verify(directory / "record.json")
        if observed != expected:
            raise SystemExit(f"{name}: the reader says {observed}, the case {expected}")
        entries.append({"edit": edit, "expected": expected,
                        "files": {"record.json": _sha(data)}, "id": name,
                        "path": f"cases/{name}", "retained": reader.retained(body)})
    words = [entry["expected"]["decision"] for entry in entries]
    manifest = {
        "contractId": reader.CONTRACT_ID,
        "corpusDigest": _sha(_json(entries)),
        "counts": {word: words.count(word) for word in sorted(set(words))},
        "suite": SUITE,
        "synthetic": True,
        "verifierContract": "verifier record.json --json; exit 0 allow, 1 deny",
        "vectors": entries,
    }
    sys.path.insert(0, str(ROOT.parent))
    from comparison_declarations import declared

    manifest = declared(manifest)
    (root / "MANIFEST.json").write_bytes(_json(manifest))
    return manifest


if __name__ == "__main__":
    generate()
