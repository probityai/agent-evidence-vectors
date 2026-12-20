"""Judge the joins between the approval, execution, settlement and outcome records of one payment.

Four records describe one agent payment: an approval says what the agent may pay, an
execution receipt says what it paid, a settlement record says what the two parties report
moved, and an outcome record says what the settling party finally did with it. Each is
valid on its own terms and each draft's checker passes it. The records can still
contradict each other: a payment of 150 EUR against an approval for 120 EUR, a settlement
for another amount, an outcome in another currency, a record that cites a different
payment, or an order in which the money settled before it was approved. No single record
owns the check across them.

Every case is one chain. The reader checks in a fixed order and names the first check
that fails:

1. the chain carries ``contractId`` (``contract_id_missing``);
2. ``contractId`` is the payment-chain-join contract (``contract_id_unknown``);
3. every record present is valid on its own terms (``record_invalid``);
4. each record that cites another carries that record's digest (``link_digest_mismatch``);
5. every record names one subject and the approval and execution one payee
   (``subject_mismatch``);
6. every record counts its amount in the approval's currency (``currency_mismatch``);
7. the execution amount is within the approval's limit (``execution_exceeds_approval``);
8. the settlement's terms and payer-observed amounts equal the execution amount
   (``settlement_amount_differs``);
9. a settled outcome states the settlement's amount, and a partially settled one no more
   (``outcome_amount_differs``);
10. the approval is no later than the execution, the execution no later than the
    settlement, and the settlement no later than the outcome (``execution_before_approval``,
    ``settlement_before_execution``, ``outcome_before_settlement``);
11. a chain that claims ``settled`` carries an outcome record (``outcome_not_proven``).

A chain that passes all eleven is ``allow`` with reason ``chain_consistent``. A chain
without an outcome record that claims ``not_established`` is also ``allow``: it claims
nothing the missing record would have to show.

Amounts are exact: a value is a decimal integer string, a scale is an integer from 0 to
255, and two amounts are equal only when their asset codes are the same and their values
are equal at a common scale, computed in integer arithmetic. A digest is the SHA-256 of
the record's keys sorted, with no whitespace, in ASCII.

The external-verifier contract: ``<verifier> <case-dir>/record.json --json`` prints one
JSON object carrying ``decision`` and ``reason``, and exits 0 for ``allow`` and 1 for
``deny``.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Callable
from datetime import datetime
from fractions import Fraction
from pathlib import Path
from typing import Any

from agent_evidence_vectors.monitorcoverage import (
    ALLOW,
    DENY,
    EXIT_FOR,
    check_corpus,
    cli,
    run_corpus,
)

from . import strictjson

SUITE = "payment-chain-join/v1"
CONTRACT_ID = (
    "https://probityai.github.io/agent-evidence-vectors/predicate/v1/payment-chain-join")
ALLOWED_REASON = "chain_consistent"
CHECKS = (
    "contract_id_missing",
    "contract_id_unknown",
    "record_invalid",
    "link_digest_mismatch",
    "subject_mismatch",
    "currency_mismatch",
    "execution_exceeds_approval",
    "settlement_amount_differs",
    "outcome_amount_differs",
    "execution_before_approval",
    "settlement_before_execution",
    "outcome_before_settlement",
    "outcome_not_proven",
)
OUTCOMES = ("settled", "partially_settled", "refused")
CLAIMS = ("settled", "not_established")
__all__ = ["ALLOW", "CONTRACT_ID", "DENY", "EXIT_FOR", "SUITE", "check", "digest", "main", "verify"]
_HERE = Path(__file__).resolve().parent
_CORPUS = "vectors-payment-chain-join"
ROOT = (_HERE / "corpora" / _CORPUS if
        (_HERE / "corpora").exists() else _HERE.parents[1] / "corpora" / _CORPUS)

Record = dict[str, Any]
_VALUE = re.compile(r"(0|[1-9][0-9]*)\Z")


def digest(record: Record) -> str:
    """The digest a citation of ``record`` carries."""
    data = json.dumps(record, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return "sha256:" + hashlib.sha256(data.encode("ascii")).hexdigest()


# A full RFC 3339 date-time in UTC: a date, a time to the second with an optional
# fraction, and Z. A date alone or a time without seconds parses as a naive time,
# which cannot be ordered against the others.
_STAMP = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]+)?Z\Z")


def _at(stamp: Any) -> datetime:
    if not isinstance(stamp, str) or not _STAMP.match(stamp):
        raise ValueError("a time is an RFC 3339 UTC date-time")
    return datetime.fromisoformat(stamp.replace("Z", "+00:00"))


def _amount(item: Any) -> tuple[str, Fraction]:
    """The exact value of one amount, or ValueError when it is not one."""
    if not isinstance(item, dict) or set(item) != {"value", "assetCode", "assetScale"}:
        raise ValueError("an amount carries value, assetCode and assetScale")
    value, code, scale = item["value"], item["assetCode"], item["assetScale"]
    if (not isinstance(value, str) or not _VALUE.match(value) or not isinstance(code, str)
            or not code or isinstance(scale, bool) or not isinstance(scale, int)
            or not 0 <= scale <= 255):
        raise ValueError("an amount is a decimal integer string, a code and a scale")
    return code, Fraction(int(value), 10 ** scale)


def _is_valid(kind: str, rec: Any) -> bool:
    """Whether one record holds on its own terms, as its own draft's checker reads it."""
    try:
        if not isinstance(rec, dict) or not all(
                isinstance(rec.get(key), str) and rec[key] for key in _REQUIRED_TEXT[kind]):
            return False
        return _OWN[kind](rec)
    except (ValueError, KeyError, TypeError, AttributeError):
        return False


def _own_approval(rec: Record) -> bool:
    _amount(rec["limit"])
    _at(rec["approvedAt"])
    return True


def _own_execution(rec: Record) -> bool:
    _amount(rec["amount"])
    _at(rec["executedAt"])
    return True


def _own_settlement(rec: Record) -> bool:
    _amount(rec["terms"]["amount"])
    payer, payee = rec["payerObserved"], rec["payeeObserved"]
    sent_code, sent = _amount(payer["amount"])
    code, received = _amount(payee["received"])
    fee_code, fee = _amount(payee["receiveFee"])
    _at(payer["observedAt"])
    _at(payee["observedAt"])
    statuses = {payer["status"], payee["status"]}
    return fee_code == code == sent_code and sent == received + fee and statuses == {"settled"}


def _own_outcome(rec: Record) -> bool:
    _at(rec["assertedAt"])
    kind = rec["outcome"]
    if kind not in OUTCOMES:
        return False
    if kind == "refused":
        return "amount" not in rec or _amount(rec["amount"])[1] == 0
    return _amount(rec["amount"])[1] > 0


_REQUIRED_TEXT = {
    "approval": ("approvalId", "subject", "approver", "payee"),
    "execution": ("receiptId", "subject", "approvalDigest", "payee"),
    "settlement": ("settlementId", "subject", "executionDigest"),
    "outcome": ("outcomeId", "subject", "approvalDigest", "receiptDigest", "settlingParty"),
}
_OWN: dict[str, Callable[[Record], bool]] = {
    "approval": _own_approval, "execution": _own_execution,
    "settlement": _own_settlement, "outcome": _own_outcome,
}


def _present(record: Record) -> list[tuple[str, Record]]:
    return [(kind, record[kind]) for kind in ("approval", "execution", "settlement", "outcome")
            if kind in record]


def _invalid(record: Record) -> bool:
    missing = any(kind not in record for kind in ("approval", "execution", "settlement"))
    claim = record.get("claim")
    state = claim.get("state") if isinstance(claim, dict) else None
    return (missing or state not in CLAIMS
            or any(not _is_valid(kind, rec) for kind, rec in _present(record)))


def _links(record: Record) -> list[tuple[str, str]]:
    """Each citation with the digest of the record it names."""
    approval, execution = digest(record["approval"]), digest(record["execution"])
    links = [(record["execution"]["approvalDigest"], approval),
             (record["settlement"]["executionDigest"], execution)]
    if "outcome" in record:
        links += [(record["outcome"]["approvalDigest"], approval),
                  (record["outcome"]["receiptDigest"], execution)]
    return links


def _subjects_differ(record: Record) -> bool:
    records = [rec for _, rec in _present(record)]
    return (len({rec["subject"] for rec in records}) > 1
            or record["approval"]["payee"] != record["execution"]["payee"])


def _amounts(record: Record) -> list[tuple[str, Fraction]]:
    """Every amount the chain states, the approval's limit first."""
    settlement = record["settlement"]
    found = [record["approval"]["limit"], record["execution"]["amount"],
             settlement["terms"]["amount"], settlement["payerObserved"]["amount"]]
    if "amount" in record.get("outcome", {}):
        found.append(record["outcome"]["amount"])
    return [_amount(item) for item in found]


def _currency_differs(record: Record) -> bool:
    return len({code for code, _ in _amounts(record)}) > 1


def _exceeds_approval(record: Record) -> bool:
    return _amount(record["execution"]["amount"])[1] > _amount(record["approval"]["limit"])[1]


def _settlement_differs(record: Record) -> bool:
    paid = _amount(record["execution"]["amount"])
    settlement = record["settlement"]
    return (_amount(settlement["terms"]["amount"]) != paid
            or _amount(settlement["payerObserved"]["amount"]) != paid)


def _outcome_differs(record: Record) -> bool:
    outcome = record.get("outcome")
    if outcome is None or outcome["outcome"] == "refused":
        return False
    sent = _amount(record["settlement"]["payerObserved"]["amount"])[1]
    stated = _amount(outcome["amount"])[1]
    return stated > sent or (outcome["outcome"] == "settled" and stated != sent)


def _times(record: Record) -> tuple[datetime, datetime, datetime, datetime | None]:
    settlement = record["settlement"]
    observed = max(_at(settlement["payerObserved"]["observedAt"]),
                   _at(settlement["payeeObserved"]["observedAt"]))
    outcome = record.get("outcome")
    return (_at(record["approval"]["approvedAt"]), _at(record["execution"]["executedAt"]),
            observed, _at(outcome["assertedAt"]) if outcome else None)


def _settled_before_execution(record: Record) -> bool:
    _, executed, _, _ = _times(record)
    settlement = record["settlement"]
    return min(_at(settlement["payerObserved"]["observedAt"]),
               _at(settlement["payeeObserved"]["observedAt"])) < executed


def _outcome_before_settlement(record: Record) -> bool:
    _, _, observed, asserted = _times(record)
    return asserted is not None and asserted < observed


def retained(record: Record) -> dict[str, Any]:
    """The claim, the outcome kind and the payee a verifier keeps."""
    outcome, claim, approval = record.get("outcome"), record.get("claim"), record.get("approval")
    return {"claimedState": claim.get("state", "") if isinstance(claim, dict) else "",
            "outcome": outcome.get("outcome", "") if isinstance(outcome, dict) else "absent",
            "payee": approval.get("payee", "") if isinstance(approval, dict) else ""}


def _first_failure(record: Record, skip: frozenset[str]) -> str | None:
    """Name the first check in ``CHECKS`` the record fails, or None."""
    failures: dict[str, Callable[[], bool]] = {
        "contract_id_missing": lambda: "contractId" not in record,
        "contract_id_unknown": lambda: record.get("contractId", CONTRACT_ID) != CONTRACT_ID,
        "record_invalid": lambda: _invalid(record),
        "link_digest_mismatch": lambda: any(cited != real for cited, real in _links(record)),
        "subject_mismatch": lambda: _subjects_differ(record),
        "currency_mismatch": lambda: _currency_differs(record),
        "execution_exceeds_approval": lambda: _exceeds_approval(record),
        "settlement_amount_differs": lambda: _settlement_differs(record),
        "outcome_amount_differs": lambda: _outcome_differs(record),
        "execution_before_approval": lambda: _times(record)[1] < _times(record)[0],
        "settlement_before_execution": lambda: _settled_before_execution(record),
        "outcome_before_settlement": lambda: _outcome_before_settlement(record),
        "outcome_not_proven": lambda: (record["claim"]["state"] == "settled"
                                       and "outcome" not in record),
    }
    for name in CHECKS:
        if name not in skip and failures[name]():
            return name
    return None


def verify(record_path: Path, skip: frozenset[str] = frozenset()) -> dict[str, str]:
    """The reference reader's decision and reason for one chain."""
    record: Record = strictjson.loads(record_path.read_text(encoding="utf-8"))
    if not isinstance(record, dict):
        return {"decision": DENY, "reason": "contract_id_missing"}
    failure = _first_failure(record, skip)
    if failure is not None:
        return {"decision": DENY, "reason": failure}
    return {"decision": ALLOW, "reason": ALLOWED_REASON}


def check(
    verifier: str | list[str] | None = None, root: Path = ROOT,
    skip: frozenset[str] = frozenset(),
) -> tuple[int, list[str]]:
    """Check every chain, through the named verifier or the reference reader."""
    return check_corpus(root, SUITE, verify, retained, verifier, skip)


def run(root: str, verifier: list[str] | None, report_path: str, rail_note: str) -> int:
    """Judge the corpus and write the report the package's other suites write."""
    return run_corpus(SUITE, check, root, verifier, report_path, rail_note)


def main(argv: list[str] | None = None) -> int:
    return cli(argv, __doc__, verify, check, ROOT)


if __name__ == "__main__":
    raise SystemExit(main())
