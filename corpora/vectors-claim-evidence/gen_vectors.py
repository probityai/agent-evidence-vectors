"""Build the claim-evidence cases byte-identically.

Each family has one control whose every claim is established, and each other case is that
control with one edit: two intact signed replies swapped, a record removed, or one record
signed over something else. The edit says which claim it should move, and every other claim
keeps the state its own evidence gives it.
Keys come from published labels and protect nothing.
"""

from __future__ import annotations

import base64
import copy
import hashlib
import json
import shutil
import sys
from collections.abc import Callable
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT.parents[1] / "packaging"))

import run_vectors as rail  # noqa: E402
from agent_evidence_vectors import claimevidence as reader  # noqa: E402

SUITE = reader.SUITE
SOURCE = {
    "exchange": (
        "the shape of the order-recovery experiment at github.com/AAkhtanin/"
        "radiolaria-experiments, commit e31f1923977d269352350e1783693f88dae07f4b, "
        "experiments/order-recovery-kars/swap-attempts.mjs; written for this corpus, no "
        "record is copied"
    ),
    "delegated-read": (
        "the delegated Kubernetes read manpreet712 described in the review of the evidence "
        "outline for distributed agentic systems, December 2026; written for this corpus"
    ),
    "note": "Synthetic orders, reads and keys. The claim, state and reason tokens are this "
            "corpus's own proposal.",
}
ORDER, ROSTER = "order-1", ["user", "planner", "worker"]
Record = dict[str, Any]


def _seed(label: str) -> bytes:
    return hashlib.sha256(f"{SUITE}/{label}".encode()).digest()


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode()


def _keys(*labels: str) -> dict[str, str]:
    return {label: _b64(rail.ed25519_public_key(_seed(label))) for label in labels}


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _json(value: object) -> bytes:
    return (json.dumps(value, indent=2, sort_keys=True, ensure_ascii=True) + "\n").encode()


def sign(signer: str, kind: str, **claims: Any) -> Record:
    """One signed record: its claims and an Ed25519 signature under the signer's key."""
    sig = rail.ed25519_sign(_seed(signer), reader.message(kind, claims))
    return {"claims": claims, "sig": _b64(sig)}


def exchange(ops: tuple[str, ...] = ("submit", "lookup", "submit")) -> Record:
    """One order whose first reply was lost, then tried again as ``ops`` says."""
    receipt = sign("owner", "receipt", orderId=ORDER, ticket="ticket-1")
    issued = reader.digest(receipt)
    requests = [{"attemptId": f"attempt-{n}", "op": op, "orderId": ORDER}
                for n, op in enumerate(ops, 1)]
    replies = [sign("owner", "reply", orderId=ORDER, receiptDigest=issued,
                    requestDigest=reader.digest(q)) for q in requests]
    return {
        "attempts": [{"reply": w, "request": q}
                     for q, w in zip(requests, [None, *replies[1:]], strict=True)],
        "commit": sign("owner", "commit", orderId=ORDER, receiptDigest=issued,
                       requestDigest=reader.digest(requests[0])),
        "contractId": reader.CONTRACT_ID, "keys": _keys("owner"), "kind": "exchange",
        "orderId": ORDER, "receipt": receipt,
    }


def delegated_read() -> Record:
    """One read handed from the user to a planner to a worker."""
    request = {"object": "configmaps/payments", "requestId": "read-1", "verb": "get"}
    named = reader.digest(request)
    return {
        "contractId": reader.CONTRACT_ID,
        "decision": sign("gateway", "decision", outcome="allow", permitted=ROSTER,
                         requestDigest=named),
        "handoffs": [sign(to, "handoff", **{"from": source, "requestDigest": named, "to": to})
                     for source, to in zip(ROSTER, ROSTER[1:], strict=False)],
        "keys": _keys("gateway", "backend", *ROSTER), "kind": "delegated-read",
        "participants": ROSTER,
        "readRecord": sign("backend", "read", reader=ROSTER[-1], requestDigest=named),
        "request": request,
    }


def repeated_submit() -> Record:
    """The same submission three times: the later two differ only in their attempt id."""
    return exchange(("submit", "submit", "submit"))


def _cross(r: Record) -> None:
    _, lookup, again = r["attempts"]
    lookup["reply"], again["reply"] = again["reply"], lookup["reply"]


def _cross_without_first(r: Record) -> None:
    _cross(r)
    r["attempts"].pop(0)


def _digest_only_submissions(r: Record) -> None:
    for attempt in (r["attempts"][0], r["attempts"][2]):
        request = attempt["request"]
        attempt["request"] = {
            "attemptId": request["attemptId"], "requestDigest": reader.digest(request)}


def _receipt_and_lookup(r: Record) -> None:
    r["commit"] = None
    r["attempts"] = [r["attempts"][1]]


def _alter_reply(r: Record) -> None:
    _, lookup, again = r["attempts"]
    lookup["reply"]["claims"]["requestDigest"] = reader.digest(again["request"])


def _commit_other_receipt(r: Record) -> None:
    other = sign("owner", "receipt", orderId=ORDER, ticket="ticket-2")
    r["commit"] = sign("owner", "commit", **{
        **r["commit"]["claims"], "receiptDigest": reader.digest(other)})


def _handoff_other_request(r: Record) -> None:
    other = reader.digest({**r["request"], "requestId": "read-2"})
    r["handoffs"][0] = sign("planner", "handoff", **{
        **r["handoffs"][0]["claims"], "requestDigest": other})


def _handoff_signed_by_sender(r: Record) -> None:
    r["handoffs"][0] = sign("user", "handoff", **r["handoffs"][0]["claims"])


def _participant_unchecked(r: Record) -> None:
    r["decision"] = sign("gateway", "decision", **{
        **r["decision"]["claims"], "permitted": ["user", "worker"]})


def _read_by_planner(r: Record) -> None:
    r["readRecord"] = sign("backend", "read", **{
        **r["readRecord"]["claims"], "reader": "planner"})


def _drop(name: str) -> Callable[[Record], None]:
    return lambda r: r.update({name: None})


Case = tuple[str, Callable[[], Record], Callable[[Record], Any], str, dict[str, str], str]


def cases() -> list[Case]:
    """Id, control, edit, reason, the claims the edit moves, and what the edit is."""
    return [
        ("exchange-as-issued", exchange, lambda r: None, reader.VERIFIED_REASON, {},
         "control: the first reply was lost; a lookup and a second submission each returned "
         "the same receipt, and each reply is filed under the request it names"),
        ("exchange-replies-crossed", exchange, _cross, "reply_attribution_mismatch",
         {"reply_attribution": "refused"},
         "the two signed replies of the control are swapped, byte for byte: both signatures "
         "verify and each reply names the other request"),
        ("exchange-replies-crossed-first-submit-removed", exchange, _cross_without_first,
         "reply_attribution_mismatch",
         {"reply_attribution": "refused", "original_attribution": "incomplete"},
         "the crossed case with only its first submission removed: the decision and reason are "
         "unchanged, and original_attribution is incomplete because no retained request has "
         "the digest the owner's commit names"),
        ("exchange-submissions-digest-only", exchange, _digest_only_submissions,
         "reply_attribution_missing",
         {"reply_attribution": "incomplete", "original_attribution": "incomplete"},
         "both submissions are kept as attempt id and digest with no body: the receipt and the "
         "reply signatures stand, and nothing signed says which attempt either digest belongs "
         "to or that the one the commit names submitted the order"),
        ("exchange-repeated-submit", repeated_submit, lambda r: None, reader.VERIFIED_REASON,
         {},
         "control: one submission sent three times, the first reply lost; the two replies are "
         "each filed under the attempt they name"),
        ("exchange-repeated-submit-replies-crossed", repeated_submit, _cross,
         "reply_attribution_mismatch", {"reply_attribution": "refused"},
         "the two signed replies of that control are swapped: the two requests differ only in "
         "their attempt id, so a verifier that matches a reply on operation and order accepts "
         "it"),
        ("exchange-receipt-and-lookup-only", exchange, _receipt_and_lookup,
         "original_attribution_missing", {"original_attribution": "incomplete"},
         "only the receipt and the later lookup with its reply are left: the ticket exists, and "
         "nothing left says which attempt it was issued for"),
        ("exchange-reply-altered", exchange, _alter_reply, "reply_signatures_invalid",
         {"reply_signatures": "refused", "reply_attribution": "incomplete"},
         "the lookup's reply was edited after it was signed, so it names no request for anyone"),
        ("exchange-replies-lost", exchange, lambda r: [a.update(reply=None) for a in r["attempts"]],
         "reply_signatures_missing",
         {"reply_signatures": "incomplete", "reply_attribution": "incomplete"},
         "no reply was retained; the receipt and the commit record stand without them"),
        ("exchange-receipt-removed", exchange, _drop("receipt"), "receipt_missing",
         {"receipt": "incomplete", "original_attribution": "incomplete"},
         "the receipt is gone, so there is nothing to attribute to the original attempt; the "
         "replies still name their requests"),
        ("exchange-commit-names-other-receipt", exchange, _commit_other_receipt,
         "original_attribution_mismatch", {"original_attribution": "refused"},
         "the owner's commit record is signed and names the receipt of another ticket"),
        ("read-complete", delegated_read, lambda r: None, reader.VERIFIED_REASON, {},
         "control: two handoff receipts, an allow decision for all three participants and the "
         "backend's read record"),
        ("read-handoff-removed", delegated_read, lambda r: r["handoffs"].pop(0),
         "handoff_history_missing", {"handoff_history": "incomplete"},
         "the planner's handoff receipt is gone: the history is incomplete, and the decision "
         "and the read stand on their own records"),
        ("read-record-removed", delegated_read, _drop("readRecord"), "read_missing",
         {"read": "unknown"},
         "the only record of the read is gone: an intact chain and an allow decision do not say "
         "that the read happened"),
        ("read-decision-removed", delegated_read, _drop("decision"), "decision_missing",
         {"decision": "incomplete"},
         "the decision is gone: a read that happened does not say that it was allowed"),
        ("read-handoff-signed-by-sender", delegated_read, _handoff_signed_by_sender,
         "handoff_history_invalid", {"handoff_history": "refused"},
         "the first handoff receipt is signed by the one who handed over, not by the receiver"),
        ("read-handoff-for-other-request", delegated_read, _handoff_other_request,
         "handoff_history_mismatch", {"handoff_history": "refused"},
         "the first handoff receipt verifies and names another request"),
        ("read-participant-unchecked", delegated_read, _participant_unchecked,
         "decision_mismatch", {"decision": "refused"},
         "the signed decision covers the user and the worker and not the planner"),
        ("read-by-other-participant", delegated_read, _read_by_planner, "read_mismatch",
         {"read": "refused"}, "the backend recorded the read for the planner, not the worker"),
        ("contract-id-missing", exchange, lambda r: r.pop("contractId"), "contract_id_missing",
         {}, "the record names no contract"),
        ("contract-id-unknown", exchange, lambda r: r.update(
            contractId=r["contractId"].replace("/predicate/v1/", "/contract/v0/")),
         "contract_id_unknown", {}, "the record names a contract version that does not exist"),
        ("record-member-unexpected", exchange, lambda r: r.update(note="extra"),
         "record_malformed", {}, "the record carries a member the contract does not name"),
    ]


def expected(reason: str, moved: dict[str, str], whole: dict[str, str]) -> Record:
    """The answer a case declares: the control's claims with the moved ones replaced."""
    if reason.startswith(("contract_id", "record_")):
        return {"claims": {}, "decision": reader.REFUSED, "reason": reason}
    decision = (reader.VERIFIED if not moved else
                reader.REFUSED if "refused" in moved.values() else reader.INCOMPLETE)
    return {"claims": {**whole, **moved}, "decision": decision, "reason": reason}


def corpus_digest(manifest: Record, root: str) -> str:
    """Recompute the digest from the committed files, not their declared hashes."""
    entries = []
    for entry in manifest["vectors"]:
        directory = Path(root) / entry["path"]
        if {p.name for p in directory.iterdir() if p.is_file()} != set(entry["files"]):
            raise ValueError(f"{entry['id']}: file set changed")
        files = {name: _sha((directory / name).read_bytes()) for name in entry["files"]}
        entries.append({**entry, "files": files})
    return _sha(_json(entries))


def generate(root: Path = ROOT) -> Record:
    """Write every case and the manifest, and return the manifest."""
    if (root / "cases").exists():
        shutil.rmtree(root / "cases")
    entries = []
    for name, control, edit, reason, moved, shows in cases():
        record = copy.deepcopy({**control(), "recordId": name})
        whole = reader.judge(record)["claims"]
        edit(record)
        answer = expected(reason, moved, whole)
        if reader.judge(record) != answer:
            raise SystemExit(f"{name}: the reader says {reader.judge(record)}, the case {answer}")
        directory = root / "cases" / name
        directory.mkdir(parents=True)
        data = _json(record)
        (directory / "record.json").write_bytes(data)
        entries.append({
            "edit": shows, "expected": answer, "files": {"record.json": _sha(data)}, "id": name,
            "path": f"cases/{name}", "retained": reader.retained(record),
        })
    words = [entry["expected"]["decision"] for entry in entries]
    manifest = {
        "contractId": reader.CONTRACT_ID, "corpusDigest": _sha(_json(entries)),
        "counts": {word: words.count(word) for word in sorted(set(words))},
        "provenance": SOURCE, "suite": SUITE, "synthetic": True,
        "verifierContract": "verifier record.json --json; exit 0 verified, 1 refused, 2 incomplete",
        "vectors": entries,
    }
    sys.path.insert(0, str(ROOT.parent))
    from comparison_declarations import declared

    manifest = declared(manifest)
    (root / "MANIFEST.json").write_bytes(_json(manifest))
    return manifest


if __name__ == "__main__":
    generate()
