"""Build the x402 identity use cases byte-identically.

Each case is one record read under ``x402-identity-wg-use-cases/v1``. The three use
cases come from open issues of x402-foundation/wg-identity: issue 8 (the record that
answers for a payment after settlement), issue 13 (a business order disputed two
weeks later) and issue 25 (what a liability holder can demonstrate after the fact).
Every case that is not accepted is one change from the accepted case that
``twin`` names, so a verifier that rejects it has to say why.
"""

from __future__ import annotations

import copy
import hashlib
import json
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT.parents[1] / "packaging"))

from agent_evidence_vectors import authoritydispatch  # noqa: E402
from agent_evidence_vectors import x402identityusecases as reader  # noqa: E402

sys.path.insert(0, str(ROOT))
import perturbations  # noqa: E402

SUITE = reader.SUITE
REPOSITORY = "https://github.com/x402-foundation/wg-identity"
# SHA-256 of the issue and its comments as captured with `gh issue view --json` on 2026-12-08.
SOURCES = [
    {
        "issue": 8,
        "title": "Use Case - Post-settlement accountability record",
        "url": f"{REPOSITORY}/issues/8",
        "capturedSha256": "d7b9fc5b4c874f915b91efb36673e55c4f6d3b6bb0b02cbe244cc93ba0619e2a",
    },
    {
        "issue": 13,
        "title": "Use Case - B2B procurement chargeback",
        "url": f"{REPOSITORY}/issues/13",
        "capturedSha256": "54f504265384e4336fab5c651029a669ad3491c96a069c32c74b63b2e60b4cd4",
    },
    {
        "issue": 25,
        "title": "Use Case - The liability holder: demonstrating authority and completeness "
        "after the fact",
        "url": f"{REPOSITORY}/issues/25",
        "capturedSha256": "dd0a11c9c3547a7c460c17880e2e6f824238073dcb0c6b31c486341b7f107084",
    },
]

COMMENT_SENTENCES = {
    "the evidence is kept when the order is placed",
    (
        "a sequence kept or attested only by parties to the transactions it covers "
        "evidences their order, not that no record was omitted"
    ),
    "the record should mark which hop is verified and which is declared",
}
TX = "2026-11-03T14:00:00Z"
DISPUTE = "2026-11-17T09:00:00Z"
AFTER_TX = "2026-11-13T10:00:00Z"
ORDER = b'{"item":"rack-server","quantity":2,"total_usd":"5000.00"}\n'
OTHER_ORDER = b'{"item":"rack-server","quantity":20,"total_usd":"50000.00"}\n'
# The control's revocation, dated after the order: every order member keeps it unless its one
# change is the revocation, so each refusal is one change from the control.
REVOKED_AFTER = [{"grantId": "grant-1", "revokedAt": AFTER_TX}]


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _json(value: object) -> bytes:
    return (json.dumps(value, indent=2, sort_keys=True, ensure_ascii=True) + "\n").encode()


Case = dict[str, Any]


def _seal(record: dict[str, Any]) -> dict[str, Any]:
    record["digest"] = reader.digest_of(record)
    return record


# issue 8: the accountability pair


def pair() -> dict[str, Any]:
    attestation = {"jti": "att-7c1e", "keyId": "key:agent-signer-1"}
    decision = _seal(
        {
            "type": "authorisation-decision",
            "attestation": dict(attestation),
            "revocationState": {
                "listVersion": "rl-2026-11-03-0412",
                "checkedAt": "2026-11-03T13:59:58Z",
            },
            "policy": {"version": "procurement-policy-14", "runningState": "enforcing"},
            "decision": "permit",
            "actionTime": TX,
        }
    )
    settlement = _seal(
        {
            "type": "settlement-record",
            "attestation": dict(attestation),
            "settledAt": "2026-11-03T14:00:09Z",
            "transaction": {"network": "eip155:8453", "amount": "5000.00"},
        }
    )
    return {
        "kind": "accountability-pair",
        "decisionRecord": decision,
        "settlementRecord": settlement,
    }


def _reseal(
    record: dict[str, Any],
    *,
    decision: dict[str, Any] | None = None,
    settlement: dict[str, Any] | None = None,
) -> dict[str, Any]:
    if decision is not None:
        record["decisionRecord"] = _seal(decision)
    if settlement is not None:
        record["settlementRecord"] = _seal(settlement)
    return record


def pair_variant(change: str) -> dict[str, Any]:
    record = pair()
    decision, settlement = (
        copy.deepcopy(record["decisionRecord"]),
        copy.deepcopy(record["settlementRecord"]),
    )
    if change == "jti":
        settlement["attestation"]["jti"] = "att-9d02"
        return _reseal(record, settlement=settlement)
    if change == "key":
        settlement["attestation"]["keyId"] = "key:agent-signer-2"
        return _reseal(record, settlement=settlement)
    if change == "edited":
        record["decisionRecord"]["policy"]["version"] = "procurement-policy-15"
        return record
    if change == "checked-after":
        decision["revocationState"]["checkedAt"] = "2026-11-03T14:00:30Z"
        return _reseal(record, decision=decision)
    del decision["revocationState"]
    return _reseal(record, decision=decision)


# issue 13: the order disputed two weeks later


def hop(grant: str, grantor: str, grantee: str, scope: list[str]) -> dict[str, Any]:
    return {
        "expiresAt": "2026-12-31T00:00:00Z",
        "grantId": grant,
        "grantee": grantee,
        "grantor": grantor,
        "notBefore": "2026-10-01T00:00:00Z",
        "scope": scope,
    }


CHAIN = [
    hop(
        "grant-1", "business:acme-procurement", "person:employee-41", ["order.place", "order.read"]
    ),
    hop("grant-2", "person:employee-41", "agent:purchasing", ["order.place"]),
]


def authority(
    *,
    delegation: list[dict[str, Any]] | None = None,
    observed: str | None = None,
    revoked: list[dict[str, str]] | None = None,
) -> dict[str, Any]:
    seen = observed or "2026-11-03T13:59:30Z"
    decided, observed_at = reader.instant(TX), reader.instant(seen)
    assert decided is not None and observed_at is not None
    age = decided[0] - observed_at[0]
    return {
        "approvedAction": {
            "approvedAt": "2026-11-03T13:55:00Z",
            "payloadSha256": _sha(ORDER),
            "target": "vendor/catalog-7731",
            "tool": "order.place",
        },
        "attempt": {"attemptId": "order-7731", "runId": "run-2026-11-03"},
        "authorityEvidence": {
            "evidenceAgeSeconds": age,
            "maxAgeSeconds": 180,
            "observedAt": seen,
            "revision": "status-snapshot-88",
            "revokedGrants": REVOKED_AFTER if revoked is None else revoked,
            "source": "signed-status-snapshot",
        },
        "contractId": authoritydispatch.CONTRACT_ID,
        "decisionTime": TX,
        "delegation": delegation or CHAIN,
        "dispatch": {
            "payloadFile": "dispatched.bin",
            "target": "vendor/catalog-7731",
            "tool": "order.place",
        },
    }


def order_case() -> dict[str, Any]:
    """The accepted order: every later event (key change, departure, revocation) is after it."""
    return {
        "kind": "authority-at-transaction",
        "transaction": {"id": "order-7731", "amountUsd": "5000.00"},
        "disputedAt": DISPUTE,
        "employment": {"person": "person:employee-41", "endedAt": AFTER_TX},
        "links": [
            {"grantId": "grant-1", "verifiedAt": "2026-11-03T13:58:00Z"},
            {"grantId": "grant-2", "verifiedAt": "2026-11-03T13:58:30Z"},
        ],
        "keys": {
            "key:acme-2026a": {
                "validFrom": "2026-01-01T00:00:00Z",
                "validUntil": "2026-11-06T00:00:00Z",
            },
            "key:acme-2026b": {
                "validFrom": "2026-11-06T00:00:00Z",
                "validUntil": "2027-11-06T00:00:00Z",
            },
        },
        "signatures": [
            {"grantId": "grant-1", "keyId": "key:acme-2026a", "signedAt": "2026-10-01T09:00:00Z"},
            {"grantId": "grant-2", "keyId": "key:acme-2026a", "signedAt": "2026-10-01T09:05:00Z"},
        ],
    }


def order_authority(change: str) -> dict[str, Any]:
    if change == "base":
        return authority()
    if change == "revoked-before":
        return authority(revoked=[{"grantId": "grant-1", "revokedAt": "2026-11-03T13:58:00Z"}])
    if change == "read-at-dispute":
        return authority(observed=DISPUTE)
    if change == "scope-amplified":
        return authority(
            delegation=[
                CHAIN[0],
                hop(
                    "grant-2",
                    "person:employee-41",
                    "agent:purchasing",
                    ["order.place", "order.delete"],
                ),
            ]
        )
    if change == "expired":
        return authority(delegation=[{**CHAIN[0], "expiresAt": "2026-11-03T13:59:00Z"}, CHAIN[1]])
    if change == "stale":
        return authority(observed="2026-11-03T13:50:00Z")
    if change == "no-business":
        return authority(
            delegation=[
                hop("grant-1", "person:employee-12", "person:employee-41", ["order.place"]),
                CHAIN[1],
            ]
        )
    return authority()


# issue 25: the demonstration


def demonstration() -> dict[str, Any]:
    return {
        "kind": "demonstration",
        "transactionTime": TX,
        "accountable": {
            "keyId": "key:principal-1",
            "legalIdentity": {"name": "Example Deployer Ltd", "basis": "declared"},
        },
        "claims": [
            {
                "claim": "mandate",
                "assertedBy": "party:deployer",
                "corroboratedBy": ["party:mandate-registry"],
                "observedAt": "2026-11-03T13:59:00Z",
            },
            {
                "claim": "identity",
                "assertedBy": "party:deployer",
                "corroboratedBy": ["party:key-directory"],
                "observedAt": "2026-11-03T13:59:10Z",
            },
        ],
        "completeness": {
            "claimed": True,
            "range": {"from": "2026-10-01T00:00:00Z", "to": "2026-10-31T23:59:59Z"},
            "committedBy": "party:witness-3",
            "parties": ["party:principal", "party:counterparty-1", "party:facilitator-1"],
        },
    }


def demonstration_variant(change: str) -> dict[str, Any]:
    record = demonstration()
    if change == "order-only":
        record["completeness"] = {
            "claimed": False,
            "committedBy": "party:counterparty-1",
            "parties": ["party:principal", "party:counterparty-1"],
        }
    elif change == "by-party":
        record["completeness"]["committedBy"] = "party:counterparty-1"
    elif change == "uncommitted":
        record["completeness"]["committedBy"] = None
    elif change == "unmarked":
        record["accountable"]["legalIdentity"] = {"name": "Example Deployer Ltd"}
    elif change == "key-only":
        record["accountable"] = {"keyId": "key:principal-1"}
    elif change == "issuer-only":
        record["claims"][0]["corroboratedBy"] = ["party:deployer"]
    elif change == "claim-time-absent":
        del record["claims"][1]["observedAt"]
    else:
        record["claims"][1]["observedAt"] = DISPUTE
    return record


def cases() -> list[Case]:  # noqa: C901
    """Every case: id, issue, kind, sentence, record, extra files, expected, twin, edit."""

    def case(
        name: str,
        issue: int,
        sentence: str,
        record: dict[str, Any],
        decision: str,
        reason: str,
        edit: str,
        *,
        twin: str | None = None,
        authority_record: dict[str, Any] | None = None,
        dispatched: bytes = ORDER,
    ) -> Case:
        files = {"case.json": _json(record)}
        if authority_record is not None:
            files["authority.json"] = _json(authority_record)
            files["dispatched.bin"] = dispatched
        return {
            "id": name,
            "issue": issue,
            "kind": record["kind"],
            "sentence": sentence,
            "files": files,
            "expected": {"decision": decision, "reason": reason},
            "twin": twin,
            "edit": edit,
        }

    s8a = (
        "The pre-settlement authorisation decision and the post-settlement settlement "
        "record must share one attestation identity (the same jti and verifying key)"
    )
    s8b = (
        "The authorisation record must carry the attestation it relied on, the revocation "
        "state as checked at decision time (list version plus timestamp)"
    )
    s8c = (
        "Both records must be independently verifiable (recomputable from their own bytes "
        "with a standard verifier)"
    )
    base8 = "pair-one-attestation"
    s13a = (
        "The merchant needs to prove that the agent had valid authority when the order was placed."
    )
    s13c = (
        "The attestation should show the chain of authority: business to authorized person to agent"
    )
    s13d = (
        "The evidence should still be verifiable after the transactions, even if keys "
        "change or the employee leaves the company"
    )
    s13e = (
        "Each component and link in the chain should show when it was verified and how "
        "long it was valid"
    )
    s13f = "The attestation should identify the business separately from the employee and the agent"
    s13g = "the evidence is kept when the order is placed"
    base13 = "order-authority-holds-at-transaction"

    def order(
        name: str,
        sentence: str,
        decision: str,
        reason: str,
        edit: str,
        change: str,
        mutate: Any = None,
        dispatched: bytes = ORDER,
    ) -> Case:
        record = order_case()
        if mutate:
            mutate(record)
        return case(
            name,
            13,
            sentence,
            record,
            decision,
            reason,
            edit,
            twin=base13,
            authority_record=order_authority(change),
            dispatched=dispatched,
        )

    def left(record: dict[str, Any]) -> None:
        record["employment"]["endedAt"] = "2026-11-02T17:00:00Z"

    def stale_key(record: dict[str, Any]) -> None:
        record["keys"]["key:acme-2026a"]["validUntil"] = "2026-09-30T00:00:00Z"

    def no_history(record: dict[str, Any]) -> None:
        del record["keys"]["key:acme-2026a"]

    def link_read_late(record: dict[str, Any]) -> None:
        record["links"][1]["verifiedAt"] = DISPUTE

    def no_employment(record: dict[str, Any]) -> None:
        del record["employment"]

    def link_unverified(record: dict[str, Any]) -> None:
        del record["links"][1]["verifiedAt"]

    base25 = "demonstration-independent-and-complete"
    s25a = (
        "Where a record's identity or authority fields rest only on the issuer's signature, "
        "an evaluator MUST NOT treat them as an independent finding"
    )
    s25b = (
        "which requires the sequence to be committed by something other than the party "
        "whose omissions it would reveal"
    )
    s25c = (
        "a sequence kept or attested only by parties to the transactions it covers "
        "evidences their order, not that no record was omitted"
    )
    s25d = "The record must make rotation cost a legal identity, not a keypair"
    s25e = "the record should mark which hop is verified and which is declared"
    s25f = "the identity and mandate claims the action relied on were what they were *at the time*"

    def demo(
        name: str,
        sentence: str,
        decision: str,
        reason: str,
        edit: str,
        change: str,
        twin: str | None = base25,
    ) -> Case:
        return case(
            name, 25, sentence, demonstration_variant(change), decision, reason, edit, twin=twin
        )

    return [
        case(
            base8,
            8,
            s8a,
            pair(),
            "accepted",
            "pair_joins",
            "control: one attestation names both records, the decision carries the revocation "
            "state it checked, and both digests recompute",
        ),
        case(
            "pair-jti-differs",
            8,
            s8a,
            pair_variant("jti"),
            "rejected",
            "attestation_not_shared",
            "the settlement record carries another jti than the decision",
            twin=base8,
        ),
        case(
            "pair-verifying-key-differs",
            8,
            s8a,
            pair_variant("key"),
            "rejected",
            "attestation_not_shared",
            "the settlement record carries another verifying key than the decision",
            twin=base8,
        ),
        case(
            "pair-record-edited",
            8,
            s8c,
            pair_variant("edited"),
            "rejected",
            "record_digest_mismatch",
            "the policy version of the decision was edited after its digest was taken",
            twin=base8,
        ),
        case(
            "pair-revocation-checked-after-action",
            8,
            s8b,
            pair_variant("checked-after"),
            "rejected",
            "status_read_after_transaction",
            "the revocation list was read thirty seconds after the action time",
            twin=base8,
        ),
        case(
            "pair-revocation-state-absent",
            8,
            s8b,
            pair_variant("absent"),
            "indeterminate",
            "decision_field_missing",
            "the decision carries no revocation state, so what was checked cannot be read",
            twin=base8,
        ),
        case(
            base13,
            13,
            s13a,
            order_case(),
            "accepted",
            "authority_held_at_transaction",
            "control: the key changed, the employee left and the grant was revoked, each after "
            "the order",
            authority_record=order_authority("base"),
        ),
        order(
            "order-grant-revoked-before-transaction",
            s13a,
            "rejected",
            "grant_revoked",
            "the business revoked the person's grant before the order was placed",
            "revoked-before",
        ),
        order(
            "order-status-read-at-dispute",
            s13g,
            "rejected",
            "status_read_after_transaction",
            "the authority status was read at the time of the dispute, not the order",
            "read-at-dispute",
        ),
        order(
            "order-link-verified-at-dispute",
            s13e,
            "rejected",
            "status_read_after_transaction",
            "the link from person to agent was first verified at the time of the dispute",
            "base",
            link_read_late,
        ),
        order(
            "order-authorizer-left-before",
            s13d,
            "rejected",
            "authorizer_left_before_transaction",
            "the person who authorized had left the business the day before the order",
            "base",
            left,
        ),
        order(
            "order-chain-names-no-business",
            s13f,
            "rejected",
            "chain_root_not_business",
            "the chain starts at a person, so the business is not identified apart from them",
            "no-business",
        ),
        order(
            "order-grant-expired-before-transaction",
            s13e,
            "rejected",
            "grant_expired",
            "the business's grant to the person expired a minute before the order",
            "expired",
        ),
        order(
            "order-status-evidence-stale",
            s13g,
            "rejected",
            "authority_evidence_stale",
            "the status evidence was read ten minutes before the order, past the limit",
            "stale",
        ),
        order(
            "order-agent-scope-exceeds-person",
            s13c,
            "rejected",
            "scope_amplified",
            "the agent holds order.delete, which the person was never given",
            "scope-amplified",
        ),
        order(
            "order-bytes-differ-from-approval",
            s13a,
            "rejected",
            "dispatch_not_approved",
            "the order placed is for twenty servers, not the two that were approved",
            "base",
            dispatched=OTHER_ORDER,
        ),
        order(
            "order-signing-key-expired-before-signing",
            s13d,
            "rejected",
            "key_not_valid_at_signing",
            "the key that signed the grants had expired before it signed",
            "base",
            stale_key,
        ),
        order(
            "order-employment-record-absent",
            s13d,
            "indeterminate",
            "employment_record_absent",
            "the record carries no employment of the person who authorized, so whether they "
            "had left before the order cannot be read",
            "base",
            no_employment,
        ),
        order(
            "order-key-history-absent",
            s13d,
            "indeterminate",
            "key_history_absent",
            "the grants were signed by a key the record carries no history for",
            "base",
            no_history,
        ),
        order(
            "order-link-verification-absent",
            s13e,
            "indeterminate",
            "chain_link_validity_missing",
            "the link from person to agent shows no time of verification",
            "base",
            link_unverified,
        ),
        case(
            base25,
            25,
            s25b,
            demonstration(),
            "accepted",
            "demonstration_holds",
            "control: each claim is corroborated by a party other than its issuer, the "
            "completeness commitment comes from a non-party, and the legal identity is marked",
        ),
        demo(
            "demonstration-order-only-stated",
            s25c,
            "accepted",
            "demonstration_holds",
            "control: the record claims order only, kept by a counterparty, and says so",
            "order-only",
            twin=None,
        ),
        demo(
            "demonstration-completeness-by-counterparty",
            s25c,
            "rejected",
            "completeness_committed_by_party",
            "completeness is claimed over a sequence a counterparty to those transactions "
            "committed",
            "by-party",
        ),
        demo(
            "demonstration-binding-unmarked",
            s25e,
            "rejected",
            "binding_basis_unmarked",
            "the legal identity is named without saying whether it was verified or declared",
            "unmarked",
        ),
        demo(
            "demonstration-state-read-after-transaction",
            s25f,
            "rejected",
            "status_read_after_transaction",
            "the identity claim was observed at the time of the dispute, not the transaction",
            "dispute-read",
        ),
        demo(
            "demonstration-claim-time-absent",
            s25f,
            "indeterminate",
            "claim_time_missing",
            "the identity claim carries no time at which it was observed, so what it was at "
            "the time cannot be read",
            "claim-time-absent",
        ),
        demo(
            "demonstration-issuer-signed-only",
            s25a,
            "indeterminate",
            "identity_claim_issuer_signed_only",
            "the mandate claim is corroborated only by the party that issued it",
            "issuer-only",
        ),
        demo(
            "demonstration-completeness-uncommitted",
            s25b,
            "indeterminate",
            "completeness_commitment_absent",
            "completeness is claimed and no party committed the sequence",
            "uncommitted",
        ),
        demo(
            "demonstration-legal-identity-key-only",
            s25d,
            "indeterminate",
            "legal_identity_unresolved",
            "the accountable party is a key and resolves to no legal identity",
            "key-only",
        ),
    ]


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


def generate(root: Path = ROOT) -> dict[str, Any]:
    """Write every case and the manifest, and return the manifest."""
    entries = []
    for item in cases():
        directory = root / "cases" / item["id"]
        directory.mkdir(parents=True, exist_ok=True)
        for filename, data in item["files"].items():
            (directory / filename).write_bytes(data)
        entry: dict[str, Any] = {
            "edit": item["edit"],
            "sentenceFrom": "thread comment" if item["sentence"] in COMMENT_SENTENCES else "issue",
            "expected": item["expected"],
            "files": {key: _sha(value) for key, value in sorted(item["files"].items())},
            "id": item["id"],
            "issue": item["issue"],
            "kind": item["kind"],
            "path": f"cases/{item['id']}",
            "sentence": item["sentence"],
        }
        if item["twin"]:
            entry["twin"] = item["twin"]
        entries.append(entry)
    manifest: dict[str, Any] = {
        "corpusDigest": _sha(_json(entries)),
        "sources": SOURCES,
        "suite": SUITE,
        "verifierContract": "verifier case.json --json; exit 0 accepted, 1 rejected, "
        "2 indeterminate",
        "vectors": entries,
    }
    words = [entry["expected"]["decision"] for entry in entries]
    manifest["counts"] = {word: words.count(word) for word in sorted(set(words))}
    import sys
    from pathlib import Path as _Path

    sys.path.insert(0, str(_Path(__file__).resolve().parent.parent))
    from comparison_declarations import declared
    manifest = declared(manifest)
    (root / "MANIFEST.json").write_bytes(_json(manifest))
    (root / "INDEX.md").write_text(index(manifest), encoding="ascii")
    (root / perturbations.TABLE).parent.mkdir(parents=True, exist_ok=True)
    (root / perturbations.TABLE).write_bytes(perturbations.table_bytes(root))
    return manifest


def index(manifest: dict[str, Any]) -> str:
    lines = [
        "# x402 identity use cases",
        "",
        "Generated by `gen_vectors.py`. Do not edit: every regeneration rewrites it.",
        "",
        f"Suite: `{SUITE}`.",
        "",
        f"Corpus digest: `{manifest['corpusDigest']}`",
        "",
        "| id | issue | decision | reason | twin | edit |",
        "| --- | --- | --- | --- | --- | --- |",
    ]
    for entry in manifest["vectors"]:
        expected = entry["expected"]
        twin = f"`{entry['twin']}`" if entry.get("twin") else ""
        lines.append(
            f"| `{entry['id']}` | {entry['issue']} | {expected['decision']} | "
            f"`{expected['reason']}` | {twin} | {entry['edit']} |"
        )
    return "\n".join(lines) + "\n"


if __name__ == "__main__":
    generate()
