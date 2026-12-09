"""The table of perturbed records both readers judge: ``tests/perturbations.json``.

Each row starts from the files of one committed member (``base``), applies a list of
edits, and states the decision and reason the specification gives the result. The
expected verdicts are written here by hand, never computed by a reader, so a reader
that agrees with the table agrees with the specification, and the Python reader
(``tests/test_corpus.py``) and the Go reader (``corpusreaders/x402identityusecases_test.go``)
read the same rows, so the two agree by construction.

An edit names one file of the member and does one thing to it:

* ``{"file", "set": path, "value": v}`` sets the JSON value at ``path`` (a list of member
  names and list indices; an index equal to the list's length appends, ``[]`` is the whole
  document);
* ``{"file", "delete": path}`` removes the member or list element at ``path``;
* ``{"file", "text": s}`` replaces the file with the UTF-8 bytes of ``s``;
* ``{"file", "base64": s}`` replaces the file with the decoded bytes;
* ``{"file", "remove": true}`` deletes the file.

A file changed by ``set`` or ``delete`` is written back as indented JSON; only its parsed
value matters, never its spelling. A row whose change touches the bytes themselves (a
repeated member, an unreadable number, an encoding) uses ``text`` or ``base64``.

``gen_vectors.py`` writes the table; ``python perturbations.py`` prints it.
"""

from __future__ import annotations

import base64
import copy
import hashlib
import json
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent
TABLE = Path("tests") / "perturbations.json"

TX = "2026-11-03T14:00:00Z"
TX_PLUS_1 = "2026-11-03T14:00:01Z"
TX_MINUS_1 = "2026-11-03T13:59:59Z"
DISPUTE = "2026-11-17T09:00:00Z"

PAIR = "pair-one-attestation"
ORDER = "order-authority-holds-at-transaction"
DEMO = "demonstration-independent-and-complete"

ACC, REJ, IND = "accepted", "rejected", "indeterminate"
PAIR_OK = (ACC, "pair_joins")
ORDER_OK = (ACC, "authority_held_at_transaction")
DEMO_OK = (ACC, "demonstration_holds")
UNREADABLE = (REJ, "record_unreadable")
STATUS = (REJ, "status_read_after_transaction")
LINK_MISSING = (IND, "chain_link_validity_missing")
LEFT = (REJ, "authorizer_left_before_transaction")
KEY_INVALID = (REJ, "key_not_valid_at_signing")
KEY_HISTORY = (IND, "key_history_absent")
EMPLOYMENT = (IND, "employment_record_absent")
CHAIN_ROOT = (REJ, "chain_root_not_business")
DECISION_MISSING = (IND, "decision_field_missing")
DIGEST = (REJ, "record_digest_mismatch")
NOT_SHARED = (REJ, "attestation_not_shared")
CLAIM_TIME = (IND, "claim_time_missing")
ISSUER_ONLY = (IND, "identity_claim_issuer_signed_only")
BY_PARTY = (REJ, "completeness_committed_by_party")
UNCOMMITTED = (IND, "completeness_commitment_absent")
UNRESOLVED = (IND, "legal_identity_unresolved")
UNMARKED = (REJ, "binding_basis_unmarked")

# Every spelling of a time the shared grammar refuses, each with what it shows.
UNREADABLE_TIMES = (
    "2026-11-03",  # a date alone
    "2026-11-03T14:00:00",  # no offset
    "2026-11-03t14:00:00Z",  # lower-case t
    "2026-11-03T14:00:00z",  # lower-case z
    "2026-11-03T14:00:00,5Z",  # a comma before the fraction
    "2026-11-03T14:00:00.Z",  # a point with no digits
    "2026-11-03T14:00:00+0000",  # an offset with no colon
    "2026-11-03T14:00Z",  # no seconds
    "2026-02-30T00:00:00Z",  # no such day
    "2027-02-29T00:00:00Z",  # no leap day that year
    "2026-11-03T24:00:00Z",  # hour 24
    "2026-11-03T14:60:00Z",  # minute 60
    "2026-11-03T14:00:60Z",  # second 60
    "2026-11-03T14:00:00+24:00",  # offset hour 24
    "2026-11-03T14:00:00+05:60",  # offset minute 60
    "0000-11-03T14:00:00Z",  # year zero
    "２026-11-03T14:00:00Z",  # a full-width digit
    "2026-11-03T14:00:00Z\n",  # a trailing newline
)
SPACED_TIMES = (
    "2026-11-03 14:00:00Z",
    " 2026-11-03T14:00:00Z",
    "2026-11-03T14:00:00Z ",
    "2026-11-03T14:00:00 Z",
)


def _digest(record: dict[str, Any]) -> str:
    """SHA-256 over the compact, sorted, ASCII-escaped JSON of the record without ``digest``.

    Written here rather than imported from the reader, so a table digest is not the reader's
    own answer.
    """
    body = {key: value for key, value in record.items() if key != "digest"}
    text = json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(text.encode()).hexdigest()


def _read(root: Path, base: str, name: str) -> Any:
    return json.loads((root / "cases" / base / name).read_text(encoding="utf-8"))


def _put(document: Any, path: list[Any], value: Any) -> Any:
    if not path:
        return value
    node = document
    for step in path[:-1]:
        node = node[step]
    last = path[-1]
    if isinstance(node, list) and last == len(node):
        node.append(value)
    else:
        node[last] = value
    return document


def _drop(document: Any, path: list[Any]) -> Any:
    node = document
    for step in path[:-1]:
        node = node[step]
    del node[path[-1]]
    return document


def apply(edits: list[dict[str, Any]], files: dict[str, bytes]) -> dict[str, bytes]:
    """The member's files after ``edits``: the one reading of an edit both readers' tests share."""
    out = dict(files)
    for edit in edits:
        name = edit["file"]
        if "text" in edit:
            out[name] = edit["text"].encode("utf-8", "surrogatepass")
        elif "base64" in edit:
            out[name] = base64.b64decode(edit["base64"])
        elif edit.get("remove"):
            out.pop(name, None)
        else:
            document = json.loads(out[name].decode("utf-8"))
            if "set" in edit:
                document = _put(document, list(edit["set"]), copy.deepcopy(edit["value"]))
            else:
                document = _drop(document, list(edit["delete"]))
            out[name] = (json.dumps(document, indent=2, sort_keys=True) + "\n").encode()
    return out


def materialise(row: dict[str, Any], dest: Path, root: Path = ROOT) -> Path:
    """Write the row's member into ``dest`` and return the path of its case.json."""
    source = root / "cases" / row["base"]
    files = {path.name: path.read_bytes() for path in sorted(source.iterdir()) if path.is_file()}
    dest.mkdir(parents=True, exist_ok=True)
    for name, data in apply(row["edits"], files).items():
        (dest / name).write_bytes(data)
    return dest / "case.json"


class _Table:
    """Collects rows; every row names its group, the test that reads it."""

    def __init__(self, root: Path) -> None:
        self.root = root
        self.rows: list[dict[str, Any]] = []

    def add(
        self,
        group: str,
        name: str,
        base: str,
        edits: list[Any],
        expected: tuple[str, str],
    ) -> None:
        self.rows.append(
            {
                "base": base,
                "edits": [
                    one
                    for edit in edits
                    for one in (edit if isinstance(edit, list) else [edit])
                ],
                "expected": {"decision": expected[0], "reason": expected[1]},
                "group": group,
                "id": f"{group}--{name}",
            }
        )

    def resealed(
        self, base: str, record: str, changes: list[tuple[list[Any], Any]]
    ) -> list[dict[str, Any]]:
        """The edits that change a pair record and set its digest to the recomputed one."""
        value = _read(self.root, base, "case.json")[record]
        edits = []
        for path, new in changes:
            _put(value, path, copy.deepcopy(new))
            edits.append(_case([record, *path], new))
        value["digest"] = _digest(value)
        return [*edits, _case([record, "digest"], value["digest"])]


def _case(path: list[Any], value: Any) -> dict[str, Any]:
    return {"file": "case.json", "set": path, "value": value}


def _case_del(path: list[Any]) -> dict[str, Any]:
    return {"file": "case.json", "delete": path}


def _auth(path: list[Any], value: Any) -> dict[str, Any]:
    return {"file": "authority.json", "set": path, "value": value}


def _auth_del(path: list[Any]) -> dict[str, Any]:
    return {"file": "authority.json", "delete": path}


def _party_case(t: _Table) -> None:
    g = "party-case"
    t.add(g, "corroborator-capitalised", DEMO,
          [_case(["claims", 0, "corroboratedBy"], ["Party:Deployer"])], ISSUER_ONLY)
    t.add(g, "corroborator-upper-case", DEMO,
          [_case(["claims", 1, "corroboratedBy"], ["PARTY:DEPLOYER"])], ISSUER_ONLY)
    t.add(g, "issuer-upper-case", DEMO,
          [_case(["claims", 0, "assertedBy"], "PARTY:Deployer"),
           _case(["claims", 0, "corroboratedBy"], ["party:deployer"])], ISSUER_ONLY)
    t.add(g, "committer-capitalised", DEMO,
          [_case(["completeness", "committedBy"], "Party:Counterparty-1")], BY_PARTY)
    t.add(g, "party-list-upper-case", DEMO,
          [_case(["completeness", "parties"],
                 ["PARTY:PRINCIPAL", "party:counterparty-1", "party:facilitator-1"]),
           _case(["completeness", "committedBy"], "party:principal")], BY_PARTY)
    t.add(g, "another-party-in-another-case", DEMO,
          [_case(["claims", 0, "corroboratedBy"], ["Party:Mandate-Registry"])], DEMO_OK)
    t.add(g, "non-ascii-letter-is-not-folded", DEMO,
          [_case(["claims", 0, "corroboratedBy"], ["party:dÉployer"]),
           _case(["claims", 0, "assertedBy"], "party:déployer")], DEMO_OK)


def _party_space(t: _Table) -> None:
    g = "party-space"
    for name, padded in (
        ("trailing-space", "party:deployer "),
        ("leading-tab", "\tparty:deployer"),
        ("trailing-newline", "party:deployer\n"),
        ("mixed", "\r\n party:deployer \t"),
        ("no-break-space", " party:deployer "),
        ("ideographic-space", "party:deployer　"),
        ("vertical-tab-and-form-feed", "\x0bparty:deployer\x0c"),
    ):
        t.add(g, f"corroborator-{name}", DEMO,
              [_case(["claims", 0, "corroboratedBy"], [padded])], ISSUER_ONLY)
    t.add(g, "committer-leading-space", DEMO,
          [_case(["completeness", "committedBy"], " party:counterparty-1")], BY_PARTY)
    t.add(g, "party-list-trailing-tab", DEMO,
          [_case(["completeness", "parties"],
                 ["party:principal\t", "party:counterparty-1", "party:facilitator-1"]),
           _case(["completeness", "committedBy"], "party:principal")], BY_PARTY)
    t.add(g, "committer-blank-is-absent", DEMO,
          [_case(["completeness", "committedBy"], " \t ")], UNCOMMITTED)
    t.add(g, "inner-space-is-another-party", DEMO,
          [_case(["claims", 0, "corroboratedBy"], ["party: deployer"])], DEMO_OK)
    t.add(g, "zero-width-space-is-not-white-space", DEMO,
          [_case(["claims", 0, "corroboratedBy"], ["​party:deployer"])], DEMO_OK)


def _legal_blank(t: _Table) -> None:
    g = "legal-blank"
    path = ["accountable", "legalIdentity", "name"]
    for name, value in (
        ("space", " "),
        ("tab", "\t"),
        ("empty", ""),
        ("newlines", "\n\r\n"),
        ("ideographic-space", "　"),
        ("null", None),
        ("number", 5),
        ("list", ["Example Deployer Ltd"]),
    ):
        t.add(g, name, DEMO, [_case(path, value)], UNRESOLVED)
    t.add(g, "absent", DEMO, [_case_del(path)], UNRESOLVED)
    t.add(g, "padded-name-resolves", DEMO, [_case(path, " Example Deployer Ltd ")], DEMO_OK)


def _time_fields(t: _Table, group: str, label: str, value: Any) -> None:
    """One row per time field, each with the verdict D-TIME names for an unreadable time."""
    t.add(group, f"pair-action-time-{label}", PAIR,
          [t.resealed(PAIR, "decisionRecord", [(["actionTime"], value)])], DECISION_MISSING)
    t.add(group, f"pair-checked-at-{label}", PAIR,
          [t.resealed(PAIR, "decisionRecord", [(["revocationState", "checkedAt"], value)])],
          DECISION_MISSING)
    t.add(group, f"link-verified-at-{label}", ORDER,
          [_case(["links", 1, "verifiedAt"], value)], LINK_MISSING)
    t.add(group, f"employment-ended-at-{label}", ORDER,
          [_case(["employment", "endedAt"], value)], LEFT)
    t.add(group, f"signed-at-{label}", ORDER,
          [_case(["signatures", 0, "signedAt"], value)], KEY_INVALID)
    t.add(group, f"key-valid-until-{label}", ORDER,
          [_case(["keys", "key:acme-2026a", "validUntil"], value)], KEY_INVALID)
    t.add(group, f"transaction-time-{label}", DEMO,
          [_case(["transactionTime"], value)], CLAIM_TIME)
    t.add(group, f"claim-observed-at-{label}", DEMO,
          [_case(["claims", 1, "observedAt"], value)], CLAIM_TIME)
    t.add(group, f"authority-decision-time-{label}", ORDER,
          [_auth(["decisionTime"], value)], UNREADABLE)
    t.add(group, f"authority-observed-at-{label}", ORDER,
          [_auth(["authorityEvidence", "observedAt"], value)], UNREADABLE)


def _time_space(t: _Table) -> None:
    for index, value in enumerate(SPACED_TIMES):
        _time_fields(t, "time-space", f"spaced-{index}", value)


def _time_grammar(t: _Table) -> None:
    g = "time-grammar"
    # Times compare as instants, whatever their offset.
    for name, value, expected in (
        ("minus-five-hours-equal", "2026-11-03T09:00:00-05:00", ORDER_OK),
        ("minus-five-hours-one-second-after", "2026-11-03T09:00:01-05:00", STATUS),
        ("minus-zero-equal", "2026-11-03T14:00:00-00:00", ORDER_OK),
        ("plus-ten-hours-before", "2026-11-03T23:59:59+10:00", ORDER_OK),
        ("plus-ten-hours-after", "2026-11-04T00:00:01+10:00", STATUS),
        ("nanosecond-after", "2026-11-03T14:00:00.000000001Z", STATUS),
        ("long-fraction-after", "2026-11-03T14:00:00.0000000000001Z", STATUS),
        ("nanosecond-before", "2026-11-03T13:59:59.999999999Z", ORDER_OK),
        ("zero-fraction-equal", "2026-11-03T14:00:00.000Z", ORDER_OK),
    ):
        t.add(g, f"link-{name}", ORDER, [_case(["links", 1, "verifiedAt"], value)], expected)
    t.add(g, "pair-checked-at-offset-before", PAIR,
          [t.resealed(PAIR, "decisionRecord",
                      [(["revocationState", "checkedAt"], "2026-11-03T08:59:59-05:00")])], PAIR_OK)
    t.add(g, "pair-checked-at-offset-after", PAIR,
          [t.resealed(PAIR, "decisionRecord",
                      [(["revocationState", "checkedAt"], "2026-11-03T15:00:01+01:00")])], STATUS)
    t.add(g, "claim-offset-before", DEMO,
          [_case(["claims", 1, "observedAt"], "2026-11-03T23:59:00+10:00")], DEMO_OK)
    t.add(g, "claim-half-second-after", DEMO,
          [_case(["claims", 1, "observedAt"], "2026-11-04T00:00:00.5+10:00")], STATUS)
    t.add(g, "authority-decision-time-in-another-offset", ORDER,
          [_auth(["decisionTime"], "2026-11-03T09:00:00-05:00")], ORDER_OK)
    t.add(g, "authority-decision-time-with-a-fraction", ORDER,
          [_auth(["decisionTime"], "2026-11-03T14:00:00.000Z")], UNREADABLE)
    t.add(g, "authority-revoked-at-unreadable", ORDER,
          [_auth(["authorityEvidence", "revokedGrants", 0, "revokedAt"], "2026-11-13")],
          UNREADABLE)
    t.add(g, "authority-not-before-unreadable", ORDER,
          [_auth(["delegation", 0, "notBefore"], "2026-10-01T00:00:00")], UNREADABLE)
    t.add(g, "authority-expires-at-unreadable", ORDER,
          [_auth(["delegation", 1, "expiresAt"], "2026-12-31t00:00:00Z")], UNREADABLE)
    t.add(g, "leap-day-reads", ORDER,
          [_case(["employment", "endedAt"], "2028-02-29T00:00:00Z")], ORDER_OK)
    for index, value in enumerate(UNREADABLE_TIMES):
        _time_fields(t, g, f"form-{index}", value)
    _time_fields(t, g, "number", 1793714400)
    _time_fields(t, g, "list", [TX])


def _equal_instants(t: _Table) -> None:
    g = "equal-instants"

    def checked(value: str) -> dict[str, Any]:
        return t.resealed(PAIR, "decisionRecord", [(["revocationState", "checkedAt"], value)])

    t.add(g, "checked-at-equals-action-time", PAIR, [checked(TX)], PAIR_OK)
    t.add(g, "checked-at-one-second-after", PAIR, [checked(TX_PLUS_1)], STATUS)
    t.add(g, "checked-at-one-second-before", PAIR, [checked(TX_MINUS_1)], PAIR_OK)
    link = ["links", 1, "verifiedAt"]
    t.add(g, "verified-at-equals-decision-time", ORDER, [_case(link, TX)], ORDER_OK)
    t.add(g, "verified-at-one-second-after", ORDER, [_case(link, TX_PLUS_1)], STATUS)
    t.add(g, "verified-at-one-second-before", ORDER, [_case(link, TX_MINUS_1)], ORDER_OK)
    t.add(g, "evidence-observed-at-equals-decision-time", ORDER,
          [_auth(["authorityEvidence", "observedAt"], TX),
           _auth(["authorityEvidence", "evidenceAgeSeconds"], 0)], ORDER_OK)
    t.add(g, "evidence-observed-at-one-second-after", ORDER,
          [_auth(["authorityEvidence", "observedAt"], TX_PLUS_1),
           _auth(["authorityEvidence", "evidenceAgeSeconds"], -1)], STATUS)
    seen = ["claims", 1, "observedAt"]
    t.add(g, "observed-at-equals-transaction-time", DEMO, [_case(seen, TX)], DEMO_OK)
    t.add(g, "observed-at-one-second-after", DEMO, [_case(seen, TX_PLUS_1)], STATUS)
    t.add(g, "observed-at-one-second-before", DEMO, [_case(seen, TX_MINUS_1)], DEMO_OK)
    ended = ["employment", "endedAt"]
    t.add(g, "ended-at-equals-decision-time", ORDER, [_case(ended, TX)], LEFT)
    t.add(g, "ended-at-one-second-after", ORDER, [_case(ended, TX_PLUS_1)], ORDER_OK)
    t.add(g, "ended-at-one-second-before", ORDER, [_case(ended, TX_MINUS_1)], LEFT)
    signed = ["signatures", 0, "signedAt"]
    t.add(g, "signed-at-equals-valid-from", ORDER,
          [_case(signed, "2026-01-01T00:00:00Z")], ORDER_OK)
    t.add(g, "signed-at-one-second-before-valid-from", ORDER,
          [_case(signed, "2025-12-31T23:59:59Z")], KEY_INVALID)
    until = ["keys", "key:acme-2026a", "validUntil"]
    t.add(g, "signed-at-equals-valid-until", ORDER,
          [_case(until, "2026-10-01T09:05:00Z")], KEY_INVALID)
    t.add(g, "signed-at-one-second-before-valid-until", ORDER,
          [_case(until, "2026-10-01T09:05:01Z")], ORDER_OK)


def _first_rule(t: _Table) -> None:
    g = "first-rule"
    t.add(g, "status-at-dispute-and-grant-revoked", "order-status-read-at-dispute",
          [_auth(["authorityEvidence", "revokedGrants", 0, "revokedAt"], "2026-11-03T13:58:00Z")],
          STATUS)
    t.add(g, "digest-mismatch-and-jti-differs", "pair-jti-differs",
          [_case(["decisionRecord", "policy", "version"], "procurement-policy-15")], DIGEST)
    t.add(g, "completeness-by-party-and-binding-unmarked",
          "demonstration-completeness-by-counterparty",
          [_case(["accountable", "legalIdentity"], {"name": "Example Deployer Ltd"})], BY_PARTY)
    t.add(g, "completeness-by-party-and-claim-time-absent",
          "demonstration-completeness-by-counterparty",
          [_case_del(["claims", 0, "observedAt"])], BY_PARTY)
    t.add(g, "binding-unmarked-and-claim-time-absent", "demonstration-binding-unmarked",
          [_case_del(["claims", 1, "observedAt"])], UNMARKED)
    t.add(g, "authorizer-left-and-key-history-absent", "order-authorizer-left-before",
          [_case_del(["keys", "key:acme-2026a"])], LEFT)
    t.add(g, "grant-revoked-and-key-expired", "order-grant-revoked-before-transaction",
          [_case(["keys", "key:acme-2026a", "validUntil"], "2026-09-30T00:00:00Z")],
          (REJ, "grant_revoked"))
    t.add(g, "chain-no-business-and-link-unverified", ORDER,
          [_auth(["delegation", 0, "grantor"], "person:employee-12"),
           _case_del(["links", 1, "verifiedAt"])], CHAIN_ROOT)
    t.add(g, "key-invalid-and-employment-absent", ORDER,
          [_case(["keys", "key:acme-2026a", "validUntil"], "2026-09-30T00:00:00Z"),
           _case_del(["employment"])], KEY_INVALID)
    t.add(g, "employment-absent-and-key-history-absent", ORDER,
          [_case_del(["employment"]), _case_del(["keys", "key:acme-2026a"])], EMPLOYMENT)


def _demo_text(t: _Table, base: str) -> str:
    return (t.root / "cases" / base / "case.json").read_text(encoding="utf-8")


def _repeated_member(t: _Table) -> None:
    g = "repeated-member"
    demo = _demo_text(t, DEMO)
    t.add(g, "case-top-level", DEMO,
          [{"file": "case.json", "text": '{\n  "kind": "demonstration",' + demo[1:]}], UNREADABLE)
    t.add(g, "case-top-level-escaped-name", DEMO,
          [{"file": "case.json", "text": '{\n  "\\u006bind": "demonstration",' + demo[1:]}],
          UNREADABLE)
    t.add(g, "case-nested", DEMO,
          [{"file": "case.json",
            "text": demo.replace('"assertedBy": "party:deployer",',
                                 '"assertedBy": "party:deployer", "assertedBy": "party:other",',
                                 1)}], UNREADABLE)
    order = _demo_text(t, ORDER)
    t.add(g, "order-case", ORDER,
          [{"file": "case.json", "text": '{\n  "disputedAt": "2026-11-17T09:00:00Z",' + order[1:]}],
          UNREADABLE)
    authority = (t.root / "cases" / ORDER / "authority.json").read_text(encoding="utf-8")
    t.add(g, "authority-top-level", ORDER,
          [{"file": "authority.json",
            "text": '{\n  "decisionTime": "2026-11-03T14:00:00Z",' + authority[1:]}], UNREADABLE)
    pair = _demo_text(t, PAIR)
    t.add(g, "pair-attestation", PAIR,
          [{"file": "case.json",
            "text": pair.replace('"jti": "att-7c1e",',
                                 '"jti": "att-7c1e", "jti": "att-9d02",', 1)}],
          UNREADABLE)


def _repeat_reorder(t: _Table) -> None:
    g = "repeat-reorder"
    links = _read(t.root, ORDER, "case.json")["links"]
    signatures = _read(t.root, ORDER, "case.json")["signatures"]
    t.add(g, "a-grant-verified-at-the-order-and-again-after", ORDER,
          [_case(["links"], [*links, {"grantId": "grant-2", "verifiedAt": DISPUTE}])], STATUS)
    t.add(g, "a-grant-verified-twice-before", ORDER,
          [_case(["links"],
                 [*links, {"grantId": "grant-2", "verifiedAt": "2026-11-03T13:59:00Z"}])],
          ORDER_OK)
    t.add(g, "links-reversed", ORDER, [_case(["links"], links[::-1])], ORDER_OK)
    t.add(g, "signatures-reversed", ORDER, [_case(["signatures"], signatures[::-1])], ORDER_OK)
    t.add(g, "signatures-repeated", ORDER, [_case(["signatures"], signatures * 2)], ORDER_OK)
    claims = _read(t.root, DEMO, "case.json")["claims"]
    t.add(g, "claims-reversed", DEMO, [_case(["claims"], claims[::-1])], DEMO_OK)
    issuer_only = _read(t.root, "demonstration-issuer-signed-only", "case.json")["claims"]
    t.add(g, "issuer-only-claims-reversed", "demonstration-issuer-signed-only",
          [_case(["claims"], issuer_only[::-1])], ISSUER_ONLY)
    t.add(g, "issuer-listed-twice", DEMO,
          [_case(["claims", 0, "corroboratedBy"], ["party:deployer", "party:deployer"])],
          ISSUER_ONLY)
    t.add(g, "issuer-and-another-party", DEMO,
          [_case(["claims", 0, "corroboratedBy"], ["party:deployer", "party:mandate-registry"])],
          DEMO_OK)
    t.add(g, "parties-repeated", DEMO,
          [_case(["completeness", "parties"],
                 ["party:principal", "party:principal", "party:counterparty-1"])], DEMO_OK)
    t.add(g, "status-after-in-the-first-claim", "demonstration-state-read-after-transaction",
          [_case(["claims"],
                 _read(t.root, "demonstration-state-read-after-transaction", "case.json")["claims"][
                     ::-1])], STATUS)


def _malformed_shape(t: _Table) -> None:  # noqa: PLR0915
    g = "malformed-shape"
    for name, value in (("string", "x"), ("number", 5), ("null", None), ("list", []),
                        ("empty-object", {})):
        t.add(g, f"link-element-{name}", ORDER, [_case(["links", 1], value)], LINK_MISSING)
        t.add(g, f"signature-element-{name}", ORDER, [_case(["signatures", 1], value)],
              KEY_HISTORY)
        t.add(g, f"claim-element-{name}", DEMO, [_case(["claims", 1], value)], CLAIM_TIME)
        t.add(g, f"delegation-element-{name}", ORDER, [_auth(["delegation", 1], value)],
              UNREADABLE)
    for name, value in (("string", "x"), ("object", {}), ("number", 5)):
        t.add(g, f"links-{name}", ORDER, [_case(["links"], value)], LINK_MISSING)
        t.add(g, f"signatures-{name}", ORDER, [_case(["signatures"], value)], KEY_HISTORY)
        t.add(g, f"claims-{name}", DEMO, [_case(["claims"], value)], CLAIM_TIME)
        t.add(g, f"delegation-{name}", ORDER, [_auth(["delegation"], value)], UNREADABLE)
        # An object with no kind is a record of no known kind; any other document is unreadable.
        document = (REJ, "kind_unknown") if isinstance(value, dict) else UNREADABLE
        t.add(g, f"case-document-{name}", DEMO, [_case([], value)], document)
    t.add(g, "case-document-list", DEMO, [_case([], [])], UNREADABLE)
    t.add(g, "case-document-null", ORDER, [_case([], None)], UNREADABLE)
    t.add(g, "authority-document-list", ORDER, [_auth([], [])], UNREADABLE)
    t.add(g, "delegation-of-one-hop", ORDER,
          [_auth(["delegation"], [_read(t.root, ORDER, "authority.json")["delegation"][0]])],
          CHAIN_ROOT)
    t.add(g, "delegation-of-no-hop", ORDER, [_auth(["delegation"], [])], UNREADABLE)
    t.add(g, "authority-evidence-string", ORDER, [_auth(["authorityEvidence"], "x")], UNREADABLE)
    t.add(g, "keys-list", ORDER, [_case(["keys"], [])], KEY_HISTORY)
    t.add(g, "keys-string", ORDER, [_case(["keys"], "key:acme-2026a")], KEY_HISTORY)
    t.add(g, "key-window-string", ORDER, [_case(["keys", "key:acme-2026a"], "window")],
          KEY_HISTORY)
    t.add(g, "key-window-empty", ORDER, [_case(["keys", "key:acme-2026a"], {})], KEY_INVALID)
    t.add(g, "signature-key-id-list", ORDER,
          [_case(["signatures", 0, "keyId"], ["key:acme-2026a"])], KEY_HISTORY)
    t.add(g, "link-grant-id-number", ORDER, [_case(["links", 0, "grantId"], 1)], LINK_MISSING)
    t.add(g, "employment-string", ORDER, [_case(["employment"], "person:employee-41")],
          EMPLOYMENT)
    t.add(g, "employment-null", ORDER, [_case(["employment"], None)], EMPLOYMENT)
    t.add(g, "employment-person-number", ORDER, [_case(["employment", "person"], 41)],
          EMPLOYMENT)
    t.add(g, "grantor-absent", ORDER, [_auth_del(["delegation", 0, "grantor"])], CHAIN_ROOT)
    t.add(g, "grantee-number", ORDER, [_auth(["delegation", 1, "grantee"], 7)], CHAIN_ROOT)
    t.add(g, "decision-record-string", PAIR, [_case(["decisionRecord"], "x")], DIGEST)
    t.add(g, "settlement-record-list", PAIR, [_case(["settlementRecord"], [])], DIGEST)
    t.add(g, "digest-number", PAIR, [_case(["decisionRecord", "digest"], 5)], DIGEST)
    t.add(g, "decision-attestation-string", PAIR,
          [t.resealed(PAIR, "decisionRecord", [(["attestation"], "att-7c1e")])], NOT_SHARED)
    t.add(g, "attestation-number-against-boolean", PAIR,
          [t.resealed(PAIR, "decisionRecord", [(["attestation"], {"jti": 1})]),
           t.resealed(PAIR, "settlementRecord", [(["attestation"], {"jti": True})])], NOT_SHARED)
    t.add(g, "a-float-in-an-attestation", PAIR,
          [t.resealed(PAIR, "decisionRecord", [(["attestation"], {"jti": 1})]),
           t.resealed(PAIR, "settlementRecord", [(["attestation"], {"jti": 1.0})])], DIGEST)
    t.add(g, "a-float-in-a-digested-record", PAIR,
          [t.resealed(PAIR, "decisionRecord", [(["policy", "version"], 14.5)])], DIGEST)
    t.add(g, "corroborators-a-string", DEMO,
          [_case(["claims", 0, "corroboratedBy"], "party:mandate-registry")], ISSUER_ONLY)
    t.add(g, "corroborator-a-number", DEMO, [_case(["claims", 0, "corroboratedBy"], [7])],
          ISSUER_ONLY)
    t.add(g, "parties-a-string", DEMO,
          [_case(["completeness", "parties"], "party:counterparty-1"),
           _case(["completeness", "committedBy"], "party:counterparty-1")], UNCOMMITTED)
    t.add(g, "parties-absent", DEMO, [_case_del(["completeness", "parties"])], UNCOMMITTED)
    t.add(g, "committer-a-number", DEMO, [_case(["completeness", "committedBy"], 3)],
          UNCOMMITTED)
    t.add(g, "completeness-a-list", DEMO, [_case(["completeness"], [])], DEMO_OK)
    t.add(g, "accountable-a-list", DEMO, [_case(["accountable"], [])], UNRESOLVED)
    t.add(g, "legal-identity-a-string", DEMO,
          [_case(["accountable", "legalIdentity"], "Example Deployer Ltd")], UNMARKED)
    t.add(g, "kind-a-number", DEMO, [_case(["kind"], 25)], (REJ, "kind_unknown"))
    t.add(g, "kind-capitalised", DEMO, [_case(["kind"], "Demonstration")], (REJ, "kind_unknown"))
    t.add(g, "kind-absent", DEMO, [_case_del(["kind"])], (REJ, "kind_unknown"))
    _unreadable_bytes(t, g)


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode()


def _unreadable_bytes(t: _Table, g: str) -> None:
    demo = _demo_text(t, DEMO)
    t.add(g, "integer-past-the-i-json-range", DEMO,
          [_case(["extra"], 9007199254740992)], UNREADABLE)
    t.add(g, "negative-integer-past-the-i-json-range", DEMO,
          [_case(["extra"], -9007199254740992)], UNREADABLE)
    t.add(g, "integer-at-the-i-json-bound", DEMO, [_case(["extra"], 9007199254740991)], DEMO_OK)
    t.add(g, "number-overflowing-a-double", DEMO,
          [{"file": "case.json", "text": '{\n  "extra": 1e999,' + demo[1:]}], UNREADABLE)
    t.add(g, "number-underflowing-a-double", DEMO,
          [{"file": "case.json", "text": '{\n  "extra": 1e-999,' + demo[1:]}], DEMO_OK)
    t.add(g, "not-a-number", DEMO,
          [{"file": "case.json", "text": '{\n  "extra": NaN,' + demo[1:]}], UNREADABLE)
    authority = (t.root / "cases" / ORDER / "authority.json").read_text(encoding="utf-8")
    t.add(g, "authority-age-overflowing", ORDER,
          [{"file": "authority.json",
            "text": authority.replace('"evidenceAgeSeconds": 30', '"evidenceAgeSeconds": 3e400')}],
          UNREADABLE)
    t.add(g, "invalid-utf-8", DEMO,
          [{"file": "case.json",
            "base64": _b64(demo.encode().replace(b"Example", b"Ex\xffample"))}],
          UNREADABLE)
    t.add(g, "byte-order-mark", DEMO,
          [{"file": "case.json", "base64": _b64(b"\xef\xbb\xbf" + demo.encode())}],
          UNREADABLE)
    t.add(g, "lone-high-surrogate", DEMO,
          [{"file": "case.json", "text": demo.replace('"mandate"', '"mandate\\ud800"', 1)}],
          UNREADABLE)
    t.add(g, "lone-low-surrogate", DEMO,
          [{"file": "case.json", "text": demo.replace('"mandate"', '"\\udc00mandate"', 1)}],
          UNREADABLE)
    t.add(g, "lone-surrogate-in-a-member-name", DEMO,
          [{"file": "case.json", "text": '{\n  "x\\ud800": 1,' + demo[1:]}], UNREADABLE)
    t.add(g, "surrogate-pair", DEMO,
          [{"file": "case.json", "text": demo.replace('"mandate"', '"mandate\\ud83d\\ude00"', 1)}],
          DEMO_OK)
    t.add(g, "nesting-past-the-limit", DEMO,
          [{"file": "case.json", "text": '{\n  "extra": ' + "[" * 70 + "]" * 70 + "," + demo[1:]}],
          UNREADABLE)
    t.add(g, "nesting-within-the-limit", DEMO,
          [{"file": "case.json", "text": '{\n  "extra": ' + "[" * 60 + "]" * 60 + "," + demo[1:]}],
          DEMO_OK)
    t.add(g, "trailing-text", DEMO, [{"file": "case.json", "text": demo + "{}"}], UNREADABLE)
    t.add(g, "case-absent", DEMO, [{"file": "case.json", "remove": True}], UNREADABLE)


def _bool(t: _Table) -> None:
    g = "bool"
    by_party = "demonstration-completeness-by-counterparty"
    claimed = ["completeness", "claimed"]
    for name, value in (("string-false", "false"), ("string-true", "true"), ("zero", 0),
                        ("one", 1), ("null", None), ("empty-string", ""), ("empty-list", []),
                        ("empty-object", {}), ("json-true", True)):
        t.add(g, f"by-party-claimed-{name}", by_party, [_case(claimed, value)], BY_PARTY)
    t.add(g, "by-party-claimed-json-false", by_party, [_case(claimed, False)], DEMO_OK)
    t.add(g, "by-party-claimed-absent", by_party, [_case_del(claimed)], DEMO_OK)
    t.add(g, "by-party-completeness-absent", by_party, [_case_del(["completeness"])], DEMO_OK)
    uncommitted = "demonstration-completeness-uncommitted"
    for name, value in (("string-false", "false"), ("zero", 0), ("null", None)):
        t.add(g, f"uncommitted-claimed-{name}", uncommitted, [_case(claimed, value)],
              UNCOMMITTED)
    t.add(g, "uncommitted-claimed-json-false", uncommitted, [_case(claimed, False)], DEMO_OK)


def _authority_unreadable(t: _Table) -> None:
    g = "authority-unreadable"
    t.add(g, "deleted", ORDER, [{"file": "authority.json", "remove": True}], UNREADABLE)
    t.add(g, "not-json", ORDER, [{"file": "authority.json", "text": "not json\n"}], UNREADABLE)
    t.add(g, "empty", ORDER, [{"file": "authority.json", "text": ""}], UNREADABLE)
    t.add(g, "decision-time-a-date", ORDER, [_auth(["decisionTime"], "2026-11-03")], UNREADABLE)
    t.add(g, "decision-time-absent", ORDER, [_auth_del(["decisionTime"])], UNREADABLE)
    t.add(g, "observed-at-no-offset", ORDER,
          [_auth(["authorityEvidence", "observedAt"], "2026-11-03T13:59:30")], UNREADABLE)
    t.add(g, "contract-id-null", ORDER, [_auth(["contractId"], None)], UNREADABLE)
    t.add(g, "contract-id-number", ORDER, [_auth(["contractId"], 1)], UNREADABLE)
    t.add(g, "contract-id-absent", ORDER, [_auth_del(["contractId"])],
          (REJ, "contract_id_missing"))
    contract = _read(t.root, ORDER, "authority.json")["contractId"]
    t.add(g, "contract-id-in-another-case", ORDER,
          [_auth_del(["contractId"]), _auth(["ContractId"], contract)], UNREADABLE)
    t.add(g, "decision-time-twice-in-two-cases", ORDER,
          [_auth(["DecisionTime"], "2026-11-03T13:00:00Z")], UNREADABLE)
    t.add(g, "tool-in-another-case", ORDER,
          [_auth_del(["dispatch", "tool"]), _auth(["dispatch", "TOOL"], "order.place")],
          UNREADABLE)
    t.add(g, "member-name-not-ascii", ORDER, [_auth(["décision"], 1)], UNREADABLE)
    t.add(g, "member-name-long-s", ORDER,
          [_auth_del(["approvedAction", "payloadSha256"]),
           _auth(["approvedAction", "payloadſha256"],
                 _read(t.root, ORDER, "authority.json")["approvedAction"]["payloadSha256"])],
          UNREADABLE)
    t.add(g, "payload-file-outside-the-member", ORDER,
          [_auth(["dispatch", "payloadFile"], f"../{ORDER}/dispatched.bin")],
          UNREADABLE)
    t.add(g, "payload-file-absolute", ORDER, [_auth(["dispatch", "payloadFile"], "/etc/hostname")],
          UNREADABLE)
    t.add(g, "payload-file-the-directory", ORDER, [_auth(["dispatch", "payloadFile"], ".")],
          UNREADABLE)
    t.add(g, "dispatched-bytes-deleted", ORDER, [{"file": "dispatched.bin", "remove": True}],
          UNREADABLE)
    t.add(g, "age-a-boolean", ORDER, [_auth(["authorityEvidence", "evidenceAgeSeconds"], True)],
          UNREADABLE)
    t.add(g, "age-a-string", ORDER, [_auth(["authorityEvidence", "evidenceAgeSeconds"], "30")],
          UNREADABLE)
    t.add(g, "max-age-absent", ORDER, [_auth_del(["authorityEvidence", "maxAgeSeconds"])],
          UNREADABLE)
    t.add(g, "age-a-float", ORDER, [_auth(["authorityEvidence", "evidenceAgeSeconds"], 30.0)],
          ORDER_OK)
    t.add(g, "scope-a-string", ORDER, [_auth(["delegation", 1, "scope"], "order.place")],
          UNREADABLE)
    t.add(g, "scope-absent", ORDER, [_auth_del(["delegation", 1, "scope"])], UNREADABLE)
    t.add(g, "scope-element-a-number", ORDER, [_auth(["delegation", 1, "scope", 0], 1)],
          UNREADABLE)
    t.add(g, "grant-id-a-number", ORDER, [_auth(["delegation", 1, "grantId"], 2)], UNREADABLE)
    t.add(g, "revoked-grants-null", ORDER,
          [_auth(["authorityEvidence", "revokedGrants"], None)], UNREADABLE)
    t.add(g, "revoked-grants-absent", ORDER,
          [_auth_del(["authorityEvidence", "revokedGrants"])], ORDER_OK)
    t.add(g, "revoked-grant-a-string", ORDER,
          [_auth(["authorityEvidence", "revokedGrants", 0], "grant-1")], UNREADABLE)
    t.add(g, "approved-tool-a-number", ORDER, [_auth(["approvedAction", "tool"], 5)], UNREADABLE)
    t.add(g, "dispatch-absent", ORDER, [_auth_del(["dispatch"])], UNREADABLE)


def _status_moved(t: _Table) -> None:
    g = "status-moved"
    t.add(g, "pair-checked-at-moved-to-the-action-time", "pair-revocation-checked-after-action",
          [t.resealed("pair-revocation-checked-after-action", "decisionRecord",
                      [(["revocationState", "checkedAt"], TX)])], PAIR_OK)
    # evidenceAgeSeconds is the decision time minus observedAt, so it moves with it.
    t.add(g, "order-evidence-moved-to-the-order-time", "order-status-read-at-dispute",
          [_auth(["authorityEvidence", "observedAt"], TX),
           _auth(["authorityEvidence", "evidenceAgeSeconds"], 0)], ORDER_OK)
    t.add(g, "order-link-moved-to-the-order-time", "order-link-verified-at-dispute",
          [_case(["links", 1, "verifiedAt"], TX)], ORDER_OK)
    t.add(g, "demonstration-claim-moved-to-the-transaction-time",
          "demonstration-state-read-after-transaction",
          [_case(["claims", 1, "observedAt"], TX)], DEMO_OK)


def _claim_time(t: _Table) -> None:
    g = "claim-time"
    t.add(g, "identity-claim-observed-at-absent", DEMO,
          [_case_del(["claims", 1, "observedAt"])], CLAIM_TIME)
    t.add(g, "mandate-claim-observed-at-null", DEMO, [_case(["claims", 0, "observedAt"], None)],
          CLAIM_TIME)
    t.add(g, "mandate-claim-observed-at-empty", DEMO, [_case(["claims", 0, "observedAt"], "")],
          CLAIM_TIME)
    t.add(g, "transaction-time-absent", DEMO, [_case_del(["transactionTime"])], CLAIM_TIME)
    t.add(g, "transaction-time-empty", DEMO, [_case(["transactionTime"], "")], CLAIM_TIME)
    t.add(g, "no-claims", DEMO, [_case(["claims"], [])], CLAIM_TIME)
    t.add(g, "claims-absent", DEMO, [_case_del(["claims"])], CLAIM_TIME)


def _employment(t: _Table) -> None:
    g = "employment"
    t.add(g, "employment-absent", ORDER, [_case_del(["employment"])], EMPLOYMENT)
    t.add(g, "another-person", ORDER, [_case(["employment", "person"], "person:employee-12")],
          EMPLOYMENT)
    t.add(g, "another-person-left-before", ORDER,
          [_case(["employment"],
                 {"person": "person:employee-12", "endedAt": "2026-11-02T17:00:00Z"})],
          EMPLOYMENT)
    t.add(g, "person-absent", ORDER, [_case_del(["employment", "person"])], EMPLOYMENT)
    t.add(g, "person-in-another-case", ORDER,
          [_case(["employment", "person"], "Person:employee-41")], EMPLOYMENT)
    t.add(g, "still-employed", ORDER, [_case_del(["employment", "endedAt"])], ORDER_OK)
    t.add(g, "ended-at-empty-is-still-employed", ORDER, [_case(["employment", "endedAt"], "")],
          ORDER_OK)


def _hop_signature(t: _Table) -> None:
    g = "hop-signature"
    t.add(g, "no-signatures", ORDER, [_case(["signatures"], [])], KEY_HISTORY)
    t.add(g, "signatures-absent", ORDER, [_case_del(["signatures"])], KEY_HISTORY)
    t.add(g, "second-hop-unsigned", ORDER, [_case_del(["signatures", 1])], KEY_HISTORY)
    t.add(g, "signature-names-another-grant", ORDER,
          [_case(["signatures", 1, "grantId"], "grant-9")], KEY_HISTORY)
    t.add(g, "signature-grant-id-a-number", ORDER, [_case(["signatures", 1, "grantId"], 2)],
          KEY_HISTORY)
    t.add(g, "an-extra-signature", ORDER,
          [_case(["signatures", 2],
                 {"grantId": "grant-3", "keyId": "key:acme-2026a",
                  "signedAt": "2026-10-01T09:10:00Z"})], ORDER_OK)


def _chain_prefix(t: _Table) -> None:
    g = "chain-prefix"
    t.add(g, "business-capitalised", ORDER,
          [_auth(["delegation", 0, "grantor"], "Business:acme-procurement")], CHAIN_ROOT)
    t.add(g, "business-padded", ORDER,
          [_auth(["delegation", 0, "grantor"], " business:acme-procurement")], CHAIN_ROOT)
    t.add(g, "person-capitalised", ORDER,
          [_auth(["delegation", 0, "grantee"], "Person:employee-41"),
           _auth(["delegation", 1, "grantor"], "Person:employee-41")], CHAIN_ROOT)
    t.add(g, "agent-upper-case", ORDER,
          [_auth(["delegation", 1, "grantee"], "AGENT:purchasing")], CHAIN_ROOT)
    t.add(g, "person-hop-broken", ORDER,
          [_auth(["delegation", 1, "grantor"], "person:employee-12")], CHAIN_ROOT)


# The decision record the Go reader's digest test carries with its digest as a literal:
# non-ASCII text, <, >, &, a raw U+2028 (the Python escape below makes the character itself, so the
# record text carries it unescaped, which is what a canonicaliser must not touch), an escaped
# solidus and escaped non-ASCII, written as JSON source. The Go digest test checks the text for
# the raw U+2028 and the escaped solidus, and the Python test of the same name for both.
DIGEST_TEXT_DECISION = (
    '{"actionTime":"2026-11-03T14:00:00Z","attestation":{"jti":"att-7c1e",'
    '"keyId":"key:agent-signer-1"},"decision":"permit","digest":"%s",'
    '"policy":{"runningState":"enforcing","version":"politique-été <a> & b'
    '\u2028c\\/d \\u00e9 \U0001f600"},"revocationState":{"checkedAt":"2026-11-03T13:59:58Z",'
    '"listVersion":"rl-2026-11-03-0412"},"type":"authorisation-decision"}'
)


def _digest_rows(t: _Table) -> None:
    g = "digest"
    decision = json.loads(DIGEST_TEXT_DECISION % "")
    text = DIGEST_TEXT_DECISION % _digest(decision)
    settlement = json.dumps(_read(t.root, PAIR, "case.json")["settlementRecord"], sort_keys=True)
    t.add(g, "escapes-and-non-ascii", PAIR,
          [{"file": "case.json",
            "text": '{"kind":"accountability-pair","decisionRecord":' + text
            + ',"settlementRecord":' + settlement + "}\n"}], PAIR_OK)
    for name, value in (
        ("html-characters", "<script>&amp;</script>"),
        ("line-separator", "a b c"),
        ("astral", "\U0001f600 é"),
        ("control", "a\x00b\x1fc\x7f"),
        ("solidus", "a/b\\c"),
        ("negative-zero", -0),
        ("big-integer", 9007199254740991),
        ("nested", {"b": [1, {"z": None, "a": False}], "a": "ÿ"}),
    ):
        t.add(g, name, PAIR,
              [t.resealed(PAIR, "decisionRecord", [(["policy", "version"], value)])], PAIR_OK)


BUILDERS = (
    _party_case, _party_space, _legal_blank, _time_space, _time_grammar, _equal_instants,
    _first_rule, _repeated_member, _repeat_reorder, _malformed_shape, _bool,
    _authority_unreadable, _status_moved, _claim_time, _employment, _hop_signature,
    _chain_prefix, _digest_rows,
)


def rows(root: Path = ROOT) -> list[dict[str, Any]]:
    """Every row, in group order."""
    table = _Table(root)
    for build in BUILDERS:
        build(table)
    return table.rows


def table_bytes(root: Path = ROOT) -> bytes:
    lines = [json.dumps(row, sort_keys=True, ensure_ascii=True) for row in rows(root)]
    body = ",\n".join(f"  {line}" for line in lines)
    schema = "x402-identity-wg-use-cases/perturbations/v1"
    return f'{{"schema": "{schema}", "rows": [\n{body}\n]}}\n'.encode()


def write(root: Path = ROOT) -> None:
    (root / TABLE).parent.mkdir(parents=True, exist_ok=True)
    (root / TABLE).write_bytes(table_bytes(root))


if __name__ == "__main__":
    write()
