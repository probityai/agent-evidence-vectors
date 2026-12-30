"""Judge each claim of one record on that claim's own evidence.

Two kinds of record. An ``exchange`` is one order sent in several attempts after a lost
reply: the effect owner's signed receipt, its signed commit record for the attempt the
receipt was issued for, and every retained request with the signed reply it got. A
``delegated-read`` is one read handed from participant to participant: a signed receipt
for each handoff, the gateway's signed decision and the backend's signed read record.

A fault in one claim's evidence leaves the other claims as their own evidence has them.
Evidence that is not there makes a claim ``incomplete`` (``unknown`` for ``read``), and
evidence that fails its signature or names something else makes it ``refused``. The reason
names the first claim with the worst state and its fault: ``missing``, ``invalid`` or
``mismatch``. The corpus README states what establishes each claim.

A request may be retained as its attempt id and digest alone, as an export without bodies
keeps it. A reply filed there must still name that digest, but nothing signed says which
attempt the digest belongs to or what it asked for, so no attribution claim rests on it.
"""

from __future__ import annotations

import hashlib
import re
from functools import partial
from pathlib import Path
from typing import Any

from . import strictb64, strictjson
from .anchoredchain import _rail
from .identifiers import identifier, same_identifier
from .monitorcoverage import check_corpus, cli, external_answer, run_corpus

SUITE = "claim-evidence/v1"
CONTRACT_ID = identifier("agent-evidence-vectors/predicate/v1/claim-evidence")
# What a signature covers names the contract by its path alone, so moving the host the
# identifier is written under (spec/identifiers/HOSTS.md) leaves every signature valid.
SIGNING_DOMAIN = "agent-evidence-vectors/predicate/v1/claim-evidence"
VERIFIED, REFUSED, INCOMPLETE = "verified", "refused", "incomplete"
ESTABLISHED, UNKNOWN = "established", "unknown"
EXIT_FOR = {VERIFIED: 0, REFUSED: 1, INCOMPLETE: 2}
VERIFIED_REASON = "every_claim_established"
MISSING, INVALID, MISMATCH = "missing", "invalid", "mismatch"
_HERE = Path(__file__).resolve().parent
ROOT = (
    _HERE / "corpora" / "vectors-claim-evidence"
    if (_HERE / "corpora").exists()
    else _HERE.parents[1] / "corpora" / "vectors-claim-evidence"
)
_NAME = re.compile(r"[a-z0-9][a-z0-9/-]*")
_HEX = re.compile(r"[0-9a-f]{64}")

Record = dict[str, Any]


def digest(value: Any) -> str:
    """SHA-256 of the RFC 8785 form of a request, or of a whole signed record."""
    return hashlib.sha256(_rail().jcs_dumps(value)).hexdigest()


def message(kind: str, claims: Record) -> bytes:
    """The bytes a signature covers: the signing domain, a zero byte, the RFC 8785 claims."""
    return f"{SIGNING_DOMAIN}#{kind}".encode() + b"\x00" + bytes(_rail().jcs_dumps(claims))


def _signed(wire: Record, kind: str, key: str) -> bool:
    return bool(_rail().ed25519_verify(
        strictb64.std(key), message(kind, wire["claims"]), strictb64.std(wire["sig"])))


# The accepted shape: exactly these members, every name in one small alphabet.


def _name(value: Any) -> bool:
    return isinstance(value, str) and _NAME.fullmatch(value) is not None


def _hex(value: Any) -> bool:
    return isinstance(value, str) and _HEX.fullmatch(value) is not None


def _names(value: Any) -> bool:
    return isinstance(value, list) and all(map(_name, value)) and len(set(value)) == len(value)


def _octets(value: Any, size: int) -> bool:
    try:
        return len(strictb64.std(value)) == size
    except (ValueError, TypeError):
        return False


def _shaped(value: Any, rules: dict[str, Any]) -> bool:
    return isinstance(value, dict) and set(value) == set(rules) and all(
        rule(value[name]) for name, rule in rules.items())


def _wire(rules: dict[str, Any], value: Any) -> bool:
    return _shaped(value, {"claims": lambda c: _shaped(c, rules), "sig": lambda s: _octets(s, 64)})


def _optional(rules: dict[str, Any], value: Any) -> bool:
    return value is None or _wire(rules, value)


_REQUEST = {"attemptId": _name, "op": lambda op: op in ("submit", "lookup"), "orderId": _name}
_DIGEST_ONLY = {"attemptId": _name, "requestDigest": _hex}
_ANSWER = {"orderId": _name, "receiptDigest": _hex, "requestDigest": _hex}
_HANDOFF = {"from": _name, "requestDigest": _hex, "to": _name}


def _attempts(value: Any) -> bool:
    rules = {"reply": partial(_optional, _ANSWER),
             "request": lambda r: _shaped(r, _REQUEST) or _shaped(r, _DIGEST_ONLY)}
    return isinstance(value, list) and bool(value) and all(
        _shaped(a, rules) for a in value) and _names([a["request"]["attemptId"] for a in value])


_COMMON = {"contractId": lambda v: True, "keys": lambda v: True, "kind": _name, "recordId": _name}
_SHAPES: dict[str, dict[str, Any]] = {
    "exchange": {
        **_COMMON, "attempts": _attempts, "commit": partial(_optional, _ANSWER), "orderId": _name,
        "receipt": partial(_optional, {"orderId": _name, "ticket": _name}),
    },
    "delegated-read": {
        **_COMMON, "participants": lambda v: _names(v) and len(v) > 1,
        "request": lambda v: _shaped(
            v, {"object": _name, "requestId": _name, "verb": lambda verb: verb == "get"}),
        "handoffs": lambda v: isinstance(v, list) and all(_wire(_HANDOFF, w) for w in v),
        "decision": partial(_optional, {"outcome": lambda o: o == "allow", "permitted": _names,
                                        "requestDigest": _hex}),
        "readRecord": partial(_optional, {"reader": _name, "requestDigest": _hex}),
    },
}


def well_formed(record: Any) -> bool:
    """Whether the record is one of the two kinds, with one pinned key for every signer."""
    kind = record.get("kind") if isinstance(record, dict) else None
    if not isinstance(kind, str) or kind not in _SHAPES or not _shaped(record, _SHAPES[kind]):
        return False
    signers = ["owner"] if kind == "exchange" else ["gateway", "backend", *record["participants"]]
    return _names(signers) and _shaped(
        record["keys"], dict.fromkeys(signers, lambda key: _octets(key, 32)))


Faults = dict[str, str | None]


def _one(wire: Record | None, kind: str, key: str, **expected: Any) -> str | None:
    """The fault of a claim that rests on one signed record with these expected members."""
    if wire is None:
        return MISSING
    if not _signed(wire, kind, key):
        return INVALID
    held = all(wire["claims"][name] == value for name, value in expected.items())
    return None if held else MISMATCH


def _has_body(request: Record) -> bool:
    return "op" in request


def _digest_of(request: Record) -> str:
    """The digest of a request: computed from its body, or as stated where none was kept."""
    return digest(request) if _has_body(request) else str(request["requestDigest"])


def _exchange(record: Record) -> Faults:
    key, order, receipt = record["keys"]["owner"], record["orderId"], record["receipt"]
    held = _one(receipt, "receipt", key, orderId=order)
    names = {"orderId": order} if held else {"orderId": order, "receiptDigest": digest(receipt)}
    faults = {
        _one(a["reply"], "reply", key, requestDigest=_digest_of(a["request"]), **names)
        for a in record["attempts"] if a["reply"] is not None}
    unread = not faults or INVALID in faults
    unbacked = any(
        a["reply"] is not None and not _has_body(a["request"]) for a in record["attempts"])
    return {
        "receipt": held,
        "reply_signatures": MISSING if not faults else INVALID if unread else None,
        "reply_attribution": (
            MISMATCH if MISMATCH in faults else MISSING if unread or unbacked else None),
        "original_attribution": _original(record, key, names),
    }


def _original(record: Record, key: str, names: Record) -> str | None:
    """The commit record must name this receipt and a submitted request that was retained."""
    commit = record["commit"]
    fault = _one(commit, "commit", key, **names)
    if fault is not None:
        return fault
    named = [a["request"] for a in record["attempts"]
             if _has_body(a["request"])
             and digest(a["request"]) == commit["claims"]["requestDigest"]]
    if "receiptDigest" not in names or not named:
        return MISSING
    return None if named[0]["op"] == "submit" else MISMATCH


def _history(record: Record, request: str) -> str | None:
    """Every neighbouring pair of the roster needs a receipt signed by the one who received."""
    roster, handoffs = record["participants"], record["handoffs"]
    due = set(zip(roster, roster[1:], strict=False))
    pairs = {(w["claims"]["from"], w["claims"]["to"]) for w in handoffs}
    if not pairs <= due:
        return MISMATCH
    faults = {_one(w, "handoff", record["keys"][w["claims"]["to"]], requestDigest=request)
              for w in handoffs}
    for fault in (INVALID, MISMATCH):
        if fault in faults:
            return fault
    return None if pairs == due else MISSING


def _delegated_read(record: Record) -> Faults:
    keys, roster, request = record["keys"], record["participants"], digest(record["request"])
    return {
        "handoff_history": _history(record, request),
        "decision": _one(record["decision"], "decision", keys["gateway"],
                         requestDigest=request, permitted=roster),
        "read": _one(record["readRecord"], "read", keys["backend"],
                     requestDigest=request, reader=roster[-1]),
    }


def _state(claim: str, fault: str | None) -> str:
    if fault is None:
        return ESTABLISHED
    if fault != MISSING:
        return REFUSED
    return UNKNOWN if claim == "read" else INCOMPLETE


def judge(record: Any, skip: frozenset[str] = frozenset()) -> Record:
    """The decision, the reason and every claim's state for one parsed record.

    ``skip`` switches named reasons off so the corpus's own tests can prove each is forced
    by some member; a verifier never sets it.
    """
    present = isinstance(record, dict) and "contractId" in record
    for reason, failed in (
        ("contract_id_missing", not present),
        ("contract_id_unknown", present and not same_identifier(record["contractId"], CONTRACT_ID)),
        ("record_malformed", present and not well_formed(record)),
    ):
        if failed and reason not in skip:
            return {"claims": {}, "decision": REFUSED, "reason": reason}
    faults = (_exchange if record["kind"] == "exchange" else _delegated_read)(record)
    faults = {c: None if f"{c}_{fault}" in skip else fault for c, fault in faults.items()}
    claims = {claim: _state(claim, fault) for claim, fault in faults.items()}
    for decision, states in ((REFUSED, (REFUSED,)), (INCOMPLETE, (INCOMPLETE, UNKNOWN))):
        for claim, state in claims.items():
            if state in states:
                return {"claims": claims, "decision": decision,
                        "reason": f"{claim}_{faults[claim]}"}
    return {"claims": claims, "decision": VERIFIED, "reason": VERIFIED_REASON}


def retained(record: Record) -> Record:
    """The record's kind, which decides the claims a verifier must answer."""
    return {"kind": record["kind"]}


def verify(record_path: Path, skip: frozenset[str] = frozenset()) -> Record:
    """The reference reader's answer for one record file."""
    return judge(strictjson.loads(record_path.read_text(encoding="utf-8")), skip)


_ask = partial(external_answer, keys=("claims", "decision", "reason"), exits=EXIT_FOR)


def check(
    verifier: str | list[str] | None = None, root: Path = ROOT,
    skip: frozenset[str] = frozenset(),
) -> tuple[int, list[str]]:
    """Check every record, through the named verifier or the reference reader."""
    return check_corpus(root, SUITE, verify, retained, verifier, skip, _ask)


def run(root: str, verifier: list[str] | None, report_path: str, rail_note: str) -> int:
    """Judge the corpus and write the report the package's other suites write."""
    return run_corpus(SUITE, check, root, verifier, report_path, rail_note)


def main(argv: list[str] | None = None) -> int:
    return cli(argv, __doc__, verify, check, ROOT, EXIT_FOR)


if __name__ == "__main__":
    raise SystemExit(main())
