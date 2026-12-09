"""x402 identity use cases: the reference reader for the `x402-identity-wg-use-cases/v1` corpus.

Three use cases from the x402 identity working group are read as records a relying
party keeps and a third party recomputes later:

* ``accountability-pair`` (issue 8): the decision made before settlement and the
  record written after it carry one attestation identity, the decision names the
  revocation state it checked, and each record recomputes from its own bytes.
* ``authority-at-transaction`` (issue 13): a business, an authorized person and an
  agent form a chain of authority, and the chain is judged at the time of the
  transaction, never at the time of the dispute. The authority rules (revocation,
  expiry, scope, freshness, approved bytes) are decided by the
  ``authority-at-dispatch/v1`` reader, which this reader calls rather than repeats.
* ``demonstration`` (issue 25): a liability holder's demonstration is judged on
  whether its claims rest on more than their issuer's signature, whether a
  completeness claim comes from a party other than the ones whose omissions it
  would reveal, and whether the accountable party resolves to a legal identity
  that is marked as verified or declared.

Every rule has a code. A record is accepted only when no rule fires; any other
record names the first rule that fired, in the order of ``RULES_BY_KIND``. A rule in
``INDETERMINATE_RULES`` fires when the evidence needed to decide is absent and yields
``indeterminate``; every other rule fires when the evidence present contradicts the
use case and yields ``rejected``. The fixtures are synthetic.

External-verifier contract: ``<verifier> <case-dir>/case.json --json`` prints one JSON
object carrying ``decision`` and ``reason``, and exits 0 for ``accepted``, 1 for
``rejected`` and 2 for ``indeterminate``.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import shlex
import subprocess
from collections.abc import Callable
from datetime import datetime
from pathlib import Path
from typing import Any

from agent_evidence_vectors import authoritydispatch, strictjson

SUITE = "x402-identity-wg-use-cases/v1"
ACCEPTED, REJECTED, INDETERMINATE = "accepted", "rejected", "indeterminate"
EXIT_FOR = {ACCEPTED: 0, REJECTED: 1, INDETERMINATE: 2}
KINDS = ("accountability-pair", "authority-at-transaction", "demonstration")
ACCEPT_REASON = {
    "accountability-pair": "pair_joins",
    "authority-at-transaction": "authority_held_at_transaction",
    "demonstration": "demonstration_holds",
}
BASES = ("verified", "declared")
_HERE = Path(__file__).resolve().parent
ROOT = (
    _HERE / "corpora" / "vectors-x402-identity-wg-use-cases"
    if (_HERE / "corpora").exists()
    else _HERE.parents[1] / "corpora" / "vectors-x402-identity-wg-use-cases"
)

Rule = tuple[str, Callable[[dict[str, Any], Path], bool]]


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _json(value: object) -> bytes:
    return (json.dumps(value, indent=2, sort_keys=True, ensure_ascii=True) + "\n").encode()


def digest_of(record: dict[str, Any]) -> str:
    """The digest a record carries: SHA-256 over its canonical bytes without ``digest``."""
    body = {key: value for key, value in record.items() if key != "digest"}
    return _sha(json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode())


def _when(value: Any) -> datetime:
    return datetime.fromisoformat(str(value).replace("Z", "+00:00"))


def _present(value: Any) -> bool:
    return value not in (None, "", [], {})


def _dig(record: Any, *path: str) -> Any:
    for step in path:
        if not isinstance(record, dict):
            return None
        record = record.get(step)
    return record


def _after(later: Any, earlier: Any) -> bool:
    """Whether ``later`` is a time after ``earlier``; absent times are never after."""
    return _present(later) and _present(earlier) and _when(later) > _when(earlier)


# accountability-pair (issue 8)


def _decision(r: dict[str, Any]) -> dict[str, Any]:
    value = r.get("decisionRecord")
    return value if isinstance(value, dict) else {}


def _settlement(r: dict[str, Any]) -> dict[str, Any]:
    value = r.get("settlementRecord")
    return value if isinstance(value, dict) else {}


def _record_digest_mismatch(r: dict[str, Any], _: Path) -> bool:
    return any(
        record.get("digest") != digest_of(record) for record in (_decision(r), _settlement(r))
    )


def _attestation_not_shared(r: dict[str, Any], _: Path) -> bool:
    before, after = _dig(_decision(r), "attestation"), _dig(_settlement(r), "attestation")
    return _present(before) and _present(after) and before != after


def _pair_status_after_action(r: dict[str, Any], _: Path) -> bool:
    decision = _decision(r)
    return _after(_dig(decision, "revocationState", "checkedAt"), decision.get("actionTime"))


DECISION_FIELDS = (
    ("attestation", "jti"),
    ("attestation", "keyId"),
    ("revocationState", "listVersion"),
    ("revocationState", "checkedAt"),
    ("policy", "version"),
    ("policy", "runningState"),
    ("decision",),
    ("actionTime",),
)


def _decision_field_missing(r: dict[str, Any], _: Path) -> bool:
    return any(not _present(_dig(_decision(r), *path)) for path in DECISION_FIELDS) or not (
        _present(_dig(_settlement(r), "attestation"))
    )


# authority-at-transaction (issue 13)


def _authority(case_path: Path) -> dict[str, Any]:
    value = strictjson.loads((case_path.parent / "authority.json").read_text(encoding="utf-8"))
    return value if isinstance(value, dict) else {}


def _transaction_time(case_path: Path) -> Any:
    return _authority(case_path).get("decisionTime")


def _status_read_after_transaction(r: dict[str, Any], case_path: Path) -> bool:
    authority = _authority(case_path)
    when = authority.get("decisionTime")
    links = r.get("links") or []
    return _after(_dig(authority, "authorityEvidence", "observedAt"), when) or any(
        _after(link.get("verifiedAt"), when) for link in links
    )


def _authorizer_left(r: dict[str, Any], case_path: Path) -> bool:
    ended = _dig(r, "employment", "endedAt")
    return _present(ended) and not _after(ended, _transaction_time(case_path))


def _chain_root_not_business(_: dict[str, Any], case_path: Path) -> bool:
    hops = _authority(case_path).get("delegation") or []
    if len(hops) < 2:
        return True
    business, person, agent = hops[0]["grantor"], hops[0]["grantee"], hops[-1]["grantee"]
    return not (
        business.startswith("business:")
        and person.startswith("person:")
        and agent.startswith("agent:")
        and len({business, person, agent}) == 3
        and hops[1]["grantor"] == person
    )


def _key_not_valid_at_signing(r: dict[str, Any], _: Path) -> bool:
    keys = r.get("keys") or {}
    for signature in r.get("signatures") or []:
        window = keys.get(signature.get("keyId"))
        if not window:
            continue
        signed = signature.get("signedAt")
        if _after(window.get("validFrom"), signed) or not _after(window.get("validUntil"), signed):
            return True
    return False


def _key_history_absent(r: dict[str, Any], _: Path) -> bool:
    keys = r.get("keys") or {}
    return any(s.get("keyId") not in keys for s in r.get("signatures") or [])


def _link_validity_missing(r: dict[str, Any], case_path: Path) -> bool:
    verified = {
        link.get("grantId") for link in r.get("links") or [] if _present(link.get("verifiedAt"))
    }
    hops = _authority(case_path).get("delegation") or []
    return any(hop["grantId"] not in verified for hop in hops)


# demonstration (issue 25)


def _claims(r: dict[str, Any]) -> list[dict[str, Any]]:
    return [c for c in r.get("claims") or [] if isinstance(c, dict)]


def _claim_state_after_transaction(r: dict[str, Any], _: Path) -> bool:
    return any(_after(c.get("observedAt"), r.get("transactionTime")) for c in _claims(r))


def _completeness_by_party(r: dict[str, Any], _: Path) -> bool:
    done = r.get("completeness") or {}
    return bool(done.get("claimed")) and done.get("committedBy") in (done.get("parties") or [])


def _binding_unmarked(r: dict[str, Any], _: Path) -> bool:
    legal = _dig(r, "accountable", "legalIdentity")
    return _present(legal) and _dig(legal, "basis") not in BASES


def _issuer_only(r: dict[str, Any], _: Path) -> bool:
    return any(
        not [p for p in c.get("corroboratedBy") or [] if p != c.get("assertedBy")]
        for c in _claims(r)
    )


def _completeness_uncommitted(r: dict[str, Any], _: Path) -> bool:
    done = r.get("completeness") or {}
    return bool(done.get("claimed")) and not _present(done.get("committedBy"))


def _legal_identity_unresolved(r: dict[str, Any], _: Path) -> bool:
    return not _present(_dig(r, "accountable", "legalIdentity", "name"))


RULES_BY_KIND: dict[str, tuple[Rule, ...]] = {
    "accountability-pair": (
        ("record_digest_mismatch", _record_digest_mismatch),
        ("attestation_not_shared", _attestation_not_shared),
        ("status_read_after_transaction", _pair_status_after_action),
        ("decision_field_missing", _decision_field_missing),
    ),
    "authority-at-transaction": (
        ("status_read_after_transaction", _status_read_after_transaction),
        # The authority-at-dispatch checks run next, in that reader's own order (see decide).
        ("authorizer_left_before_transaction", _authorizer_left),
        ("chain_root_not_business", _chain_root_not_business),
        ("key_not_valid_at_signing", _key_not_valid_at_signing),
        ("key_history_absent", _key_history_absent),
        ("chain_link_validity_missing", _link_validity_missing),
    ),
    "demonstration": (
        ("status_read_after_transaction", _claim_state_after_transaction),
        ("completeness_committed_by_party", _completeness_by_party),
        ("binding_basis_unmarked", _binding_unmarked),
        ("identity_claim_issuer_signed_only", _issuer_only),
        ("completeness_commitment_absent", _completeness_uncommitted),
        ("legal_identity_unresolved", _legal_identity_unresolved),
    ),
}
INDETERMINATE_RULES = frozenset(
    {
        "decision_field_missing",
        "key_history_absent",
        "chain_link_validity_missing",
        "identity_claim_issuer_signed_only",
        "completeness_commitment_absent",
        "legal_identity_unresolved",
    }
)
# The authority-at-dispatch checks that decide a case of kind authority-at-transaction and
# that this corpus forces. Its other checks (the contract identifier and the stated age of
# the evidence) still run and are forced by the authority-at-dispatch corpus.
AUTHORITY_RULES = (
    "authority_evidence_stale",
    "grant_revoked",
    "grant_expired",
    "scope_amplified",
    "dispatch_not_approved",
)
RULES = tuple(
    dict.fromkeys(
        [name for rules in RULES_BY_KIND.values() for name, _ in rules] + list(AUTHORITY_RULES)
    )
)
# The authority checks run after the status-time rule and before the others.
_AUTHORITY_AFTER = "status_read_after_transaction"


def decide(
    record: dict[str, Any], case_path: Path, skip: frozenset[str] = frozenset()
) -> dict[str, str]:
    """The reference reader's decision: the first rule that fires, else accepted."""
    kind = str(record.get("kind"))
    if kind not in RULES_BY_KIND:
        return {"decision": REJECTED, "reason": "kind_unknown"}
    for name, fires in RULES_BY_KIND[kind]:
        if name not in skip and fires(record, case_path):
            return {
                "decision": INDETERMINATE if name in INDETERMINATE_RULES else REJECTED,
                "reason": name,
            }
        if kind == "authority-at-transaction" and name == _AUTHORITY_AFTER:
            answer = authoritydispatch.verify(
                case_path.parent / "authority.json", skip & frozenset(AUTHORITY_RULES)
            )
            if answer["decision"] != authoritydispatch.ALLOW:
                return {"decision": REJECTED, "reason": answer["reason"]}
    return {"decision": ACCEPTED, "reason": ACCEPT_REASON[kind]}


def verify(case_path: Path, skip: frozenset[str] = frozenset()) -> dict[str, str]:
    return decide(strictjson.loads(case_path.read_text(encoding="utf-8")), case_path, skip)


def _fixture_error(directory: Path, entry: dict[str, Any]) -> str | None:
    files = entry["files"]
    actual = {path.name for path in directory.iterdir() if path.is_file()}
    if actual != set(files):
        return "file set changed"
    if any(_sha((directory / name).read_bytes()) != digest for name, digest in files.items()):
        return "fixture digest mismatch"
    return None


def _validated_entries(root: Path) -> tuple[list[dict[str, Any]], str | None]:
    manifest = strictjson.loads((root / "MANIFEST.json").read_text(encoding="utf-8"))
    entries = manifest["vectors"]
    if _sha(_json(entries)) != manifest["corpusDigest"]:
        return [], "manifest digest mismatch"
    if manifest.get("suite") != SUITE:
        return [], "unexpected suite"
    ids = {entry["id"] for entry in entries}
    if not entries or len(ids) != len(entries):
        return [], "empty or duplicate vector identifiers"
    if any(entry.get("path") != f"cases/{entry['id']}" for entry in entries):
        return [], "case path does not match identifier"
    actual_dirs = {p.name for p in (root / "cases").iterdir() if p.is_dir()}
    if actual_dirs != ids:
        return [], "case directories do not match manifest"
    by_id = {entry["id"]: entry for entry in entries}
    for entry in entries:
        decision, reason = entry["expected"]["decision"], entry["expected"]["reason"]
        if decision == ACCEPTED:
            continue
        twin = by_id.get(entry.get("twin", ""))
        if twin is None or twin["expected"]["decision"] != ACCEPTED:
            return [], f"{entry['id']}: a non-accepted member must name an accepted twin"
        if reason not in RULES or (decision == INDETERMINATE) != (reason in INDETERMINATE_RULES):
            return [], f"{entry['id']}: {decision}/{reason} is not a rule this reader applies"
    return entries, None


def _external_answer(command: list[str], case_path: Path) -> tuple[bool, dict[str, Any] | str]:
    try:
        result = subprocess.run(
            [*command, str(case_path), "--json"],
            capture_output=True,
            text=True,
            timeout=90,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        return False, f"verifier did not run: {exc}"
    try:
        answer = strictjson.loads(result.stdout)
        observed = {key: answer[key] for key in ("decision", "reason")}
    except (ValueError, KeyError, TypeError):
        return True, f"verifier returned no decision (exit {result.returncode})"
    if EXIT_FOR.get(str(observed["decision"])) != result.returncode:
        return True, f"exit {result.returncode} disagrees with decision {observed['decision']}"
    return True, observed


def check(
    verifier: str | list[str] | None = None,
    root: Path = ROOT,
    skip: frozenset[str] = frozenset(),
) -> tuple[int, list[str]]:
    """Check every case through the named verifier or the reference reader.

    Returns the number of cases answered and every disagreement.
    """
    try:
        entries, manifest_error = _validated_entries(root)
    except (OSError, ValueError, KeyError, TypeError) as exc:
        return 0, [f"invalid corpus: {exc}"]
    if manifest_error:
        return 0, [manifest_error]
    command = shlex.split(verifier) if isinstance(verifier, str) else verifier
    if command is not None and not command:
        return 0, ["verifier command is empty"]
    errors: list[str] = []
    answered = 0
    for entry in entries:
        name, directory = entry["id"], root / entry["path"]
        fixture_error = _fixture_error(directory, entry)
        if fixture_error:
            errors.append(f"{name}: {fixture_error}")
            continue
        observed: dict[str, Any] | str
        if command is None:
            ran, observed = True, verify(directory / "case.json", skip)
        else:
            ran, observed = _external_answer(command, directory / "case.json")
        answered += int(ran)
        if isinstance(observed, str):
            errors.append(f"{name}: {observed}")
        elif observed != entry["expected"]:
            errors.append(f"{name}: expected {entry['expected']}, got {observed}")
    return answered, errors


def run(root: str, verifier: list[str] | None, report_path: str, rail_note: str) -> int:
    """Judge the corpus and write the report the package's other suites write."""
    directory = Path(root)
    answered, errors = check(verifier, directory)
    try:
        manifest = strictjson.loads((directory / "MANIFEST.json").read_text(encoding="utf-8"))
        total = len(manifest["vectors"])
    except (OSError, ValueError, KeyError, TypeError):
        manifest, total = {}, 0
    for error in errors:
        print(error)
    rail = "reference reader" if verifier is None else shlex.join(verifier)
    print(f"{SUITE}: {rail} answered {answered} of {total} cases, {len(errors)} disagreements")
    if not answered or not total:
        print("no report written: no case was answered")
        return 2
    report = {
        "suite": SUITE,
        "rail": "own-reader" if verifier is None else "external",
        "verifier": {"command": verifier, "vectorsExecuted": answered, "note": rail_note},
        "corpusDigest": manifest["corpusDigest"],
        "totals": {
            "vectors": total,
            "conform": total - len(errors),
            "fail": len(errors),
            "suiteRefusals": 0,
        },
        "failures": errors,
    }
    Path(report_path).write_text(
        json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    return 1 if errors or answered != total else 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=(__doc__ or SUITE).splitlines()[0])
    parser.add_argument("case", nargs="?", help="judge one case.json with the reference reader")
    parser.add_argument("--json", action="store_true", help="print the decision as JSON")
    parser.add_argument("--verifier", help="run every case through this verifier instead")
    args = parser.parse_args(argv)
    if args.case:
        answer = verify(Path(args.case))
        print(
            json.dumps(answer, sort_keys=True)
            if args.json
            else f"{answer['decision']} {answer['reason']}"
        )
        return EXIT_FOR[answer["decision"]]
    answered, errors = check(args.verifier)
    for error in errors:
        print(error)
    total = len(strictjson.loads((ROOT / "MANIFEST.json").read_text(encoding="utf-8"))["vectors"])
    print(f"answered {answered} of {total} cases")
    return 1 if errors or answered != total else 0


if __name__ == "__main__":
    raise SystemExit(main())
