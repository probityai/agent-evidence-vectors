"""Judge a cardholder mandate presented at a card authorization and at its capture.

An agent that pays with a card the cardholder did not hand it for this payment
acts under a mandate: an amount limit with its currency, an expiry, and the
merchants it may pay. The x402 card binding (``auth-capture`` on a ``card:``
network) carries the token alone, so a facilitator cannot tell an
authorization inside the mandate from one outside it. Each case of this corpus
is what a facilitator holds when it settles the authorization: its own
``/supported`` entry and the issuer keys it trusts, the payment requirements,
the client payload with ``payload.mandate`` (``type``, ``digest``,
``evidence``), the references it can resolve, the instant of the authorize
settle, and, for some cases, the capture the resource server sent later.

The reader names the first check that fails, in this order:

0. the case reads: every field a check needs is present with its type, every
   amount is a decimal string, every instant is an RFC 3339 date-time with a
   zone (else ``unreadable`` with ``record_malformed``; never accepted);
1. ``type`` is listed in the facilitator's ``extra.mandateTypes``
   (``card_mandate_unsupported``);
2. a reference in ``evidence`` resolves (``card_mandate_unavailable``, the one
   retryable code: the decision is ``retry``, never ``accept``);
3. ``evidence`` verifies: the issuer's Ed25519 signature over the RFC 8785
   form of the mandate record, under a key the facilitator pins, and the
   record yields a limit, an expiry and merchants (``card_mandate_invalid``);
4. ``base64url(SHA-256(JCS(record)))``, unpadded, equals ``digest``
   (``card_mandate_digest_mismatch``);
5. ``payTo`` at ``extra.psp`` is one of the record's merchants
   (``card_mandate_merchant_mismatch``);
6. ``asset`` is the record's currency and ``amount`` is at most its limit
   (``card_mandate_exceeded``);
7. the authorize settle is strictly before the record's expiry
   (``card_mandate_expired``);
8. a capture is judged against the hold, not the mandate: its amount is at
   most the authorized ``amount`` (``capture_exceeds_authorization``). A
   mandate that expires after the hold does not touch its capture.

A case that passes every check is ``accept`` with reason ``authorized``.
Instants are compared as integer nanoseconds, so a settle one nanosecond after
the expiry is refused and one nanosecond before it is accepted.

The rules are restated in Go in ``corpusreaders/cardmandate.go``; ``render``
prints the lines ``aee-verify`` prints, so the two rails can be diffed.

External-verifier contract: ``<verifier> <case-dir>/case.json --json`` prints
one JSON object carrying ``decision`` and ``reason``, and exits 0 for
``accept``, 1 for ``refuse``, 75 for ``retry`` and 65 for ``unreadable``.
"""

from __future__ import annotations

import argparse
import base64
import binascii
import hashlib
import json
import re
import shlex
import subprocess
import sys
from collections.abc import Callable
from pathlib import Path
from typing import Any, cast

from . import a2ajcs, strictb64, strictjson
from .delegationlifecycle import parse_time as parse_time
from .w3cintake import ed25519_verify

# parse_time is re-exported: the corpus tests read and replace it through this module.

SUITE = "card-mandate/v1"
ACCEPT, REFUSE, RETRY, UNREADABLE = "accept", "refuse", "retry", "unreadable"
EXIT_FOR = {ACCEPT: 0, REFUSE: 1, RETRY: 75, UNREADABLE: 65}
AUTHORIZED = "authorized"
MALFORMED = "record_malformed"
UNAVAILABLE = "card_mandate_unavailable"
# The order is the contract: a reader names the first check that fails. The
# seven card_mandate_* codes keep the order the card binding draft gives them.
MANDATE_CHECKS = (
    "card_mandate_unsupported",
    UNAVAILABLE,
    "card_mandate_invalid",
    "card_mandate_digest_mismatch",
    "card_mandate_merchant_mismatch",
    "card_mandate_exceeded",
    "card_mandate_expired",
)
CHECKS = (*MANDATE_CHECKS, "capture_exceeds_authorization")
_DECIMAL = re.compile(r"(0|[1-9][0-9]*)")
_HERE = Path(__file__).resolve().parent
ROOT = (_HERE / "corpora" / "vectors-card-mandate" if (_HERE / "corpora").exists()
        else _HERE.parents[1] / "corpora" / "vectors-card-mandate")


class Malformed(ValueError):
    """The case lacks a field a check needs, or carries it in another type."""


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _pretty(value: object) -> bytes:
    return (json.dumps(value, indent=2, sort_keys=True, ensure_ascii=True) + "\n").encode()


def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def over_limit(amount: int, limit: int) -> bool:
    """An amount exactly at the limit is inside it."""
    return amount > limit


def at_or_after(instant: int, expiry: int) -> bool:
    """The settle must be strictly before the expiry: at the expiry is too late."""
    return instant >= expiry


# ---------------------------------------------------------------------------
# Typed access. Every helper raises Malformed rather than return a default, so
# a missing field is never read as an empty one.
# ---------------------------------------------------------------------------


def _obj(value: Any) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise Malformed("not an object")
    return value


def _text(value: Any) -> str:
    if not isinstance(value, str) or value == "":
        raise Malformed("not a non-empty string")
    return value


def _amount(value: Any) -> int:
    if not isinstance(value, str) or _DECIMAL.fullmatch(value) is None:
        raise Malformed("not a decimal string")
    return int(value)


def _instant(value: Any) -> int:
    parsed = parse_time(value) if isinstance(value, str) else None
    if parsed is None:
        raise Malformed("not an RFC 3339 date-time")
    return parsed


def _texts(value: Any) -> list[str]:
    if not isinstance(value, list) or not all(isinstance(v, str) for v in value):
        raise Malformed("not a list of strings")
    return value


class Case:
    """The fields of one case the checks read, each typed once, here."""

    def __init__(self, raw: Any) -> None:
        case = _obj(raw)
        facilitator = _obj(case.get("facilitator"))
        supported_extra = _obj(_obj(facilitator.get("supported")).get("extra"))
        self.mandate_types = _texts(supported_extra.get("mandateTypes", []))
        keys = facilitator.get("issuerKeys")
        if not isinstance(keys, list):
            raise Malformed("issuerKeys is not a list")
        self.issuer_keys = {_text(_obj(k).get("keyid")): _text(k.get("publicKey")) for k in keys}
        requirements = _obj(case.get("requirements"))
        self.amount = _amount(requirements.get("amount"))
        self.asset = _text(requirements.get("asset"))
        self.pay_to = _text(requirements.get("payTo"))
        self.psp = _text(_obj(requirements.get("extra")).get("psp"))
        self.authorize_at = _instant(case.get("authorizeAt"))
        payload = _obj(case.get("payload"))
        self.mandate: dict[str, Any] | None = None
        if "mandate" in payload:
            mandate = _obj(payload["mandate"])
            evidence = mandate.get("evidence")
            if not isinstance(evidence, dict | str):
                raise Malformed("evidence is neither a record nor a reference")
            self.mandate = {"type": _text(mandate.get("type")),
                            "digest": _text(mandate.get("digest")), "evidence": evidence}
        self.references = _obj(case.get("references", {}))
        self.capture: tuple[int, int] | None = None
        if "capture" in case:
            capture = _obj(case["capture"])
            self.capture = (_amount(capture.get("amount")), _instant(capture.get("at")))


# ---------------------------------------------------------------------------
# The mandate record.
# ---------------------------------------------------------------------------


def _plain(value: Any) -> bool:
    """The record format holds strings, lists and objects only: no numbers to
    canonicalize two ways."""
    if isinstance(value, str):
        return True
    if isinstance(value, list):
        return all(_plain(v) for v in value)
    if isinstance(value, dict):
        return all(_plain(v) for v in value.values())
    return False


def canonical(record: dict[str, Any]) -> bytes:
    """RFC 8785 bytes of the record; raises ``ValueError`` for a value it refuses."""
    return a2ajcs.canonicalize(record)


def record_digest(record: dict[str, Any]) -> str:
    return b64url(hashlib.sha256(canonical(record)).digest())


def _terms(record: dict[str, Any]) -> tuple[int, str, int, list[tuple[str, str]]]:
    """(limit, currency, expiry, merchants) the record yields, or Malformed."""
    limit = _obj(record.get("limit"))
    merchants = record.get("merchants")
    if not isinstance(merchants, list) or not merchants:
        raise Malformed("merchants is not a non-empty list")
    pairs = [(_text(_obj(m).get("psp")), _text(m.get("payTo"))) for m in merchants]
    return (_amount(limit.get("amount")), _text(limit.get("currency")),
            _instant(record.get("expiresAt")), pairs)


def verified_record(evidence: Any, issuer_keys: dict[str, str]) -> dict[str, Any] | None:
    """The record when the evidence verifies under the facilitator's pinned keys."""
    if not isinstance(evidence, dict):
        return None
    record, keyid, signature = (evidence.get("record"), evidence.get("keyid"),
                                evidence.get("signature"))
    if not isinstance(record, dict) or not _plain(record) or not isinstance(keyid, str):
        return None
    public_text = issuer_keys.get(keyid)
    try:
        public = strictb64.url(public_text)
        sig = strictb64.url(signature)
        message = canonical(record)
    except (binascii.Error, ValueError, TypeError, UnicodeError):
        return None
    if _sha(public) != keyid or not ed25519_verify(public, message, sig):
        return None
    try:
        _terms(record)
    except Malformed:
        return None
    return record


# ---------------------------------------------------------------------------
# The decision.
# ---------------------------------------------------------------------------


# The terms a verified record yields: limit, currency, expiry, merchants.
_Terms = tuple[int, str, int, list[tuple[str, str]]]


def _mandate_failure(case: Case, skip: frozenset[str]) -> str | None:
    mandate = case.mandate
    if mandate is None:
        return None
    evidence = mandate["evidence"]
    if isinstance(evidence, str):
        entry = case.references.get(evidence)
        resolved = isinstance(entry, dict) and entry.get("status") == "resolved"
        evidence = entry.get("evidence") if resolved and isinstance(entry, dict) else None
    record = verified_record(evidence, case.issuer_keys) if evidence is not None else None
    terms = _terms(record) if record is not None else None
    # A check below runs only after the loop has seen that its input exists.
    known, held = cast("dict[str, Any]", record), cast(_Terms, terms)
    failures: dict[str, Callable[[], bool]] = {
        "card_mandate_unsupported": lambda: mandate["type"] not in case.mandate_types,
        UNAVAILABLE: lambda: evidence is None,
        "card_mandate_invalid": lambda: record is None,
        "card_mandate_digest_mismatch": lambda: record_digest(known) != mandate["digest"],
        "card_mandate_merchant_mismatch": lambda: (case.psp, case.pay_to) not in held[3],
        "card_mandate_exceeded": lambda: (held[1] != case.asset
                                          or over_limit(case.amount, held[0])),
        "card_mandate_expired": lambda: at_or_after(case.authorize_at, held[2]),
    }
    for name in MANDATE_CHECKS:
        if name in skip:
            continue
        if (record is None and name in MANDATE_CHECKS[3:]) or (
                evidence is None and name == "card_mandate_invalid"):
            # A switched-off earlier check leaves nothing for a later one to read.
            return None
        if failures[name]():
            return name
    return None


def decide(raw: Any, skip: frozenset[str] = frozenset()) -> tuple[str, str]:
    """The decision and reason for one parsed case. ``skip`` switches named checks
    off so the corpus's own tests can show each check is forced; a verifier never
    sets it."""
    try:
        case = Case(raw)
    except Malformed:
        return UNREADABLE, MALFORMED
    failure = _mandate_failure(case, skip)
    if failure == UNAVAILABLE:
        return RETRY, UNAVAILABLE
    if failure is not None:
        return REFUSE, failure
    if ("capture_exceeds_authorization" not in skip and case.capture is not None
            and over_limit(case.capture[0], case.amount)):
        return REFUSE, "capture_exceeds_authorization"
    return ACCEPT, AUTHORIZED


def load_case(raw: bytes) -> Any:
    """Parse case.json; bytes that are not strict UTF-8 JSON are Malformed."""
    try:
        return strictjson.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as exc:
        raise Malformed(str(exc)) from exc


def decide_file(path: Path, skip: frozenset[str] = frozenset()) -> tuple[str, str]:
    try:
        raw = load_case(path.read_bytes())
    except (OSError, Malformed):
        return UNREADABLE, MALFORMED
    return decide(raw, skip)


def verify(path: Path, skip: frozenset[str] = frozenset()) -> dict[str, str]:
    """The reference reader's answer for one case.json."""
    decision, reason = decide_file(path, skip)
    return {"decision": decision, "reason": reason}


# ---------------------------------------------------------------------------
# Judging the directory, in the words the Go reader prints.
# ---------------------------------------------------------------------------


class Judged:
    """One corpus, judged: members with their findings, and corpus findings."""

    def __init__(self) -> None:
        self.members: list[tuple[str, str, list[str]]] = []
        self.findings: list[str] = []

    def ok(self) -> bool:
        return not self.findings and all(not findings for _, _, findings in self.members)

    def counts(self) -> dict[str, int]:
        counts: dict[str, int] = {}
        for _, kind, _ in self.members:
            counts[kind] = counts.get(kind, 0) + 1
        return counts


def _file_findings(case_dir: Path, files: dict[str, Any]) -> list[str]:
    findings = []
    for name in sorted(files):
        try:
            body = (case_dir / name).read_bytes()
        except OSError:
            findings.append(f"{name} is declared and absent")
            continue
        if _sha(body) != files[name]:
            findings.append(f"{name} does not match its manifest digest")
    return findings


def _expected(vector: dict[str, Any]) -> tuple[str, str]:
    expected = vector.get("expected")
    expected = expected if isinstance(expected, dict) else {}
    return str(expected.get("decision", "")), str(expected.get("reason", ""))


def _judge_member(root: Path, vector: dict[str, Any], skip: frozenset[str]) -> list[str]:
    case_dir = root / str(vector.get("path", ""))
    files = vector.get("files")
    findings = _file_findings(case_dir, files if isinstance(files, dict) else {})
    got = decide_file(case_dir / "case.json", skip)
    want = _expected(vector)
    if got != want:
        findings.append(f"derived {got[0]}/{got[1]}, the manifest declares {want[0]}/{want[1]}")
    return findings


def _digest_finding(manifest: dict[str, Any]) -> str:
    rows = manifest.get("vectors")
    got = _sha(_pretty(rows if isinstance(rows, list) else []))
    declared = str(manifest.get("corpusDigest", ""))
    if got != declared:
        return f"corpusDigest {declared[:12]} does not match the recomputed {got[:12]}"
    return ""


def judge(directory: str | Path = ROOT, skip: frozenset[str] = frozenset()) -> Judged:
    root = Path(directory)
    manifest = strictjson.loads((root / "MANIFEST.json").read_bytes())
    judged = Judged()
    rows = manifest.get("vectors") if isinstance(manifest, dict) else None
    rows = rows if isinstance(rows, list) else []
    vectors = [v for v in rows if isinstance(v, dict)]
    judged.findings.extend("a manifest row does not parse: it is not an object"
                           for v in rows if not isinstance(v, dict))
    accepted = {str(v.get("id")) for v in vectors if _expected(v)[0] == ACCEPT}
    for v in vectors:
        kind = _expected(v)[0]
        findings = _judge_member(root, v, skip)
        if kind != ACCEPT and str(v.get("twin", "")) not in accepted:
            findings.append("a refused member must name an accepted twin")
        judged.members.append((str(v.get("id", "")), kind, findings))
    finding = _digest_finding(manifest if isinstance(manifest, dict) else {})
    if finding:
        judged.findings.append(finding)
    return judged


def render(judged: Judged, suite: str = SUITE) -> str:
    """The lines ``aee-verify`` prints from the Go reader."""
    lines = [f"suite: {suite}", f"members: {len(judged.members)}"]
    counts = judged.counts()
    lines.extend(f"  {kind}: {counts[kind]}" for kind in sorted(counts))
    failed = 0
    for member_id, _, findings in judged.members:
        failed += bool(findings)
        lines.extend(f"FAIL {member_id}: {finding}" for finding in findings)
    lines.extend(f"FAIL corpus: {finding}" for finding in judged.findings)
    if judged.ok():
        lines.append("verdict: every member behaves as MANIFEST.json declares")
    else:
        lines.append(f"verdict: {failed} member(s) and {len(judged.findings)} corpus-level "
                     "claim(s) do not hold")
    return "\n".join(lines) + "\n"


# ---------------------------------------------------------------------------
# A named verifier, through the external contract.
# ---------------------------------------------------------------------------


def _external_answer(command: list[str], path: Path) -> tuple[bool, tuple[str, str] | str]:
    try:
        result = subprocess.run([*command, str(path), "--json"], capture_output=True,
                                text=True, timeout=90, check=False)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return False, f"verifier did not run: {exc}"
    try:
        answer = strictjson.loads(result.stdout)
        observed = (str(answer["decision"]), str(answer["reason"]))
    except (ValueError, KeyError, TypeError):
        return True, f"verifier returned no decision (exit {result.returncode})"
    if EXIT_FOR.get(observed[0]) != result.returncode:
        return True, f"exit {result.returncode} disagrees with decision {observed[0]}"
    return True, observed


def check(verifier: str | list[str] | None = None, root: Path = ROOT,
          skip: frozenset[str] = frozenset()) -> tuple[int, list[str]]:
    """Check every case through the named verifier or the reference reader.

    Returns the number of cases answered and every disagreement, one line per
    member as ``<id>: <what>``.
    """
    try:
        judged = judge(root, skip)
        manifest = strictjson.loads((root / "MANIFEST.json").read_bytes())
    except (OSError, ValueError) as exc:
        return 0, [f"invalid corpus: {exc}"]
    if manifest.get("suite") != SUITE:
        return 0, ["unexpected suite"]
    if judged.findings:
        return 0, judged.findings
    command = shlex.split(verifier) if isinstance(verifier, str) else verifier
    if command is not None and not command:
        return 0, ["verifier command is empty"]
    if command is None:
        errors = [f"{m}: {f}" for m, _, findings in judged.members for f in findings]
        return len(judged.members), errors
    errors, answered = [], 0
    for vector in manifest["vectors"]:
        name = vector["id"]
        fixture = _file_findings(root / vector["path"], vector["files"])
        if fixture:
            errors.extend(f"{name}: {f}" for f in fixture)
            continue
        ran, observed = _external_answer(command, root / vector["path"] / "case.json")
        answered += int(ran)
        if isinstance(observed, str):
            errors.append(f"{name}: {observed}")
        elif observed != _expected(vector):
            errors.append(f"{name}: expected {_expected(vector)}, got {observed}")
    return answered, errors


def run(root: str, verifier: list[str] | None, report_path: str, rail_note: str) -> int:
    """Judge the corpus and write the report the package's other suites write."""
    directory = Path(root)
    answered, errors = check(verifier, directory)
    try:
        manifest = strictjson.loads((directory / "MANIFEST.json").read_bytes())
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
        "suite": SUITE, "rail": "own-reader" if verifier is None else "external",
        "verifier": {"command": verifier, "vectorsExecuted": answered, "note": rail_note},
        "corpusDigest": manifest["corpusDigest"],
        "totals": {"vectors": total, "conform": total - len(errors), "fail": len(errors),
                   "suiteRefusals": 0},
        "failures": errors,
    }
    Path(report_path).write_text(json.dumps(report, indent=2, sort_keys=True) + "\n",
                                 encoding="utf-8")
    return 1 if errors or answered != total else 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="cardmandate",
                                     description=(__doc__ or SUITE).splitlines()[0])
    parser.add_argument("case", nargs="?", help="judge one case.json with the reference reader")
    parser.add_argument("--json", action="store_true", help="print the decision as JSON")
    parser.add_argument("--corpus", help="print the aee-verify lines for this corpus directory")
    parser.add_argument("--verifier", help="run every case through this verifier instead")
    args = parser.parse_args(argv)
    if args.case:
        answer = verify(Path(args.case))
        print(json.dumps(answer, sort_keys=True) if args.json else
              f"{answer['decision']} {answer['reason']}")
        return EXIT_FOR[answer["decision"]]
    if args.corpus:
        judged = judge(args.corpus)
        sys.stdout.write(render(judged))
        return 0 if judged.ok() else 1
    answered, errors = check(args.verifier)
    for error in errors:
        print(error)
    total = len(strictjson.loads((ROOT / "MANIFEST.json").read_bytes())["vectors"])
    print(f"answered {answered} of {total} cases")
    return 1 if errors or answered != total else 0


if __name__ == "__main__":
    raise SystemExit(main())
