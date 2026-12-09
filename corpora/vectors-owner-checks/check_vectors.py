#!/usr/bin/env python3
"""The reference reader for the owner-checks corpus, and the corpus's check of itself.

An identity provider publishes, for an agent, a block of owner checks it says it ran:
control of a domain, of a GitHub account, of an email address. Each check states when it
was first verified, when it expires and when the provider last read it. A relying party
that acts at time ``at`` needs to know which checks were in force at ``at``, and whether
they name the owner it expects. The block is the provider's own statement, unsigned, so a
supported decision says only that the bytes the relying party pinned state it.

The case pins the block's SHA-256 and states the assessment: ``at``, the subject the block
must be about, the kinds it requires (sorted, distinct) and the principal it expects for
each. The rules:

1. A check counts at ``at`` only when ``firstVerifiedAt <= at < expiresAt``.
   ``lastReadAt`` is reported and never read for this rule: a provider that shows a first
   date beside a rolling expiry has not re-verified the owner at the last read.
2. A ``github`` principal binds on the instance host and the numeric account id. A login
   is renamable: a matching login with a different id is contradicted, a different login
   with the same id is supported, and the drift is reported.
3. ``domain`` is lowercase ASCII (A-labels), compared exactly. ``email`` is compared
   exactly after lowercasing the domain part only.
4. Absent is not negative: a required check that is absent, expired or not yet verified
   at ``at`` leaves the owner not established, never contradicted.

The decision: ``contradicted`` / ``owner_principal_mismatch`` when a counting check names
another principal than the pinned one, whatever else the block lacks; otherwise
``not_established`` with ``owner_block_not_pinned``, ``owner_block_unavailable``,
``owner_block_subject_mismatch``, ``owner_check_absent``,
``owner_check_expired_at_action`` or ``owner_check_not_yet_verified`` (the first, by
required kind in order); otherwise ``supported`` / ``owner_checks_in_force``.

Input the reader cannot read is no decision: a time outside the RFC 3339 profile the
identity-binding reader shares, a kind outside the three, a ``github`` id that is not a
positive JSON integer below 2^53 (a boolean or a fraction is not one), a domain or host
that is not lowercase, two checks of one kind naming different principals, or required
kinds that are not sorted and distinct.

    python3 vectors-owner-checks/check_vectors.py                  # judge every case
    python3 vectors-owner-checks/check_vectors.py CASE --json      # one case
    python3 vectors-owner-checks/check_vectors.py --verifier CMD   # a verifier under test

A verifier under test takes ``case.json --json``, prints one JSON object carrying
``decision`` and ``reason``, and exits 0 for ``supported``, 1 for ``contradicted`` and 2
for ``not_established``: the codes the vocabulary term
``evaluation_claim.verification_decision`` gives accepted, rejected and indeterminate, so
one exit code means one verdict across every reader. Input it cannot read also exits 2,
with no decision on stdout, and so does a fault of the reader itself.

case.json and the block are read under the two-rail byte profile
(``strictjson.loads_profiled``), the rule the Go reader reads with, so the two refuse the
same bytes, and only when each is a regular file (``regularfile.read_regular``, the Go
reader's readIn): a FIFO, a device or a directory at the owner block's name is no block
(owner_block_unavailable), and at case.json it is input the reader cannot read, never a
hang.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import shlex
import subprocess
import sys
from datetime import datetime
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT.parents[1] / "packaging"))

from agent_evidence_vectors import regularfile, strictjson  # noqa: E402
from agent_evidence_vectors.identitybinding import InvalidCase, instant  # noqa: E402

SUITE = "owner-checks/v1"
SUPPORTED, CONTRADICTED, NOT_ESTABLISHED = "supported", "contradicted", "not_established"
EXIT_FOR = {SUPPORTED: 0, CONTRADICTED: 1, NOT_ESTABLISHED: 2}
EXIT_INVALID = 2
KINDS = ("domain", "email", "github")
MAX_ID = 2**53
_DOMAIN = re.compile(r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9-]{2,63}", re.ASCII)
_HEX = re.compile(r"[0-9a-f]{64}", re.ASCII)


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _json(value: object) -> bytes:
    return (json.dumps(value, indent=2, sort_keys=True, ensure_ascii=True) + "\n").encode()


def _object(value: Any, what: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise InvalidCase(f"{what} is not a JSON object")
    return value


def _text(value: Any, what: str) -> str:
    if not isinstance(value, str) or not value:
        raise InvalidCase(f"{what} is not a non-empty string")
    return value


def _domain(value: Any, what: str) -> str:
    text = _text(value, what)
    if not _DOMAIN.fullmatch(text):
        raise InvalidCase(f"{what} {text!r} is not a lowercase ASCII domain")
    return text


def _email(value: Any, what: str) -> str:
    """An address with its domain part lowercased; the local part is kept as written.

    The domain part must be ASCII as written. ``str.lower`` maps some non-ASCII letters to
    ASCII ones (KELVIN SIGN to ``k``), and another language's lowercasing maps others
    (Go's maps DOTTED CAPITAL I to ``i``), so lowercasing first would let two readers
    accept different domains.
    """
    text = _text(value, what)
    local, at, domain = text.rpartition("@")
    if not at or not local:
        raise InvalidCase(f"{what} {text!r} is not an email address")
    if not domain.isascii():
        raise InvalidCase(f"{what} {text!r} has a domain part that is not ASCII")
    return f"{local}@{_domain(domain.lower(), what)}"


def _account_id(value: Any, what: str) -> int:
    # bool is a subclass of int in Python, and a JSON 1.0 reads as a float: both refused.
    if type(value) is not int or not 0 < value < MAX_ID:
        raise InvalidCase(f"{what} {value!r} is not a positive integer below 2^53")
    return value


def principal(kind: str, value: Any, what: str) -> Any:
    """The comparable form of a principal of one kind: the value the binding reads."""
    if kind == "domain":
        return _domain(value, what)
    if kind == "email":
        return _email(value, what)
    account = _object(value, what)
    return (_domain(account.get("host"), f"{what}.host"),
            _account_id(account.get("id"), f"{what}.id"))


def _login(value: Any) -> str | None:
    login = value.get("login") if isinstance(value, dict) else None
    return login if isinstance(login, str) else None


def _subject(value: Any, what: str) -> tuple[str, str]:
    subject = _object(value, what)
    return (_text(subject.get("issuer"), f"{what}.issuer"),
            _text(subject.get("subject"), f"{what}.subject"))


def _file_name(value: Any) -> str:
    name = _text(value, "ownerBlock")
    if name in (".", "..") or "/" in name or "\\" in name or "\x00" in name:
        raise InvalidCase(f"ownerBlock {name!r} is not a file name inside the case directory")
    return name


def _assessment(
    case: dict[str, Any],
) -> tuple[datetime, tuple[str, str], list[str], dict[str, Any], str | None]:
    assessment = _object(case.get("assessment"), "assessment")
    at = instant(assessment.get("at"), "assessment.at")
    subject = _subject(assessment.get("subject"), "assessment.subject")
    required = assessment.get("required")
    # Membership first: sorted(set(...)) raises TypeError on a list or object member.
    if (not isinstance(required, list) or not required
            or any(not isinstance(kind, str) or kind not in KINDS for kind in required)
            or required != sorted(set(required))):
        raise InvalidCase(f"required {required!r} is not a sorted, distinct list of kinds")
    expected = _object(assessment.get("expected"), "assessment.expected")
    pinned = {kind: principal(kind, expected.get(kind), f"expected.{kind}") for kind in required}
    return at, subject, required, pinned, _login(expected.get("github"))


def _checks(block: dict[str, Any]) -> dict[str, list[dict[str, Any]]]:
    """The block's checks by kind, each parsed; two principals of one kind are invalid."""
    raw = block.get("checks")
    if not isinstance(raw, list):
        raise InvalidCase("checks is not a list")
    by_kind: dict[str, list[dict[str, Any]]] = {}
    for i, entry in enumerate(raw):
        entry = _object(entry, f"check {i}")
        kind = entry.get("kind")
        if kind not in KINDS:
            raise InvalidCase(f"check {i} kind {kind!r} is not one of {KINDS}")
        parsed = {
            "principal": principal(kind, entry.get("principal"), f"check {i} principal"),
            "login": _login(entry.get("principal")),
            "first": instant(entry.get("firstVerifiedAt"), f"check {i} firstVerifiedAt"),
            "expires": instant(entry.get("expiresAt"), f"check {i} expiresAt"),
            "lastRead": instant(entry.get("lastReadAt"), f"check {i} lastReadAt"),
        }
        same = by_kind.setdefault(kind, [])
        if same and same[0]["principal"] != parsed["principal"]:
            raise InvalidCase(f"two {kind} checks name different principals")
        same.append(parsed)
    return by_kind


def _kind_status(checks: list[dict[str, Any]], at: datetime, pinned: Any) -> str:
    """One required kind: in_force, mismatch, absent, expired or not_yet_verified."""
    if not checks:
        return "absent"
    counting = [c for c in checks if c["first"] <= at < c["expires"]]
    if not counting:
        return "expired" if any(c["expires"] <= at for c in checks) else "not_yet_verified"
    return "in_force" if counting[0]["principal"] == pinned else "mismatch"


REASON_FOR = {"absent": "owner_check_absent", "expired": "owner_check_expired_at_action",
              "not_yet_verified": "owner_check_not_yet_verified"}


def _held_block(case_path: Path, case: dict[str, Any]) -> dict[str, Any] | str:
    """The pinned block, or the not_established reason it cannot be read for."""
    digest = case.get("ownerBlockSha256")
    if digest is not None and (not isinstance(digest, str) or not _HEX.fullmatch(digest)):
        raise InvalidCase("ownerBlockSha256 is not 64 lowercase hex characters")
    path = case_path.parent / _file_name(case.get("ownerBlock"))
    if digest is None:
        return "owner_block_not_pinned"
    # A name the file system refuses, a file it cannot read, and anything but a regular
    # file hold no block: the block is unavailable, as the Go reader finds it.
    try:
        held = regularfile.read_regular(path) if path.is_file() else None
    except OSError:
        held = None
    if held is None or _sha(held) != digest:
        return "owner_block_unavailable"
    try:
        return _object(strictjson.loads_profiled(held), "the owner block")
    except ValueError as exc:
        raise InvalidCase(f"the owner block cannot be read: {exc}") from exc


def _login_drift(checks: list[dict[str, Any]], at: datetime,
                 pinned_login: str | None) -> dict[str, Any] | None:
    """The login is reported, never bound: a rename keeps the account."""
    stated = next((c["login"] for c in checks if c["first"] <= at < c["expires"]), None)
    return None if stated == pinned_login else {"pinned": pinned_login, "stated": stated}


def judge(case_path: Path) -> dict[str, Any]:
    """The reference reader's decision, reason and per-kind status for one case."""
    try:
        case = _object(strictjson.loads_profiled(regularfile.read_regular(case_path)),
                       "case.json")
    except (OSError, ValueError) as exc:
        raise InvalidCase(f"case.json cannot be read: {exc}") from exc
    at, subject, required, pinned, pinned_login = _assessment(case)
    block = _held_block(case_path, case)
    if isinstance(block, str):
        return {"decision": NOT_ESTABLISHED, "reason": block, "kinds": {}}
    by_kind = _checks(block)
    if _subject(block.get("subject"), "block subject") != subject:
        return {"decision": NOT_ESTABLISHED, "reason": "owner_block_subject_mismatch",
                "kinds": {}}
    kinds = {kind: _kind_status(by_kind.get(kind, []), at, pinned[kind]) for kind in required}
    answer: dict[str, Any] = {"kinds": kinds}
    if kinds.get("github") == "in_force":
        drift = _login_drift(by_kind["github"], at, pinned_login)
        if drift:
            answer["githubLoginDrift"] = drift
    if "mismatch" in kinds.values():
        return {"decision": CONTRADICTED, "reason": "owner_principal_mismatch", **answer}
    for kind in required:
        if kinds[kind] != "in_force":
            return {"decision": NOT_ESTABLISHED, "reason": REASON_FOR[kinds[kind]], **answer}
    return {"decision": SUPPORTED, "reason": "owner_checks_in_force", **answer}


def _external(command: list[str], case_path: Path) -> dict[str, Any] | str:
    try:
        result = subprocess.run([*command, str(case_path), "--json"], capture_output=True,
                                text=True, timeout=90, check=False)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return f"verifier did not run: {exc}"
    try:
        answer = strictjson.loads(result.stdout)
        observed = {key: answer[key] for key in ("decision", "reason")}
    except (ValueError, KeyError, TypeError):
        return f"verifier returned no decision (exit {result.returncode})"
    if EXIT_FOR.get(str(observed["decision"])) != result.returncode:
        return f"exit {result.returncode} disagrees with decision {observed['decision']}"
    return observed


def check(verifier: str | list[str] | None = None, root: Path = ROOT,
          reader: Any = None) -> tuple[int, list[str]]:
    """Judge every member through ``reader`` (default the reference reader) or a
    verifier command; return the number answered and every disagreement."""
    try:
        manifest = strictjson.loads(regularfile.read_regular(root / "MANIFEST.json"))
        entries = manifest["vectors"]
    except (OSError, ValueError, KeyError, TypeError) as exc:
        return 0, [f"invalid corpus: {exc}"]
    if _sha(_json(entries)) != manifest.get("corpusDigest") or manifest.get("suite") != SUITE:
        return 0, ["manifest digest or suite mismatch"]
    if {p.name for p in (root / "cases").iterdir() if p.is_dir()} != {e["id"] for e in entries}:
        return 0, ["case directories do not match manifest"]
    command = shlex.split(verifier) if isinstance(verifier, str) else verifier
    errors: list[str] = []
    answered = 0
    for entry in entries:
        answered += _check_entry(entry, root, command, reader or judge, errors)
    return answered, errors


def _check_entry(entry: dict[str, Any], root: Path, command: list[str] | None,
                 reader: Any, errors: list[str]) -> int:
    """Judge one member, append its disagreements, and return 1 when it was answered."""
    directory = root / "cases" / entry["id"]
    files = entry["files"]
    if ({p.name for p in directory.iterdir() if p.is_file()} != set(files)
            or any(_sha(regularfile.read_regular(directory / n)) != d
                   for n, d in files.items())):
        errors.append(f"{entry['id']}: fixture digest mismatch")
        return 0
    observed: dict[str, Any] | str
    if command is None:
        try:
            full = reader(directory / "case.json")
        except InvalidCase as exc:
            errors.append(f"{entry['id']}: the reader cannot read the case: {exc}")
            return 0
        observed = {"decision": full["decision"], "reason": full["reason"]}
        if full.get("kinds") != entry["kinds"]:
            errors.append(f"{entry['id']}: expected kinds {entry['kinds']}, "
                          f"got {full.get('kinds')}")
    else:
        observed = _external(command, directory / "case.json")
    if isinstance(observed, str):
        errors.append(f"{entry['id']}: {observed}")
        return int("did not run" not in observed)
    if observed != entry["expected"]:
        errors.append(f"{entry['id']}: expected {entry['expected']}, got {observed}")
    return 1


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=(__doc__ or SUITE).splitlines()[0])
    parser.add_argument("case", nargs="?", help="judge one case.json with the reference reader")
    parser.add_argument("--json", action="store_true", help="print the decision as JSON")
    parser.add_argument("--verifier", help="run every case through this verifier instead")
    args = parser.parse_args(argv)
    if args.case:
        try:
            answer = judge(Path(args.case))
        except InvalidCase as exc:
            print(f"invalid input: {exc}", file=sys.stderr)
            return EXIT_INVALID
        except Exception as exc:  # a reader fault is no decision, never a refutation
            print(f"no decision, the reader failed: {exc!r}", file=sys.stderr)
            return EXIT_INVALID
        print(json.dumps(answer, sort_keys=True) if args.json else
              f"{answer['decision']} {answer['reason']}")
        return EXIT_FOR[answer["decision"]]
    answered, errors = check(args.verifier)
    for error in errors:
        print(error)
    print(f"{SUITE}: answered {answered} cases, {len(errors)} disagreements")
    return 1 if errors or not answered else 0


if __name__ == "__main__":
    raise SystemExit(main())
