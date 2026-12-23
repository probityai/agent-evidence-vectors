"""Build the owner-checks cases byte-identically.

Every case is one owner block (the checks an identity provider says it ran for an agent's
owner) and ``case.json``, which pins the block's SHA-256 and states the assessment: the
time of the action, the subject the block must be about, the required kinds and the
principal expected for each. The expected decision of every case is written here by hand,
never read back from the reader.
"""

from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path
from typing import Any, NamedTuple

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))

import check_vectors as reader  # noqa: E402

SUITE = reader.SUITE
AT = "2026-09-15T12:00:00Z"
SUBJECT = {"issuer": "https://agents.example.net", "subject": "agent-7f3a"}
OTHER_SUBJECT = {"issuer": "https://agents.example.net", "subject": "agent-0c91"}
GITHUB = {"host": "github.com", "id": 48213907, "login": "owner-handle"}
EXPECTED = {"domain": "owner.example.org", "email": "Owner.Name@owner.example.org",
            "github": GITHUB}
ALL = ["domain", "email", "github"]


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _json(value: object) -> bytes:
    return (json.dumps(value, indent=2, sort_keys=True, ensure_ascii=True) + "\n").encode()


def check(kind: str, principal: Any, first: str = "2026-03-01T00:00:00Z",
          expires: str = "2027-03-01T00:00:00Z",
          last_read: str = "2026-09-01T00:00:00Z") -> dict[str, Any]:
    return {"expiresAt": expires, "firstVerifiedAt": first, "kind": kind,
            "lastReadAt": last_read, "principal": principal}


IN_FORCE = [check("domain", "owner.example.org"),
            check("email", "Owner.Name@owner.example.org"), check("github", GITHUB)]


def block(checks: list[dict[str, Any]], subject: dict[str, str] = SUBJECT) -> dict[str, Any]:
    return {"checks": checks, "subject": subject}


def replace(kind: str, new: dict[str, Any]) -> list[dict[str, Any]]:
    """The in-force checks with the one of ``kind`` replaced."""
    return [new if c["kind"] == kind else c for c in IN_FORCE]


class Case(NamedTuple):
    name: str
    block: dict[str, Any] | None
    required: list[str]
    decision: str
    reason: str
    kinds: dict[str, str]
    edit: str
    pin: str = "match"  # match, none or other


IN = {k: "in_force" for k in ALL}


def cases() -> list[Case]:
    """Every case, in manifest order."""
    other_id = {**GITHUB, "id": 48213908}
    return [
        Case("all-in-force", block(IN_FORCE), ALL, "supported", "owner_checks_in_force", IN,
             "control: every required check was verified before the action and expires after it"),
        Case("github-login-renamed", block(replace("github", check(
            "github", {**GITHUB, "login": "renamed-handle"}))), ["github"], "supported",
             "owner_checks_in_force", {"github": "in_force"},
             "the account was renamed; the numeric id still matches, so the check binds"),
        Case("verified-at-action", block(replace("domain", check(
            "domain", "owner.example.org", first=AT))), ["domain"], "supported",
             "owner_checks_in_force", {"domain": "in_force"},
             "control: first verified at the instant of the action, which counts"),
        Case("email-domain-case-differs", block(replace("email", check(
            "email", "Owner.Name@OWNER.example.org"))), ["email"], "supported",
             "owner_checks_in_force", {"email": "in_force"},
             "the domain part of the address differs only in case"),
        Case("expired-one-second-before", block(replace("domain", check(
            "domain", "owner.example.org", expires="2026-09-15T11:59:59Z"))), ALL,
             "not_established", "owner_check_expired_at_action", {**IN, "domain": "expired"},
             "the domain check expired one second before the action"),
        Case("expires-at-action", block(replace("domain", check(
            "domain", "owner.example.org", expires=AT))), ["domain"], "not_established",
             "owner_check_expired_at_action", {"domain": "expired"},
             "the domain check expires at the instant of the action, so it is not in force"),
        Case("verified-after-action-read-before", block(replace("github", check(
            "github", GITHUB, first="2026-09-20T00:00:00Z", last_read="2026-09-10T00:00:00Z"))),
             ["github"], "not_established", "owner_check_not_yet_verified",
             {"github": "not_yet_verified"},
             "first verified five days after the action; the last read before the action is "
             "not a verification"),
        Case("required-check-absent", block([c for c in IN_FORCE if c["kind"] != "email"]), ALL,
             "not_established", "owner_check_absent", {**IN, "email": "absent"},
             "no email check is in the block; absent is not negative"),
        Case("github-login-match-id-mismatch", block(replace("github", check(
            "github", other_id))), ["github"], "contradicted", "owner_principal_mismatch",
             {"github": "mismatch"},
             "the login matches but the pinned account id differs"),
        Case("github-other-host-same-id", block(replace("github", check(
            "github", {**GITHUB, "host": "github.example.com"}))), ["github"], "contradicted",
             "owner_principal_mismatch", {"github": "mismatch"},
             "the same numeric id on another GitHub instance is another account"),
        Case("email-local-part-differs", block(replace("email", check(
            "email", "owner.name@owner.example.org"))), ["email"], "contradicted",
             "owner_principal_mismatch", {"email": "mismatch"},
             "the local part of an address is compared as written"),
        Case("domain-mismatch", block(replace("domain", check("domain", "other.example.org"))),
             ["domain"], "contradicted", "owner_principal_mismatch", {"domain": "mismatch"},
             "the domain check names another domain"),
        Case("mismatch-beside-expired", block(replace("domain", check(
            "domain", "owner.example.org", expires="2026-09-01T00:00:00Z"))[:2] +
            [check("github", other_id)]), ALL, "contradicted", "owner_principal_mismatch",
             {"domain": "expired", "email": "in_force", "github": "mismatch"},
             "an expired check does not hide a counting check that names another account"),
        Case("expired-check-names-other-principal", block(replace("domain", check(
            "domain", "other.example.org", expires="2026-09-01T00:00:00Z"))), ["domain"],
             "not_established", "owner_check_expired_at_action", {"domain": "expired"},
             "a check that is not in force names another domain; it neither proves nor refutes"),
        Case("block-subject-mismatch", block(IN_FORCE, OTHER_SUBJECT), ALL, "not_established",
             "owner_block_subject_mismatch", {},
             "the block is about another agent, so it says nothing about this one"),
        Case("block-not-pinned", block(IN_FORCE), ALL, "not_established",
             "owner_block_not_pinned", {}, "the case pins no digest for the block", pin="none"),
        Case("block-digest-mismatch", block(IN_FORCE), ALL, "not_established",
             "owner_block_unavailable", {},
             "the block held is not the one whose digest the relying party pinned", pin="other"),
        Case("block-missing", None, ALL, "not_established", "owner_block_unavailable", {},
             "the pinned block is not held"),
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
    entries: list[dict[str, Any]] = []
    for c in cases():
        directory = root / "cases" / c.name
        directory.mkdir(parents=True, exist_ok=True)
        files: dict[str, bytes] = {}
        held = _json(c.block if c.block is not None else block(IN_FORCE))
        if c.block is not None:
            files["owner-block.json"] = held
        case: dict[str, Any] = {
            "assessment": {"at": AT, "expected": {k: EXPECTED[k] for k in c.required},
                           "required": c.required, "subject": SUBJECT},
            "ownerBlock": "owner-block.json", "schema_version": "owner-checks-case/v1"}
        if c.pin == "match":
            case["ownerBlockSha256"] = _sha(held)
        elif c.pin == "other":
            case["ownerBlockSha256"] = _sha(held + b" ")
        files["case.json"] = _json(case)
        for filename, data in files.items():
            (directory / filename).write_bytes(data)
        entries.append({"edit": c.edit, "expected": {"decision": c.decision, "reason": c.reason},
                        "files": {k: _sha(v) for k, v in sorted(files.items())},
                        "id": c.name, "kinds": c.kinds, "path": f"cases/{c.name}"})
    manifest: dict[str, Any] = {"corpusDigest": _sha(_json(entries)), "suite": SUITE,
                "verifierContract": ("verifier case.json --json; exit 0 supported, "
                                     "1 contradicted, 2 not_established, 2 invalid input "
                                     "with no decision"),
                "vectors": entries}
    words = [e["expected"]["decision"] for e in entries]
    manifest["counts"] = {w: words.count(w) for w in sorted(set(words))}
    sys.path.insert(0, str(ROOT.parent))
    from comparison_declarations import declared

    manifest = declared(manifest)
    (root / "MANIFEST.json").write_bytes(_json(manifest))
    return manifest


if __name__ == "__main__":
    generate()
