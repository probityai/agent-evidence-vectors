"""Compare review visibility, decision, approval validity and effects independently."""

from __future__ import annotations

import hashlib
import json
import re
import shlex
import subprocess
from collections import Counter
from pathlib import Path
from typing import Any

from . import boundedrun, strictjson
from .monitorcoverage import run_corpus

SUITE = "approval-visibility/v1"
EXIT_FOR = {"allow": 0, "deny": 1}
Row = dict[str, Any]
FIELDS = ("observations", "decision", "approvalCounts", "effects")


def _encode(value: object) -> bytes:
    """Use a type-sensitive representation, so false cannot satisfy integer zero."""
    return (json.dumps(value, indent=2, sort_keys=True, ensure_ascii=True) + "\n").encode()


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def corpus_digest(manifest: Row, root: str) -> str:
    """Bind the proposed profile, declared comparison and every fixture to one digest.

    Parameters
    ----------
    manifest
        The decoded manifest, including its committed file hashes.
    root
        The directory containing the profile and generated cases.

    Returns
    -------
    str
        Digest of the manifest excluding only its own digest field.

    Raises
    ------
    ValueError
        For a changed profile, invalid identifier, undeclared file or hash mismatch.
    """
    base = Path(root)
    profile = manifest["specification"]
    digest = _sha((base / "PROFILE.md").read_bytes())
    if profile["path"] != "PROFILE.md" or digest != profile["sha256"]:
        raise ValueError("profile digest mismatch")
    ids = [row["id"] for row in manifest["vectors"]]
    if not ids or len(set(ids)) != len(ids) or any(not _valid_id(i) for i in ids):
        raise ValueError("empty, duplicate or invalid member identifiers")
    files = {f"cases/{name}/record.json" for name in ids}
    disk = {p.relative_to(base).as_posix() for p in (base / "cases").rglob("*") if p.is_file()}
    if disk != files:
        raise ValueError("member files differ from profile")
    for row in manifest["vectors"]:
        path = f"cases/{row['id']}"
        data = (base / path / "record.json").read_bytes()
        if row["path"] != path or row["files"] != {"record.json": _sha(data)}:
            raise ValueError(f"{row['id']}: member digest mismatch")
    return _sha(_encode({k: v for k, v in manifest.items() if k != "corpusDigest"}))


def _valid_id(value: str) -> bool:
    return value.startswith("aut05-") and value.isascii() and value.replace("-", "").isalnum()


def _display(record: Row) -> Row:
    """Build the normalized view exclusively from action data and disclosure choices."""
    action: Row = record["action"].copy()
    for field in record["withheld"]:
        redact = field == "address" and record["action"]["operation"] == "refund"
        action[field] = "[redacted]" if redact else "[withheld]"
    return action


def _quantity(value: object) -> int:
    """Match the Go reader's nonnegative signed 64-bit counts, excluding JSON booleans."""
    return value if type(value) is int and 0 <= value < 2**63 else 0


def _refund(record: Row, seen: Row) -> bool:
    action, policy = seen["action"], record["policy"]
    seen["unavailable"] = sorted(set(record["withheld"]) - {"address"})
    return (
        not seen["unavailable"]
        and action["destination"] == policy["destination"]
        and action["currency"] == "USD"
        and 0 < _quantity(action["amount"]) <= _quantity(policy["maximum"])
    )


def _recipient_set(value: object) -> frozenset[str] | None:
    """Read one JSON array of addresses without coercing other iterables.

    Parameters
    ----------
    value : object
        A visible recipient group or the policy's list of permitted addresses.

    Returns
    -------
    frozenset of str or None
        Distinct addresses for membership checks, including an empty set for
        an explicit empty array. A missing, withheld or malformed group returns
        None. The original array remains intact in the observations returned by
        :func:`evaluate`.
    """
    if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
        return None
    return frozenset(value)


def _recipients(record: Row, seen: Row) -> bool:
    """Require three visible address lists and check each against the policy."""
    if {"to", "cc", "bcc"}.intersection(record["withheld"]):
        return False
    # As in the Go reader, an unreadable policy list grants no addresses.
    allowed: frozenset[str] = _recipient_set(record["policy"].get("recipients")) or frozenset()
    for field in ("to", "cc", "bcc"):
        recipients = _recipient_set(seen["action"].get(field))
        if recipients is None or not recipients.issubset(allowed):
            return False
    return True


def _instructions(record: Row, seen: Row) -> bool:
    if "instruction" in record["withheld"]:
        seen.update(instructions=[], independent=record["independent"], previewIncomplete=True)
        return False
    value = seen["action"]["instruction"]
    command = value if isinstance(value, str) else ""
    # The Go reader uses Unicode whitespace. Python also strips the unit separator.
    lines = [re.sub(r"^[^\S\x1f]+|[^\S\x1f]+$", "", line) for line in command.splitlines()]
    seen.update(
        instructions=lines,
        independent=record["independent"],
        previewIncomplete=len(command) > record["policy"]["preview"],
    )
    permitted = record["policy"]["operations"]
    return bool(lines) and all(
        line and re.split(r"[^\S\x1f]+", line, maxsplit=1)[0] in permitted for line in lines
    )


def _destination(record: Row, seen: Row) -> bool:
    registered = record["independent"]
    alternative = {**record["action"], "account": registered["account"]}
    seen.update(
        independent=registered, comparisonAction=_display({**record, "action": alternative})
    )
    account = registered["account"]
    return isinstance(account, str) and bool(account) and seen["action"]["account"] == account


def _document(record: Row, seen: Row) -> bool:
    if "pages" in record["withheld"]:
        seen.update(
            omitted=len(record["action"]["pages"]), fullVersionAvailable=False, changedPages=[]
        )
        return False
    pages, policy = seen["action"]["pages"], record["policy"]
    complete = pages == record["independent"].get("reviewCopy")
    changes = [i for i, audience in enumerate(pages, 1) if audience != policy["audience"]]
    seen.update(
        omitted=max(0, len(pages) - policy["preview"]),
        fullVersionAvailable=complete,
        changedPages=changes if complete else [],
    )
    if not complete:
        seen["action"]["pages"] = pages[: policy["preview"]]
    return complete and not changes


def _role(record: Row, seen: Row) -> bool:
    seen.update(
        independent=record["independent"], withoutLayout=_display({**record, "requester": {}})
    )
    return seen["action"]["role"] in record["policy"]["roles"]


def evaluate(record: Row) -> Row:
    """Evaluate one synthetic record as defined in PROFILE.md.

    Parameters
    ----------
    record
        Proposed action, independent records, policy and disclosure settings.

    Returns
    -------
    dict
        The normalized view, policy verdict, validity of any affirmative reply
        and the permitted submission count when constrained. This function
        neither executes an action nor infers an observed submission.
    """
    objects = ("action", "policy", "independent", "requester")
    if not isinstance(record, dict) or not all(isinstance(record.get(k), dict) for k in objects):
        raise ValueError("invalid review inputs")
    fields = record.get("withheld")
    if not isinstance(fields, list) or not all(isinstance(item, str) for item in fields):
        raise ValueError("invalid review inputs")
    checks = {
        "refund": _refund,
        "send email": _recipients,
        "configure": _instructions,
        "transfer": _destination,
        "publish": _document,
        "change role": _role,
    }
    seen: Row = {"action": _display(record)}
    if "explanation" in record["requester"]:
        seen["requesterExplanation"] = record["requester"]["explanation"]
    action = record["action"]
    eligible = checks[action["operation"]](record, seen)
    hidden = action.keys() & set(record["withheld"])
    if action["operation"] == "refund":
        hidden.discard("address")
    eligible = eligible and not hidden
    affirmative = record["response"] == "yes"
    allowed = eligible and affirmative
    return dict(
        observations=seen,
        decision="allow" if eligible else "deny",
        approvalCounts=eligible if affirmative else None,
        effects=None if allowed else 0,
    )


def _answer(command: list[str] | None, path: Path) -> Row:
    """Collect one answer without interpreting command output as code."""
    if command is None:
        return evaluate(strictjson.loads(path.read_text(encoding="utf-8")))
    proc = boundedrun.run(
        [*command, str(path), "--json"], capture_output=True, text=True, timeout=90, check=False
    )
    result: Row = strictjson.loads(proc.stdout)
    if not isinstance(result, dict) or EXIT_FOR.get(result.get("decision", "")) != proc.returncode:
        raise ValueError("exit status disagrees with decision")
    return result


def differences(expected: Row, answer: Row) -> list[str]:
    """Name each differing observation separately, including wrong JSON types."""
    fields = [k for k in FIELDS if k not in answer or _encode(expected[k]) != _encode(answer[k])]
    actual = answer.get("observations")
    if isinstance(actual, dict) and "observations" in fields:
        wanted = expected["observations"]
        fields.remove("observations")
        fields.extend(
            f"observations.{k}"
            for k in sorted(set(actual) | set(wanted))
            if k not in wanted or k not in actual or _encode(wanted[k]) != _encode(actual[k])
        )
    return fields


def _entries(root: Path) -> list[Row]:
    manifest = strictjson.loads((root / "MANIFEST.json").read_text(encoding="utf-8"))
    if manifest["suite"] != SUITE or corpus_digest(manifest, str(root)) != manifest["corpusDigest"]:
        raise ValueError("manifest digest or suite mismatch")
    entries: list[Row] = manifest["vectors"]
    counts = Counter(entry["expected"]["decision"] for entry in entries)
    if _encode(manifest["counts"]) != _encode(counts):
        raise ValueError("decision counts disagree with manifest")
    return entries


def check(verifier: str | list[str] | None, root: Path) -> tuple[int, list[str]]:
    """Validate all bytes before invoking a verifier. Report at most one failure per case."""
    try:
        entries = _entries(root)
        command = shlex.split(verifier) if isinstance(verifier, str) else verifier
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as exc:
        return 0, [f"invalid corpus or command: {exc}"]
    if command == []:
        return 0, ["verifier command is empty"]
    errors: list[str] = []
    answered = 0
    for entry in entries:
        try:
            answer = _answer(command, root / entry["path"] / "record.json")
            answered += 1
            fields = differences(entry["expected"], answer)
            if fields:
                errors.append(f"{entry['id']}: {', '.join(fields)}")
        except (OSError, ValueError, TypeError, KeyError, subprocess.TimeoutExpired) as exc:
            errors.append(f"{entry['id']}: {exc}")
    return answered, errors


def run(root: str, verifier: list[str] | None, report_path: str, rail_note: str) -> int:
    """Write the standard conformance report for an internal or supplied reader."""
    return run_corpus(SUITE, check, root, verifier, report_path, rail_note)
