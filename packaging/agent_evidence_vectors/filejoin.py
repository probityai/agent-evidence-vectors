"""Check an authorized file write separately from any later observation.

A single record needs no corpus. Suite comparison requires a separate manifest and profile.
A case is self-contained. Neither verify nor judge reads the expected answer.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import shlex
import subprocess
from collections import Counter
from pathlib import Path
from typing import Any

from . import boundedrun, strictjson

SUITE = "file-execution-join/v1"
EXIT_FOR = {"allow": 0, "deny": 1}
VERSION = "execution-join-ref-v1"
PROFILE = "f018a62879ab01f21e8fe5e9e7486dadba0b795e9358b32fd24d38d2c1f1f07d"
AUTHORIZED = "AUTHORIZED_EFFECTIVE_CALL"
UNCOVERED = "EFFECTIVE_CALL_REBINDING_FAILED"
FIELDS = ("decision", "reason", "join", "later")
_HERE = Path(__file__).resolve().parent
_BASE = _HERE if (_HERE / "corpora").is_dir() else _HERE.parents[1]
ROOT = _BASE / "corpora" / "vectors-file-execution-join"
Record = dict[str, Any]
Answer = dict[str, str]


def sha(data: bytes) -> str:
    """Return the lower-case digest of the octets supplied."""
    return hashlib.sha256(data).hexdigest()


def canonical(value: object) -> bytes:
    """Encode the profile subset with fixed ASCII keys and safe integers."""
    return json.dumps(
        value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False
    ).encode("utf-8")


def _require(condition: bool, code: str = "MALFORMED_EVIDENCE") -> None:
    if not condition:
        raise ValueError(code)


def _fields(value: Any, keys: str) -> None:
    _require(isinstance(value, dict) and set(value) == set(keys.split()))


def _hex(value: Any) -> bytes:
    _require(isinstance(value, str) and re.fullmatch(r"(?:[0-9a-f]{2})*", value) is not None)
    return bytes.fromhex(value)


def _time(value: Any) -> int:
    _require(type(value) is int and 0 <= value < 2**53)
    return int(value)


def _text(value: Any) -> str:
    _require(isinstance(value, str) and bool(value.strip()))
    return str(value)


def _bound(box: Record, keys: str) -> Record:
    """Check an envelope before interpreting relationships between references."""
    _fields(box, "ref preimage")
    obj: Record = box["preimage"]
    _fields(obj, keys + " version")
    _require(obj["version"] == VERSION)
    _require(sha(canonical(obj)) == box["ref"], "DIGEST_MISMATCH")
    return obj


def _action(box: Record, request: Record) -> Record:
    _fields(request, "path tool payload_hex")
    _require(request["tool"] == "write_file" and _text(request["path"]).startswith("/"))
    _hex(request["payload_hex"])
    obj = _bound(box, "actor_id input_hash scope ts_ms")
    _text(obj["actor_id"])
    _text(obj["scope"])
    _time(obj["ts_ms"])
    _require(obj["input_hash"] == sha(canonical(request)), "DIGEST_MISMATCH")
    return obj


def _decision(box: Record) -> Record:
    _fields(box, "ref preimage")
    spec = box["preimage"]
    _fields(spec, "action_ref canonicalization_profile_id outcome policy_id ts_ms version")
    _require(spec["canonicalization_profile_id"] == PROFILE, "UNSUPPORTED_CANONICAL_PROFILE")
    _time(spec["ts_ms"])
    _text(spec["policy_id"])
    _require(spec["outcome"] in ("permit", "deny", "defer"))
    return _bound(box, "action_ref canonicalization_profile_id outcome policy_id ts_ms")


def _terminal(record: Record) -> tuple[int, Record]:
    attempt = _bound(record["attempt"], "action_ref attempt_seq executor_id ts_ms")
    result = _bound(record["result"], "attempt_id outcome output_hash ts_ms")
    _text(attempt["executor_id"])
    _time(attempt["attempt_seq"])
    dispatch = _time(attempt["ts_ms"])
    _require(attempt["action_ref"] == record["original"]["ref"], "CHAIN_MISMATCH")
    _require(result["attempt_id"] == record["attempt"]["ref"], "CHAIN_MISMATCH")
    _require(result["outcome"] == "completed" and _time(result["ts_ms"]) >= dispatch)
    _require(sha(_hex(record["committed_hex"])) == result["output_hash"], "DIGEST_MISMATCH")
    _require(record["sent"]["payload_hex"] == record["committed_hex"], "OUTPUT_MISMATCH")
    return dispatch, result


def _covered(record: Record) -> tuple[bool, Record]:
    old = _action(record["original"], record["requested"])
    new = _action(record["effective"], record["sent"])
    original = _decision(record["approval"])
    dispatch, result = _terminal(record)
    _require(original["action_ref"] == record["original"]["ref"], "CHAIN_MISMATCH")
    _require(old["ts_ms"] <= original["ts_ms"] <= dispatch, "CHAIN_MISMATCH")
    same = record["original"]["ref"] == record["effective"]["ref"]
    replacement = record["replacement"]
    covering = _decision(replacement) if replacement is not None else original
    authorized = all(
        (
            original["outcome"] == "permit",
            old["actor_id"] == new["actor_id"],
            old["scope"] == new["scope"],
            same or original["ts_ms"] <= new["ts_ms"],
            covering["action_ref"] == record["effective"]["ref"],
            covering["outcome"] == "permit",
            new["ts_ms"] <= covering["ts_ms"] <= dispatch,
        )
    )
    return authorized, result


def _observation(record: Record, result: Record) -> str:
    observation = record["later"]
    if observation is None:
        return "unobserved"
    _fields(observation, "target bytes_hex statement")
    obj = _bound(observation["statement"], "observed_hash observed_at_ms observer_id result_id")
    _text(obj["observer_id"])
    _require(obj["result_id"] == record["result"]["ref"], "UNRELATED_RESULT")
    _require(observation["target"] == record["sent"]["path"], "UNRELATED_TARGET")
    _require(_time(obj["observed_at_ms"]) > result["ts_ms"], "NOT_LATER")
    _require(sha(_hex(observation["bytes_hex"])) == obj["observed_hash"], "DIGEST_MISMATCH")
    return "same" if obj["observed_hash"] == result["output_hash"] else "different"


def _answer(code: str, join: str, later: str) -> Answer:
    decision = "allow" if code == AUTHORIZED else "deny"
    return {"decision": decision, "reason": code, "join": join, "later": later}


def judge(record: Record) -> Answer:
    """Judge one projection, preserving a valid join on a failed later check.

    Parameters
    ----------
    record : dict
        Strict JSON containing the requests, actions, decisions, attempt, result and observation.

    Returns
    -------
    dict
        The overall decision, its reason, the original join and the later finding.
    """
    try:
        _fields(
            record,
            "original effective requested sent approval replacement "
            "attempt result committed_hex later",
        )
        covered, result = _covered(record)
    except ValueError as exc:
        return _answer(str(exc), "unverified", "unassessed")
    if not covered:
        return _answer(UNCOVERED, "unauthorized", "unassessed")
    try:
        later = _observation(record, result)
    except ValueError as exc:
        return _answer(str(exc), "authorized", "invalid")
    code = "POST_COMMIT_DIVERGENCE" if later == "different" else AUTHORIZED
    return _answer(code, "authorized", later)


def verify(path: Path) -> Answer:
    """Read an individual case using the package's strict JSON decoder."""
    try:
        return judge(strictjson.loads_record(path.read_bytes()))
    except (ValueError, RecursionError):
        return _answer("MALFORMED_EVIDENCE", "unverified", "unassessed")


def _member(root: Path, entry: Record) -> None:
    name = entry["id"]
    _require(isinstance(name, str) and re.fullmatch("[a-z0-9-]+", name) is not None, "bad id")
    _require(entry["path"] == f"cases/{name}", "bad case path")
    path = root / entry["path"]
    target = path / "record.json"
    _require(not path.is_symlink() and not target.is_symlink(), "linked member")
    _require(set(path.iterdir()) == {target}, "file set changed")
    _require(entry["files"] == {"record.json": sha(target.read_bytes())}, "file digest mismatch")
    _fields(entry["expected"], " ".join(FIELDS))
    _require(
        entry["kind"] == {"allow": "accept", "deny": "reject"}[entry["expected"]["decision"]],
        "inconsistent kind",
    )


def corpus_digest(manifest: Record, root: str) -> str:
    """Verify closed membership and return the digest of the complete unsigned manifest.

    The digest omits only its own field. Member hashes and the local specification
    digest are recomputed from disk, so editing an expected answer or any evidence
    byte changes the result or fails validation.
    """
    directory = Path(root)
    _require(manifest["suite"] == SUITE, "wrong suite")
    _require(
        sha((directory / "PROFILE.md").read_bytes()) == manifest["specificationDigest"],
        "profile digest mismatch",
    )
    entries = manifest["vectors"]
    _require(isinstance(entries, list) and bool(entries), "empty suite")
    for entry in entries:
        _member(directory, entry)
    ids = [entry["id"] for entry in entries]
    _require(ids == sorted(set(ids)), "unsorted or duplicate ids")
    cases = directory / "cases"
    _require(
        not cases.is_symlink() and {p.name for p in cases.iterdir()} == set(ids), "case set changed"
    )
    counts = manifest["counts"]
    actual = dict(Counter(e["kind"] for e in entries))
    _require(actual == counts and all(type(n) is int for n in counts.values()), "bad counts")
    return sha(canonical({k: v for k, v in manifest.items() if k != "corpusDigest"}))


def _manifest(root: Path) -> Record:
    manifest: Record = strictjson.loads_record((root / "MANIFEST.json").read_bytes())
    digest = corpus_digest(manifest, str(root))
    _require(manifest["corpusDigest"] == digest, "manifest digest mismatch")
    return manifest


def _external(command: list[str], path: Path) -> Answer:
    result = boundedrun.run(
        [*command, str(path), "--json"], capture_output=True, text=True, timeout=90, check=False
    )
    answer = strictjson.loads_record(result.stdout)
    observed = {key: answer[key] for key in FIELDS}
    _require(EXIT_FOR[observed["decision"]] == result.returncode, "verifier exit disagrees")
    return observed


def _score(root: Path, manifest: Record, command: list[str] | None) -> tuple[int, list[str]]:
    answered = 0
    errors = []
    for entry in manifest["vectors"]:
        path = root / entry["path"] / "record.json"
        try:
            result = verify(path) if command is None else _external(command, path)
        except (KeyError, TypeError, ValueError, OSError, subprocess.TimeoutExpired) as exc:
            errors.append(f"{entry['id']}: no answer ({exc})")
            continue
        answered += 1
        if result != entry["expected"]:
            errors.append(f"{entry['id']}: expected {entry['expected']}, got {result}")
    return answered, errors


def check(verifier: list[str] | None = None, root: Path = ROOT) -> tuple[int, list[str]]:
    """Check membership before comparing each answer to its own expected tuple."""
    try:
        manifest = _manifest(root)
        _require(verifier is None or bool(verifier), "empty command")
    except (ValueError, KeyError, OSError, TypeError) as exc:
        return 0, [f"invalid corpus: {exc}"]
    return _score(root, manifest, verifier)


def run(root: str, verifier: list[str] | None, report_path: str, rail_note: str) -> int:
    """Provide the packaged runner with counts and the pinned digest."""
    directory = Path(root)
    answered, errors = check(verifier, directory)
    for issue in errors:
        print(issue)
    if not answered:
        return 2
    manifest = _manifest(directory)
    total = len(manifest["vectors"])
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
    print(f"{SUITE}: answered {answered} of {total} cases, {len(errors)} disagreements")
    return int(bool(errors))


def main(argv: list[str] | None = None) -> int:
    """Read a single record or check the full suite, including the intake JSON route."""
    parser = argparse.ArgumentParser(description="Compare authorization and later file state.")
    parser.add_argument("record", nargs="?", type=Path)
    parser.add_argument("--json", action="store_true")
    parser.add_argument("--verifier", help="External command taking record.json --json")
    args = parser.parse_args(argv)
    if args.record:
        answer = verify(args.record)
        print(json.dumps(answer, sort_keys=True))
        return EXIT_FOR[answer["decision"]]
    command = shlex.split(args.verifier) if args.verifier is not None else None
    answered, errors = check(command)
    if errors:
        for error in errors:
            print(error)
        return 1
    manifest = _manifest(ROOT)
    if args.json:
        members = []
        for entry in manifest["vectors"]:
            observed = verify(ROOT / entry["path"] / "record.json")
            kind = {"allow": "accept", "deny": "reject"}[observed["decision"]]
            members.append({"id": entry["id"], "kind": kind, "answer": observed})
        print(json.dumps({"suite": SUITE, "dir": ROOT.name, "members": members}, sort_keys=True))
    else:
        print(f"answered {answered} of {len(manifest['vectors'])} cases")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
