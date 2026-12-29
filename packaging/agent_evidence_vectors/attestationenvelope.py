"""Judge one 128-octet iqa attestation envelope against section 7.2 of an Internet-Draft.

draft-li-rttp-iqa-addressing-03, section 7.2, fixes the envelope: a 128-octet frame with
fixed offsets, a closed set of four standing values, and an attestation that is the
HMAC-SHA256 of the whole frame with its own field zeroed. The section gives a receiver a
numbered procedure: (1) refuse a frame whose layout or closed values are wrong, (2) refuse
one whose lease ended before the receiver's clock, (3) recompute the attestation under the
organ's key and compare. The frame reader is ``ae128frame.read_frame``; this module reads
the record around it.

A record carries the frame as hex and the instant the receiver read it. It carries no key:
the key stays with the verifier, and this reader holds the one test key section 7.2.1
publishes and applies it to every frame. The checks run in this order, and the first that
fails is the reason:

1. the record carries ``contractId`` (``contract_id_missing``);
2. ``contractId`` is the attestation-envelope contract (``contract_id_unknown``);
3. ``frame`` is lowercase hex of whole octets and ``readAt`` is a JSON integer of Unix
   seconds from 0 to 2^53-1, the range every JSON reader keeps exactly
   (``record_malformed``);
4. the checks of ``ae128frame.CHECKS``, from ``length_not_128`` to ``attestation_mismatch``.

A frame that passes them all is ``accept`` with reason ``frame_accepted``. As the section
says, that means the bytes are well-formed and authenticate, and nothing about reliance.

The external-verifier contract: ``<verifier> <case-dir>/record.json --json`` prints one
JSON object carrying ``decision`` and ``reason``, and exits 0 for ``accept`` and 1 for
``reject``.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import shlex
import subprocess
from pathlib import Path
from typing import Any

from . import ae128frame, boundedrun, strictjson
from .identifiers import identifier, same_identifier
from .monitorcoverage import _fixture_error, _validated_entries, run_corpus

SUITE = "attestation-envelope/v1"
CONTRACT_ID = identifier("agent-evidence-vectors/predicate/v1/attestation-envelope")
ACCEPT, REJECT = "accept", "reject"
ACCEPT_REASON = "frame_accepted"
EXIT_FOR = {ACCEPT: 0, REJECT: 1}
#: The organ test key section 7.2.1 of the draft prints. A public test parameter, not a secret.
PUBLISHED_TEST_KEY = b"PLSF-TEST-ORG-KEY-00012345678901"
MAX_READ_AT = 2**53 - 1
RECORD_CHECKS = ("contract_id_missing", "contract_id_unknown", "record_malformed")
#: ``organ_key_not_carried`` belongs to the frame reader and cannot occur here, because this
#: reader applies one key to every frame; the corpus tests force it on the frame reader.
CHECKS = RECORD_CHECKS + tuple(
    name for name in ae128frame.CHECKS if name != "organ_key_not_carried"
)
_HEX = re.compile(r"(?:[0-9a-f]{2})*")
_HERE = Path(__file__).resolve().parent
ROOT = (
    _HERE / "corpora" / "vectors-attestation-envelope"
    if (_HERE / "corpora").exists()
    else _HERE.parents[1] / "corpora" / "vectors-attestation-envelope"
)

Record = dict[str, Any]


def frame_of(record: Record) -> bytes | None:
    """The octets of ``frame``, or None when it is not lowercase hex of whole octets."""
    text = record.get("frame")
    if not isinstance(text, str) or _HEX.fullmatch(text) is None:
        return None
    return bytes.fromhex(text)


def read_at(record: Record) -> int | None:
    """The instant the receiver read the frame, or None when it is not a whole second."""
    value = record.get("readAt")
    if not isinstance(value, int) or isinstance(value, bool) or not 0 <= value <= MAX_READ_AT:
        return None
    return value


def retained(record: Record) -> dict[str, Any]:
    """The frame's length and digest and the read instant, as a verifier keeps them."""
    frame = frame_of(record)
    return {
        "frameOctets": None if frame is None else len(frame),
        "frameSha256": None if frame is None else hashlib.sha256(frame).hexdigest(),
        "readAt": read_at(record),
    }


def _rejected(reason: str) -> dict[str, str]:
    return {"decision": REJECT, "reason": reason}


def judge(record: Record, skip: frozenset[str] = frozenset()) -> dict[str, str]:
    """The reference reader's decision and reason for one parsed record.

    ``skip`` switches named checks off so the corpus's own tests can prove each check is
    forced by some member; a verifier never sets it.
    """
    if "contract_id_missing" not in skip and "contractId" not in record:
        return _rejected("contract_id_missing")
    if "contract_id_unknown" not in skip and not same_identifier(
        record.get("contractId", CONTRACT_ID), CONTRACT_ID
    ):
        return _rejected("contract_id_unknown")
    frame, now = frame_of(record), read_at(record)
    if "record_malformed" not in skip and (frame is None or now is None):
        return _rejected("record_malformed")
    decision, reason = ae128frame.read_frame(
        frame or b"", PUBLISHED_TEST_KEY, now or 0, skip=skip.difference(RECORD_CHECKS)
    )
    return {"decision": decision, "reason": reason}


def _load(record_path: Path) -> Record:
    text = record_path.read_text(encoding="utf-8")
    loaded = strictjson.loads_record(text)
    if not isinstance(loaded, dict):
        raise strictjson.NotStrictJson("the record is not a JSON object", text, 0)
    record: Record = loaded
    return record


def verify(record_path: Path, skip: frozenset[str] = frozenset()) -> dict[str, str]:
    """The reference reader's decision and reason for one record file."""
    return judge(_load(record_path), skip)


def external_answer(command: list[str], path: Path) -> tuple[bool, dict[str, Any] | str]:
    """Run one external verifier on one record and read its decision."""
    try:
        result = boundedrun.run([*command, str(path), "--json"], capture_output=True,
                                text=True, timeout=90, check=False)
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
    """Check every record, through the named verifier or the reference reader."""
    try:
        entries, manifest_error = _validated_entries(root, SUITE)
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
        record_path = directory / "record.json"
        if retained(_load(record_path)) != entry["retained"]:
            errors.append(f"{name}: declared retained fields do not hold")
        observed: dict[str, Any] | str
        if command is None:
            ran, observed = True, verify(record_path, skip)
        else:
            ran, observed = external_answer(command, record_path)
        answered += int(ran)
        if isinstance(observed, str):
            errors.append(f"{name}: {observed}")
        elif observed != entry["expected"]:
            errors.append(f"{name}: expected {entry['expected']}, got {observed}")
    return answered, errors


def run(root: str, verifier: list[str] | None, report_path: str, rail_note: str) -> int:
    """Judge the corpus and write the report the package's other suites write."""
    return run_corpus(SUITE, check, root, verifier, report_path, rail_note)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=(__doc__ or SUITE).splitlines()[0])
    parser.add_argument("record", nargs="?", help="judge one record.json with the reference reader")
    parser.add_argument("--json", action="store_true", help="print the decision as JSON")
    parser.add_argument("--verifier", help="run every record through this verifier instead")
    args = parser.parse_args(argv)
    if args.record:
        answer = verify(Path(args.record))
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
