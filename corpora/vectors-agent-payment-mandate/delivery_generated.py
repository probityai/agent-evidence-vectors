"""Records with uploaded delivery evidence, drawn at random and labelled by construction.

Each case seals an honest record (a random scheme, a random set of actions that carry a file, a
random file, signed or not), then applies one drawn fault and decides the expected decision and
reason itself from the fault: no reader is asked what the answer should be. Two shapes are left
out because no reader can label them: a file and its digest replaced together with no merchant
signature (undetectable by construction, pinned as answered like the honest record by
tests/test_delivery_evidence.py), and a file replaced by a link or between the read and the hash
(a property of reading a file, tested on the reader).

    corpus = write_corpus(directory, generate(seed, count))

writes a corpus the readers can be run on: ``MANIFEST.json`` declaring each label, ``policy.json``
and every case directory.
"""

from __future__ import annotations

import importlib.util
import random
from collections.abc import Callable
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent
ACCEPT = ("accepted", "mandate_chain_holds")
SCHEMES = ("ap2", "vi", "spt", "x402", "pack")
ACTIONS = ("capture", "fulfilment")
MEDIA_TYPES = ("text/plain", "application/pdf", "image/png", "application/octet-stream")
NAME_PARTS = ("note", "proof", "pod", "scan", "receipt", "delivery")


def _load_generator() -> Any:
    spec = importlib.util.spec_from_file_location(
        "paymentmandate_delivery_gen", ROOT / "gen_vectors.py"
    )
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


G = _load_generator()


class Case:
    """One record, the files beside it, and the decision and reason its construction fixes."""

    def __init__(
        self,
        name: str,
        record: dict[str, Any],
        files: dict[str, bytes],
        expected: tuple[str, str],
        fault: str,
    ) -> None:
        self.name, self.record, self.files = name, record, files
        self.expected, self.fault = expected, fault


def _file_bytes(rng: random.Random) -> bytes:
    return bytes(rng.randrange(256) for _ in range(rng.randrange(1, 300)))


def _file_name(rng: random.Random) -> str:
    return (
        f"{rng.choice(NAME_PARTS)}-{rng.randrange(1000)}.{rng.choice(('txt', 'pdf', 'png', 'bin'))}"
    )


def _base_records(scheme: str, required: list[str]) -> list[dict[str, Any]]:
    """The sealed records of one scheme (two for a pack) whose terms require file evidence."""
    if scheme == "pack":
        pack = G._pack(spent_twice=False)
        members = pack["records"]
    elif scheme == "x402":
        members = [G._x402_base()]
    else:
        scheme_name = {
            "ap2": "ap2-cart-mandate",
            "vi": "mastercard-verifiable-intent-credential",
            "spt": "stripe-shared-payment-token",
        }[scheme]
        members = [G._base(scheme_name)]
    for member in members:
        member["mandate"]["terms"]["post_checkout_evidence_required"] = list(required)
        member["post_checkout"] = {"required": [], "recorded": list(ACTIONS)}
        G._seal(member)
    return members


def _wrap(scheme: str, members: list[dict[str, Any]]) -> dict[str, Any]:
    if scheme == "pack":
        return {"schema": G.PACK_SCHEMA, "scheme": "ap2-cart-mandate", "records": members}
    return members[0]


Fault = Callable[
    [dict[str, Any], dict[str, bytes], list[dict[str, Any]], random.Random], tuple[str, str]
]


def _target(entries: list[dict[str, Any]], rng: random.Random) -> dict[str, Any]:
    return rng.choice(entries)


def _f_none(
    record: dict[str, Any],
    files: dict[str, bytes],
    entries: list[dict[str, Any]],
    rng: random.Random,
) -> tuple[str, str]:
    return ACCEPT


def _f_byte_changed(
    record: dict[str, Any],
    files: dict[str, bytes],
    entries: list[dict[str, Any]],
    rng: random.Random,
) -> tuple[str, str]:
    name = _target(entries, rng)["file"]["name"]
    data = bytearray(files[name])
    data[rng.randrange(len(data))] ^= 1 << rng.randrange(8)
    files[name] = bytes(data)
    return "rejected", "delivery_evidence_digest_mismatch"


def _f_file_removed(
    record: dict[str, Any],
    files: dict[str, bytes],
    entries: list[dict[str, Any]],
    rng: random.Random,
) -> tuple[str, str]:
    del files[_target(entries, rng)["file"]["name"]]
    return "rejected", "delivery_evidence_missing"


def _f_entry_removed(
    record: dict[str, Any],
    files: dict[str, bytes],
    entries: list[dict[str, Any]],
    rng: random.Random,
) -> tuple[str, str]:
    """An action the signed terms require loses its entry (every member of a pack keeps its own)."""
    victim = _target(entries, rng)
    for member in _members(record):
        member["post_checkout"]["evidence"] = [
            e for e in member["post_checkout"]["evidence"] if e is not victim
        ]
    return "rejected", "delivery_evidence_missing"


def _f_other_mandate(
    record: dict[str, Any],
    files: dict[str, bytes],
    entries: list[dict[str, Any]],
    rng: random.Random,
) -> tuple[str, str]:
    _target(entries, rng)["binds"]["mandate_digest"] = G.sha256_hex(b"another mandate")
    return "rejected", "delivery_evidence_not_bound"


def _f_other_payment(
    record: dict[str, Any],
    files: dict[str, bytes],
    entries: list[dict[str, Any]],
    rng: random.Random,
) -> tuple[str, str]:
    _target(entries, rng)["binds"]["execution_digest"] = G.sha256_hex(b"another payment")
    return "rejected", "delivery_evidence_not_bound"


def _f_pair_swapped(
    record: dict[str, Any],
    files: dict[str, bytes],
    entries: list[dict[str, Any]],
    rng: random.Random,
) -> tuple[str, str]:
    """File, SHA-256 and size replaced together; the signature of the original stays."""
    entry = _target(entries, rng)
    name = entry["file"]["name"]
    files[name] = files[name] + b"\n"
    entry["file"]["sha256"] = G.sha256_hex(files[name])
    entry["file"]["size"] = len(files[name])
    return "rejected", "delivery_signature_invalid"


def _f_unpinned(
    record: dict[str, Any],
    files: dict[str, bytes],
    entries: list[dict[str, Any]],
    rng: random.Random,
) -> tuple[str, str]:
    _target(entries, rng)["merchant_signature"]["key_id"] = "merchant-key-unpinned"
    return "rejected", "delivery_signer_unknown"


def _f_bad_signature_value(
    record: dict[str, Any],
    files: dict[str, bytes],
    entries: list[dict[str, Any]],
    rng: random.Random,
) -> tuple[str, str]:
    _target(entries, rng)["merchant_signature"]["value"] = "ab" * 64
    return "rejected", "delivery_signature_invalid"


def _f_bad_name(
    record: dict[str, Any],
    files: dict[str, bytes],
    entries: list[dict[str, Any]],
    rng: random.Random,
) -> tuple[str, str]:
    _target(entries, rng)["file"]["name"] = rng.choice(
        [
            "../case.json",
            "case.json",
            "a/b.txt",
            "a\\b.txt",
            "..",
            ".hidden",
            "Note.txt",
            "n ",
            "é.txt",
        ]
    )
    return "rejected", "record_malformed"


def _f_bad_digest(
    record: dict[str, Any],
    files: dict[str, bytes],
    entries: list[dict[str, Any]],
    rng: random.Random,
) -> tuple[str, str]:
    entry = _target(entries, rng)
    entry["file"]["sha256"] = rng.choice(
        [
            entry["file"]["sha256"].upper(),
            "sha256:" + entry["file"]["sha256"],
            entry["file"]["sha256"] + "\n",
            entry["file"]["sha256"][:-1],
            "0" * 63 + "g",
        ]
    )
    return "rejected", "record_malformed"


def _f_bad_size(
    record: dict[str, Any],
    files: dict[str, bytes],
    entries: list[dict[str, Any]],
    rng: random.Random,
) -> tuple[str, str]:
    _target(entries, rng)["file"]["size"] = rng.choice([0, -1, 1.5, True, "7", 2**53, 2**80])
    return "rejected", "record_malformed"


def _f_unknown_member(
    record: dict[str, Any],
    files: dict[str, bytes],
    entries: list[dict[str, Any]],
    rng: random.Random,
) -> tuple[str, str]:
    _target(entries, rng)[rng.choice(["url", "gateway", "storage"])] = "x"
    return "rejected", "record_malformed"


def _f_action_unrecorded(
    record: dict[str, Any],
    files: dict[str, bytes],
    entries: list[dict[str, Any]],
    rng: random.Random,
) -> tuple[str, str]:
    _target(entries, rng)["action"] = rng.choice(["fulfilm\u0435nt", "refund", "Fulfilment"])
    return "rejected", "record_malformed"


def _f_duplicate_action(
    record: dict[str, Any],
    files: dict[str, bytes],
    entries: list[dict[str, Any]],
    rng: random.Random,
) -> tuple[str, str]:
    victim = _target(entries, rng)
    for member in _members(record):
        if victim in member["post_checkout"]["evidence"]:
            member["post_checkout"]["evidence"].append(dict(victim))
    return "rejected", "record_malformed"


def _members(record: dict[str, Any]) -> list[dict[str, Any]]:
    members: list[dict[str, Any]] = record.get("records", [record])
    return members


UNSIGNED_FAULTS: tuple[Fault, ...] = (
    _f_none,
    _f_none,
    _f_none,
    _f_none,
    _f_byte_changed,
    _f_file_removed,
    _f_entry_removed,
    _f_other_mandate,
    _f_other_payment,
    _f_bad_name,
    _f_bad_digest,
    _f_bad_size,
    _f_unknown_member,
    _f_action_unrecorded,
    _f_duplicate_action,
)
SIGNED_FAULTS: tuple[Fault, ...] = (
    *UNSIGNED_FAULTS,
    _f_pair_swapped,
    _f_unpinned,
    _f_bad_signature_value,
)


def generate_one(rng: random.Random, index: int) -> Case:
    scheme = rng.choice(SCHEMES)
    signed = rng.random() < 0.5
    actions = rng.sample(ACTIONS, rng.choice([1, 2]))
    members = _base_records(scheme, actions)
    files: dict[str, bytes] = {}
    entries: list[dict[str, Any]] = []
    for member in members:
        member["post_checkout"]["evidence"] = []
        for action in actions:
            name, data = _file_name(rng), _file_bytes(rng)
            while name in files:
                name = _file_name(rng)
            files[name] = data
            entry = G.evidence_entry(
                member, data, "merchant-key-1" if signed else None, name, action
            )
            entry["file"]["media_type"] = rng.choice(MEDIA_TYPES)
            member["post_checkout"]["evidence"].append(entry)
            entries.append(entry)
    record = _wrap(scheme, members)
    fault = rng.choice(SIGNED_FAULTS if signed else UNSIGNED_FAULTS)
    eligible = entries
    expected = fault(record, files, eligible, rng)
    return Case(f"gen-{index:04d}", record, files, expected, f"{scheme}/{fault.__name__}")


def generate(seed: int, count: int) -> list[Case]:
    rng = random.Random(seed)
    return [generate_one(rng, index) for index in range(count)]


def write_case(directory: Path, case: Case) -> Path:
    """Write the case's case.json and its files into ``directory``; return the case.json path."""
    directory.mkdir(parents=True, exist_ok=True)
    (directory / "case.json").write_bytes(G.json_bytes(case.record))
    for name, data in case.files.items():
        (directory / name).write_bytes(data)
    return directory / "case.json"


def write_corpus(root: Path, cases: list[Case]) -> Path:
    """A corpus of these cases: each case declares its constructed decision, so a reader that
    derives anything else fails it. The accepted twin every rejected case names is the first
    accepted case, which the corpus therefore must contain."""
    accepted = next(c for c in cases if c.expected == ACCEPT)
    entries = []
    for case in sorted(cases, key=lambda c: c.name):
        directory = root / "cases" / case.name
        write_case(directory, case)
        entry: dict[str, Any] = {
            "id": case.name,
            "path": f"cases/{case.name}",
            "files": {p.name: G.sha256_hex(p.read_bytes()) for p in sorted(directory.iterdir())},
            "description": case.fault,
            "expected": {"decision": case.expected[0], "reason": case.expected[1]},
        }
        if case.expected != ACCEPT:
            entry["twin"] = accepted.name
        entries.append(entry)
    manifest = {
        "suite": G.SUITE,
        "schema": G.SCHEMA,
        "vectors": entries,
        "corpusDigest": G.entries_digest(entries),
    }
    (root / "MANIFEST.json").write_bytes(G.json_bytes(manifest))
    (root / "policy.json").write_bytes(G.json_bytes(G.POLICY))
    return root
