"""Uploaded delivery evidence: the files a record names sit beside case.json, and the reader
holds them to the digest, the binding and the signature the record states.

The generated-record tests label every record by construction (delivery_generated.py): the
fault drawn decides the expected decision, never a reader.
"""

from __future__ import annotations

import copy
import json
import os
import random
import shutil
import sys
from collections import Counter
from pathlib import Path
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT.parents[1] / "packaging"))
sys.path.insert(0, str(ROOT))

import delivery_generated as dg  # noqa: E402
from agent_evidence_vectors import paymentmandate as pm  # noqa: E402

G = dg.G
HONEST = "delivery-uploaded-file-unsigned"
SIGNED = "delivery-uploaded-file-merchant-signed"
MALFORMED = {"decision": "rejected", "reason": "record_malformed"}
ACCEPTED = {"decision": "accepted", "reason": "mandate_chain_holds"}


def _stage(tmp_path: Path, base: str = HONEST) -> tuple[Path, dict[str, Any]]:
    """A writable copy of one published case: its directory and its record."""
    work = tmp_path / "case"
    shutil.copytree(ROOT / "cases" / base, work)
    return work, json.loads((work / "case.json").read_text())


def _judge(
    work: Path, record: dict[str, Any], policy: dict[str, Any] | None = None
) -> dict[str, str]:
    (work / "case.json").write_bytes(G.json_bytes(record))
    return pm.verify(work / "case.json", policy=policy)


def _entry(record: dict[str, Any]) -> dict[str, Any]:
    entry: dict[str, Any] = record["post_checkout"]["evidence"][0]
    return entry


def _reason(work: Path, record: dict[str, Any]) -> str:
    return _judge(work, record)["reason"]


# --- the published cases -------------------------------------------------------------------


def test_the_honest_cases_are_accepted_and_the_twins_name_their_rule() -> None:
    assert pm.verify(ROOT / "cases" / HONEST / "case.json") == ACCEPTED
    assert pm.verify(ROOT / "cases" / SIGNED / "case.json") == ACCEPTED
    manifest = json.loads((ROOT / "MANIFEST.json").read_text())
    reasons = {
        v["id"]: v["expected"]["reason"]
        for v in manifest["vectors"]
        if v["id"].startswith("delivery-")
    }
    assert set(reasons.values()) >= {code for code, _ in pm.DELIVERY_CHECKS}


@pytest.mark.parametrize(
    "variant",
    [
        "Delivery-note.txt",
        "delivery-note-１.txt",
        "delivery-note-é.txt",
        "dеlivery-note.txt",
        "DELIVERY-NOTE.TXT",
    ],
)
def test_case_and_unicode_variants_are_malformed(tmp_path: Path, variant: str) -> None:
    work, record = _stage(tmp_path)
    _entry(record)["file"]["name"] = variant
    assert _judge(work, record) == MALFORMED
    work, record = _stage(tmp_path / "action")
    _entry(record)["action"] = "fulfilmеnt"
    assert _judge(work, record) == MALFORMED
    for spelling in (
        lambda d: d.upper(),
        lambda d: "sha256:" + d,
        lambda d: d[:10].upper() + d[10:],
    ):
        work, record = _stage(tmp_path / f"d{id(spelling)}")
        _entry(record)["file"]["sha256"] = spelling(_entry(record)["file"]["sha256"])
        assert _judge(work, record) == MALFORMED


@pytest.mark.parametrize(
    "name",
    [
        "../case.json",
        "a/b.txt",
        "a\\b.txt",
        "..",
        ".",
        ".hidden",
        "note.txt ",
        "note\x00.txt",
        "",
        "case.json",
        "x" * 101,
        "note.txt\n",
    ],
)
def test_names_that_leave_the_case_directory_are_malformed(tmp_path: Path, name: str) -> None:
    work, record = _stage(tmp_path)
    _entry(record)["file"]["name"] = name
    assert _judge(work, record) == MALFORMED
    # with the shape rule switched off the read itself still refuses to leave the directory
    (tmp_path / "outside.txt").write_bytes(b"x")
    answer = pm.verify(work / "case.json", skip=frozenset({"record_malformed"}))
    assert answer["decision"] == "rejected"
    assert answer["reason"] != "mandate_chain_holds"


def test_duplicates_and_order(tmp_path: Path) -> None:
    work, record = _stage(tmp_path)
    record["post_checkout"]["evidence"].append(copy.deepcopy(_entry(record)))
    assert _judge(work, record) == MALFORMED
    work, record = _stage(tmp_path / "member")
    text = (
        G.json_bytes(record)
        .decode()
        .replace('"media_type": "text/plain",', '"media_type": "a", "media_type": "text/plain",')
    )
    (work / "case.json").write_text(text)
    assert pm.verify(work / "case.json") == MALFORMED
    # two actions, either order: one answer
    work, record = _stage(tmp_path / "order")
    second = copy.deepcopy(_entry(record))
    second["action"] = "capture"
    second["file"]["name"] = "capture-note.txt"
    (work / "capture-note.txt").write_bytes((work / "delivery-note.txt").read_bytes())
    for order in ([_entry(record), second], [second, _entry(record)]):
        record["post_checkout"]["evidence"] = order
        assert _judge(work, record) == ACCEPTED


@pytest.mark.parametrize("size", [0, -1, 1.0, 1.5, True, "139", 2**53, 2**53 + 1, 2**80])
def test_size_bounds_and_mismatch(tmp_path: Path, size: Any) -> None:
    work, record = _stage(tmp_path)
    _entry(record)["file"]["size"] = size
    assert _judge(work, record) == MALFORMED


def test_size_bounds_mismatch_is_not_malformed(tmp_path: Path) -> None:
    work, record = _stage(tmp_path)
    length = len((work / "delivery-note.txt").read_bytes())
    _entry(record)["file"]["size"] = length + 1  # the size is wrong, the digest is right
    assert _reason(work, record) == "delivery_evidence_digest_mismatch"
    work, record = _stage(tmp_path / "sha")
    _entry(record)["file"]["sha256"] = "0" * 64  # the digest is wrong, the size is right
    assert _reason(work, record) == "delivery_evidence_digest_mismatch"
    work, record = _stage(tmp_path / "big")
    (work / "delivery-note.txt").write_bytes(
        b"x" * (length * 40)
    )  # longer than stated: read to size + 1
    assert _reason(work, record) == "delivery_evidence_digest_mismatch"


def test_links_and_single_read(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    work, record = _stage(tmp_path)
    note = work / "delivery-note.txt"
    real = work.parent / "real-note.txt"
    real.write_bytes(note.read_bytes())
    note.unlink()
    note.symlink_to(real)
    assert _reason(work, record) == "delivery_evidence_missing"
    note.unlink()
    note.mkdir()
    assert _reason(work, record) == "delivery_evidence_missing"
    note.rmdir()
    os.mkfifo(note)
    assert _reason(work, record) == "delivery_evidence_missing"
    note.unlink()
    note.write_bytes(real.read_bytes())
    # two actions naming one file open it once, and the hash is taken from those bytes
    second = copy.deepcopy(_entry(record))
    second["action"] = "capture"
    record["post_checkout"]["evidence"].append(second)
    opened: list[str] = []
    real_open = os.open
    monkeypatch.setattr(
        pm.os, "open", lambda p, *a, **k: (opened.append(str(p)), real_open(p, *a, **k))[1]
    )
    assert _judge(work, record) == ACCEPTED
    assert opened == [str(note)]


def test_missing_policy_keys_and_unreadable_files(tmp_path: Path) -> None:
    work, record = _stage(tmp_path, SIGNED)
    policy = G.POLICY | {}
    policy = {k: v for k, v in policy.items() if k != "merchant_keys"}
    assert _judge(work, record, policy)["reason"] == "delivery_signer_unknown"
    assert (
        _judge(work, record, G.POLICY | {"merchant_keys": []})["reason"]
        == "delivery_signer_unknown"
    )
    assert (
        pm.decide(record, policy=G.POLICY, case_dir=None)["reason"] == "delivery_evidence_missing"
    )
    assert (
        pm.decide(record, policy=G.POLICY, case_dir=tmp_path / "gone")["reason"]
        == "delivery_evidence_missing"
    )
    assert pm.decide(record, policy=G.POLICY, case_dir=work) == ACCEPTED


# --- the record's shape and the rules ------------------------------------------------------


def test_every_generated_well_formed_evidence_list_is_inside(tmp_path: Path) -> None:
    cases = [c for c in dg.generate(11, 400) if c.fault.endswith("_f_none")]
    assert len(cases) > 30
    for case in cases:
        path = dg.write_case(tmp_path / case.name, case)
        assert pm.verify(path) == ACCEPTED, case.fault


@pytest.mark.parametrize("scheme", dg.SCHEMES)
def test_absent_file_is_never_accepted(tmp_path: Path, scheme: str) -> None:
    rng = random.Random(scheme)
    for fault in (dg._f_file_removed, dg._f_entry_removed):
        while True:
            case = dg.generate_one(rng, 0)
            if case.fault.startswith(scheme + "/") and case.fault.endswith("_f_none"):
                break
        entries = [e for m in dg._members(case.record) for e in m["post_checkout"]["evidence"]]
        fault(case.record, case.files, entries, rng)
        target = tmp_path / f"{scheme}-{fault.__name__}"
        assert pm.verify(dg.write_case(target, case))["reason"] == "delivery_evidence_missing"


def test_unsigned_pair_swap_is_undetectable_and_signed_swap_is_refused(tmp_path: Path) -> None:
    swapped = b"Delivery note\nOrder 0001, nothing left at the address.\n"
    work, record = _stage(tmp_path)
    (work / "delivery-note.txt").write_bytes(swapped)
    _entry(record)["file"].update(sha256=G.sha256_hex(swapped), size=len(swapped))
    assert (
        _judge(work, record) == ACCEPTED
    )  # the same answer as the honest record: a declared limit
    work, record = _stage(tmp_path / "signed", SIGNED)
    (work / "delivery-note.txt").write_bytes(swapped)
    _entry(record)["file"].update(sha256=G.sha256_hex(swapped), size=len(swapped))
    assert _reason(work, record) == "delivery_signature_invalid"


def test_no_gateway_member_is_read() -> None:
    def keys(node: Any) -> list[str]:
        if isinstance(node, dict):
            return [str(k) for k in node] + [n for v in node.values() for n in keys(v)]
        if isinstance(node, list):
            return [n for v in node for n in keys(v)]
        return []

    manifest = json.loads((ROOT / "MANIFEST.json").read_text())
    for entry in manifest["vectors"]:
        try:
            record = pm.strictjson.loads((ROOT / entry["path"] / "case.json").read_text())
        except pm.strictjson.NotStrictJson:
            continue
        assert not [k for k in keys(record) if "gateway" in k.lower()], entry["id"]
        base = pm.decide(record, case_dir=ROOT / entry["path"])
        added = copy.deepcopy(record)
        added["gateway"] = {"name": "stripe"}
        if isinstance(added.get("post_checkout"), dict):
            added["post_checkout"]["gateway"] = "stripe"
        assert pm.decide(added, case_dir=ROOT / entry["path"]) == base, entry["id"]


def test_the_term_the_signed_terms_state_cannot_be_relaxed(tmp_path: Path) -> None:
    # The signed terms require fulfilment evidence; an unsigned empty list cannot lift that.
    work, record = _stage(tmp_path)
    assert record["mandate"]["terms"]["post_checkout_evidence_required"] == ["fulfilment"]
    del record["post_checkout"]["evidence"]
    record["post_checkout"]["evidence_required"] = []
    assert _reason(work, record) == "delivery_evidence_missing"
    record["post_checkout"]["evidence_required"] = "fulfilment"
    assert _judge(work, record) == MALFORMED


def test_an_unsigned_list_adds_to_signed_terms_that_require_nothing(tmp_path: Path) -> None:
    # Terms signed afresh with an empty list, so the digest holds; an unsigned part may add.
    work, record = _stage(tmp_path / "added")
    del record["post_checkout"]["evidence"]
    record["mandate"]["terms"]["post_checkout_evidence_required"] = []
    G._seal(record)
    assert _reason(work, record) != "delivery_evidence_missing"
    record["post_checkout"]["evidence_required"] = ["fulfilment"]
    assert _reason(work, record) == "delivery_evidence_missing"


def test_editing_signed_terms_without_signing_them_again_is_refused(tmp_path: Path) -> None:
    work, record = _stage(tmp_path)
    del record["post_checkout"]["evidence"]
    record["mandate"]["terms"]["post_checkout_evidence_required"] = []
    assert _reason(work, record) == "mandate_digest_mismatch"


def test_generated_records_match_labels_by_construction(tmp_path: Path) -> None:
    cases = dg.generate(2026, 600)
    corpus = dg.write_corpus(tmp_path / "corpus", cases)
    answered, errors = pm.check(root=corpus)
    assert errors == []
    assert answered == len(cases)
    seen = Counter(c.expected[1] for c in cases)
    assert set(seen) >= {code for code, _ in pm.DELIVERY_CHECKS} | {
        "record_malformed",
        "mandate_chain_holds",
    }
    assert Counter(c.fault.split("/")[0] for c in cases).keys() == set(dg.SCHEMES)


def test_census_published_corpus() -> None:
    manifest = json.loads((ROOT / "MANIFEST.json").read_text())
    answers = Counter()
    malformed = 0
    for entry in manifest["vectors"]:
        answer = pm.verify(ROOT / entry["path"] / "case.json")
        assert answer == entry["expected"], entry["id"]
        answers[answer["decision"]] += 1
        malformed += answer["reason"] == "record_malformed"
    total = sum(answers.values())
    assert total >= 60
    assert malformed / total <= 0.15
