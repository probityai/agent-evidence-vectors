"""The manifest regenerates, the reader agrees with it from bytes alone, and each
mutation of a retained run turns the reader red."""

from __future__ import annotations

import importlib.util
import json
import shutil
import sys
from pathlib import Path
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[1]
R2 = "source/j01-connected-20261028-r2"
R1 = "source/j01-connected-20261028-r1"


def _load(name: str, path: Path):  # type: ignore[no-untyped-def]
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


generator = _load("refund_connected_generator", ROOT / "gen_vectors.py")
receipts = _load("refund_connected_receipt_edits", ROOT / "tests" / "receipt_edits.py")
from agent_evidence_vectors import refundconnected as reader  # noqa: E402


@pytest.fixture()
def run(tmp_path: Path) -> Path:
    target = tmp_path / "run"
    shutil.copytree(ROOT / R2, target)
    return target


def _ok(root: Path) -> bool:
    return bool(reader.judge_run(root)["ok"])


def _edit(path: Path, old: bytes, new: bytes) -> None:
    data = path.read_bytes()
    assert old in data
    path.write_bytes(data.replace(old, new, 1))


def test_manifest_regenerates_byte_identically() -> None:
    committed = (ROOT / "MANIFEST.json").read_bytes()
    manifest = generator.generate(ROOT)
    assert (ROOT / "MANIFEST.json").read_bytes() == committed
    assert generator.corpus_digest(manifest, ROOT) == manifest["corpusDigest"]


def test_reader_agrees_with_every_manifest_entry() -> None:
    answered, errors = reader.check(ROOT)
    assert errors == []
    assert answered == len(json.loads((ROOT / "MANIFEST.json").read_text())["vectors"])


def _input_aps_bytes() -> dict[str, bytes]:
    base = ROOT / generator.INPUT_APS
    return {p.relative_to(base).as_posix(): p.read_bytes() for p in base.rglob("*") if p.is_file()}


def test_input_aps_fixtures_regenerate_byte_identically() -> None:
    committed = _input_aps_bytes()
    generator.write_input_aps(ROOT, json.loads((ROOT / "MANIFEST.json").read_text()))
    assert _input_aps_bytes() == committed


def test_input_aps_fixtures_reach_their_checks_and_the_packaged_reader_agrees() -> None:
    order = dict(generator.CHECK_ORDER)
    for fixture in sorted((ROOT / generator.INPUT_APS / "cases").iterdir()):
        expected = json.loads((fixture / "expected.json").read_text())
        got = generator.packaged_input_aps(fixture, expected["consumed_at"])
        assert got == expected["packaged_reader"]["input_aps"] == expected["expected"]["input_aps"]
        assert got == order[expected["check"]]


def _rebuilt(tmp_path: Path, edits: receipts.Edits) -> str:
    """The input_aps verdict on r2 j01 rebuilt and signed for real after one receipt edit."""
    root = tmp_path / "cases" / "one"
    for name, data in receipts.rebuilt(edits).items():
        (root / "case" / name).parent.mkdir(parents=True, exist_ok=True)
        (root / "case" / name).write_bytes(data)
    found = generator.consumption_instant(ROOT / generator.RUNS["r2"], "j01")
    assert found is not None
    return generator.packaged_input_aps(root, found[0])


@pytest.mark.parametrize("name", receipts.KEPT)
def test_a_rebuilt_chain_that_keeps_the_receipt_rules_is_established(
    tmp_path: Path, name: str
) -> None:
    assert _rebuilt(tmp_path, receipts.KEPT[name]) == reader.ESTABLISHED


@pytest.mark.parametrize("name", receipts.BROKEN)
def test_each_receipt_rule_broken_alone_refuses_the_receipt(tmp_path: Path, name: str) -> None:
    edits = receipts.BROKEN[name]
    code = "INTENT_NOT_VALID" if edits.rel == generator.INTENT else "APPROVAL_NOT_VALID"
    assert _rebuilt(tmp_path, edits) == f"REFUSED:{code}"


@pytest.mark.parametrize("name", receipts.CONSTRAINED)
def test_a_constraint_is_refused_by_the_refund_profile_in_any_normal_form(
    tmp_path: Path, name: str
) -> None:
    """NFC is the one clause the reader leaves out: the next check refuses the list anyway."""
    assert _rebuilt(tmp_path, receipts.CONSTRAINED[name]) == "REFUSED:DECISION_CONSTRAINTS"


def _retained_intent() -> tuple[dict[str, Any], dict[str, Any]]:
    base = ROOT / generator.BASE
    intent = reader.parse((base / generator.INTENT).read_bytes())
    return intent, reader.parse((base / generator.APS_TRUST).read_bytes())


def test_a_lone_surrogate_is_refused_before_anything_is_hashed() -> None:
    intent, trust = _retained_intent()
    assert reader._aps_receipt_ok(intent, reader.INTENT, trust, reader.WORKER, True)
    intent["evidence_refs"] = [{"artifact_type": "\ud800", "sha256": "ab" * 32}]
    assert not reader._aps_receipt_ok(intent, reader.INTENT, trust, reader.WORKER, True)


def test_an_intent_about_another_agent_breaks_its_stage() -> None:
    intent, _trust = _retained_intent()
    assert reader._stage_ok(intent)
    assert not reader._stage_ok({**intent, "subject_agent": "did:example:other"})


def test_r2_passes_and_r1_names_the_failed_steps() -> None:
    assert _ok(ROOT / R2)
    result = reader.judge_run(ROOT / R1)
    assert not result["ok"]
    assert result["cases"]["j01"]["execution"] == "NOT_ESTABLISHED:no-dispatch-attempt"


def test_the_source_run_has_one_effect_per_positive_case(run: Path) -> None:
    assert len((run / "executor/effects.jsonl").read_text().splitlines()) == 2


def test_one_proposal_byte_turns_it_red(run: Path) -> None:
    _edit(
        run / "cases/j01/inputs/pic-proposal.json", b'"amount_minor": 4000', b'"amount_minor": 4001'
    )
    assert not _ok(run)


def test_record_amount_turns_it_red(run: Path) -> None:
    _edit(run / "admission/state.json", b'"amount_minor":4000', b'"amount_minor":4001')
    assert not _ok(run)


def test_effect_bound_to_another_operation_turns_it_red(run: Path) -> None:
    path = run / "executor/effects.jsonl"
    first, second = path.read_text().splitlines()
    op_first = json.loads(first)["operation_id"]
    op_second = json.loads(second)["operation_id"]
    path.write_text(first.replace(op_first, op_second) + "\n" + second + "\n")
    assert not _ok(run)


def test_second_effect_for_a_key_turns_it_red(run: Path) -> None:
    path = run / "executor/effects.jsonl"
    first = path.read_text().splitlines()[0]
    with path.open("a") as handle:
        handle.write(first.replace('"eff-1"', '"eff-9"') + "\n")
    assert not _ok(run)


def test_a_resolution_presented_as_a_handoff_turns_it_red(run: Path) -> None:
    shutil.copyfile(run / "signer/n3.resolution.json", run / "signer/j01.handoff.json")
    assert not _ok(run)


def test_dropped_observation_turns_it_red(run: Path) -> None:
    path = run / "executor/observations.jsonl"
    path.write_text(
        path.read_text().splitlines()[0] + "\n"
        if False
        else "\n".join(path.read_text().splitlines()[:1]) + "\n"
    )
    assert not _ok(run)
