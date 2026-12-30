"""Edits of the two APS receipts, one per clause of "Receipt validity" in INPUT-CONTRACT.md.

Each edit rebuilds r2 j01 with the fixture keys of ``gen_vectors.py`` and signs it for real, so
nothing but the edited clause is wrong. ``test_corpus.py`` holds the Python reader to them and
``test_differential.py`` hands the rebuilt bytes to the Go reader.
"""

from __future__ import annotations

import importlib.util
import sys
from collections.abc import Callable
from pathlib import Path
from typing import Any, NamedTuple

ROOT = Path(__file__).resolve().parents[1]
_SPEC = importlib.util.spec_from_file_location(
    "refund_connected_edits_gen", ROOT / "gen_vectors.py"
)
assert _SPEC and _SPEC.loader
generator = importlib.util.module_from_spec(_SPEC)
sys.modules[_SPEC.name] = generator
_SPEC.loader.exec_module(generator)
reader = generator.reader

INTENT, APPROVAL = generator.INTENT, generator.APPROVAL
REF = "ab" * 32
Edit = Callable[[dict[str, Any]], object]


def _nothing(_receipt: dict[str, Any]) -> None:
    return None


class Edits(NamedTuple):
    """An edit to one receipt before it is signed, and one after everything is."""

    rel: str
    before: Edit = _nothing
    after: Edit = _nothing


def rebuilt(edits: Edits) -> dict[str, bytes]:
    """The case files of r2 j01 after the edits."""
    files = {name: (ROOT / generator.BASE / name).read_bytes() for name in reader.CASE_FILES}
    generator._stage_receipts(files, edits.rel, edits.before)
    receipt = reader.parse(files[edits.rel])
    edits.after(receipt)
    generator._write(files, edits.rel, receipt)
    generator._stage_pic(files, reader.parse(files[APPROVAL])["receipt_id"])
    return files


def _evidence(*rows: tuple[Any, str]) -> Edit:
    refs = [{"artifact_type": kind, "sha256": digest} for kind, digest in rows]
    return lambda r: r.update(evidence_refs=refs)


def _result(**members: Any) -> Edit:
    return lambda r: r["result"].update(members)


def _entry(**members: Any) -> Edit:
    return lambda r: r["signatures"][0].update(members)


def _without(name: str) -> Edit:
    def edit(receipt: dict[str, Any]) -> None:
        del receipt[name]
        generator._sign_receipt(receipt, generator._seed("boundary"))

    return edit


def _signed_by_the_boundary(receipt: dict[str, Any]) -> None:
    receipt["signatures"][0].update(signer=reader.BOUNDARY, key_id="bnd-stage-1")
    generator._sign_receipt(receipt, generator._seed("boundary"))


KEPT = {
    "no-edit": Edits(INTENT),
    "evidence-types-sorted": Edits(APPROVAL, _evidence(("a", REF), ("b", REF))),
    "evidence-digests-sorted": Edits(INTENT, _evidence(("a", "0" * 64), ("a", REF))),
}

BROKEN = {
    "2-member-missing": Edits(INTENT, lambda r: r.pop("evidence_refs")),
    "2-member-extra": Edits(INTENT, lambda r: r.update(note="x")),
    "2-subject-empty": Edits(APPROVAL, lambda r: r.update(subject_agent="")),
    "2-delegation-form": Edits(INTENT, lambda r: r.update(delegation_ref=REF)),
    "2-action-ref-form": Edits(INTENT, lambda r: r.update(action_ref=REF.upper())),
    "2-issued-at-seconds": Edits(INTENT, lambda r: r.update(issued_at="2026-10-28T21:45:45Z")),
    "2-result-not-object": Edits(APPROVAL, lambda r: r.update(result=5)),
    "2-noncharacter-block": Edits(INTENT, _evidence(("\ufdd0", REF))),
    "2-noncharacter-plane-end": Edits(INTENT, _evidence(("\U0001ffff", REF))),
    "2-evidence-not-list": Edits(INTENT, lambda r: r.update(evidence_refs={})),
    "2-evidence-member": Edits(
        INTENT,
        lambda r: r.update(evidence_refs=[{"artifact_type": "a", "sha256": REF, "note": "x"}]),
    ),
    "2-evidence-type-empty": Edits(INTENT, _evidence(("", REF))),
    "2-evidence-type-number": Edits(INTENT, _evidence((5, REF))),
    "2-evidence-digest-form": Edits(INTENT, _evidence(("a", REF.upper()))),
    "2-evidence-order": Edits(INTENT, _evidence(("b", REF), ("a", REF))),
    "2-evidence-twice": Edits(INTENT, _evidence(("a", REF), ("a", REF))),
    "3-entry-twice": Edits(INTENT, lambda r: r["signatures"].append(dict(r["signatures"][0]))),
    "3-entry-member": Edits(INTENT, _entry(role="worker")),
    "3-alg": Edits(INTENT, _entry(alg="EdDSA")),
    "3-signer-number": Edits(INTENT, _entry(signer=5)),
    "3-key-id-number": Edits(INTENT, _entry(key_id=5)),
    "3-value-uppercase": Edits(
        INTENT,
        after=lambda r: _entry(value=r["signatures"][0]["value"].upper())(r),
    ),
    "3-no-issuer-entry": Edits(INTENT, after=_signed_by_the_boundary),
    "6-intent-prev": Edits(INTENT, lambda r: r.update(prev=REF)),
    "6-intent-decision-ref": Edits(INTENT, lambda r: r.update(decision_ref=REF)),
    "6-intent-status": Edits(INTENT, _result(status="submitted")),
    "6-intent-result-member": Edits(INTENT, _result(note="x")),
    "6-decision-no-prev": Edits(APPROVAL, after=_without("prev")),
    "6-decision-no-decision-ref": Edits(APPROVAL, after=_without("decision_ref")),
    "6-output-profile": Edits(APPROVAL, _result(profile="x")),
    "6-output-member": Edits(APPROVAL, _result(note="x")),
    "6-output-verdict": Edits(APPROVAL, _result(verdict="allow")),
    "6-output-authority-null": Edits(APPROVAL, _result(effective_authority_ref=None)),
    "6-output-until-seconds": Edits(APPROVAL, _result(valid_until="2026-10-28T22:15:45Z")),
    "6-output-until-no-such-day": Edits(APPROVAL, _result(valid_until="2026-11-31T22:15:45.000Z")),
    "6-output-until-not-later": Edits(
        APPROVAL, lambda r: r["result"].update(valid_until=r["issued_at"])
    ),
    "6-output-deny-with-until": Edits(APPROVAL, _result(verdict="deny")),
    "6-constraints-type": Edits(APPROVAL, _result(constraints=[1])),
    "6-constraints-order": Edits(APPROVAL, _result(constraints=["b", "a"])),
    "6-constraints-twice": Edits(APPROVAL, _result(constraints=["a", "a"])),
}

CONSTRAINED = {
    "nfc": Edits(APPROVAL, _result(constraints=["a", "b"])),
    "not-nfc": Edits(APPROVAL, _result(constraints=["e\u0301"])),
}
