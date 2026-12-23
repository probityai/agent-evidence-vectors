"""The three results an Observed Effect verifier reports, held to the text that names them.

The predicate's document defines each result. The corpus manifest declares them for every
valid member, and two readers compute them. This test takes the names out of the document,
finds the same names in the manifest and in both readers, and recomputes the two booleans
from the record by the document's sentences rather than by the reader's code.
"""

from __future__ import annotations

import base64
import json
import re
import sys
from pathlib import Path
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "packaging"))
from agent_evidence_vectors import observedeffect

SPEC = ROOT / "spec" / "predicates" / "observed-effect.md"
CORPUS = ROOT / "corpora" / "vectors-observed-effect"
GO_READER = ROOT / "observedeffect" / "verify.go"
MANIFEST: dict[str, Any] = json.loads((CORPUS / "MANIFEST.json").read_text(encoding="utf-8"))
MEMBERS: list[dict[str, Any]] = MANIFEST["vectors"]


def _named_results() -> set[str]:
    """The names the document's `Verifier output` list defines."""
    text = SPEC.read_text(encoding="utf-8")
    assert "**Verifier output.**" in text, "the document defines no verifier output"
    section = text.split("**Verifier output.**", 1)[1].split("\n`mutation` _", 1)[0]
    return set(re.findall(r"^-   `(\w+)`:", section, re.MULTILINE))


def _judge(entry: dict[str, Any]) -> tuple[observedeffect.Report, bytes]:
    policy, notes, findings = observedeffect._policy(str(CORPUS), MANIFEST)
    assert (notes, findings) == ([], [])
    raw = (CORPUS / entry["file"]).read_bytes()
    return observedeffect.verify(raw, policy), raw


def test_the_document_the_manifest_and_both_readers_use_the_same_names() -> None:
    names = _named_results()
    for entry in MEMBERS:
        expected = entry.get("expected") or {}
        if expected.get("verdict") == "valid":
            assert set(expected) - {"verdict", "codes"} == names, entry["slug"]
    report = observedeffect.Report("valid", [], "authoritative", "below-observed")
    undeclared = observedeffect._reading_findings("probe", {}, report)
    assert undeclared == [
        f"probe: a valid member declares no {name}"
        for name in ("derivedTier", "effectsIndependentlyObserved", "absenceEstablished")
    ]
    assert {line.rsplit(" ", 1)[1] for line in undeclared} == names
    report_type = GO_READER.read_text(encoding="utf-8").split("type Report struct {", 1)[1]
    tags = set(re.findall(r'`json:"(\w+)', report_type.split("\n}", 1)[0]))
    assert tags - {"verdict", "codes"} == names


@pytest.mark.parametrize("entry", MEMBERS, ids=lambda entry: str(entry["slug"]))
def test_each_result_is_what_the_document_says(entry: dict[str, Any]) -> None:
    report, raw = _judge(entry)
    if report.verdict != "valid":
        assert not report.effects_independently_observed
        assert not report.absence_established
        return
    statement = json.loads(base64.b64decode(json.loads(raw)["payload"]))
    vantage = statement["predicate"]["observation"]["vantage"]
    assert report.derived_tier in ("authoritative", "voluntary")
    assert report.effects_independently_observed is (vantage == "below-observed")
    assert report.absence_established is (report.derived_tier == "authoritative")


def test_the_corpus_reaches_the_cases_the_document_separates() -> None:
    reports = [_judge(entry)[0] for entry in MEMBERS]
    valid = {
        (r.derived_tier, r.effects_independently_observed) for r in reports if r.verdict == "valid"
    }
    assert valid == {("authoritative", True), ("voluntary", True), ("voluntary", False)}
    refused = {r.derived_tier for r in reports if r.verdict != "valid"}
    assert refused == {"", "voluntary", "authoritative"}
