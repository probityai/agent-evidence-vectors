#!/usr/bin/env python3
"""Hold the registry, the validator and the guide to the incident_assessment section.

The section's fifteen terms answer the nine questions of Table 9 of the draft framework
"Classifying AI Control Incidents and Their Severity" (version 0.1). This checks that every
term starts proposed with no issuer, carries the keys every term carries and a check, defines
each closed value, that registry.json files every term under the section with its check, that
only technique_status and episode_indicator are informational, that assessment_cut lists no
values, that every one of the nine questions is served by at least one term and every term
serves at least one, that the guide at docs/incident-assessment.md names every term and value,
that vocabulary.yaml, registry.json and the guide each relate observer_failure_coupling to
observation_vantage one way (artifact is shares_failure, substrate implies neither value) and
call it orthogonal to independence_basis, refusing the older wording that read a substrate
observation as independent, that every registered value is accepted and an unregistered one refused, and runs the real
validator over a crosswalk that maps the section and one that files its term under the wrong
section. Nothing is restated here.

Exit 0 every case behaves, 1 at least one does not, 2 the check could not run.
"""

from __future__ import annotations

import json
import os
import re
import sys
from pathlib import Path

import yaml

_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(_ROOT / "scripts"))
import test_principal_identity as shared

_SECTION = "incident_assessment"
_PAGE = _ROOT / "docs" / "incident-assessment.md"
_EXPECTED_TERMS = {
    "absence_reason", "coverage_grade", "observer_failure_coupling", "observer_class",
    "assessment_cut", "activity_status", "step_completion", "technique_status", "limit_source",
    "control_outcome", "access_usable", "consequential_ground", "outcome_status",
    "claim_verdict", "episode_indicator",
}
_INFORMATIONAL = {"technique_status", "episode_indicator"}
_OPEN_SHAPE = {"assessment_cut"}
#: The nine questions of Table 9, as each term's why_this_registry names them after "Serves".
_QUESTIONS = (
    "What activity and period does the assessment cover?",
    "How far did the activity progress?",
    "What tactics and techniques were involved?",
    "What permissions or controls were exceeded?",
    "Who or what was affected?",
    "What additional or alternative outcomes were credibly possible?",
    "What remains uncertain?",
    "How reliable is the evidence?",
    "Did the model or agent conceal, persist in or repeat the behavior?",
)


def _served(term: dict) -> set[str]:
    """The questions a term says it serves: every question, or those quoted after "Serves"."""
    text = " ".join(str(term.get("why_this_registry", "")).split())
    if "Serves every question of Table 9" in text:
        return set(_QUESTIONS)
    _, _, tail = text.partition("Serves Table 9")
    return {q for q in _QUESTIONS if f'"{q}"' in tail}


def _check_questions(section: dict) -> list[str]:
    """Every term serves a question, and every question has a term of its own.

    A term that serves every question (absence_reason) does not count toward the second
    half, or one such term would make the coverage check pass with nothing else present.
    """
    failures = []
    covered: set[str] = set()
    for name, term in section.items():
        served = _served(term)
        if not served:
            failures.append(f"{name}: names no Table 9 question it serves")
        elif served != set(_QUESTIONS):
            covered |= served
    for question in _QUESTIONS:
        if question not in covered:
            failures.append(f"no term of its own serves the Table 9 question {question!r}")
    return failures


def _check_shape(section: dict, index: dict) -> list[str]:
    failures = []
    for name, term in section.items():
        want = "informational" if name in _INFORMATIONAL else "critical"
        if term.get("criticality") != want:
            failures.append(f"{name}: criticality {term.get('criticality')!r}, expected {want!r}")
        if (term.get("values") is None) != (name in _OPEN_SHAPE):
            failures.append(f"{name}: values {term.get('values')!r} do not match the term's shape")
        indexed = index["terms"].get(name)
        if indexed is None or indexed.get("section") != _SECTION:
            failures.append(f"{name}: registry.json does not file it under {_SECTION}")
        elif indexed.get("check") != " ".join(str(term.get("check", "")).split()):
            failures.append(f"{name}: registry.json does not carry its check as vocabulary.yaml states it")
        if not str(term.get("source_path", "")).startswith("predicate.assessment."):
            failures.append(f"{name}: source_path does not name a member of the assessment predicate")
    return failures


#: The relation sentence main carried before the substrate correction; the relation check must refuse it.
_REFUSED_RELATION = (
    "It generalises evidence_dimensions.observation_vantage beyond execution evidence: an observation at the "
    "artifact vantage is shares_failure here and one at the substrate vantage is independent, and the converse "
    "does not hold, because an affected party or an outside researcher is independent without being a substrate. "
    "It is not evidence_dimensions.independence_basis, which says whether a guarantee was demonstrated by a party "
    "other than the one it is about."
)
#: Other wordings that read a substrate observation as one value; each must be refused as well.
_REFUSED_VARIANTS = (
    "A substrate-vantage observation is independent.",
    "An observation at the substrate vantage means shares_failure.",
    "Observations at the substrate vantage are independent.",
    "An observation at the artifact vantage shares the failure, and one at the substrate is independent.",
)
#: A sentence that gives the substrate vantage a value of this term.
_SUBSTRATE_MAPPED = re.compile(
    r"substrate(?:[- ]vantage)?(?: observations?)?(?: here)?,? (?:is|are|means|implies|counts as) "
    r"(?:always |therefore )?(?:independent|shares_failure)")


def _sentences(text: str) -> list[str]:
    """``text`` with code marks dropped and whitespace folded, split at each full stop."""
    flat = " ".join(text.replace("`", "").split())
    return [s for s in flat.split(". ") if s]


def _check_vantage_relation(where: str, text: str) -> list[str]:
    """observer_failure_coupling's relations to observation_vantage and independence_basis.

    An artifact-vantage observation shares the failure; a substrate-vantage one implies neither
    value, because the observer at the substrate can be the component that failed; and the term
    is orthogonal to independence_basis. A text that maps the substrate vantage to a value, or
    leaves out any of the three relations, is refused.
    """
    failures = []
    sentences = _sentences(text)
    if not any("artifact vantage is shares_failure" in s for s in sentences):
        failures.append(f"{where}: does not say an artifact-vantage observation is shares_failure")
    if not any("substrate vantage implies neither value" in s for s in sentences):
        failures.append(f"{where}: does not say a substrate-vantage observation implies neither value")
    for s in sentences:
        if _SUBSTRATE_MAPPED.search(s):
            failures.append(f"{where}: maps the substrate vantage to a value: {s!r}")
    if not any("independence_basis" in s and "orthogonal" in s for s in sentences):
        failures.append(f"{where}: does not say the term is orthogonal to independence_basis")
    return failures


def _check_relations(section: dict, index: dict, page: str) -> list[str]:
    """The relation holds in vocabulary.yaml, registry.json and the guide, and the old wording is refused."""
    failures = []
    texts = {
        "vocabulary.yaml": str(section.get("observer_failure_coupling", {}).get("definition", "")),
        "registry.json": str(index["terms"].get("observer_failure_coupling", {}).get("definition", "")),
        "the guide": "\n".join(p for p in page.split("\n\n")
                               if "observer_failure_coupling" in p and "observation_vantage" in p),
    }
    for where, text in texts.items():
        failures.extend(_check_vantage_relation(where, text))
    if not _check_vantage_relation("fixture", _REFUSED_RELATION):
        failures.append("the relation check admits a definition that maps the substrate vantage to independent")
    for variant in _REFUSED_VARIANTS:
        if not _SUBSTRATE_MAPPED.search(_sentences(variant)[0]):
            failures.append(f"the relation check admits {variant!r}")
    return failures


def _check_validator(validator) -> list[str]:
    failures = []
    crosswalk = shared._crosswalk(_SECTION)
    crosswalk[_SECTION] = {"absence_reason": {"match": "no_mapping", "notes": "test fixture"}}
    ok = shared._run(validator, crosswalk)
    if ok:
        failures.append(f"a valid mapping was refused: {ok}")
    wrong_data = shared._crosswalk("multi_agent_run")
    wrong_data["multi_agent_run"] = {"absence_reason": {"match": "no_mapping", "notes": "test fixture"}}
    wrong = shared._run(validator, wrong_data)
    if not any(_SECTION in e for e in wrong):
        failures.append(f"a term filed under the wrong section was not refused by name: {wrong}")
    return failures


def main() -> int:
    os.environ["VALIDATE_CROSSWALKS_OFFLINE"] = "1"
    try:
        vocab = yaml.safe_load(shared._VOCAB.read_text())
        page = _PAGE.read_text(encoding="utf-8")
        validator = shared._load_validator()
        registry = shared._load_registry()
        index = json.loads(shared._INDEX.read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError, ValueError) as exc:
        print(f"test_incident_assessment: could not run: {exc}", file=sys.stderr)
        return 2
    if validator is None or registry is None:
        print("test_incident_assessment: could not load the validator or the registry", file=sys.stderr)
        return 2
    section = vocab.get(_SECTION)
    if not isinstance(section, dict) or not section:
        print(f"FAIL: vocabulary.yaml has no {_SECTION} section")
        return 1
    failures = []
    if set(section) != _EXPECTED_TERMS:
        failures.append(f"terms {sorted(set(section) ^ _EXPECTED_TERMS)} differ from the ones the section carries")
    for name, term in section.items():
        failures.extend(shared._check_fields(name, term))
        failures.extend(shared._check_definitions(name, term))
        failures.extend(shared._check_guide(name, term, page))
    failures.extend(_check_shape(section, index))
    failures.extend(_check_questions(section))
    failures.extend(_check_relations(section, index, page))
    failures.extend(shared._check_closed_values(registry, index, section))
    failures.extend(_check_validator(validator))
    for failure in failures:
        print(f"FAIL: {failure}")
    if failures:
        return 1
    print(f"test_incident_assessment: {len(section)} terms serve the {len(_QUESTIONS)} Table 9 questions; "
          "the guide and registry.json agree; closed values accept and refuse as registered; "
          "both validator cases behave")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
