#!/usr/bin/env python3
"""Hold the registry, the validator and the guide to the incident_response section.

The section's fifteen terms each carry a `check`, the rule a verifier applies to decide
the term. This checks that every term starts proposed with no issuer, carries a
criticality, a review date, a definition and a promotion trigger, that a term declaring
closed values defines each of them, that every term has a non-empty check, that evidence_state
states one entry condition per code in the order of its codes and the index carries them, that the guide
at docs/incident-response.md names every term and every value, that the five crosswalks
filed for the section validate, and runs the real validator over one crosswalk that maps
the section and one that files its term under the wrong section. Nothing is restated here.

Exit 0 every case behaves, 1 at least one does not, 2 the check could not run.
"""

from __future__ import annotations

import importlib.util
import json
import os
import sys
import tempfile
from pathlib import Path

import yaml

_ROOT = Path(__file__).resolve().parent.parent
_VALIDATOR = _ROOT / "scripts" / "validate_crosswalks.py"
_VOCAB = _ROOT / "vocabulary.yaml"
_REGISTRY = _ROOT / "registry.py"
_INDEX = _ROOT / "registry.json"
_PAGE = _ROOT / "docs" / "incident-response.md"
_FILINGS = (
    "nist-sp-800-61r3.yaml", "nist-key-practices-si.yaml", "aws-agentic-ai-lens.yaml",
    "owasp-agent-control-standard.yaml", "aiir-kill-switch-api.yaml",
)
_EXPECTED_TERMS = {
    "response_decision", "response_function", "enforcement_vantage", "control_failure_posture",
    "revocation_state", "containment_scope", "pause_hold", "escalation_outcome",
    "restoration_decision", "restoration_gate", "incident_identifier",
    "decision_role", "authority_basis", "revocation_coverage", "evidence_state",
}
_REQUIRED_KEYS = ("criticality", "review_by", "definition", "promotion_trigger", "source_path")


def _load_validator():
    spec = importlib.util.spec_from_file_location("validate_crosswalks", _VALIDATOR)
    if spec is None or spec.loader is None:
        return None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _load_registry():
    spec = importlib.util.spec_from_file_location("vocabulary_registry", _REGISTRY)
    if spec is None or spec.loader is None:
        return None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def _check_closed_values(registry, index: dict, section: dict) -> list[str]:
    """Every registered value of every closed term is accepted; an unregistered one is refused."""
    failures = []
    for name, term in section.items():
        values = term.get("values")
        if values is None:
            continue
        try:
            for value in values:
                judged = registry.check_value(index, name, value, None)
                if judged.outcome != registry.OK:
                    failures.append(f"{name}: registered value {value!r} was judged {judged.outcome}")
            refused = registry.check_value(index, name, "not-a-registered-value", None)
        except KeyError:
            failures.append(f"{name}: the registry index declares no values for a term that lists them")
            continue
        if refused.outcome != registry.MALFORMED:
            failures.append(f"{name}: an unregistered value was judged {refused.outcome}, not malformed")
    return failures


_GENERATOR = _ROOT / "scripts" / "gen_registry_index.py"


def _check_entry_conditions(section: dict, index: dict) -> list[str]:
    """evidence_state states one entry condition per code, in the order of its codes, and the index carries
    them unchanged; the generator refuses a condition list that drops, adds or reorders a code."""
    failures = []
    term = section.get("evidence_state", {})
    values = term.get("values") or []
    conditions = term.get("entry_conditions")
    if not isinstance(conditions, dict) or list(conditions) != values:
        return [f"evidence_state: entry_conditions {list(conditions or {})} do not follow its values {values}"]
    for code, text in conditions.items():
        if not str(text).strip():
            failures.append(f"evidence_state: no entry condition for {code}")
    indexed = index["terms"]["evidence_state"].get("entry_conditions")
    if indexed != {k: " ".join(str(v).split()) for k, v in conditions.items()}:
        failures.append("registry.json does not carry evidence_state's entry_conditions as vocabulary.yaml states them")
    if index["terms"]["evidence_state"].get("check") != " ".join(str(term.get("check", "")).split()):
        failures.append("registry.json does not carry evidence_state's check, its refusal rules, as vocabulary.yaml states it")
    spec = importlib.util.spec_from_file_location("gen_registry_index", _GENERATOR)
    if spec is None or spec.loader is None:
        return [*failures, "could not load gen_registry_index.py"]
    generator = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(generator)
    source = _VOCAB.read_text(encoding="utf-8")
    first = f'      {values[0]}: {json.dumps(conditions[values[0]])}\n'
    second = f'      {values[1]}: {json.dumps(conditions[values[1]])}\n'
    if first + second not in source:
        return [*failures, "could not find the first two entry conditions to mutate"]
    for label, mutated in (("reordered", source.replace(first + second, second + first)),
                           ("dropped", source.replace(first, "", 1))):
        _, refusals = generator.build(mutated.encode())
        if not any("evidence_state: entry_conditions" in r for r in refusals):
            failures.append(f"the generator accepted {label} entry conditions: {refusals}")
    return failures


def _crosswalk(section: str) -> dict:
    return {
        "system": "incident-response-test",
        "system_url": "https://example.invalid/incident-response-test",
        "crosswalk_version": "0.1.0",
        "vocabulary_version_targeted": "0.8.0",
        section: {"response_decision": {"match": "no_mapping", "notes": "test fixture"}},
    }


def _run(validator, data: dict) -> list[str]:
    known, match_types, evidence_states = validator.load_registry()
    errors: list[str] = []
    warnings: list[str] = []
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "incident-response-test.yaml"
        path.write_text(yaml.safe_dump(data))
        validator.validate_crosswalk_file(path, known, match_types, evidence_states, errors, warnings)
    return errors


def _check_terms(section: dict, page: str) -> list[str]:
    failures = []
    if set(section) != _EXPECTED_TERMS:
        failures.append(f"terms {sorted(set(section) ^ _EXPECTED_TERMS)} differ from the fifteen the section carries")
    for name, term in section.items():
        if term.get("status") != "proposed":
            failures.append(f"{name}: status must start proposed")
        if term.get("issuers_in_production") != []:
            failures.append(f"{name}: issuers_in_production must be empty")
        if not str(term.get("check", "")).strip():
            failures.append(f"{name}: no check")
        for key in _REQUIRED_KEYS:
            if not str(term.get(key, "")).strip():
                failures.append(f"{name}: no {key}")
        values = term.get("values")
        defined = term.get("value_definitions")
        if defined is not None:
            missing = [v for v in values or [] if not str(defined.get(v, "")).strip()]
            extra = sorted(set(defined) - set(values or []))
            if missing or extra:
                failures.append(f"{name}: undefined values {missing}, stray definitions {extra}")
        if f"`{name}`" not in page:
            failures.append(f"{name}: the guide never names it")
        for value in values or []:
            if f"`{value}`" not in page:
                failures.append(f"{name}: the guide never names the value `{value}`")
    return failures


def main() -> int:
    os.environ["VALIDATE_CROSSWALKS_OFFLINE"] = "1"
    try:
        vocab = yaml.safe_load(_VOCAB.read_text())
        page = _PAGE.read_text(encoding="utf-8")
        validator = _load_validator()
        registry = _load_registry()
        index = json.loads(_INDEX.read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError, ValueError) as exc:
        print(f"test_incident_response: could not run: {exc}", file=sys.stderr)
        return 2
    if validator is None or registry is None:
        print("test_incident_response: could not load the validator or the registry", file=sys.stderr)
        return 2

    section = vocab.get("incident_response")
    if not isinstance(section, dict) or not section:
        print("FAIL: vocabulary.yaml has no incident_response section")
        return 1
    failures = _check_terms(section, page)
    failures.extend(_check_closed_values(registry, index, section))
    failures.extend(_check_entry_conditions(section, index))
    ok = _run(validator, _crosswalk("incident_response"))
    if ok:
        failures.append(f"a valid mapping was refused: {ok}")
    wrong = _run(validator, _crosswalk("change_admission"))
    if not any("incident_response" in e for e in wrong):
        failures.append(f"a term filed under the wrong section was not refused by name: {wrong}")
    for name in _FILINGS:
        path = _ROOT / "crosswalk" / name
        if not path.is_file():
            failures.append(f"crosswalk/{name} is missing")
            continue
        data = yaml.safe_load(path.read_text())
        if set(data.get("incident_response", {})) != _EXPECTED_TERMS:
            failures.append(f"crosswalk/{name} does not answer all fifteen terms, with no_mapping where nothing maps")
        if data.get("maintainer", {}).get("third_party_authored") is not True:
            failures.append(f"crosswalk/{name} must declare third_party_authored: true")
        errors: list[str] = []
        known, match_types, evidence_states = validator.load_registry()
        validator.validate_crosswalk_file(path, known, match_types, evidence_states, errors, [])
        failures.extend(errors)

    for f in failures:
        print(f"FAIL: {f}")
    if failures:
        return 1
    print(f"test_incident_response: {len(section)} terms, {len(_FILINGS)} crosswalks and the guide agree; "
          "closed values accept and refuse as registered, both validator cases behave")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
