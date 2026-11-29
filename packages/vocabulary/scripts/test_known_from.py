#!/usr/bin/env python3
"""Hold the registry, registry.py and the vectors to the known_from term.

This checks that known_from starts proposed with no issuer and carries every key a term carries,
that it lists no closed values, that it sits in evidence_dimensions beside observation_directness,
that registry.json publishes its check, the refusal rules, word for word,
that vectors/known-from/manifest.json is the output of its generator, that registry.knowledge_lags
derives from every case exactly the lags or the refusal the case states, that both polarities are
present and that every refusal reason the derivation can give is forced by some case.

Exit 0 every case behaves, 1 at least one does not, 2 the check could not run.
"""

from __future__ import annotations

import importlib.util
import json
import re
import sys
from pathlib import Path

import yaml

_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(_ROOT / "scripts"))
import test_principal_identity as shared

_MANIFEST = _ROOT / "vectors" / "known-from" / "manifest.json"
_GENERATOR = _ROOT / "scripts" / "gen_known_from_vectors.py"


def _check_term(vocab: dict, index: dict) -> list[str]:
    section = vocab.get("evidence_dimensions") or {}
    term = section.get("known_from")
    if not isinstance(term, dict):
        return ["evidence_dimensions has no known_from term"]
    failures = shared._check_fields("known_from", term)
    if term.get("values") is not None:
        failures.append("known_from: a structured term lists no closed values")
    names = list(section)
    if names.index("known_from") != names.index("observation_directness") + 1:
        failures.append("known_from: not beside observation_directness")
    if index["terms"].get("known_from", {}).get("uri") != index["term_uri_base"] + "known_from":
        failures.append("registry.json: known_from has no URI under the term base")
    if index["terms"].get("known_from", {}).get("check") != " ".join(str(term.get("check", "")).split()):
        failures.append("registry.json: known_from does not carry its check, the refusal rules, as vocabulary.yaml states it")
    return failures


def _check_generated() -> list[str]:
    spec = importlib.util.spec_from_file_location("gen_known_from_vectors", _GENERATOR)
    if spec is None or spec.loader is None:
        return ["could not load gen_known_from_vectors.py"]
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    current = _MANIFEST.read_text(encoding="utf-8")
    return [] if current == module.render() else ["vectors/known-from/manifest.json is not the generator's output"]


def _check_vectors(registry, cases: list[dict]) -> list[str]:
    failures = []
    for case in cases:
        got = registry.knowledge_lags(case["input"]["occurred"], case["input"]["knownFrom"])
        want = case["expect"]
        if got.refused != want["refused"]:
            failures.append(f"{case['id']}: refused={got.refused} ({got.reason}), expected refused={want['refused']}")
        elif got.refused and got.reason != want["reason"]:
            failures.append(f"{case['id']}: reason {got.reason!r}, expected {want['reason']!r}")
        elif not got.refused and {p: list(v) for p, v in got.lags.items()} != want["lags"]:
            failures.append(f"{case['id']}: lags {got.lags}, expected {want['lags']}")
    if {c["polarity"] for c in cases} != {"positive", "negative"}:
        failures.append("known_from vectors need both polarities")
    ids = [c["id"] for c in cases]
    if len(ids) != len(set(ids)):
        failures.append("duplicate case ids")
    # Every reason the derivation can give is forced by a case: each reason _window returns, each
    # literal reason knowledge_lags returns, and each _window reason again for the occurred time.
    source = (_ROOT / "registry.py").read_text(encoding="utf-8")
    body = source[source.index("def _window("):]
    required = set(re.findall(r'return "([a-z0-9-]+)"', body))
    required |= set(re.findall(r'KnowledgeLags\(\{\}, True, "([a-z0-9-]+)"\)', body))
    required |= {f"occurred-{reason}" for reason in re.findall(r'return "([a-z0-9-]+)"', body[:body.index("def knowledge_lags(")])}
    forced = {c["expect"]["reason"] for c in cases if c["expect"]["refused"]}
    failures.extend(f"no case forces the refusal {reason!r}" for reason in sorted(required - forced))
    return failures


def main() -> int:
    try:
        vocab = yaml.safe_load(shared._VOCAB.read_text())
        registry = shared._load_registry()
        index = json.loads(shared._INDEX.read_text(encoding="utf-8"))
        cases = json.loads(_MANIFEST.read_text(encoding="utf-8"))["cases"]
    except (OSError, yaml.YAMLError, ValueError, KeyError) as exc:
        print(f"test_known_from: could not run: {exc}", file=sys.stderr)
        return 2
    if registry is None:
        print("test_known_from: could not load the registry", file=sys.stderr)
        return 2
    failures = [*_check_term(vocab, index), *_check_generated(), *_check_vectors(registry, cases)]
    for failure in failures:
        print(f"FAIL: {failure}")
    if failures:
        return 1
    print(f"test_known_from: the term, the generated manifest and {len(cases)} cases agree with registry.py")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
