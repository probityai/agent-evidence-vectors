#!/usr/bin/env python3
"""Hold the registry, registry.py and the vectors to the known_from term.

This checks that known_from starts proposed with no issuer and carries every key a term carries,
that it lists no closed values, that it sits in evidence_dimensions beside observation_directness,
that registry.json publishes its check, the refusal rules, word for word,
that vectors/known-from/manifest.json is the output of its generator, that registry.knowledge_lags
derives from every case exactly the lags or the refusal the case states, that both polarities are
present, that every refusal reason the derivation can give is forced by some case, that each of a set
of readers breaking one stated rule by the least it can (a bound off by a second, a wrong leap-year
rule, a refusal of a time spelled in year 0000) fails some case, and that the release note states the
manifest's case and refusal counts.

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


def _leap_every_fourth_year(year: int, month: int) -> int:
    return (31, 29 if year % 4 == 0 else 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31)[month - 1]


def _never_leap(year: int, month: int) -> int:
    return (31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31)[month - 1]


#: Readers that each break one stated rule by the least they can. Each must fail at least one case, or the
#: vectors do not hold the rule: (name, the registry attribute replaced, a function of the original giving
#: its replacement).
_MUTANTS = (
    ("accepts a window that ends one second past 10000-01-01T00:00:00Z", "KNOWN_FROM_END",
     lambda end: end + 1),
    ("accepts a window that ends up to 59 seconds past the bound", "KNOWN_FROM_END",
     lambda end: end + 59),
    ("accepts a window that starts one second before 0001-01-01T00:00:00Z", "KNOWN_FROM_FIRST_SECOND",
     lambda first: first - 1),
    ("takes every year divisible by four as a leap year", "_month_days", lambda _: _leap_every_fourth_year),
    ("takes no year as a leap year", "_month_days", lambda _: _never_leap),
    ("checks the lower bound at second and day precision only", "_window",
     lambda window: lambda at, precision: (
         (-62135596800, -62135596799) if window(at, precision) == "time-out-of-range"
         and precision not in ("second", "day") and str(at).startswith("0001-") else window(at, precision))),
    ("refuses a time spelled in year 0000 whatever its UTC window", "_window",
     lambda window: lambda at, precision: (
         "time-out-of-range" if isinstance(at, str) and at.startswith("0000-") else window(at, precision))),
)


def _check_mutants(registry, cases: list[dict]) -> list[str]:
    """Every mutant reader disagrees with some case, so the vectors force each rule the check states."""
    failures = []
    for name, attribute, replace in _MUTANTS:
        original = getattr(registry, attribute)
        setattr(registry, attribute, replace(original))
        try:
            caught = [failure for failure in _check_vectors(registry, cases)
                      if not failure.startswith("no case forces")]
        finally:
            setattr(registry, attribute, original)
        if not caught:
            failures.append(f"a reader that {name} passes every case")
    return failures


def _check_offset_wording(vocab: dict, generator_source: str) -> list[str]:
    """-00:00 is refused as a spelling this term does not use: RFC 9557 section 2 keeps it a UTC instant."""
    check = " ".join(str(vocab["evidence_dimensions"]["known_from"]["check"]).split())
    registry_source = (_ROOT / "registry.py").read_text(encoding="utf-8")
    failures = [f"{where} says -00:00 is read as no offset: RFC 9557 section 2 keeps it a UTC instant"
                for where, text in (("vocabulary.yaml", check), ("registry.py", registry_source),
                                    ("gen_known_from_vectors.py", generator_source))
                if re.search(r"(read|refused) as no offset|as no offset is", " ".join(text.split()))]
    if "a spelling this term does not use" not in check:
        failures.append("vocabulary.yaml: the check does not say -00:00 is a spelling this term does not use")
    return failures


def _check_release_note(vocab: dict, cases: list[dict]) -> list[str]:
    """The release note states the counts of the manifest it describes."""
    note = " ".join(str(vocab.get("meta", {}).get("status_at_this_version", "")).split())
    stated = re.search(r"vectors/known-from holds (\d+) synthetic cases for it, (\d+) of them refusals", note)
    refusals = sum(1 for case in cases if case["expect"]["refused"])
    if stated is None:
        return ["vocabulary.yaml: the release note does not state the known_from case and refusal counts"]
    if (int(stated.group(1)), int(stated.group(2))) != (len(cases), refusals):
        return [(f"vocabulary.yaml: the release note states {stated.group(1)} cases and {stated.group(2)} refusals; "
                 f"the manifest holds {len(cases)} and {refusals}")]
    return []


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
    failures = [*_check_term(vocab, index), *_check_generated(), *_check_vectors(registry, cases),
                *_check_mutants(registry, cases), *_check_release_note(vocab, cases),
                *_check_offset_wording(vocab, _GENERATOR.read_text(encoding="utf-8"))]
    for failure in failures:
        print(f"FAIL: {failure}")
    if failures:
        return 1
    print(f"test_known_from: the term, the generated manifest and {len(cases)} cases agree with registry.py")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
