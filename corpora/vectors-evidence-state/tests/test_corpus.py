"""The corpus regenerates, forces every check in order, and refuses a verifier that
reads an unmeasured silence as clean or accepts a code its observations do not support.
The reader's codes and its table of entry conditions are the vocabulary registry's, word
for word, so the reader and the term cannot drift apart."""

from __future__ import annotations

import importlib.util
import json
import re
import sys
from pathlib import Path
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[1]
REGISTRY = ROOT.parents[1] / "packages" / "vocabulary" / "registry.json"


def _load(name: str, path: Path):  # type: ignore[no-untyped-def]
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


corpus = _load("evidence_state_corpus", ROOT / "check_vectors.py")
generator = _load("evidence_state_generator", ROOT / "gen_vectors.py")
from agent_evidence_vectors import evidencestate as reader  # noqa: E402

CHECKS = reader.CHECKS
DENIED = {case[0]: case[3] for case in generator.cases() if case[2] == "deny"}
ALLOWED = [case[0] for case in generator.cases() if case[2] == "allow"]


def _records() -> dict[str, dict]:  # type: ignore[type-arg]
    return {p.parent.name: json.loads(p.read_text(encoding="utf-8"))
            for p in (ROOT / "cases").glob("*/record.json")}


def _failed(errors: list[str]) -> set[str]:
    return {error.split(":", 1)[0] for error in errors}


def test_regeneration_is_byte_identical(tmp_path: Path) -> None:
    generator.generate(tmp_path)
    committed = {p.relative_to(ROOT): p.read_bytes()
                 for p in [ROOT / "MANIFEST.json", *(ROOT / "cases").rglob("*")] if p.is_file()}
    regenerated = {p.relative_to(tmp_path): p.read_bytes()
                   for p in tmp_path.rglob("*") if p.is_file()}
    assert regenerated == committed


def test_reference_reader_agrees_with_every_case() -> None:
    answered, errors = corpus.check()
    assert errors == []
    assert answered == len(generator.cases())


def test_counts_come_from_the_manifest() -> None:
    manifest = json.loads((ROOT / "MANIFEST.json").read_text(encoding="utf-8"))
    assert manifest["counts"] == {"allow": len(ALLOWED), "deny": len(DENIED)}


@pytest.mark.parametrize("name", sorted(DENIED))
def test_each_denied_case_fails_exactly_its_named_check(name: str) -> None:
    record, reason = _records()[name], DENIED[name]
    assert reader._first_failure(record, frozenset()) == reason
    assert reader._first_failure(record, frozenset(CHECKS[CHECKS.index(reason):])) is None


@pytest.mark.parametrize("name", CHECKS)
def test_every_check_is_forced_by_some_case(name: str) -> None:
    _, errors = corpus.check(skip=frozenset({name}))
    assert errors, f"switching off {name} changed no verdict"


def test_verifier_that_reads_an_unmeasured_silence_as_clean_is_refused() -> None:
    _, errors = corpus.check(skip=frozenset({"clean_without_coverage",
                                             "evidence_state_unsupported"}))
    assert "reject-clean-without-coverage" in _failed(errors)


def test_every_code_has_an_accepting_control() -> None:
    accepted = {reader.derive(_records()[name]["observations"]) for name in ALLOWED}
    assert accepted == set(reader.STATES)


def test_reader_judges_a_list_of_records(capsys) -> None:  # type: ignore[no-untyped-def]
    paths = [str(ROOT / "cases" / name / "record.json")
             for name in ("allow-es1", "reject-clean-without-coverage")]
    assert reader.main([*paths, "--json"]) == 1
    lines = [json.loads(line) for line in capsys.readouterr().out.splitlines()]
    assert [line["decision"] for line in lines] == ["allow", "deny"]
    assert [line["derivedState"] for line in lines] == ["ES1", "ES0"]


def test_verifier_that_denies_everything_fails_the_controls(tmp_path: Path) -> None:
    script = tmp_path / "deny.py"
    script.write_text('import json, sys\nprint(json.dumps({"decision": "deny", '
                      '"reason": "contract_id_missing"}))\nsys.exit(1)\n', encoding="ascii")
    _, errors = corpus.check(f"{sys.executable} {script}")
    assert set(ALLOWED) <= _failed(errors)


def test_missing_verifier_does_not_count_as_answered(tmp_path: Path) -> None:
    answered, errors = corpus.check(str(tmp_path / "no-such-verifier"))
    assert answered == 0 and errors


def _term() -> dict[str, Any]:
    index = json.loads(REGISTRY.read_text(encoding="utf-8"))
    term: dict[str, Any] = index["terms"]["evidence_state"]
    assert reader.TERM_URI == term["uri"]
    return term


def test_states_are_the_registry_values_in_order() -> None:
    assert list(reader.STATES) == _term()["values"]


def test_reader_table_is_the_registry_entry_conditions() -> None:
    table = re.findall(r"^(ES[0-8])   (.+)$", reader.__doc__ or "", flags=re.MULTILINE)
    assert [code for code, _ in table] == list(reversed(reader.STATES))
    assert dict(table) == _term()["entry_conditions"]


def test_readme_table_is_the_registry_entry_conditions() -> None:
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    table = re.findall(r"^\| `(ES[0-8])` \| (.+) \|$", readme, flags=re.MULTILINE)
    assert [code for code, _ in table] == list(reader.STATES)
    assert dict(table) == _term()["entry_conditions"]


def test_the_check_names_the_checks_in_the_readers_order() -> None:
    """The reader refuses a malformed record before it looks at the observations' consistency, and the
    term's check text says so in that order."""
    check = " ".join(_term()["check"].split())
    assert check.index("below one") < check.index("contradict")


def test_a_threshold_of_zero_is_forced(monkeypatch: pytest.MonkeyPatch) -> None:
    """A reader that accepts a declared threshold of zero reads a record with no anomaly as ES3:
    reject-threshold-zero fails it, where the negative count of reject-record-malformed does not."""
    record = _records()["reject-threshold-zero"]
    assert reader._first_failure(record, frozenset()) == "record_malformed"
    original = reader._malformed

    def accepts_zero(candidate: dict[str, Any]) -> bool:
        seen = candidate.get("observations")
        if isinstance(seen, dict) and seen.get("changeThreshold") == 0:
            candidate = {**candidate, "observations": {**seen, "changeThreshold": 1}}
        return bool(original(candidate))

    monkeypatch.setattr(reader, "_malformed", accepts_zero)
    assert reader._first_failure(record, frozenset()) is None
    assert reader._first_failure(_records()["reject-record-malformed"], frozenset()) == (
        "record_malformed")


def test_a_count_at_the_threshold_meets_it() -> None:
    """ES3's condition is met at the threshold, not only past it: the corpus forces the two
    readings apart. No text scanned here says a threshold is crossed: the term's definition, check,
    value definitions and entry conditions, the Python and Go readers, this corpus's README,
    generator and manifest, the incident-response guide and the term page."""
    manifest = json.loads((ROOT / "MANIFEST.json").read_text(encoding="utf-8"))
    at = {entry["id"]: entry["expected"] for entry in manifest["vectors"]}
    assert at["allow-es3-at-threshold"] == {"decision": "allow", "reason": "state_supported"}
    assert at["reject-es2-at-threshold"] == {"decision": "deny",
                                             "reason": "evidence_state_understated"}
    for case in ("allow-es3-at-threshold", "reject-es2-at-threshold"):
        record = json.loads((ROOT / "cases" / case / "record.json").read_text(encoding="utf-8"))
        seen = record["observations"]
        assert seen["anomaliesRecorded"] == seen["changeThreshold"]
    term = _term()
    repo = ROOT.parents[1]
    files = [ROOT / "README.md", ROOT / "gen_vectors.py", ROOT / "MANIFEST.json",
             repo / "corpusreaders" / "evidencestate.go",
             repo / "packages" / "vocabulary" / "docs" / "incident-response.md",
             repo / "pages" / "vocab" / "v1" / "evidence_state" / "index.html"]
    texts = [term["definition"], term["check"], *term["value_definitions"].values(),
             *term["entry_conditions"].values(), reader.__doc__ or "",
             *(path.read_text(encoding="utf-8") for path in files)]
    assert not [text for text in texts if re.search(r"\bcross(?:es|ed|ing)?\b", text, flags=re.I)]
