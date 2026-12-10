"""The corpus regenerates, forces every check in order, and refuses a verifier that hashes more
than the authority, normalises or coerces a non-canonical authority (uppercase, non-ASCII, a
port, userinfo, a trailing dot or a trailing space), maps a Unicode label to an A-label,
refuses an A-label typed directly, or routes by the display form alone."""

from __future__ import annotations

import hashlib
import importlib.util
import itertools
import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
AUTHORITIES = ROOT.parents[1] / "corpusreaders" / "testdata" / "route-shard-authorities.json"


def _load(name: str, path: Path):  # type: ignore[no-untyped-def]
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


corpus = _load("route_shard_corpus", ROOT / "check_vectors.py")
generator = _load("route_shard_generator", ROOT / "gen_vectors.py")
from agent_evidence_vectors import routeshard as reader  # noqa: E402

CHECKS = reader.CHECKS
NONCONFORMANT = {c[0]: c[3] for c in generator.cases() if c[2] == "nonconformant"}
CONFORMANT = [c[0] for c in generator.cases() if c[2] == "conformant"]


def _records() -> dict[str, dict]:  # type: ignore[type-arg]
    return {
        p.parent.name: json.loads(p.read_text(encoding="utf-8"))
        for p in (ROOT / "cases").glob("*/record.json")
    }


def _failed(errors: list[str]) -> set[str]:
    """Names with a wrong decision; a declared-fields mismatch is a separate error."""
    return {e.split(":", 1)[0] for e in errors if "declared retained" not in e}


def test_regeneration_is_byte_identical(tmp_path: Path) -> None:
    generator.generate(tmp_path)
    committed = {
        p.relative_to(ROOT): p.read_bytes()
        for p in [ROOT / "MANIFEST.json", *(ROOT / "cases").rglob("*")]
        if p.is_file()
    }
    regenerated = {
        p.relative_to(tmp_path): p.read_bytes() for p in tmp_path.rglob("*") if p.is_file()
    }
    assert regenerated == committed


def test_reference_reader_agrees_with_every_case() -> None:
    answered, errors = corpus.check()
    assert errors == []
    assert answered == len(generator.cases())


def test_counts_come_from_the_manifest() -> None:
    manifest = json.loads((ROOT / "MANIFEST.json").read_text(encoding="utf-8"))
    assert manifest["counts"] == {
        "conformant": len(CONFORMANT),
        "nonconformant": len(NONCONFORMANT),
    }


def test_every_member_names_its_source_and_its_sentence() -> None:
    manifest = json.loads((ROOT / "MANIFEST.json").read_text(encoding="utf-8"))
    assert manifest["provenance"]["source"] == "Aicent Stack, issue 760"
    assert manifest["spec"]["sha256"] == (
        "02491c5a59d1e7471be04e8e0d4933dfc22ce19f9b054ead0aa449d6b4485044"
    )
    for entry in manifest["vectors"]:
        assert entry["source"] and entry["rule"] and entry["anchor"]["quote"], entry["id"]


def test_the_sixteen_family_members_and_the_pair_are_all_present() -> None:
    manifest = json.loads((ROOT / "MANIFEST.json").read_text(encoding="utf-8"))
    sources = [e["source"] for e in manifest["vectors"]]
    family = {f"aicent-route-shard RS-D0{n}" for n in (1, 2, 3)} | {
        f"aicent-route-shard RS-B{n:02d}" for n in range(1, 14)
    }
    assert family <= set(sources)
    assert sources.count("issue 760, Aicent-com, 1 Dec 2026") == 2


def test_every_expected_address_is_recomputed_from_hashlib() -> None:
    for name, record in _records().items():
        for d in record["derivations"]:
            if not d["refused"]:
                digest = hashlib.sha256(d["input"].encode("utf-8")).digest()
                assert d["routeShard"] in (digest[:16].hex(), digest[:8].hex()), name


def test_the_a_label_pair_derives_the_address_it_derives_typed_or_mapped() -> None:
    records = _records()
    typed = records["conformant-a-label-typed-directly"]["derivations"][0]
    mapped = records["nonconformant-unicode-label-mapped-to-a-label"]["derivations"][0]
    assert typed["input"] == mapped["input"] == "f3b2a1c4.xn--pillr-0qa.example"
    assert typed["routeShard"] == mapped["routeShard"]
    assert typed["path"] == "typed" and mapped["path"] == "mapped_from_unicode_label"


@pytest.mark.parametrize("name", sorted(NONCONFORMANT))
def test_each_nonconformant_case_fails_exactly_its_named_check(name: str) -> None:
    record, reason = _records()[name], NONCONFORMANT[name]
    assert reader._first_failure(record, frozenset()) == reason
    assert reader._first_failure(record, frozenset(CHECKS[CHECKS.index(reason) :])) is None


@pytest.mark.parametrize("name", CHECKS)
def test_every_check_is_forced_by_some_case(name: str) -> None:
    _, errors = corpus.check(skip=frozenset({name}))
    assert errors, f"switching off {name} changed no verdict"


DELIMITER_MEMBERS = {
    f"{decision}-authority-with-{what}-{verb}"
    for what in ("port", "userinfo", "trailing-dot", "trailing-space")
    for decision, verb in (("conformant", "refused"), ("nonconformant", "derived"))
}


def test_each_delimiter_case_has_a_refused_and_a_derived_member() -> None:
    assert DELIMITER_MEMBERS <= set(_records())
    assert {n for n in NONCONFORMANT if n in DELIMITER_MEMBERS} == {
        n for n in DELIMITER_MEMBERS if n.startswith("nonconformant")
    }
    for name in DELIMITER_MEMBERS:
        d = _records()[name]["derivations"][0]
        assert d["refused"] is name.endswith("refused")
        assert not reader.canonical(reader.authority_of(d["presented"]))


def test_checker_that_judges_only_the_case_rule_fails_exactly_the_delimiter_members(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The reader before this check: lowercase US-ASCII was all it asked of an authority."""
    monkeypatch.setattr(
        reader,
        "canonical",
        lambda authority: authority.isascii() and authority == authority.lower(),
    )
    _, errors = corpus.check()
    assert _failed(errors) == DELIMITER_MEMBERS


def _spelled_out(authority: str) -> bool:
    """Section 4.4 and the ABNF of section 4.1 of -02, written without a regular expression."""
    labels = authority.split(".")
    allowed = set("abcdefghijklmnopqrstuvwxyz0123456789-")
    return len(labels) == 3 and all(label and set(label) <= allowed for label in labels)


def test_canonical_agrees_with_the_spelled_out_grammar_on_every_short_string() -> None:
    alphabet = ["a", "0", "-", ".", ":", "@", " ", "\n", "A", "\u00e9", "%", "#", "?", "\u0663"]
    for length in range(6):
        for chars in itertools.product(alphabet, repeat=length):
            text = "".join(chars)
            assert reader.canonical(text) is _spelled_out(text), repr(text)


@pytest.mark.parametrize(
    ("authority", "canonical"),
    [(row["authority"], row["canonical"]) for row in json.loads(AUTHORITIES.read_text("utf-8"))],
)
def test_the_shared_authority_table_decides_a_derived_and_a_refused_record(
    authority: str, canonical: bool
) -> None:
    assert reader.canonical(authority) is canonical
    derived = generator.build("t", [generator.derived(authority)])
    refused = generator.build("t", [generator.refused(authority)])
    assert reader.judge(derived) == (
        {"decision": "conformant", "reason": reader.CONFORMANT_REASON}
        if canonical
        else {"decision": "nonconformant", "reason": "noncanonical_authority_derived"}
    )
    assert reader.judge(refused) == (
        {"decision": "nonconformant", "reason": "canonical_authority_refused"}
        if canonical
        else {"decision": "conformant", "reason": reader.CONFORMANT_REASON}
    )


def test_trimming_a_trailing_space_before_hashing_is_repair_and_is_not_conformant() -> None:
    presented = "f3b2a1c4.pillar.example "
    record = generator.build("t", [generator.derived(presented, hashed=presented.strip())])
    assert reader.judge(record) == {
        "decision": "nonconformant",
        "reason": "noncanonical_authority_derived",
    }


def test_checker_that_normalises_the_case_of_the_authority_fails_the_uppercase_members(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        reader, "canonical", lambda a: a.isascii() and _spelled_out(a.lower())
    )
    _, errors = corpus.check()
    assert _failed(errors) == {
        "conformant-uppercase-authority-refused",
        "nonconformant-uppercase-lowercased-before-hashing",
    }


def test_checker_that_accepts_any_ascii_but_refuses_a_labels_fails_the_typed_pair_member(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        reader, "canonical", lambda authority: authority.isascii() and "xn--" not in authority
    )
    _, errors = corpus.check()
    assert "conformant-a-label-typed-directly" in _failed(errors)


def test_verifier_that_refuses_everything_fails_the_controls(tmp_path: Path) -> None:
    script = tmp_path / "refuse.py"
    script.write_text(
        'import json, sys\nprint(json.dumps({"decision": "nonconformant", '
        '"reason": "contract_id_missing"}))\nsys.exit(1)\n',
        encoding="ascii",
    )
    _, errors = corpus.check(f"{sys.executable} {script}")
    assert set(CONFORMANT) <= _failed(errors)


def test_verifier_that_accepts_everything_fails_the_refusals(tmp_path: Path) -> None:
    script = tmp_path / "accept.py"
    script.write_text(
        'import json, sys\nprint(json.dumps({"decision": "conformant", '
        '"reason": "derivation_follows_source"}))\n',
        encoding="ascii",
    )
    _, errors = corpus.check(f"{sys.executable} {script}")
    assert set(NONCONFORMANT) <= _failed(errors)


def test_missing_verifier_does_not_count_as_answered(tmp_path: Path) -> None:
    answered, errors = corpus.check(str(tmp_path / "no-such-verifier"))
    assert answered == 0 and errors
