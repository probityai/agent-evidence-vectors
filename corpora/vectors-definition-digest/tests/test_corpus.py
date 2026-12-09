"""The cases regenerate byte for byte, the reference reader agrees with every one, four other
paths to the digests agree with the manifest, and a faulty reader for each defect class fails at
least one case."""

from __future__ import annotations

import importlib.util
import json
import sys
import unicodedata
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
import rfc8785

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT.parents[1] / "packaging"))


def _load(name: str, path: Path) -> Any:
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


corpus = _load("definition_digest_corpus", ROOT / "check_vectors.py")
generator = _load("definition_digest_generator", ROOT / "gen_vectors.py")
jcs_admit_path = _load("definition_digest_jcs_admit", ROOT / "check_jcs_admit.py")
from agent_evidence_vectors import definitiondigest as reader  # noqa: E402

MANIFEST = json.loads((ROOT / "MANIFEST.json").read_text(encoding="utf-8"))
ROWS = {row["id"]: row for row in MANIFEST["vectors"]}


def _case(case_id: str) -> dict[str, Any]:
    case: dict[str, Any] = json.loads(
        (ROOT / ROWS[case_id]["path"] / "case.json").read_text(encoding="utf-8")
    )
    return case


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


def test_the_corpus_is_not_empty_and_names_every_kind() -> None:
    assert MANIFEST["suite"] == reader.SUITE
    assert MANIFEST["counts"] == {
        kind: sum(1 for row in MANIFEST["vectors"] if row["kind"] == kind)
        for kind in ("digest", "pair", "contested", "listing")
    }
    assert all(count > 0 for count in MANIFEST["counts"].values())


def test_reference_reader_agrees_with_every_case() -> None:
    answered, errors = corpus.check()
    assert errors == []
    assert answered == len(MANIFEST["vectors"])


def test_a_named_verifier_runs_through_the_exit_status_contract(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("PYTHONPATH", str(ROOT.parents[1] / "packaging"))
    command = [
        sys.executable,
        str(ROOT.parents[1] / "packaging/agent_evidence_vectors/definitiondigest.py"),
    ]
    answered, errors = reader.check(command)
    assert errors == []
    assert answered == len(MANIFEST["vectors"])
    refused = reader.check([sys.executable, "-c", "import sys; print('{}')"])
    assert refused[1] and refused[1][0].endswith("verifier returned no decision (exit 0)")
    wrong_exit = reader.check(
        [
            sys.executable,
            "-c",
            'import sys; print(\'{"decision":"match","reason":"x"}\'); sys.exit(1)',
        ]
    )
    assert "disagrees with decision match" in wrong_exit[1][0]


def test_every_rule_is_scored_and_only_the_recommended_one_is_clean() -> None:
    scores = generator.score(MANIFEST["vectors"])
    assert scores == MANIFEST["scores"]
    assert MANIFEST["recommended"] == "whole"
    assert scores["whole"] == {"alarms": [], "misses": []}
    for profile in set(reader.PROFILES) - {"whole"}:
        assert scores[profile]["misses"], profile
    assert scores["four-field-literal"]["alarms"] == ["pair-control-number-form"]


def test_the_manifest_profiles_are_what_the_reader_derives() -> None:
    for row in MANIFEST["vectors"]:
        if "profiles" not in row:
            continue
        case = _case(row["id"])
        for profile, want in row["profiles"].items():
            if row["kind"] == "digest":
                assert reader.digest(case["object"], profile) == want, (row["id"], profile)
            else:
                got = reader.verdict(
                    reader.digest(case["approved"], profile), reader.digest(case["served"], profile)
                )
                assert got == want, (row["id"], profile)


def test_contested_pairs_are_never_scored() -> None:
    contested = [row for row in MANIFEST["vectors"] if row["kind"] == "contested"]
    assert contested
    for row in contested:
        assert "truth" not in row
        assert _case(row["id"])["scored"] is False
        assert row["expected"]["decision"] == "changed"
        assert len(set(row["profiles"].values())) > 1


def test_the_unicode_pair_differs_in_code_points_and_not_in_glyphs() -> None:
    case = _case("pair-description-composed-vs-decomposed")
    approved, served = case["approved"]["description"], case["served"]["description"]
    assert approved != served
    assert unicodedata.normalize("NFC", approved) == unicodedata.normalize("NFC", served)
    tag = _case("pair-description-invisible-tag-characters")["served"]["description"]
    assert any(0xE0000 <= ord(char) <= 0xE007F for char in tag)
    assert not any(
        char.isprintable()
        for char in tag[len(_case("pair-control-identical")["approved"]["description"]) :]
    )


# ---- paths that share no code with the reader


def _definitions(case: dict[str, Any]) -> list[dict[str, Any]]:
    found: list[dict[str, Any]] = jcs_admit_path.definitions(case)
    return found


def test_the_rfc8785_package_agrees_on_every_digest() -> None:
    answered, errors = reader.check(None, ROOT, rfc8785.dumps)
    assert errors == []
    assert answered == len(MANIFEST["vectors"])
    for row in MANIFEST["vectors"]:
        case = _case(row["id"])
        for obj in _definitions(case):
            for rule in jcs_admit_path.RULES:
                assert reader.digest(obj, rule) == reader.digest(obj, rule, rfc8785.dumps), (
                    row["id"],
                    rule,
                )


@pytest.mark.parametrize(
    "number",
    [
        0.01,
        1e-7,
        1e-6,
        0.000001234,
        123456789.125,
        5e-324,
        4.35,
        0.1 + 0.2,
        1.5e-10,
        2.5,
        1e21,
        1e22,
        123456789012345680000.0,
        -0.5,
        -1e-9,
        9007199254740991.0,
        0.0,
        -0.0,
        10000.0,
    ],
)
def test_number_text_is_the_ecmascript_form(number: float) -> None:
    assert reader.number_text(number).encode() == rfc8785.dumps([number])[1:-1]


def test_a_missing_member_and_a_changed_value_do_not_collide() -> None:
    assert reader.digest({"a": 1}) != reader.digest({"a": 1, "b": None})
    assert reader.digest({"a": [1, 2]}) != reader.digest({"a": [2, 1]})
    assert reader.digest({"a": 1, "b": 2}) == reader.digest({"b": 2, "a": 1})


# ---- the jcs-admit path, against a probe that follows its contract


def _stub(tmp_path: Path, number_rule: bool) -> list[str]:
    script = tmp_path / "probe.py"
    script.write_text(
        "import base64, json, sys\n"
        f"sys.path.insert(0, {str(ROOT.parents[1] / 'packaging')!r})\n"
        "from agent_evidence_vectors import definitiondigest as r\n"
        "for document in sys.stdin.read().splitlines():\n"
        "    value = json.loads(document)\n"
        "    ok = r.in_domain(value)\n"
        f"    body = r.canonical_bytes(value) if {number_rule!r} else r.literal_bytes(value)\n"
        "    plain = 'OK ' + base64.b64encode(body).decode()\n"
        "    print(plain + '\\t' + (plain if ok else 'ERR UnsafeInteger'))\n",
        encoding="utf-8",
    )
    return [sys.executable, str(script)]


def test_the_jcs_admit_path_agrees_when_the_probe_follows_the_number_rule(tmp_path: Path) -> None:
    answered, errors = jcs_admit_path.check(_stub(tmp_path, number_rule=True))
    assert errors == []
    assert answered > len(MANIFEST["vectors"])


def test_the_jcs_admit_path_disagrees_on_ten_thousand_when_the_number_rule_is_removed(
    tmp_path: Path,
) -> None:
    answered, errors = jcs_admit_path.check(_stub(tmp_path, number_rule=False))
    assert answered
    assert any(error.startswith("pair-control-number-form:") for error in errors), errors


def test_the_jcs_admit_path_refuses_a_probe_that_gives_a_line_short(tmp_path: Path) -> None:
    script = tmp_path / "short.py"
    script.write_text("print('OK e30=\\tOK e30=')\n", encoding="utf-8")
    with pytest.raises(RuntimeError):
        jcs_admit_path.check([sys.executable, str(script)])
    assert jcs_admit_path.main(["--probe", f"{sys.executable} {script}"]) == 2


def test_the_jcs_admit_probe_runs_in_the_directory_it_is_given(tmp_path: Path) -> None:
    here = tmp_path / "probe-dir"
    here.mkdir()
    script = tmp_path / "where.py"
    script.write_text(
        "import os, sys\n"
        "sys.stdin.read()\n"
        f"here = os.getcwd() == {str(here.resolve())!r}\n"
        "print('OK e30=\\tOK e30=' if here else 'ERR dir\\tERR dir')\n",
        encoding="utf-8",
    )
    elsewhere = jcs_admit_path.run_probe([sys.executable, str(script)], ["{}"], tmp_path)
    assert elsewhere == {"{}": ("ERR dir", "ERR dir")}
    assert jcs_admit_path.run_probe([sys.executable, str(script)], ["{}"], here) == {
        "{}": ("OK e30=", "OK e30=")
    }


def test_the_jcs_admit_number_domain_must_match_the_reader(tmp_path: Path) -> None:
    script = tmp_path / "lax.py"
    script.write_text(
        "import base64, json, sys\n"
        f"sys.path.insert(0, {str(ROOT.parents[1] / 'packaging')!r})\n"
        "from agent_evidence_vectors import definitiondigest as r\n"
        "for d in sys.stdin.read().splitlines():\n"
        "    p = 'OK ' + base64.b64encode(r.canonical_bytes(json.loads(d))).decode()\n"
        "    print(p + '\\t' + p)\n",
        encoding="utf-8",
    )
    answered, errors = jcs_admit_path.check([sys.executable, str(script)])
    assert answered and any(error.startswith("number domain:") for error in errors)


# ---- a faulty reader for each defect class must fail a case


def _deep(value: Any, change: Callable[[str], str]) -> Any:
    if isinstance(value, str):
        return change(value)
    if isinstance(value, list):
        return [_deep(item, change) for item in value]
    if isinstance(value, dict):
        return {change(key): _deep(item, change) for key, item in value.items()}
    return value


def _failing(monkeypatch: pytest.MonkeyPatch, **patches: Any) -> set[str]:
    for name, value in patches.items():
        monkeypatch.setattr(reader, name, value)
    _, errors = reader.check(None, ROOT)
    return {error.split(":", 1)[0] for error in errors}


def _faulty_preimage(
    change: Callable[[dict[str, Any]], Any],
) -> Callable[[dict[str, Any], str], Any]:
    original = reader.preimage

    def preimage(obj: dict[str, Any], profile: str) -> Any:
        return change(obj) if profile == "whole" else original(obj, profile)

    return preimage


def _without_tag_characters(text: str) -> str:
    return "".join(char for char in text if not 0xE0000 <= ord(char) <= 0xE007F)


def _faults() -> dict[str, tuple[Callable[[], dict[str, Any]], set[str]]]:
    original_canon = reader.canonical_bytes
    original_pre = reader.preimage
    return {
        "drops the top-level _meta": (
            lambda: {
                "preimage": _faulty_preimage(lambda o: {k: v for k, v in o.items() if k != "_meta"})
            },
            {
                "pair-apps-visibility-widened-to-model",
                "pair-apps-ui-resource-swapped",
                "digest-app-tool-with-top-level-meta",
            },
        ),
        "hashes a six-field list": (
            lambda: {"preimage": _faulty_preimage(lambda o: original_pre(o, "six-field-list"))},
            {"digest-tool", "pair-execution-added", "pair-unknown-member-added"},
        ),
        "keeps insertion order": (
            lambda: {"member_order": lambda keys: list(keys)},
            {"digest-tool", "pair-control-member-order"},
        ),
        "sorts members by code point": (
            lambda: {"member_order": lambda keys: sorted(keys)},
            {"digest-tool-non-bmp-key-order"},
        ),
        "has no number domain": (
            lambda: {"in_domain": lambda value: True},
            {
                "digest-tool-number-at-limit",
                "digest-tool-number-negative-limit",
                "digest-tool-number-1e20",
            },
        ),
        "keeps the number literal": (
            lambda: {"number_text": lambda value: json.dumps(value)},
            {"pair-control-number-form"},
        ),
        "normalizes strings to NFC first": (
            lambda: {
                "canonical_bytes": lambda v: original_canon(
                    _deep(v, lambda s: unicodedata.normalize("NFC", s))
                )
            },
            {"pair-description-composed-vs-decomposed"},
        ),
        "strips invisible TAG characters first": (
            lambda: {
                "canonical_bytes": lambda v: original_canon(_deep(v, _without_tag_characters))
            },
            {"pair-description-invisible-tag-characters"},
        ),
        "trusts the first page": (
            lambda: {"listing_complete": lambda pages: True},
            {"listing-one-page-of-two"},
        ),
        "picks the first of two names": (
            lambda: {"pick_named": lambda named: named[0]},
            {"listing-duplicate-name"},
        ),
    }


@pytest.mark.parametrize("fault", sorted(_faults()))
def test_a_faulty_reader_fails_the_case_that_forces_the_rule(
    fault: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    patches, must_fail = _faults()[fault]
    failing = _failing(monkeypatch, **patches())
    assert must_fail <= failing, (fault, sorted(must_fail - failing))


def test_every_listing_decision_is_reachable_and_a_case_names_it() -> None:
    decisions = {
        row["expected"]["decision"] for row in MANIFEST["vectors"] if row["kind"] == "listing"
    }
    assert decisions == {"match", "not_established", "absent"}
    assert {row["expected"]["decision"] for row in MANIFEST["vectors"]} >= {
        "digest",
        "no_digest",
        "match",
        "changed",
        "not_established",
        "absent",
    }
