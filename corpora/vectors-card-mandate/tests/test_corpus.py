"""The card mandate corpus regenerates, forces every check at its boundary, and
never lets an open or unreadable case read as accepted."""

from __future__ import annotations

import importlib.util
import json
import shutil
import sys
from pathlib import Path
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[1]


def _load(name: str, path: Path):  # type: ignore[no-untyped-def]
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


corpus = _load("card_mandate_corpus", ROOT / "check_vectors.py")
generator = _load("card_mandate_generator", ROOT / "gen_vectors.py")
from agent_evidence_vectors import cardmandate  # noqa: E402

NOT_ACCEPTED = {"reference-unresolved", "malformed-amount-number", "malformed-digest-absent"}
CONTROLS = {c.id for c in generator.cases() if c.decision == cardmandate.ACCEPT}


def _manifest() -> dict[str, Any]:
    manifest: dict[str, Any] = json.loads((ROOT / "MANIFEST.json").read_text(encoding="utf-8"))
    return manifest


def _failed(errors: list[str]) -> set[str]:
    return {error.split(":", 1)[0] for error in errors}


def _answering(tmp_path: Path, decision: str, reason: str) -> str:
    script = tmp_path / f"{decision}.py"
    script.write_text(
        "import json, sys\n"
        f"print(json.dumps({{'decision': {decision!r}, 'reason': {reason!r}}}))\n"
        f"sys.exit({cardmandate.EXIT_FOR[decision]})\n", encoding="ascii")
    return f"{sys.executable} {script}"


def _reference_stub(tmp_path: Path) -> str:
    script = tmp_path / "reference.py"
    script.write_text(
        "import json, sys\n"
        f"sys.path.insert(0, {str(ROOT.parents[1] / 'packaging')!r})\n"
        "from pathlib import Path\n"
        "from agent_evidence_vectors import cardmandate as m\n"
        "answer = m.verify(Path(sys.argv[1]))\n"
        "print(json.dumps(answer))\n"
        "sys.exit(m.EXIT_FOR[answer['decision']])\n", encoding="ascii")
    return f"{sys.executable} {script}"


class TestCardMandateCorpus:
    class TestPassingCases:
        def test_regeneration_is_byte_identical(self, tmp_path: Path) -> None:
            generator.generate(tmp_path)
            committed = {p.relative_to(ROOT): p.read_bytes()
                         for p in [ROOT / "MANIFEST.json", *(ROOT / "cases").rglob("*")]
                         if p.is_file()}
            regenerated = {p.relative_to(tmp_path): p.read_bytes()
                           for p in tmp_path.rglob("*") if p.is_file()}
            assert regenerated == committed

        def test_reference_reader_agrees_with_every_case(self) -> None:
            answered, errors = corpus.check()
            assert errors == []
            assert answered == len(generator.cases())

        def test_contract_names_the_member_file_a_verifier_is_handed(self) -> None:
            """The oracle verifier reads the member file's name from the second word."""
            words = _manifest()["verifierContract"].split()
            assert words[:2] == ["verifier", "case.json"]
            assert words[2] == "--json;"

        def test_corpus_digest_recomputes_from_the_files(self) -> None:
            manifest = _manifest()
            assert generator.corpus_digest(manifest, str(ROOT)) == manifest["corpusDigest"]

        def test_corpus_digest_refuses_a_changed_case(self, tmp_path: Path) -> None:
            copied = tmp_path / "corpus"
            shutil.copytree(ROOT, copied, ignore=shutil.ignore_patterns("tests", "__pycache__"))
            (copied / "cases" / ACCEPTED / "case.json").write_bytes(b"{}")
            with pytest.raises(ValueError, match="file digest mismatch"):
                generator.corpus_digest(_manifest(), str(copied))

        def test_corpus_digest_refuses_an_added_file(self, tmp_path: Path) -> None:
            copied = tmp_path / "corpus"
            shutil.copytree(ROOT, copied, ignore=shutil.ignore_patterns("tests", "__pycache__"))
            (copied / "cases" / ACCEPTED / "extra.json").write_bytes(b"{}")
            with pytest.raises(ValueError, match="file set changed"):
                generator.corpus_digest(_manifest(), str(copied))

        def test_reference_reader_through_the_external_contract(self, tmp_path: Path) -> None:
            answered, errors = corpus.check(_reference_stub(tmp_path))
            assert errors == []
            assert answered == len(generator.cases())

        def test_every_code_appears_and_in_the_draft_order(self) -> None:
            reasons = {v["expected"]["reason"] for v in _manifest()["vectors"]}
            assert set(cardmandate.CHECKS) <= reasons
            assert cardmandate.MANDATE_CHECKS == (
                "card_mandate_unsupported", "card_mandate_unavailable", "card_mandate_invalid",
                "card_mandate_digest_mismatch", "card_mandate_merchant_mismatch",
                "card_mandate_exceeded", "card_mandate_expired")

        def test_every_refusal_names_an_accepted_twin(self) -> None:
            rows = _manifest()["vectors"]
            accepted = {r["id"] for r in rows if r["expected"]["decision"] == "accept"}
            refused = [r for r in rows if r["expected"]["decision"] != "accept"]
            assert refused and all(r["twin"] in accepted for r in refused)

        def test_retry_is_only_the_unavailable_code(self) -> None:
            for row in _manifest()["vectors"]:
                expected = row["expected"]
                assert (expected["decision"] == "retry") == (
                    expected["reason"] == "card_mandate_unavailable"), row["id"]

        def test_instants_compare_as_instants_across_zones(self) -> None:
            at_expiry = cardmandate.parse_time("2026-12-01T08:00:00.000000500-05:00")
            assert at_expiry == cardmandate.parse_time(generator.EXPIRES)

    class TestFailingCases:
        @pytest.mark.parametrize("name", cardmandate.CHECKS)
        def test_every_check_is_forced_by_some_case(self, name: str) -> None:
            _, errors = corpus.check(skip=frozenset({name}))
            assert errors, f"switching off {name} changed no verdict"

        def test_limit_mutated_to_exclude_the_limit_is_caught(
            self, monkeypatch: pytest.MonkeyPatch
        ) -> None:
            monkeypatch.setattr(cardmandate, "over_limit", lambda amount, limit: amount >= limit)
            _, errors = corpus.check()
            assert {"accept-amount-at-limit", "accept-capture-after-mandate-expiry"} <= _failed(
                errors)

        def test_limit_mutated_to_admit_one_unit_over_is_caught(
            self, monkeypatch: pytest.MonkeyPatch
        ) -> None:
            monkeypatch.setattr(cardmandate, "over_limit", lambda amount, limit: amount > limit + 1)
            _, errors = corpus.check()
            assert {"amount-one-unit-over", "capture-over-hold"} <= _failed(errors)

        def test_expiry_mutated_to_admit_the_expiry_instant_is_caught(
            self, monkeypatch: pytest.MonkeyPatch
        ) -> None:
            monkeypatch.setattr(
                cardmandate, "at_or_after", lambda instant, expiry: instant > expiry
            )
            _, errors = corpus.check()
            assert "authorized-at-expiry" in _failed(errors)

        def test_expiry_read_at_microseconds_is_caught(
            self, monkeypatch: pytest.MonkeyPatch
        ) -> None:
            exact = cardmandate.parse_time

            def truncated(text: str) -> int | None:
                value = exact(text)
                return None if value is None else value - value % 1000

            monkeypatch.setattr(cardmandate, "parse_time", truncated)
            _, errors = corpus.check()
            assert "accept-last-nanosecond" in _failed(errors)

        def test_verifier_that_accepts_everything_fails_the_open_and_unreadable_cases(
            self, tmp_path: Path
        ) -> None:
            _, errors = corpus.check(_answering(tmp_path, "accept", "authorized"))
            assert NOT_ACCEPTED <= _failed(errors)

        def test_verifier_that_refuses_everything_fails_the_controls(
            self, tmp_path: Path
        ) -> None:
            _, errors = corpus.check(_answering(tmp_path, "refuse", "card_mandate_invalid"))
            assert _failed(errors) >= CONTROLS

        def test_retry_answered_with_a_success_exit_is_refused(self, tmp_path: Path) -> None:
            script = tmp_path / "lying.py"
            script.write_text('import json\nprint(json.dumps({"decision": "retry", '
                              '"reason": "card_mandate_unavailable"}))\n', encoding="ascii")
            _, errors = corpus.check(f"{sys.executable} {script}")
            assert any("exit 0 disagrees with decision retry" in e for e in errors)

        def test_missing_verifier_does_not_count_as_answered(self, tmp_path: Path) -> None:
            answered, errors = corpus.check(str(tmp_path / "no-such-verifier"))
            assert answered == 0
            assert all("verifier did not run" in error for error in errors)

        def test_mutated_fixture_is_refused(self, tmp_path: Path) -> None:
            copied = tmp_path / "corpus"
            shutil.copytree(ROOT, copied, ignore=shutil.ignore_patterns("tests", "__pycache__"))
            (copied / "cases" / ACCEPTED / "case.json").write_bytes(b"{}")
            _, errors = corpus.check(root=copied)
            assert f"{ACCEPTED}: case.json does not match its manifest digest" in errors

        @pytest.mark.parametrize("body", [b"{", b"\xff\xfe", b"[]", b'{"a": 1, "a": 2}'])
        def test_unreadable_bytes_are_never_accepted(self, tmp_path: Path, body: bytes) -> None:
            path = tmp_path / "case.json"
            path.write_bytes(body)
            assert cardmandate.verify(path) == {"decision": "unreadable",
                                                "reason": "record_malformed"}


ACCEPTED = generator.ACCEPTED
