"""The corpus regenerates byte for byte, every rule is load-bearing, every use case has an
accepted and a refused case, and a verifier missing any one rule is caught."""

from __future__ import annotations

import importlib.util
import json
import shutil
import sys
from pathlib import Path
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT.parents[1] / "packaging"))

from agent_evidence_vectors import authoritydispatch  # noqa: E402
from agent_evidence_vectors import x402identityusecases as reader  # noqa: E402


def _load(name: str, path: Path):  # type: ignore[no-untyped-def]
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


generator = _load("x402_identity_use_cases_generator", ROOT / "gen_vectors.py")
mutation = _load("x402_identity_use_cases_mutation", ROOT / "mutation_check.py")
ISSUES = {8, 13, 25}


def _entries() -> list[dict[str, Any]]:
    manifest = json.loads((ROOT / "MANIFEST.json").read_text(encoding="utf-8"))
    entries: list[dict[str, Any]] = manifest["vectors"]
    return entries


def _stub(tmp_path: Path, skip: tuple[str, ...]) -> str:
    script = tmp_path / "stub.py"
    script.write_text(
        "import json, sys\n"
        f"sys.path.insert(0, {str(ROOT.parents[1] / 'packaging')!r})\n"
        "from pathlib import Path\n"
        "from agent_evidence_vectors import x402identityusecases as m\n"
        f"answer = m.verify(Path(sys.argv[1]), frozenset({skip!r}))\n"
        "print(json.dumps(answer))\n"
        "sys.exit(m.EXIT_FOR[answer['decision']])\n",
        encoding="ascii",
    )
    return f"{sys.executable} {script}"


class TestX402IdentityWgUseCases:
    class TestPassingCases:
        def test_regeneration_is_byte_identical(self, tmp_path: Path) -> None:
            generator.generate(tmp_path)
            committed = {
                p.relative_to(ROOT): p.read_bytes()
                for p in [ROOT / "MANIFEST.json", ROOT / "INDEX.md", *(ROOT / "cases").rglob("*")]
                if p.is_file()
            }
            regenerated = {
                p.relative_to(tmp_path): p.read_bytes() for p in tmp_path.rglob("*") if p.is_file()
            }
            assert regenerated == committed

        def test_reference_reader_agrees_with_every_case(self) -> None:
            answered, errors = reader.check()
            assert errors == []
            assert answered == len(generator.cases())

        def test_external_contract_agrees(self, tmp_path: Path) -> None:
            answered, errors = reader.check(_stub(tmp_path, ()))
            assert errors == []
            assert answered == len(generator.cases())

        def test_every_use_case_has_an_accepted_and_a_refused_case(self) -> None:
            for issue in ISSUES:
                decisions = {e["expected"]["decision"] for e in _entries() if e["issue"] == issue}
                assert "accepted" in decisions, issue
                assert decisions - {"accepted"}, issue
            assert {e["issue"] for e in _entries()} == ISSUES

        def test_every_non_accepted_member_names_an_accepted_twin_of_its_kind(self) -> None:
            by_id = {e["id"]: e for e in _entries()}
            for entry in _entries():
                if entry["expected"]["decision"] == "accepted":
                    continue
                twin = by_id[entry["twin"]]
                assert twin["expected"]["decision"] == "accepted"
                assert twin["kind"] == entry["kind"]

        def test_every_case_quotes_its_issue(self) -> None:
            for entry in _entries():
                assert entry["sentence"].isascii() and len(entry["sentence"]) > 20
                assert entry["kind"] in reader.KINDS

        def test_indeterminate_is_absence_and_rejected_is_contradiction(self) -> None:
            seen = {
                e["expected"]["reason"]
                for e in _entries()
                if e["expected"]["decision"] == "indeterminate"
            }
            assert seen == reader.INDETERMINATE_RULES

        def test_corpus_digest_recomputes_from_files(self) -> None:
            manifest = json.loads((ROOT / "MANIFEST.json").read_text(encoding="utf-8"))
            assert generator.corpus_digest(manifest, str(ROOT)) == manifest["corpusDigest"]

        def test_the_authority_rules_are_decided_by_the_authority_reader(self) -> None:
            case = ROOT / "cases" / "order-grant-revoked-before-transaction"
            direct = authoritydispatch.verify(case / "authority.json")
            assert direct == {"decision": "deny", "reason": "grant_revoked"}
            assert reader.verify(case / "case.json") == {
                "decision": "rejected",
                "reason": "grant_revoked",
            }

        def test_a_revocation_after_the_order_does_not_refuse_it(self) -> None:
            case = ROOT / "cases" / "order-authority-holds-at-transaction"
            authority = json.loads((case / "authority.json").read_text(encoding="utf-8"))
            revoked = authority["authorityEvidence"]["revokedGrants"]
            assert revoked and revoked[0]["revokedAt"] > authority["decisionTime"]
            assert reader.verify(case / "case.json")["decision"] == "accepted"

        @pytest.mark.parametrize(
            ("name", "code"),
            [
                ("pair-one-attestation", 0),
                ("pair-record-edited", 1),
                ("pair-revocation-state-absent", 2),
            ],
        )
        def test_single_case_exit_code_follows_the_decision(self, name: str, code: int) -> None:
            assert reader.main([str(ROOT / "cases" / name / "case.json"), "--json"]) == code

    class TestFailingCases:
        @pytest.mark.parametrize("rule", reader.RULES)
        def test_a_mutant_verifier_missing_one_rule_is_caught(
            self, tmp_path: Path, rule: str
        ) -> None:
            _, errors = reader.check(_stub(tmp_path, (rule,)))
            assert errors, f"a verifier without {rule} passed the whole corpus"

        def test_every_rule_is_load_bearing(self) -> None:
            assert mutation.sweep() == []

        def test_a_verifier_that_refuses_everything_fails_the_accepted_cases(
            self, tmp_path: Path
        ) -> None:
            script = tmp_path / "refuse.py"
            script.write_text(
                'import json, sys\nprint(json.dumps({"decision": "rejected", '
                '"reason": "record_digest_mismatch"}))\nsys.exit(1)\n',
                encoding="ascii",
            )
            _, errors = reader.check(f"{sys.executable} {script}")
            accepted = {e["id"] for e in _entries() if e["expected"]["decision"] == "accepted"}
            assert accepted <= {error.split(":", 1)[0] for error in errors}

        def test_missing_verifier_does_not_count_as_answered(self, tmp_path: Path) -> None:
            answered, errors = reader.check(str(tmp_path / "no-such-verifier"))
            assert answered == 0
            assert all("verifier did not run" in error for error in errors)

        def test_an_unknown_kind_is_refused(self, tmp_path: Path) -> None:
            case = tmp_path / "case.json"
            case.write_text('{"kind": "other"}', encoding="utf-8")
            assert reader.verify(case) == {"decision": "rejected", "reason": "kind_unknown"}

        def test_a_tampered_case_is_refused(self, tmp_path: Path) -> None:
            work = tmp_path / "copy"
            shutil.copytree(ROOT, work, ignore=shutil.ignore_patterns("__pycache__", "tests"))
            target = work / "cases" / "pair-one-attestation" / "case.json"
            target.write_text(target.read_text(encoding="utf-8") + " ", encoding="utf-8")
            _, errors = reader.check(root=work)
            assert "pair-one-attestation: fixture digest mismatch" in errors
