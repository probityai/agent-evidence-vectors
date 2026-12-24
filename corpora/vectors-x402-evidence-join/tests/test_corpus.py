"""The corpus regenerates byte for byte, every rule is load-bearing, and a verifier
missing any one rule (a mutant) is caught by the corpus."""

from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT.parents[1] / "packaging"))

from agent_evidence_vectors import x402join  # noqa: E402


def _load(name: str, path: Path):  # type: ignore[no-untyped-def]
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


generator = _load("x402join_generator", ROOT / "gen_vectors.py")
mutation = _load("x402join_mutation", ROOT / "mutation_check.py")


def _stub(tmp_path: Path, skip: tuple[str, ...]) -> str:
    script = tmp_path / "stub.py"
    script.write_text(
        "import json, sys\n"
        f"sys.path.insert(0, {str(ROOT.parents[1] / 'packaging')!r})\n"
        "from pathlib import Path\n"
        "from agent_evidence_vectors import x402join as m\n"
        f"answer = m.verify(Path(sys.argv[1]), frozenset({skip!r}))\n"
        "print(json.dumps(answer))\n"
        "sys.exit(m.EXIT_FOR[answer['decision']])\n",
        encoding="ascii",
    )
    return f"{sys.executable} {script}"


def test_regeneration_is_byte_identical(tmp_path: Path) -> None:
    generator.generate(tmp_path)
    committed = {
        p.relative_to(ROOT): p.read_bytes()
        for p in [
            ROOT / "MANIFEST.json",
            ROOT / "INDEX.md",
            ROOT / "profile.json",
            *(ROOT / "cases").rglob("*"),
        ]
        if p.is_file()
    }
    regenerated = {
        p.relative_to(tmp_path): p.read_bytes() for p in tmp_path.rglob("*") if p.is_file()
    }
    assert regenerated == committed


def test_reference_reader_agrees_with_every_case() -> None:
    answered, errors = x402join.check()
    assert errors == []
    assert answered == len(generator.MEMBERS)


def test_external_contract_agrees(tmp_path: Path) -> None:
    answered, errors = x402join.check(_stub(tmp_path, ()))
    assert errors == []
    assert answered == len(generator.MEMBERS)


@pytest.mark.parametrize("rule", x402join.RULES)
def test_a_mutant_verifier_missing_one_rule_is_caught(tmp_path: Path, rule: str) -> None:
    _, errors = x402join.check(_stub(tmp_path, (rule,)))
    assert errors, f"a verifier without {rule} passed the whole corpus"
    assert any(e.split(":", 1)[0] for e in errors)


def test_every_rule_is_load_bearing() -> None:
    assert mutation.sweep() == []


def test_every_non_accepted_member_names_an_accepted_twin() -> None:
    entries = json.loads((ROOT / "MANIFEST.json").read_text())["vectors"]
    accepted = {e["id"] for e in entries if e["expected"]["decision"] == "accepted"}
    assert accepted
    for e in entries:
        if e["expected"]["decision"] != "accepted":
            assert e["twin"] in accepted
    reasons = {e["expected"]["reason"] for e in entries if e["expected"]["decision"] != "accepted"}
    assert reasons == set(x402join.RULES)


def test_indeterminate_is_absence_and_rejected_is_contradiction() -> None:
    entries = json.loads((ROOT / "MANIFEST.json").read_text())["vectors"]
    indeterminate = {
        e["expected"]["reason"] for e in entries if e["expected"]["decision"] == "indeterminate"
    }
    assert indeterminate == x402join.INDETERMINATE_RULES


def test_an_unevaluated_fulfilment_is_visible_and_does_not_block() -> None:
    case = json.loads((ROOT / "cases" / "evm-exact-join" / "case.json").read_text())
    assert case["fulfilment"] == {"evaluated": False}
    assert x402join.decide(case)["decision"] == x402join.ACCEPTED


@pytest.mark.parametrize(
    ("name", "code"),
    [("evm-exact-join", 0), ("amount-short", 1), ("facilitator-only-settlement", 2)],
)
def test_single_case_exit_code_follows_the_decision(name: str, code: int) -> None:
    assert x402join.main([str(ROOT / "cases" / name / "case.json"), "--json"]) == code


def test_corpus_digest_recomputes_from_files() -> None:
    manifest = json.loads((ROOT / "MANIFEST.json").read_text())
    assert generator.corpus_digest(manifest, str(ROOT)) == manifest["corpusDigest"]


def test_a_tampered_case_is_refused(tmp_path: Path) -> None:
    import shutil

    work = tmp_path / "copy"
    shutil.copytree(ROOT, work, ignore=shutil.ignore_patterns("__pycache__", "tests"))
    target = next((work / "cases").iterdir()) / "case.json"
    target.write_text(target.read_text() + " ", encoding="utf-8")
    _, errors = x402join.check(root=work)
    assert errors


def _skipping_stub(
    tmp_path: Path, skipped: tuple[str, ...], *, reason: str = "", exit_code: int = 3
) -> str:
    """A verifier that does not evaluate ``skipped``: where one of them decides the case it
    answers ``not_evaluated`` naming that rule (or ``reason``), else the reference answer."""
    script = tmp_path / "skipping_stub.py"
    script.write_text(
        "import json, sys\n"
        f"sys.path.insert(0, {str(ROOT.parents[1] / 'packaging')!r})\n"
        "from pathlib import Path\n"
        "from agent_evidence_vectors import x402join as m\n"
        "answer = m.verify(Path(sys.argv[1]))\n"
        f"if answer['reason'] in {skipped!r}:\n"
        f"    answer = {{'decision': m.NOT_EVALUATED, 'reason': {reason!r} or answer['reason']}}\n"
        f"    print(json.dumps(answer))\n"
        f"    sys.exit({exit_code})\n"
        "print(json.dumps(answer))\n"
        "sys.exit(m.EXIT_FOR[answer['decision']])\n",
        encoding="ascii",
    )
    return f"{sys.executable} {script}"


def _members_decided_by(rules: tuple[str, ...]) -> list[tuple[str, str]]:
    entries = json.loads((ROOT / "MANIFEST.json").read_text())["vectors"]
    return [(e["id"], e["expected"]["reason"]) for e in entries if e["expected"]["reason"] in rules]


@pytest.mark.parametrize(
    "skipped",
    [
        ("seller_key_not_domain_bound",),
        ("receipt_offer_unbound", "settlement_conflict", "fulfilment_not_met"),
    ],
)
def test_not_evaluated_is_its_own_column(tmp_path: Path, skipped: tuple[str, ...]) -> None:
    tally = x402join.score(_skipping_stub(tmp_path, skipped))
    expected = _members_decided_by(skipped)
    assert expected
    assert tally.errors == []
    assert sorted(tally.not_evaluated) == sorted(expected)
    assert tally.answered == len(generator.MEMBERS)
    assert tally.agree == len(generator.MEMBERS) - len(expected)


def test_not_evaluated_is_not_a_disagreement_for_check(tmp_path: Path) -> None:
    answered, errors = x402join.check(_skipping_stub(tmp_path, ("payer_not_authorization_signer",)))
    assert errors == []
    assert answered == len(generator.MEMBERS)


def test_not_evaluated_on_an_accepted_member_counts_as_not_evaluated(tmp_path: Path) -> None:
    tally = x402join.score(
        _skipping_stub(tmp_path, (x402join.ACCEPT_REASON,), reason="fulfilment_not_met")
    )
    accepted = _members_decided_by((x402join.ACCEPT_REASON,))
    assert tally.errors == []
    assert sorted(tally.not_evaluated) == sorted(
        (name, "fulfilment_not_met") for name, _ in accepted
    )


def test_not_evaluated_must_name_a_rule_of_the_suite(tmp_path: Path) -> None:
    tally = x402join.score(
        _skipping_stub(tmp_path, ("amount_not_offer_amount",), reason="no_such_rule")
    )
    assert tally.not_evaluated == []
    assert tally.errors == [
        f"amount-short: not_evaluated names 'no_such_rule', which is not a rule of {x402join.SUITE}"
    ]


def test_not_evaluated_exit_must_match_its_decision(tmp_path: Path) -> None:
    tally = x402join.score(_skipping_stub(tmp_path, ("amount_not_offer_amount",), exit_code=2))
    assert tally.not_evaluated == []
    assert tally.errors == ["amount-short: exit 2 disagrees with decision not_evaluated"]


def test_the_report_and_the_exit_carry_not_evaluated(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    verifier = _skipping_stub(tmp_path, ("delivery_digest_mismatch",))
    report_path = tmp_path / "report.json"
    code = x402join.run(str(ROOT), verifier.split(), str(report_path), "test")
    report = json.loads(report_path.read_text())
    total = len(generator.MEMBERS)
    assert code == 1
    assert report["totals"]["agree"] == report["totals"]["conform"] == total - 1
    assert report["totals"]["disagree"] == report["totals"]["fail"] == 0
    assert report["totals"]["notEvaluated"] == 1
    assert report["notEvaluated"] == [
        {"id": "delivered-body-differs", "rule": "delivery_digest_mismatch"}
    ]
    out = capsys.readouterr().out
    assert "delivered-body-differs: not evaluated, skipped delivery_digest_mismatch" in out
    assert f"{total - 1} agree, 0 disagree, 1 not evaluated" in out
    assert x402join.main(["--verifier", verifier]) == 1
    assert f"answered {total} of {total} cases: {total - 1} agree, 0 disagree, 1 not evaluated" in (
        capsys.readouterr().out
    )


def test_the_reference_reader_never_answers_not_evaluated(
    capsys: pytest.CaptureFixture[str],
) -> None:
    tally = x402join.score()
    assert tally.not_evaluated == []
    assert tally.agree == len(generator.MEMBERS)
    assert x402join.main([]) == 0
    total = len(generator.MEMBERS)
    assert f"answered {total} of {total} cases: {total} agree, 0 disagree, 0 not evaluated" in (
        capsys.readouterr().out
    )
