"""The corpus regenerates byte for byte, every rule is load-bearing, every use case has an
accepted and a refused case, and a verifier missing any one rule is caught."""

from __future__ import annotations

import hashlib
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
perturbations = _load("x402_identity_use_cases_perturbations", ROOT / "perturbations.py")
ISSUES = {8, 13, 25}

_PAIR, _ORDER, _DEMO = (
    "pair-one-attestation",
    "order-authority-holds-at-transaction",
    "demonstration-independent-and-complete",
)
# The decisions of the specification (D8, D13, D25 and D-ABS): member, issue, decision, reason,
# twin. Written here, never read from the manifest, so the manifest is held to it.
SPEC_TABLE = (
    ("pair-one-attestation", 8, "accepted", "pair_joins", None),
    ("pair-jti-differs", 8, "rejected", "attestation_not_shared", _PAIR),
    ("pair-verifying-key-differs", 8, "rejected", "attestation_not_shared", _PAIR),
    ("pair-record-edited", 8, "rejected", "record_digest_mismatch", _PAIR),
    ("pair-revocation-checked-after-action", 8, "rejected", "status_read_after_transaction", _PAIR),
    ("pair-revocation-state-absent", 8, "indeterminate", "decision_field_missing", _PAIR),
    ("order-authority-holds-at-transaction", 13, "accepted", "authority_held_at_transaction", None),
    ("order-grant-revoked-before-transaction", 13, "rejected", "grant_revoked", _ORDER),
    ("order-status-read-at-dispute", 13, "rejected", "status_read_after_transaction", _ORDER),
    ("order-link-verified-at-dispute", 13, "rejected", "status_read_after_transaction", _ORDER),
    ("order-authorizer-left-before", 13, "rejected", "authorizer_left_before_transaction", _ORDER),
    ("order-chain-names-no-business", 13, "rejected", "chain_root_not_business", _ORDER),
    ("order-grant-expired-before-transaction", 13, "rejected", "grant_expired", _ORDER),
    ("order-status-evidence-stale", 13, "rejected", "authority_evidence_stale", _ORDER),
    ("order-agent-scope-exceeds-person", 13, "rejected", "scope_amplified", _ORDER),
    ("order-bytes-differ-from-approval", 13, "rejected", "dispatch_not_approved", _ORDER),
    (
        "order-signing-key-expired-before-signing",
        13,
        "rejected",
        "key_not_valid_at_signing",
        _ORDER,
    ),
    ("order-employment-record-absent", 13, "indeterminate", "employment_record_absent", _ORDER),
    ("order-key-history-absent", 13, "indeterminate", "key_history_absent", _ORDER),
    ("order-link-verification-absent", 13, "indeterminate", "chain_link_validity_missing", _ORDER),
    ("demonstration-independent-and-complete", 25, "accepted", "demonstration_holds", None),
    ("demonstration-order-only-stated", 25, "accepted", "demonstration_holds", None),
    (
        "demonstration-completeness-by-counterparty",
        25,
        "rejected",
        "completeness_committed_by_party",
        _DEMO,
    ),
    ("demonstration-binding-unmarked", 25, "rejected", "binding_basis_unmarked", _DEMO),
    (
        "demonstration-state-read-after-transaction",
        25,
        "rejected",
        "status_read_after_transaction",
        _DEMO,
    ),
    ("demonstration-claim-time-absent", 25, "indeterminate", "claim_time_missing", _DEMO),
    (
        "demonstration-issuer-signed-only",
        25,
        "indeterminate",
        "identity_claim_issuer_signed_only",
        _DEMO,
    ),
    (
        "demonstration-completeness-uncommitted",
        25,
        "indeterminate",
        "completeness_commitment_absent",
        _DEMO,
    ),
    (
        "demonstration-legal-identity-key-only",
        25,
        "indeterminate",
        "legal_identity_unresolved",
        _DEMO,
    ),
)
STATUS_MEMBERS = (
    "pair-revocation-checked-after-action",
    "order-status-read-at-dispute",
    "order-link-verified-at-dispute",
    "demonstration-state-read-after-transaction",
)
AUTHORITY_MEMBERS = {
    "order-grant-revoked-before-transaction": "grant_revoked",
    "order-grant-expired-before-transaction": "grant_expired",
    "order-status-evidence-stale": "authority_evidence_stale",
    "order-agent-scope-exceeds-person": "scope_amplified",
    "order-bytes-differ-from-approval": "dispatch_not_approved",
}
# Every group of the shared table is read by a named test; the table test holds this set.
GROUPS = {
    "party-case",
    "party-space",
    "legal-blank",
    "time-space",
    "time-grammar",
    "equal-instants",
    "first-rule",
    "repeated-member",
    "repeat-reorder",
    "malformed-shape",
    "bool",
    "authority-unreadable",
    "status-moved",
    "claim-time",
    "employment",
    "hop-signature",
    "chain-prefix",
    "digest",
    "r3-a",
    "r3-b",
    "r3-c",
    "r3-d",
    "r3-e",
    "r3-f",
    "r3-g",
    "r3-h",
    "r3-i",
    "r3-j",
    "r3-m",
}
# The Default_Ignorable_Code_Point list of Unicode 15.1 the specification names (R3-I).
SPEC_IGNORABLE_RANGES = (
    (0x00AD, 0x00AD),
    (0x034F, 0x034F),
    (0x061C, 0x061C),
    (0x115F, 0x1160),
    (0x17B4, 0x17B5),
    (0x180B, 0x180F),
    (0x200B, 0x200F),
    (0x202A, 0x202E),
    (0x2060, 0x206F),
    (0x3164, 0x3164),
    (0xFE00, 0xFE0F),
    (0xFEFF, 0xFEFF),
    (0xFFA0, 0xFFA0),
    (0xFFF0, 0xFFF8),
    (0x1BCA0, 0x1BCA3),
    (0x1D173, 0x1D17A),
    (0xE0000, 0xE0FFF),
)


def _rows(group: str | None = None) -> list[dict[str, Any]]:
    table = json.loads((ROOT / perturbations.TABLE).read_text(encoding="utf-8"))
    rows: list[dict[str, Any]] = table["rows"]
    return [row for row in rows if group is None or row["group"] == group]


def _assert_tabled(tmp_path: Path, group: str, part: str = "") -> None:
    """Every row of ``group`` (whose id holds ``part``) gets the verdict the table states from
    the reference reader."""
    rows = [row for row in _rows(group) if part in row["id"]]
    assert rows, group
    wrong = []
    for row in rows:
        got = reader.verify(perturbations.materialise(row, tmp_path / group / row["id"]))
        if got != row["expected"]:
            wrong.append((row["id"], row["expected"], got))
    assert wrong == []


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _check_reads(tmp_path: Path, row: dict[str, Any], member: str) -> list[str]:
    """check() over a copy of the corpus whose ``member`` holds the row's files, with the
    manifest's file digests and corpus digest recomputed, so check() reads the member rather
    than refuse its fixture. Returns its disagreements; an exception fails the test."""
    work = tmp_path / "corpus" / row["id"]
    shutil.copytree(ROOT, work, ignore=shutil.ignore_patterns("__pycache__", "tests"))
    target = work / "cases" / member
    shutil.rmtree(target)
    perturbations.materialise(row, target)
    manifest = json.loads((work / "MANIFEST.json").read_text(encoding="utf-8"))
    for entry in manifest["vectors"]:
        if entry["id"] == member:
            entry["files"] = {p.name: _sha(p.read_bytes()) for p in sorted(target.iterdir())}
    rows = json.dumps(manifest["vectors"], indent=2, sort_keys=True, ensure_ascii=True) + "\n"
    manifest["corpusDigest"] = _sha(rows.encode())
    (work / "MANIFEST.json").write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n")
    _, errors = reader.check(root=work)
    return errors


def _top_level_differences(member: str, twin: str) -> list[tuple[str, str]]:
    """The (file, top-level member) pairs in which ``member`` differs from ``twin``. The digest
    of a pair record is not counted, and dispatched.bin counts as one pair."""
    pairs: list[tuple[str, str]] = []
    for name in ("case.json", "authority.json", "dispatched.bin"):
        a, b = ROOT / "cases" / member / name, ROOT / "cases" / twin / name
        if not a.exists() and not b.exists():
            continue
        if name == "dispatched.bin" or not (a.exists() and b.exists()):
            if not (a.exists() and b.exists() and a.read_bytes() == b.read_bytes()):
                pairs.append((name, ""))
            continue
        left, right = json.loads(a.read_text()), json.loads(b.read_text())
        for key in sorted(set(left) | set(right)):
            x, y = left.get(key), right.get(key)
            if key in ("decisionRecord", "settlementRecord") and isinstance(x, dict):
                x = {k: v for k, v in x.items() if k != "digest"}
                y = {k: v for k, v in y.items() if k != "digest"} if isinstance(y, dict) else y
            if x != y:
                pairs.append((name, key))
    return pairs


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
                for p in [
                    ROOT / "MANIFEST.json",
                    ROOT / "INDEX.md",
                    ROOT / perturbations.TABLE,
                    *(ROOT / "cases").rglob("*"),
                ]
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

        def test_the_manifest_holds_exactly_the_decisions_of_the_spec(self) -> None:
            rows = [
                (
                    e["id"],
                    e["issue"],
                    e["expected"]["decision"],
                    e["expected"]["reason"],
                    e.get("twin"),
                )
                for e in _entries()
            ]
            assert sorted(rows, key=lambda r: r[0]) == sorted(SPEC_TABLE, key=lambda r: r[0])
            manifest = json.loads((ROOT / "MANIFEST.json").read_text(encoding="utf-8"))
            assert manifest["counts"] == {"accepted": 4, "indeterminate": 8, "rejected": 17}

        def test_each_refusal_differs_from_its_twin_by_one_change(self, tmp_path: Path) -> None:
            for entry in _entries():
                if entry["expected"]["decision"] == "accepted":
                    continue
                twin = entry["twin"]
                pairs = _top_level_differences(entry["id"], twin)
                assert len(pairs) == 1, (entry["id"], pairs)
                ((name, key),) = pairs
                staged = tmp_path / entry["id"]
                shutil.copytree(ROOT / "cases" / entry["id"], staged)
                source = ROOT / "cases" / twin / name
                if not key:
                    (staged / name).write_bytes(source.read_bytes())
                else:
                    document = json.loads((staged / name).read_text())
                    restored_value = json.loads(source.read_text()).get(key)
                    if restored_value is None:
                        document.pop(key, None)
                    else:
                        document[key] = restored_value
                    (staged / name).write_text(json.dumps(document))
                restored = reader.verify(staged / "case.json")
                assert restored == reader.verify(ROOT / "cases" / twin / "case.json"), entry["id"]
                assert restored["decision"] == "accepted", entry["id"]

        def test_every_authority_reason_is_the_authority_readers_own(self) -> None:
            for member, reason in AUTHORITY_MEMBERS.items():
                case = ROOT / "cases" / member
                direct = authoritydispatch.verify(case / "authority.json")
                assert direct == {"decision": "deny", "reason": reason}, member
                assert reader.verify(case / "case.json") == {
                    "decision": "rejected",
                    "reason": direct["reason"],
                }
                # With every authority check off, no rule of this reader refuses the member:
                # none of them reads revocations, expiry, scope or the dispatched bytes.
                skipped = reader.verify(case / "case.json", frozenset(reader.AUTHORITY_RULES))
                assert skipped == {
                    "decision": "accepted",
                    "reason": "authority_held_at_transaction",
                }, member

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

        def test_a_time_is_read_only_in_the_rfc3339_profile_both_readers_share(
            self, tmp_path: Path
        ) -> None:
            _assert_tabled(tmp_path, "time-grammar")

        def test_a_time_with_a_space_is_unreadable(self, tmp_path: Path) -> None:
            _assert_tabled(tmp_path, "time-space")

        def test_equal_instants_take_the_stated_side(self, tmp_path: Path) -> None:
            _assert_tabled(tmp_path, "equal-instants")

        def test_a_party_named_in_another_letter_case_is_the_same_party(
            self, tmp_path: Path
        ) -> None:
            _assert_tabled(tmp_path, "party-case")

        def test_a_party_padded_with_white_space_is_the_same_party(self, tmp_path: Path) -> None:
            _assert_tabled(tmp_path, "party-space")

        def test_a_blank_legal_identity_name_is_unresolved(self, tmp_path: Path) -> None:
            _assert_tabled(tmp_path, "legal-blank")

        def test_the_first_rule_in_order_names_a_two_defect_record(self, tmp_path: Path) -> None:
            _assert_tabled(tmp_path, "first-rule")

        def test_a_repeated_member_name_is_record_unreadable(self, tmp_path: Path) -> None:
            _assert_tabled(tmp_path, "repeated-member")
            for row in _rows("repeated-member"):
                errors = _check_reads(tmp_path, row, row["base"])
                assert any("record_unreadable" in error for error in errors), (row["id"], errors)

        def test_repeated_and_reordered_entries_change_no_verdict(self, tmp_path: Path) -> None:
            _assert_tabled(tmp_path, "repeat-reorder")

        def test_every_malformed_shape_is_a_verdict_never_an_exception(
            self, tmp_path: Path
        ) -> None:
            _assert_tabled(tmp_path, "malformed-shape")
            for row in _rows("malformed-shape"):
                errors = _check_reads(tmp_path, row, row["base"])
                if row["expected"] != reader.verify(ROOT / "cases" / row["base"] / "case.json"):
                    assert any(str(row["expected"]) in e for e in errors), (row["id"], errors)

        def test_only_an_explicit_false_completeness_is_unclaimed(self, tmp_path: Path) -> None:
            _assert_tabled(tmp_path, "bool")
            claimed = [row for row in _rows("bool") if row["id"].startswith("bool--by-party-")]
            unclaimed = {row["id"] for row in claimed if row["expected"]["decision"] == "accepted"}
            assert unclaimed == {"bool--by-party-claimed-json-false"}

        def test_an_evidence_age_past_the_go_duration_range_is_record_unreadable(
            self, tmp_path: Path
        ) -> None:
            assert reader.AGE_BOUND_SECONDS == (2**63 - 1) // 10**9
            _assert_tabled(tmp_path, "r3-a")
            refused = [r for r in _rows("r3-a") if r["expected"]["reason"] == "record_unreadable"]
            assert {r["id"] for r in refused} == {
                "r3-a--observed-one-second-past-the-bound",
                "r3-a--evidence-age-observed-1700",
                "r3-a--evidence-age-observed-0001",
            }
            for row in refused:
                errors = _check_reads(tmp_path, row, row["base"])
                assert any("record_unreadable" in error for error in errors), (row["id"], errors)

        def test_only_a_missing_ended_at_means_still_employed(self, tmp_path: Path) -> None:
            _assert_tabled(tmp_path, "r3-b")
            accepted = [r["id"] for r in _rows("r3-b") if r["expected"]["decision"] == "accepted"]
            assert accepted == ["r3-b--ended-at-deleted-is-still-employed"]

        def test_any_link_without_a_readable_verification_time_is_indeterminate(
            self, tmp_path: Path
        ) -> None:
            _assert_tabled(tmp_path, "r3-c")

        def test_a_claim_with_no_readable_issuer_is_issuer_signed_only(
            self, tmp_path: Path
        ) -> None:
            _assert_tabled(tmp_path, "r3-d")

        def test_every_hop_is_granted_by_the_previous_grantee(self, tmp_path: Path) -> None:
            _assert_tabled(tmp_path, "r3-e")

        def test_a_grant_signed_after_the_order_is_refused_and_at_it_accepted(
            self, tmp_path: Path
        ) -> None:
            _assert_tabled(tmp_path, "r3-f")

        def test_an_unreadable_signing_time_is_key_not_valid_whatever_the_key_history(
            self, tmp_path: Path
        ) -> None:
            _assert_tabled(tmp_path, "r3-g")

        def test_deleting_completeness_or_its_claimed_flag_never_reaches_accepted(
            self, tmp_path: Path
        ) -> None:
            _assert_tabled(tmp_path, "r3-h")
            members = [
                e["id"]
                for e in _entries()
                if e["id"].startswith("demonstration-") and e["expected"]["decision"] != "accepted"
            ]
            for member in members:
                completeness = json.loads(
                    (ROOT / "cases" / member / "case.json").read_text(encoding="utf-8")
                )["completeness"]
                deletions = [["completeness"]] + [["completeness", k] for k in completeness]
                for path in deletions:
                    row = {
                        "id": f"delete-{member}-{'-'.join(path)}",
                        "base": member,
                        "edits": [{"file": "case.json", "delete": path}],
                    }
                    got = reader.verify(perturbations.materialise(row, tmp_path / row["id"]))
                    assert got["decision"] != "accepted", (row["id"], got)

        def test_a_party_identifier_outside_printable_ascii_is_unreadable(
            self, tmp_path: Path
        ) -> None:
            for part in ("corroborator", "issuer", "committer", "parties"):
                _assert_tabled(tmp_path, "r3-i", part)

        def test_a_legal_name_of_only_ignorable_code_points_is_unresolved(
            self, tmp_path: Path
        ) -> None:
            assert reader.IGNORABLE_RANGES == SPEC_IGNORABLE_RANGES
            _assert_tabled(tmp_path, "r3-i", "legal-name")

        def test_an_authority_time_with_a_fraction_is_record_unreadable(
            self, tmp_path: Path
        ) -> None:
            _assert_tabled(tmp_path, "r3-j")

        def test_an_absent_or_unreadable_authority_record_is_record_unreadable(
            self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
        ) -> None:
            _assert_tabled(tmp_path, "authority-unreadable")
            for row in _rows("authority-unreadable"):
                if row["expected"]["reason"] != "record_unreadable":
                    continue
                case = perturbations.materialise(row, tmp_path / "cli" / row["id"])
                capsys.readouterr()
                assert reader.main([str(case), "--json"]) == 1, row["id"]
                printed = json.loads(capsys.readouterr().out)
                assert printed == {"decision": "rejected", "reason": "record_unreadable"}
                errors = _check_reads(tmp_path, row, row["base"])
                assert any("record_unreadable" in error for error in errors), (row["id"], errors)

        def test_a_verifier_answer_that_is_not_a_decision_is_a_disagreement(
            self, tmp_path: Path
        ) -> None:
            total = len(_entries())
            for name, body, code in (
                ("silent", "pass", 0),
                ("no-decision", "print(json.dumps({'reason': 'pair_joins'}))", 0),
                ("not-an-object", "print(json.dumps(['accepted', 'pair_joins']))", 0),
                ("wrong-exit", "print(json.dumps({'decision': 'accepted', 'reason': 'x'}))", 1),
                (
                    "decision-a-list",
                    "print(json.dumps({'decision': ['accepted'], 'reason': 1}))",
                    0,
                ),
            ):
                script = tmp_path / f"{name}.py"
                script.write_text(f"import json, sys\n{body}\nsys.exit({code})\n")
                answered, errors = reader.check(f"{sys.executable} {script}")
                assert answered == total, name
                assert len(errors) == total, (name, errors)

        def test_each_status_read_after_the_transaction_is_refused_and_at_it_accepted(
            self, tmp_path: Path
        ) -> None:
            for member in STATUS_MEMBERS:
                assert reader.verify(ROOT / "cases" / member / "case.json") == {
                    "decision": "rejected",
                    "reason": "status_read_after_transaction",
                }, member
            assert {row["base"] for row in _rows("status-moved")} == set(STATUS_MEMBERS)
            _assert_tabled(tmp_path, "status-moved")

        def test_a_claim_with_no_observation_time_is_indeterminate(self, tmp_path: Path) -> None:
            member = ROOT / "cases" / "demonstration-claim-time-absent" / "case.json"
            assert reader.verify(member) == {
                "decision": "indeterminate",
                "reason": "claim_time_missing",
            }
            _assert_tabled(tmp_path, "claim-time")

        def test_an_order_with_no_employment_of_the_chain_person_is_indeterminate(
            self, tmp_path: Path
        ) -> None:
            member = ROOT / "cases" / "order-employment-record-absent" / "case.json"
            assert reader.verify(member) == {
                "decision": "indeterminate",
                "reason": "employment_record_absent",
            }
            _assert_tabled(tmp_path, "employment")

        def test_a_hop_with_no_signature_is_key_history_absent(self, tmp_path: Path) -> None:
            _assert_tabled(tmp_path, "hop-signature")

        def test_every_perturbation_gets_the_tabled_verdict(self, tmp_path: Path) -> None:
            assert perturbations.table_bytes() == (ROOT / perturbations.TABLE).read_bytes()
            rows = _rows()
            assert len({row["id"] for row in rows}) == len(rows)
            assert {row["group"] for row in rows} == GROUPS
            known = {*reader.RULES, "record_unreadable", "kind_unknown", "contract_id_missing"}
            known |= set(reader.ACCEPT_REASON.values())
            assert {row["expected"]["reason"] for row in rows} <= known
            wrong = []
            for row in rows:
                got = reader.verify(perturbations.materialise(row, tmp_path / row["id"]))
                if got != row["expected"]:
                    wrong.append((row["id"], row["expected"], got))
            assert wrong == []

        def test_the_digest_row_keeps_its_escaped_solidus_and_raw_line_separator(self) -> None:
            # The Go digest test holds the same row to the same literals, so a table writer that
            # rewrites the row's text (an escape resolved or one added) fails on both sides.
            row = next(r for r in _rows("digest") if r["id"] == "digest--escapes-and-non-ascii")
            text = row["edits"][0]["text"]
            assert "\\/" in text
            assert " " in text
            assert "\\u2028" not in text
            digest = "810723dbbd75f39bcc12dcfd5e5f0c6b59c86bb4a5011e027a27293db67dbf24"
            assert f'"digest":"{digest}"' in text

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
