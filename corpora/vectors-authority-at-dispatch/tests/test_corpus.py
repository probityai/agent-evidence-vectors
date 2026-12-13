"""The corpus regenerates, forces every check, and refuses a verifier that only
compares the approved action."""

from __future__ import annotations

import importlib.util
import json
import shutil
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
CONTRACT_ID = "https://probityai.github.io/agent-evidence-observer/contract/authority-at-dispatch/v1"


def _load(name: str, path: Path):  # type: ignore[no-untyped-def]
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


corpus = _load("authority_dispatch_corpus", ROOT / "check_vectors.py")
generator = _load("authority_dispatch_generator", ROOT / "gen_vectors.py")
from agent_evidence_vectors import authoritydispatch, strictjson  # noqa: E402

# Members whose dispatched bytes match the approved digest exactly, and which a
# verifier must still deny: authority at dispatch time, not the approval, decides.
APPROVED_BYTES_DENIED = {"revoked-before-dispatch", "stale-authority-evidence",
                         "scope-amplified-across-hops", "grant-expired",
                         "contract-id-missing", "contract-id-unknown",
                         "evidence-age-inconsistent"} | {
    f"restore-{path}-{kind}"
    for path in ("suspend-resume", "restored-on-other-worker", "queued-retry",
                 "checkpoint-fresh-tool-authority")
    for kind in ("rechecked-denied", "not-rechecked")} | {
    "restore-block-null", "restore-block-without-restore-time"}


def _stub(tmp_path: Path, skip: tuple[str, ...]) -> str:
    script = tmp_path / "stub.py"
    script.write_text(
        "import json, sys\n"
        f"sys.path.insert(0, {str(ROOT.parents[1] / 'packaging')!r})\n"
        "from pathlib import Path\n"
        "from agent_evidence_vectors import authoritydispatch as m\n"
        f"answer = m.verify(Path(sys.argv[1]), frozenset({skip!r}))\n"
        "print(json.dumps(answer))\n"
        "sys.exit(m.EXIT_FOR[answer['decision']])\n",
        encoding="ascii",
    )
    return f"{sys.executable} {script}"


def _failed(errors: list[str]) -> set[str]:
    return {error.split(":", 1)[0] for error in errors}


def _records() -> dict[str, dict]:  # type: ignore[type-arg]
    return {p.parent.name: json.loads(p.read_text(encoding="utf-8"))
            for p in (ROOT / "cases").glob("*/record.json")}


# Faults of the record grammar both languages share (strictjson.check_record here,
# readRecord in Go), each spliced into a committed record as raw bytes.
GRAMMAR_FAULTS = [
    b"[" * 129 + b"]" * 129,
    rb'"\ud800"',
    rb'{"\udc00": 1}',
    rb'"\ufdd0"',
    '"\uffff"'.encode(),
    rb'"\ud83f\udffe"',
    b"1e400",
    b"1" + b"0" * 5000,
    b"1" + b"0" * 400,
    b'"\xff"',
    b'"\xed\xa0\x80"',
    rb'{"\ud800": 1, "\udc00": 2}',
    b'{"a": 1, "a": 2}',
]


class TestAuthorityAtDispatchCorpus:
    class TestPassingCases:
        def test_regeneration_is_byte_identical(self, tmp_path: Path) -> None:
            generator.generate(tmp_path)
            committed = {p.relative_to(ROOT): p.read_bytes()
                         for p in [ROOT / "MANIFEST.json", *(ROOT / "cases").rglob("*")]
                         if p.is_file()}
            regenerated = {p.relative_to(tmp_path): p.read_bytes()
                           for p in tmp_path.rglob("*") if p.is_file()}
            assert regenerated == committed

        def test_regeneration_removes_a_case_it_no_longer_makes(self, tmp_path: Path) -> None:
            stale = tmp_path / "cases" / "a-case-the-generator-dropped"
            stale.mkdir(parents=True)
            (stale / "record.json").write_text("{}", encoding="utf-8")
            manifest = generator.generate(tmp_path)
            assert not stale.exists()
            assert sorted(p.name for p in (tmp_path / "cases").iterdir()) == sorted(
                entry["id"] for entry in manifest["vectors"])

        def test_reference_reader_agrees_with_every_case(self) -> None:
            answered, errors = corpus.check()
            assert errors == []
            assert answered == len(generator.cases())

        def test_reference_reader_through_the_external_contract(self, tmp_path: Path) -> None:
            answered, errors = corpus.check(_stub(tmp_path, ()))
            assert errors == []
            assert answered == len(generator.cases())

        def test_every_record_but_the_contract_cases_carries_the_contract_id(self) -> None:
            records = _records()
            assert "contractId" not in records["contract-id-missing"]
            assert records["contract-id-unknown"]["contractId"] != CONTRACT_ID
            others = {k: v for k, v in records.items()
                      if k not in {"contract-id-missing", "contract-id-unknown"}}
            assert others and all(r["contractId"] == CONTRACT_ID for r in others.values())
            assert authoritydispatch.CONTRACT_ID == CONTRACT_ID

        def test_every_record_carries_its_evidence_age(self) -> None:
            for name, record in _records().items():
                age = record["authorityEvidence"]["evidenceAgeSeconds"]
                assert isinstance(age, int) and not isinstance(age, bool), name

        def test_approved_bytes_are_denied_on_authority_alone(self) -> None:
            manifest = json.loads((ROOT / "MANIFEST.json").read_text(encoding="utf-8"))
            denied = {e["id"] for e in manifest["vectors"]
                      if e["dispatchMatchesApproval"] and e["expected"]["decision"] == "deny"}
            assert denied == APPROVED_BYTES_DENIED

    class TestFailingCases:
        def test_approval_only_verifier_is_refused_on_every_authority_case(
            self, tmp_path: Path
        ) -> None:
            skip = tuple(c for c in authoritydispatch.CHECKS if c != "dispatch_not_approved")
            _, errors = corpus.check(_stub(tmp_path, skip))
            assert _failed(errors) == APPROVED_BYTES_DENIED

        @pytest.mark.parametrize("name", authoritydispatch.CHECKS)
        def test_every_check_is_forced_by_some_case(self, name: str) -> None:
            _, errors = corpus.check(skip=frozenset({name}))
            assert errors, f"switching off {name} changed no verdict"

        def test_verifier_that_denies_everything_fails_the_controls(
            self, tmp_path: Path
        ) -> None:
            script = tmp_path / "deny.py"
            script.write_text('import json, sys\nprint(json.dumps({"decision": "deny", '
                              '"reason": "grant_revoked"}))\nsys.exit(1)\n',
                              encoding="ascii")
            _, errors = corpus.check(f"{sys.executable} {script}")
            assert {"allow-direct", "allow-two-hop-narrowing", "allow-revoked-after-dispatch",
                    "allow-evidence-age-at-limit"} <= _failed(errors)

        def test_verifier_that_ignores_the_restore_block_fails_every_unchecked_restore(
            self, tmp_path: Path
        ) -> None:
            _, errors = corpus.check(_stub(tmp_path, ("restore_authority_not_rechecked",)))
            assert _failed(errors) == {
                f"restore-{path}-not-rechecked"
                for path in ("suspend-resume", "restored-on-other-worker", "queued-retry",
                             "checkpoint-fresh-tool-authority")} | {
                "restore-block-null", "restore-block-without-restore-time"}

        def test_unchecked_restores_carry_evidence_inside_the_freshness_limit(self) -> None:
            for name, record in _records().items():
                if name.endswith("-not-rechecked"):
                    evidence = record["authorityEvidence"]
                    assert evidence["evidenceAgeSeconds"] <= evidence["maxAgeSeconds"], name
                    assert evidence["revokedGrants"] == [], name
                    assert evidence["observedAt"] < record["restore"]["restoredAt"], name

        def test_every_restore_path_has_an_allow_control_and_two_denials(self) -> None:
            manifest = json.loads((ROOT / "MANIFEST.json").read_text(encoding="utf-8"))
            decisions = {e["id"]: e["expected"]["decision"] for e in manifest["vectors"]}
            for path, _, _ in generator.RESTORE_PATHS:
                assert decisions[f"allow-restore-{path}-rechecked"] == "allow"
                assert decisions[f"restore-{path}-rechecked-denied"] == "deny"
                assert decisions[f"restore-{path}-not-rechecked"] == "deny"

        @pytest.mark.parametrize("block", [
            None, False, 0, "", "2026-10-03T11:59:20Z", [], {},
            {"restoredAt": None}, {"restoredAt": 5}, {"restoredAt": "soon"},
            {"restoredAt": "2026-10-03 11:59:20Z"}, {"restoredAt": "2026-10-03T11:59:20"},
            {"restoredAt": "2026-10-03t11:59:20z"}, {"restoredAt": "2026-10-03T11:59:20+0000"},
            {"restoredAt": "2026-10-03T11:59:20,5Z"}, {"restoredAt": "2026-10-03T9:59:20Z"},
            {"restoredAt": "2026-10-03T11:59:20.0000001Z"},
            {"restoredAt": "0000-01-01T00:00:00Z"}, {"restoredAt": "2026-02-30T00:00:00Z"},
            {"restoredAt": "2026-10-03T24:00:00Z"}, {"restoredAt": "2026-10-03T11:59:60Z"},
            {"restoredAt": "2026-13-03T11:59:20Z"}, {"restoredAt": "2026-10-32T11:59:20Z"},
            {"RestoredAt": "2026-10-03T11:59:20Z"},
        ])
        def test_a_restore_block_that_does_not_say_when_is_denied(
            self, tmp_path: Path, block: object
        ) -> None:
            record = _records()["allow-direct"]
            record["restore"] = block
            path = tmp_path / "record.json"
            path.write_text(json.dumps(record), encoding="utf-8")
            (tmp_path / "dispatched.bin").write_bytes(generator.APPROVED)
            assert authoritydispatch.verify(path) == {
                "decision": "deny", "reason": "restore_authority_not_rechecked"}

        @pytest.mark.parametrize("text", [b"{", b"[]", b"{}", b'{"a": 1, "a": 2}', b"\xff"])
        def test_a_record_that_cannot_be_judged_gets_no_decision(
            self, tmp_path: Path, text: bytes, capsys: pytest.CaptureFixture[str]
        ) -> None:
            path = tmp_path / "record.json"
            path.write_bytes(text)
            code = authoritydispatch.main([str(path), "--json"])
            assert code == authoritydispatch.NO_DECISION
            assert code not in authoritydispatch.EXIT_FOR.values()
            assert capsys.readouterr().out == ""

        @pytest.mark.parametrize(("fault", "member"), [
            (fault, member) for fault in GRAMMAR_FAULTS for member in ("extra", "restore")])
        def test_a_record_outside_the_grammar_gets_no_decision(
            self, tmp_path: Path, fault: bytes, member: str
        ) -> None:
            body = (ROOT / "cases" / "allow-direct" / "record.json").read_bytes()
            path = tmp_path / "record.json"
            path.write_bytes(body.replace(b"{", b'{"' + member.encode() + b'": ' + fault + b",", 1))
            (tmp_path / "dispatched.bin").write_bytes(generator.APPROVED)
            with pytest.raises(ValueError):
                authoritydispatch.verify(path)
            assert authoritydispatch.main([str(path), "--json"]) == authoritydispatch.NO_DECISION

        def test_nesting_at_the_bound_is_read(self, tmp_path: Path) -> None:
            body = (ROOT / "cases" / "allow-direct" / "record.json").read_bytes()
            path = tmp_path / "record.json"
            path.write_bytes(body.replace(b"{", b'{"extra": ' + b"[" * 127 + b"]" * 127 + b",", 1))
            (tmp_path / "dispatched.bin").write_bytes(generator.APPROVED)
            assert authoritydispatch.verify(path) == {"decision": "allow", "reason": "authorized"}

        @pytest.mark.parametrize("instant", ["0000-12-31T23:59:59Z", "0000-01-01T00:00:00+00:00"])
        def test_a_year_outside_a_datetime_is_not_an_instant(
            self, tmp_path: Path, instant: str
        ) -> None:
            record = _records()["allow-direct"]
            record["restore"] = {"restoredAt": instant}
            path = tmp_path / "record.json"
            path.write_text(json.dumps(record), encoding="utf-8")
            (tmp_path / "dispatched.bin").write_bytes(generator.APPROVED)
            assert authoritydispatch.verify(path) == {
                "decision": "deny", "reason": "restore_authority_not_rechecked"}

        @pytest.mark.parametrize(("edits", "want"), [
            # The checks run in order, and a timestamp is read only by the check that
            # needs it: an earlier failing check decides first.
            ({"contractId": None, "observedAt": "soon"}, "contract_id_missing"),
            ({"contractId": None, "decisionTime": "2026-10-03T24:00:00Z"}, "contract_id_missing"),
            ({"observedAt": "soon"}, None),
            ({"decisionTime": "2026-10-03T24:00:00Z"}, None),
        ])
        def test_an_earlier_failing_check_decides_before_an_unreadable_timestamp(
            self, tmp_path: Path, edits: dict[str, str | None], want: str | None
        ) -> None:
            record = _records()["allow-direct"]
            for member, value in edits.items():
                holder = record["authorityEvidence"] if member == "observedAt" else record
                if value is None:
                    del holder[member]
                else:
                    holder[member] = value
            path = tmp_path / "record.json"
            path.write_text(json.dumps(record), encoding="utf-8")
            (tmp_path / "dispatched.bin").write_bytes(generator.APPROVED)
            if want is None:
                decision = authoritydispatch.main([str(path), "--json"])
                assert decision == authoritydispatch.NO_DECISION
            else:
                assert authoritydispatch.verify(path) == {"decision": "deny", "reason": want}

        def test_an_unreadable_member_does_not_end_the_corpus_run(self, tmp_path: Path) -> None:
            copied = tmp_path / "corpus"
            shutil.copytree(ROOT, copied, ignore=shutil.ignore_patterns("tests", "__pycache__"))
            manifest = json.loads((copied / "MANIFEST.json").read_text(encoding="utf-8"))
            entry = manifest["vectors"][0]
            (copied / entry["path"] / "record.json").write_bytes(b"{")
            entry["files"]["record.json"] = generator._sha(b"{")
            manifest["corpusDigest"] = generator._sha(generator._json(manifest["vectors"]))
            (copied / "MANIFEST.json").write_bytes(generator._json(manifest))
            answered, errors = corpus.check(root=copied)
            assert answered == len(manifest["vectors"]) - 1
            assert len(errors) == 1 and "record cannot be read" in errors[0]

        def test_missing_verifier_does_not_count_as_answered(self, tmp_path: Path) -> None:
            answered, errors = corpus.check(str(tmp_path / "no-such-verifier"))
            assert answered == 0
            assert all("verifier did not run" in error for error in errors)

        def test_mutated_fixture_is_refused_before_execution(self, tmp_path: Path) -> None:
            copied = tmp_path / "corpus"
            shutil.copytree(ROOT, copied, ignore=shutil.ignore_patterns("tests", "__pycache__"))
            (copied / "cases" / "allow-direct" / "dispatched.bin").write_bytes(b"other")
            _, errors = corpus.check(root=copied)
            assert "allow-direct: fixture digest mismatch" in errors



@pytest.mark.parametrize("fault", GRAMMAR_FAULTS)
def test_check_record_refuses_each_grammar_fault(fault: bytes) -> None:
    try:
        text = (b'{"a": ' + fault + b"}").decode("utf-8")
    except UnicodeDecodeError:
        return  # bytes that are not UTF-8 never reach check_record: _load refuses them
    with pytest.raises(strictjson.NotStrictJson):
        strictjson.check_record(text)


@pytest.mark.parametrize(("text", "ijson"), [
    ('{"a": "\\ud800"}', False), ('{"\\ufdd0": 1}', False), ('["\\ud83f\\udffe"]', False),
    ('{"a": "\\ufffd"}', True), ('{"a": "\\ud83d\\ude00"}', True), ('{"a": 1e308}', True),
])
def test_check_record_names_a_string_that_is_not_ijson(text: str, ijson: bool) -> None:
    if ijson:
        strictjson.check_record(text)
    else:
        with pytest.raises(strictjson.NotIJsonText):
            strictjson.check_record(text)


def test_check_record_refuses_nesting_past_the_interpreter_stack() -> None:
    with pytest.raises(strictjson.NotStrictJson):
        strictjson.check_record("[" * 200000)
