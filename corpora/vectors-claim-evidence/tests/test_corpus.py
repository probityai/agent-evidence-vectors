"""The corpus regenerates, forces every reason it names, and refuses a verifier that checks
signatures alone, merges the claims into one verdict or stops at the first failing claim."""

from __future__ import annotations

import base64
import importlib.util
import json
import shutil
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
EDITS = ROOT / "tests" / "edits.json"
COMPANION = "exchange-replies-crossed-first-submit-removed"
DIGEST_ONLY = "exchange-submissions-digest-only"


def _load(name: str, path: Path):  # type: ignore[no-untyped-def]
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


corpus = _load("claim_evidence_corpus", ROOT / "check_vectors.py")
generator = _load("claim_evidence_generator", ROOT / "gen_vectors.py")
from agent_evidence_vectors import claimevidence as reader  # noqa: E402

REASONS = {case[0]: case[3] for case in generator.cases()}
FAULTS = {name: reason for name, reason in REASONS.items() if reason != reader.VERIFIED_REASON}


def _record(name: str) -> dict:  # type: ignore[type-arg]
    return json.loads((ROOT / "cases" / name / "record.json").read_text(encoding="utf-8"))


def _issued() -> dict:  # type: ignore[type-arg]
    return {**generator.exchange(), "recordId": "digest-only"}


def _without_bodies(record: dict, *positions: int) -> dict:  # type: ignore[type-arg]
    """Keep these requests as an export with no bodies does: attempt id and digest."""
    for n in positions:
        request = record["attempts"][n]["request"]
        record["attempts"][n]["request"] = {
            "attemptId": request["attemptId"], "requestDigest": reader.digest(request)}
    return record


def _failed(errors: list[str]) -> set[str]:
    return {error.split(":", 1)[0] for error in errors}


def _stub(tmp_path: Path, change: str) -> str:
    """A verifier that answers as the reference reader does, after ``change`` to its answer."""
    script = tmp_path / "stub.py"
    script.write_text(
        "import json, sys\n"
        f"sys.path.insert(0, {str(ROOT.parents[1] / 'packaging')!r})\n"
        "from pathlib import Path\n"
        "from agent_evidence_vectors import claimevidence as m\n"
        "path = Path(sys.argv[1])\n"
        "a = m.verify(path)\n"
        f"{change}\n"
        "print(json.dumps(a))\n"
        "sys.exit(m.EXIT_FOR[a['decision']])\n",
        encoding="ascii",
    )
    return f"{sys.executable} {script}"


class TestCorpus:
    def test_regeneration_is_byte_identical(self, tmp_path: Path) -> None:
        generator.generate(tmp_path)
        committed = {p.relative_to(ROOT): p.read_bytes()
                     for p in [ROOT / "MANIFEST.json", *(ROOT / "cases").rglob("*")]
                     if p.is_file()}
        regenerated = {p.relative_to(tmp_path): p.read_bytes()
                       for p in tmp_path.rglob("*") if p.is_file()}
        assert regenerated == committed
        manifest = json.loads((ROOT / "MANIFEST.json").read_text(encoding="utf-8"))
        assert generator.corpus_digest(manifest, str(ROOT)) == manifest["corpusDigest"]

    def test_reference_reader_agrees_directly_and_through_the_contract(
        self, tmp_path: Path
    ) -> None:
        for verifier in (None, _stub(tmp_path, "pass")):
            assert corpus.check(verifier) == (len(REASONS), [])

    @pytest.mark.parametrize("name", sorted(FAULTS))
    def test_every_reason_is_forced_by_its_case(self, name: str) -> None:
        _, errors = corpus.check(skip=frozenset({FAULTS[name]}))
        assert name in _failed(errors)

    def test_a_changed_fixture_is_refused(self, tmp_path: Path) -> None:
        copied = tmp_path / "corpus"
        shutil.copytree(ROOT, copied, ignore=shutil.ignore_patterns("tests", "__pycache__"))
        path = copied / "cases" / "read-complete" / "record.json"
        path.write_bytes(path.read_bytes() + b" ")
        _, errors = corpus.check(root=copied)
        assert errors == ["read-complete: fixture digest mismatch"]


class TestCasesDifferFromTheirControlByOneEdit:
    def test_the_crossed_case_is_the_issued_one_with_two_replies_swapped(self) -> None:
        issued, crossed = _record("exchange-as-issued"), _record("exchange-replies-crossed")
        _, lookup, again = issued["attempts"]
        lookup["reply"], again["reply"] = again["reply"], lookup["reply"]
        assert {**issued, "recordId": ""} == {**crossed, "recordId": ""}

    def test_the_repeated_submit_swap_is_visible_only_in_the_attempt_id(self) -> None:
        crossed = _record("exchange-repeated-submit-replies-crossed")
        _, second, third = crossed["attempts"]
        assert {**second["request"], "attemptId": ""} == {**third["request"], "attemptId": ""}
        named = {a["reply"]["claims"]["requestDigest"] for a in (second, third)}
        assert named == {reader.digest(a["request"]) for a in (second, third)}
        assert reader.judge(crossed)["claims"]["reply_attribution"] == "refused"

    def test_the_companion_case_is_the_crossed_one_without_its_first_submission(self) -> None:
        crossed, companion = _record("exchange-replies-crossed"), _record(COMPANION)
        assert companion["attempts"] == crossed["attempts"][1:]
        assert {**companion, "attempts": 0, "recordId": 0} == {
            **crossed, "attempts": 0, "recordId": 0}
        before, after = reader.judge(crossed), reader.judge(companion)
        assert (after["decision"], after["reason"]) == (before["decision"], before["reason"])
        assert (before["claims"]["original_attribution"],
                after["claims"]["original_attribution"]) == ("established", "incomplete")

    def test_the_receipt_and_lookup_case_only_removes_records(self) -> None:
        issued, left = _record("exchange-as-issued"), _record("exchange-receipt-and-lookup-only")
        assert left["receipt"] == issued["receipt"]
        assert left["attempts"] == [issued["attempts"][1]]
        assert left["commit"] is None

    def test_each_read_case_removes_one_record_and_moves_one_claim(self) -> None:
        whole = _record("read-complete")
        handoff, read = _record("read-handoff-removed"), _record("read-record-removed")
        assert handoff["handoffs"] == whole["handoffs"][1:]
        assert {**handoff, "handoffs": 0, "recordId": 0} == {**whole, "handoffs": 0, "recordId": 0}
        assert {**read, "readRecord": 0, "recordId": 0} == {**whole, "readRecord": 0, "recordId": 0}


class TestARequestKeptOnlyAsItsDigest:
    def test_the_case_is_the_issued_one_without_the_bodies_of_its_submissions(self) -> None:
        issued, kept = _record("exchange-as-issued"), _record(DIGEST_ONLY)
        assert {**_without_bodies(issued, 0, 2), "recordId": ""} == {**kept, "recordId": ""}

    def test_the_claims_that_need_no_body_stand(self) -> None:
        assert reader.judge(_without_bodies(_issued(), 0, 2)) == {
            "claims": {"receipt": "established", "reply_signatures": "established",
                       "reply_attribution": "incomplete", "original_attribution": "incomplete"},
            "decision": "incomplete", "reason": "reply_attribution_missing"}

    @pytest.mark.parametrize(("dropped", "replies", "original"), [
        (2, "incomplete", "established"),
        (0, "established", "incomplete"),
    ], ids=["a retry that got a reply", "the first submission, which got none"])
    def test_only_the_claim_that_needs_the_body_loses_it(
        self, dropped: int, replies: str, original: str
    ) -> None:
        claims = reader.judge(_without_bodies(_issued(), dropped))["claims"]
        assert (claims["reply_attribution"], claims["original_attribution"]) == (
            replies, original)

    def test_a_reply_that_names_another_digest_is_still_refused(self) -> None:
        record = _without_bodies(_issued(), 2)
        record["attempts"][2]["request"]["requestDigest"] = reader.digest(
            record["attempts"][1]["request"])
        answer = reader.judge(record)
        assert answer["claims"]["reply_attribution"] == "refused"
        assert answer["reason"] == "reply_attribution_mismatch"


class TestWrongVerifiersAreRefused:
    def test_one_that_checks_signatures_alone(self) -> None:
        skip = frozenset(r for r in FAULTS.values() if r.endswith("_mismatch"))
        _, errors = corpus.check(skip=skip)
        assert "exchange-replies-crossed" in _failed(errors)

    def test_one_that_gives_every_claim_the_merged_verdict(self, tmp_path: Path) -> None:
        merged = "a['claims'] = {k: a['decision'] for k in a['claims']}"
        _, errors = corpus.check(_stub(tmp_path, merged))
        assert {"exchange-replies-crossed", "exchange-receipt-and-lookup-only",
                "read-handoff-removed", "read-record-removed"} <= _failed(errors)

    def test_one_that_stops_at_the_first_failing_claim(self, tmp_path: Path) -> None:
        stops = ("names = list(a['claims'])\n"
                 "bad = [n for n in names if a['claims'][n] != 'established']\n"
                 "for n in names[names.index(bad[0]) + 1:] if bad else []:\n"
                 "    a['claims'][n] = 'incomplete'")
        _, errors = corpus.check(_stub(tmp_path, stops))
        assert {"exchange-replies-crossed", "read-handoff-removed"} <= _failed(errors)

    def test_one_that_takes_the_commit_record_at_its_word(self, tmp_path: Path) -> None:
        trusts = ("r = json.loads(path.read_text(encoding='utf-8'))\n"
                  "if r.get('commit') and r.get('receipt') and "
                  "a['claims'].get('original_attribution') == 'incomplete':\n"
                  "    a['claims']['original_attribution'] = 'established'")
        _, errors = corpus.check(_stub(tmp_path, trusts))
        assert _failed(errors) == {COMPANION, DIGEST_ONLY}

    def test_one_that_takes_a_stated_digest_for_the_body(self, tmp_path: Path) -> None:
        takes = ("r = json.loads(path.read_text(encoding='utf-8'))\n"
                 "if any('op' not in x['request'] for x in r.get('attempts', [])) and "
                 "a['claims'].get('reply_attribution') == 'incomplete':\n"
                 "    a['claims']['reply_attribution'] = 'established'")
        _, errors = corpus.check(_stub(tmp_path, takes))
        assert _failed(errors) == {DIGEST_ONLY}

    def test_one_that_rejects_the_whole_record_for_a_missing_body(self, tmp_path: Path) -> None:
        rejects = ("r = json.loads(path.read_text(encoding='utf-8'))\n"
                   "if any('op' not in x['request'] for x in r.get('attempts', [])):\n"
                   "    a = {'claims': {}, 'decision': 'refused', 'reason': 'record_malformed'}")
        _, errors = corpus.check(_stub(tmp_path, rejects))
        assert _failed(errors) == {DIGEST_ONLY}

    def test_one_that_reads_an_allow_decision_as_a_read(self, tmp_path: Path) -> None:
        assumes = ("if a['claims'].get('read') == 'unknown':\n"
                   "    a = {'claims': {**a['claims'], 'read': 'established'},\n"
                   "         'decision': 'verified', 'reason': m.VERIFIED_REASON}")
        _, errors = corpus.check(_stub(tmp_path, assumes))
        assert _failed(errors) == {"read-record-removed"}

    def test_one_that_did_not_run_answers_nothing(self, tmp_path: Path) -> None:
        answered, errors = corpus.check(str(tmp_path / "no-such-verifier"))
        assert answered == 0
        assert len(errors) == len(REASONS)
        assert all("verifier did not run" in error for error in errors)


@pytest.mark.parametrize(
    "row", json.loads(EDITS.read_text(encoding="utf-8")), ids=lambda row: row["why"])
def test_the_edit_table_the_go_reader_shares(row: dict) -> None:  # type: ignore[type-arg]
    record = _record(row["case"])
    node = record
    for step in row["at"][:-1]:
        node = node[step]
    node[row["at"][-1]] = row["value"]
    assert reader.judge(record)["reason"] == row["reason"]


@pytest.mark.parametrize(
    "roster", [["user"], ["gateway", "planner", "worker"], ["backend", "planner", "worker"]],
    ids=" ".join)
def test_a_roster_the_contract_does_not_admit_is_malformed(roster: list[str]) -> None:
    """The pinned keys are exactly this roster's, so only the rule on rosters refuses it."""
    record = _record("read-complete")
    pinned = record["keys"]
    record["participants"] = roster
    record["keys"] = {name: pinned[name] for name in {"gateway", "backend", *roster}}
    assert reader.judge(record)["reason"] == "record_malformed"


ONE, MINUS_ONE, P_PLUS_ONE, SIGN = 1, 2**255 - 20, 2**255 - 18, 1 << 255


@pytest.mark.parametrize("point", [ONE, MINUS_ONE])
@pytest.mark.parametrize("key", [P_PLUS_ONE, ONE | SIGN, MINUS_ONE | SIGN])
def test_a_key_rfc_8032_does_not_decode_signs_nothing(key: int, point: int) -> None:
    """A reader that takes these spellings of a point of order one or two takes a signature
    with a zero scalar over any claims."""
    record = _record("read-complete")
    record["keys"]["backend"] = base64.b64encode(key.to_bytes(32, "little")).decode()
    record["readRecord"]["sig"] = base64.b64encode(
        point.to_bytes(32, "little") + bytes(32)).decode()
    assert reader.judge(record)["reason"] == "read_invalid"


def test_a_commit_that_names_the_lookup_does_not_settle_the_original_attempt() -> None:
    record = _record("exchange-as-issued")
    record["commit"] = generator.sign("owner", "commit", **{
        **record["commit"]["claims"],
        "requestDigest": reader.digest(record["attempts"][1]["request"])})
    assert reader.judge(record)["reason"] == "original_attribution_mismatch"


def test_the_command_line_exits_by_the_decision(capsys: pytest.CaptureFixture[str]) -> None:
    for name, code in (("read-complete", 0), ("exchange-replies-crossed", 1),
                       ("read-record-removed", 2)):
        assert reader.main([str(ROOT / "cases" / name / "record.json"), "--json"]) == code
        assert json.loads(capsys.readouterr().out)["reason"] == REASONS[name]


def test_the_corpus_runs_and_writes_its_report(tmp_path: Path) -> None:
    report = tmp_path / "report.json"
    assert reader.run(str(ROOT), None, str(report), "") == 0
    assert json.loads(report.read_text(encoding="utf-8"))["failures"] == []
