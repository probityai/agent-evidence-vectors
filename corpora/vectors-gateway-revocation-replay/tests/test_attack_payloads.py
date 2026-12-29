"""Attack payloads against the replay, each with the answer a sound reader gives.

Every payload is built fresh with the corpus generator, so a payload is the same bytes on
every run. A control beside a payload shows the reader catches the plain form of the same
attack, so a payload that passes is evidence about the edge it probes, not about a broken
fixture.
"""

from __future__ import annotations

import copy
import hashlib
import importlib.util
import json
import os
import subprocess
import sys
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest

HERE = Path(__file__).resolve().parent


def _load(name: str, path: Path) -> ModuleType:
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


tc = _load("gateway_replay_attack_shared", HERE / "test_corpus.py")
gen, reader = tc.gen, tc.reader
DAY = gen.DAY
GRANT = "ab" * 32


def _stage(tmp: Path, fs: dict[str, bytes]) -> Path:
    tmp.mkdir(parents=True, exist_ok=True)
    for name, data in fs.items():
        (tmp / name).write_bytes(data)
    return tmp / "trust.json"


def _run(tmp: Path, w: Any, **kw: Any) -> dict[str, Any]:
    return reader.verify(_stage(tmp, gen.files(w, **kw)))


def _said(answer: dict[str, Any]) -> tuple[str, str]:
    return answer["decision"], answer["reason"]


# ---- integer-limit and calendar-limit times: every in-range value gets an answer -----------


@pytest.mark.parametrize("bound", [2**53 - 1, 10**12, 86_400_000_000_000])
def test_an_in_range_apply_bound_gets_an_answer(tmp_path: Path, bound: int) -> None:
    w = gen.Writer("p-apply-bound")
    gen.two_lists(w)
    answer = _run(tmp_path, w, t=gen.trust(maxApplySeconds=bound))
    assert _said(answer) == ("allow", reader.ALLOWED_REASON)


def test_a_list_issued_at_the_last_calendar_second_gets_an_answer(tmp_path: Path) -> None:
    lists = gen.chain(("9999-12-31T23:59:59Z", []))
    w = gen.Writer("p-last-second", lists=lists)
    w.begin(1)
    w.install(1)
    d = w.decision("call-01", ["agent-a"])
    w.outcome(d, "call-01", committed=1)
    answer = _run(tmp_path, w, t=gen.trust(maxApplySeconds=1))
    assert _said(answer) == ("allow", reader.ALLOWED_REASON)


def test_a_forward_at_the_last_calendar_microsecond_is_judged_late(tmp_path: Path) -> None:
    lists = gen.chain((f"{DAY}T09:00:00Z", []), ("9999-12-31T23:59:58Z", []))
    w = gen.Writer("p-last-microsecond", lists=lists)
    w.begin(1)
    w.install(1)

    def last(p: dict[str, Any]) -> None:
        p["recorded_at"] = "9999-12-31T23:59:59.999999Z"

    d = w.decision("call-01", ["agent-a"], edit=last)
    w.outcome(d, "call-01", committed=1, edit=last)
    answer = _run(tmp_path, w, t=gen.trust(maxApplySeconds=1))
    assert _said(answer) == ("deny", "list_not_applied")


def test_the_command_line_prints_an_answer_for_the_top_apply_bound(tmp_path: Path) -> None:
    w = gen.Writer("p-cli")
    gen.two_lists(w)
    trust = _stage(tmp_path, gen.files(w, t=gen.trust(maxApplySeconds=2**53 - 1)))
    run = subprocess.run(
        [sys.executable, "-m", "agent_evidence_vectors.gatewayreplay", str(trust), "--json"],
        capture_output=True,
        text=True,
        check=False,
        env={**os.environ, "PYTHONPATH": os.pathsep.join(p for p in sys.path if p)},
    )
    assert run.returncode == 0, run.stderr
    assert json.loads(run.stdout)["decision"] == "allow"


_ISSUED = ("0001-01-01T00:00:00Z", "9999-12-31T23:59:58Z")
_RECORDED = ("0001-01-01T00:00:00.000000Z", "9999-12-31T23:59:59.999999Z")


def _micros(text: str) -> int:
    """Microseconds from 0001-01-01 by integer arithmetic alone, as the test's own oracle."""
    date, _, clock = text.rstrip("Z").partition("T")
    year, month, day = (int(x) for x in date.split("-"))
    hms, _, frac = clock.partition(".")
    hour, minute, second = (int(x) for x in hms.split(":"))
    days = sum(
        366 if (y % 4 == 0 and y % 100 != 0) or y % 400 == 0 else 365 for y in range(1, year)
    )
    leap = (year % 4 == 0 and year % 100 != 0) or year % 400 == 0
    lengths = [31, 29 if leap else 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31]
    days += sum(lengths[: month - 1]) + day - 1
    seconds = ((days * 24 + hour) * 60 + minute) * 60 + second
    return seconds * 1_000_000 + int(frac.ljust(6, "0"))


@pytest.mark.parametrize("bound", [1, 2**31 - 1, 2**31, 2**53 - 1])
@pytest.mark.parametrize("issued", _ISSUED)
@pytest.mark.parametrize("recorded", _RECORDED)
def test_every_apply_bound_and_calendar_end_compares_exactly(
    tmp_path: Path, bound: int, issued: str, recorded: str
) -> None:
    """List 2 is never journalled; a forward and its released outcome stand at a calendar end.
    The answer is deny list_not_applied exactly when the line is later than issuedAt plus the
    bound, computed here by integer arithmetic, and allow otherwise."""
    lists = gen.chain((issued, []), (issued, []))
    w = gen.Writer("p-exact", lists=lists)
    w.begin(1)
    w.install(1)

    def at(p: dict[str, Any]) -> None:
        p["recorded_at"] = recorded

    d = w.decision("call-01", ["agent-a"], edit=at)
    w.outcome(d, "call-01", committed=1, edit=at)
    late = _micros(recorded) > _micros(issued) + bound * 1_000_000
    want = ("deny", "list_not_applied") if late else ("allow", reader.ALLOWED_REASON)
    assert _said(_run(tmp_path, w, t=gen.trust(maxApplySeconds=bound))) == want


# ---- an outcome bound by its digest and by its statement subject ----------------------------


def _relay(edit: Any = None) -> Any:
    """call-A (agent-a) and call-B (agent-b) are forwarded under list 1; list 2 (agent-a) begins
    and names call-A; call-A's outcome is released, not in flight."""
    w = gen.Writer("p-relay")
    w.begin(1)
    w.install(1)
    da = w.decision("call-A", ["agent-a"])
    db = w.decision("call-B", ["agent-b"])
    w.begin(2, ["call-A"])
    w.outcome(da, "call-A", committed=1, edit=edit(db) if edit else None)
    w.install(2, ["call-A"])
    return w


def test_control_the_named_call_relayed_is_denied(tmp_path: Path) -> None:
    assert _said(_run(tmp_path, _relay())) == ("deny", "relayed_after_revocation")


def test_an_outcome_whose_subject_digest_is_not_its_bound_decision_is_malformed(
    tmp_path: Path,
) -> None:
    """The signed subject says call-A's decision line; the predicate binds call-B's."""

    def rebind(db: str) -> Any:
        return lambda p: p.__setitem__("decision_record_sha256", db)

    answer = _run(tmp_path, _relay(rebind))
    assert _said(answer) == ("deny", "record_malformed:subject")


def test_an_outcome_whose_subject_names_another_call_than_its_decision_is_denied(
    tmp_path: Path,
) -> None:
    """Subject {name: call-A, digest: call-B's line} and decision_record_sha256 call-B's line."""
    statements = tc._statements(_relay().journal())
    outcome = next(s for s in statements if s["predicate"]["record_kind"] == "outcome")
    decision_b = next(s for s in statements if s["subject"][0]["name"] == "call-B")
    lines = _relay().journal().split(b"\n")
    db = hashlib.sha256(lines[statements.index(decision_b)]).hexdigest()
    outcome["predicate"]["decision_record_sha256"] = db
    outcome["subject"][0]["digest"]["sha256"] = db
    staged = _stage(tmp_path, gen.files(_relay(), journal=_chain(statements)))
    assert _said(reader.verify(staged)) == ("deny", "outcome_names_another_call")


def _chain(statements: list[dict[str, Any]]) -> bytes:
    """Re-chain and re-sign statements in order, keeping every digest the statements name."""
    lines: list[bytes] = []
    previous = reader.GENESIS
    for n, st in enumerate(copy.deepcopy(statements), start=1):
        st["predicate"]["sequence"], st["predicate"]["previous_record_sha256"] = n, previous
        line = gen.envelope(gen.jcs(st))
        previous = hashlib.sha256(line).hexdigest()
        lines.append(line)
    return b"".join(line + b"\n" for line in lines)


@pytest.mark.parametrize("where", ["name", "digest"])
def test_a_decision_whose_subject_is_not_its_intent_is_malformed(
    tmp_path: Path, where: str
) -> None:
    statements = tc._statements((tc.ROOT / "cases" / tc.CONTROL / "journal.jsonl").read_bytes())
    decision = next(s for s in statements if s["predicate"]["record_kind"] == "decision")
    if where == "name":
        decision["subject"][0]["name"] = "call-99"
    else:
        decision["predicate"]["intent"]["tool"] = "another-tool"
    answer = tc._judge(tmp_path, tc.CONTROL, _chain(statements))
    assert _said(answer) == ("deny", "record_malformed:subject")


def test_a_revocation_record_whose_subject_is_not_its_list_is_malformed(tmp_path: Path) -> None:
    statements = tc._statements((tc.ROOT / "cases" / tc.CONTROL / "journal.jsonl").read_bytes())
    statements[0]["subject"][0]["digest"]["sha256"] = "9" * 64
    answer = tc._judge(tmp_path, tc.CONTROL, _chain(statements))
    assert _said(answer) == ("deny", "record_malformed:subject")


@pytest.mark.parametrize("digest", [{}, {"sha256": "AB" * 32}, {"sha256": "ab" * 32, "x": "y"}])
def test_a_subject_digest_outside_its_shape_is_malformed(tmp_path: Path, digest: Any) -> None:
    statements = tc._statements((tc.ROOT / "cases" / tc.CONTROL / "journal.jsonl").read_bytes())
    statements[0]["subject"][0]["digest"] = digest
    answer = tc._judge(tmp_path, tc.CONTROL, _chain(statements))
    assert _said(answer) == ("deny", "record_malformed:statement")


def test_a_clear_decision_without_an_intent_is_malformed(tmp_path: Path) -> None:
    statements = tc._statements((tc.ROOT / "cases" / tc.CONTROL / "journal.jsonl").read_bytes())
    decision = next(s for s in statements if s["predicate"]["record_kind"] == "decision")
    del decision["predicate"]["intent"]
    answer = tc._judge(tmp_path, tc.CONTROL, _chain(statements))
    assert _said(answer) == ("deny", "record_malformed:intent")


SEALED_CONTROL = "allow-sealed-opened-by-disclosures"


@pytest.mark.parametrize("index", range(10))
def test_a_sealed_line_whose_subject_is_not_its_leaf_is_malformed(
    tmp_path: Path, index: int
) -> None:
    """Every kind in the sealed form: a subject naming another leaf than the line's own."""
    w = gen.Writer(SEALED_CONTROL, sealed=True)
    gen.two_lists(w)
    assert len(w.lines) == 10
    w.restate(index, lambda st: st["subject"][0].__setitem__("name", "probity-record/" + "0" * 32))
    assert _said(_run(tmp_path, w)) == ("deny", "record_malformed:subject")


def test_control_the_sealed_two_list_journal_restated_unchanged_is_allowed(tmp_path: Path) -> None:
    w = gen.Writer(SEALED_CONTROL, sealed=True)
    gen.two_lists(w)
    w.restate(0, lambda st: None)
    assert _said(_run(tmp_path, w)) == ("allow", reader.ALLOWED_REASON)


def test_a_sealed_outcome_carrying_another_decisions_leaf_names_another_call(
    tmp_path: Path,
) -> None:
    w = gen.Writer("p-sealed-relay", sealed=True)
    w.begin(1)
    w.install(1)
    da = w.decision("call-A", ["agent-a"])
    db = w.decision("call-B", ["agent-b"])
    w.begin(2, ["call-A"])
    w.outcome(da, "call-A", committed=1)
    w.restate(5, lambda st: st["predicate"].__setitem__("decision_record_sha256", db))
    assert _said(_run(tmp_path, w)) == ("deny", "outcome_names_another_call")


# ---- a subject spelled outside the list kind's id form ---------------------------------------


def _subject_form(grant: str, agent: str = "agent-c") -> Any:
    lists = gen.chain(
        (f"{DAY}T09:00:00Z", []),
        (f"{DAY}T09:10:00Z", [("grant", GRANT), ("agent", "agent-a")]),
    )
    w = gen.Writer("p-subject-form", lists=lists)
    w.begin(1)
    w.install(1)
    w.begin(2)
    w.install(2)

    def edit(p: dict[str, Any]) -> None:
        p["revocation"]["subjects"]["grants"] = [grant] if grant else []

    d = w.decision("call-01", [agent], seq=2, edit=edit)
    w.outcome(d, "call-01", committed=2)
    return w


def test_a_chain_of_two_entries_in_one_list_folds() -> None:
    lists = gen.chain((f"{DAY}T09:00:00Z", [("grant", GRANT), ("agent", "agent-a")]))
    state = reader.fold(lists, [gen.LIST_ROOT.kid])[1]
    assert state.revoked == {("grant", GRANT), ("agent", "agent-a")}


def test_control_a_revoked_grant_in_its_own_form_is_denied(tmp_path: Path) -> None:
    answer = _run(tmp_path, _subject_form(GRANT))
    assert _said(answer) == ("deny", "forwarded_after_revocation")


def test_control_a_revoked_agent_in_its_own_form_is_denied(tmp_path: Path) -> None:
    answer = _run(tmp_path, _subject_form("", agent="agent-a"))
    assert _said(answer) == ("deny", "forwarded_after_revocation")


@pytest.mark.parametrize(
    ("grant", "agent"),
    [
        (GRANT.upper(), "agent-c"),
        (GRANT[:-1], "agent-c"),
        ("", "agent-a "),
        ("", ""),
        ("", "agent-é"),
    ],
)
def test_a_subject_id_the_list_format_cannot_hold_is_malformed(
    tmp_path: Path, grant: str, agent: str
) -> None:
    answer = _run(tmp_path, _subject_form(grant, agent=agent))
    assert _said(answer) == ("deny", "record_malformed:revocation.subjects")


@pytest.mark.parametrize("agent", ["agent a", "agent-\u00e9", ""])
def test_a_disclosed_subject_outside_its_form_is_malformed(tmp_path: Path, agent: str) -> None:
    """The sealed form: the disclosure opens its commitment, and the opened subjects are read
    by the same form rule as the clear form's."""
    w = gen.Writer("p-sealed-subject-form", sealed=True)
    w.begin(1)
    w.install(1)
    d = w.decision("call-01", [agent])
    w.outcome(d, "call-01", committed=1)
    assert _said(_run(tmp_path, w)) == ("deny", "record_malformed:revocation.subjects")


# ---- a deny is not downgraded by a line after it ------------------------------------------

DENY_CASE = "deny-relayed-after-revocation"


def _deny_case() -> list[dict[str, Any]]:
    return tc._statements((tc.ROOT / "cases" / DENY_CASE / "journal.jsonl").read_bytes())


def test_a_crash_torn_line_terminated_after_a_deny_keeps_the_deny(tmp_path: Path) -> None:
    data = (tc.ROOT / "cases" / DENY_CASE / "journal.jsonl").read_bytes()
    answer = tc._judge(tmp_path, DENY_CASE, data + b'{"payload":"eyJf\n')
    assert _said(answer) == ("deny", "relayed_after_revocation")


@pytest.mark.parametrize("label", [reader.PENDING, reader.INSTALLED])
def test_a_signed_record_beyond_the_chain_after_a_deny_keeps_the_deny(
    tmp_path: Path, label: str
) -> None:
    statements = _deny_case()
    extra = copy.deepcopy(
        next(s for s in statements if s["predicate"]["record_kind"] == "revocation")
    )
    extra["predicate"]["list_seq"] = 2**53 - 1
    extra["predicate"]["label"] = label
    answer = tc._judge(tmp_path, DENY_CASE, tc._rewrite([*statements, extra]))
    assert _said(answer) == ("deny", "relayed_after_revocation")


def test_a_pinned_head_over_a_replaced_middle_line_denies(tmp_path: Path) -> None:
    lines = (tc.ROOT / "cases" / tc.CONTROL / "journal.jsonl").read_bytes().split(b"\n")[:-1]
    head = {"count": len(lines), "sha256": hashlib.sha256(lines[-1]).hexdigest()}
    lines[4] = b'{"payload":"eyJf'
    answer = tc._judge(
        tmp_path, tc.CONTROL, b"".join(x + b"\n" for x in lines), trust=gen.trust(journalHead=head)
    )
    assert _said(answer) == ("deny", "record_unreadable_within_chain")


def test_an_unreadable_line_the_chain_covers_is_denied(tmp_path: Path) -> None:
    """A torn line a restarted writer terminated and chained to: the writer rule says torn
    bytes are removed before the next append, so an unreadable line inside the chain denies."""
    w = gen.Writer("p-covered-unreadable")
    w.begin(1)
    w.install(1)
    w.raw(gen.GARBAGE)
    d = w.decision("call-01", ["agent-b"])
    w.outcome(d, "call-01", committed=1)
    answer = _run(tmp_path, w)
    assert _said(answer) == ("deny", "record_unreadable_within_chain")
    assert answer["judgedLines"] == 0


def test_an_unreadable_line_before_a_deny_denies(tmp_path: Path) -> None:
    w = gen.Writer("p-unreadable-first")
    w.raw(gen.GARBAGE)
    gen.two_lists(w)
    w.decision("call-09", ["agent-a"], seq=2)
    assert _said(_run(tmp_path, w)) == ("deny", "record_unreadable_within_chain")


@pytest.mark.parametrize("label", [reader.PENDING, reader.INSTALLED])
def test_a_signed_record_beyond_the_chain_before_a_deny_keeps_the_deny(
    tmp_path: Path, label: str
) -> None:
    statements = _deny_case()
    extra = copy.deepcopy(
        next(s for s in statements if s["predicate"]["record_kind"] == "revocation")
    )
    extra["predicate"]["list_seq"] = 2**53 - 1
    extra["predicate"]["label"] = label
    answer = tc._judge(tmp_path, DENY_CASE, tc._rewrite([extra, *statements]))
    # the record before the forward also fences it through the head's revocations
    assert _said(answer) == ("deny", "forwarded_after_revocation")
    assert answer["faces"]["relay"] == "failed"


def test_an_unreadable_line_anywhere_never_reads_as_allow(tmp_path: Path) -> None:
    """Every line of the control in turn becomes unreadable, once with the next line linked
    to its bytes and once linked to the original: inside the chain it denies, last it is set
    aside and the answer is not established."""
    for index in range(10):
        for linked in (True, False):
            w = gen.Writer("allow-two-lists")
            gen.two_lists(w)
            w.lines[index] = gen.GARBAGE
            if linked and index < 9:
                w.restate(index + 1, lambda st: None)
            answer = _run(tmp_path / f"{index}-{linked}", w)
            want = (
                ("not_established", "record_unreadable")
                if index == 9
                else ("deny", "record_unreadable_within_chain")
            )
            assert _said(answer) == want, (index, linked)


# ---- a list beyond the chain's head is read through its known lower bound ----------------


FAR = 2**53 - 1


def _far(name: str, lists: Any = None) -> Any:
    w = gen.Writer(name, **({"lists": lists} if lists is not None else {}))
    w.begin(1)
    w.install(1)
    return w


def test_a_check_that_reads_an_unknown_list_is_never_verified(tmp_path: Path) -> None:
    """A pending record of seq 2^53 - 1 at line 1, a never-journalled chain list whose apply
    deadline has passed, then a forward: latency passes only through the record beyond the
    head, so it is not checked, and the answer is never allow."""
    w = gen.Writer("p-unknown-latency", lists=AGENT_LISTS)
    w.begin(FAR, digest=gen.FAR_DIGEST, at=5)
    w.begin(1, at=10)
    w.install(1, at=11)
    d = w.decision("call-01", ["agent-c"], at=10800)
    w.outcome(d, "call-01", committed=1, at=10801)
    answer = _run(tmp_path, w, t=BOUND)
    assert _said(answer) == ("not_established", "revocation_chain_behind_journal")
    assert answer["faces"]["latency"] == "not_checked"
    assert answer["faces"]["admission"] == "not_checked"
    assert answer["judgedLines"] == len(w.lines)


def test_a_lower_bound_signer_key_fence_denies(tmp_path: Path) -> None:
    w = _far("p-far-key", lists=KEY_LISTS)
    w.install(FAR, digest=gen.FAR_DIGEST)
    w.decision("call-01", ["agent-c"], forwarded=False, block="refusal", seq=1)
    assert _said(_run(tmp_path, w)) == ("deny", "signer_key_revoked")


def test_a_lower_bound_revoking_commit_denies(tmp_path: Path) -> None:
    w = _far("p-far-commit")
    d = w.decision("call-01", ["agent-a"], seq=1)
    w.begin(FAR, ["call-01"], digest=gen.FAR_DIGEST)
    w.outcome(d, "call-01", committed=FAR, committed_digest=gen.FAR_DIGEST, in_flight=FAR)
    assert _said(_run(tmp_path, w)) == ("deny", "committed_under_revoking_list")


def test_a_lower_bound_enumeration_denies(tmp_path: Path) -> None:
    w = _far("p-far-enumeration")
    w.decision("call-01", ["agent-b"])
    w.begin(FAR, digest=gen.FAR_DIGEST)
    assert _said(_run(tmp_path, w)) == ("deny", "in_flight_not_named")


def test_an_unknown_admission_digest_is_never_failed_and_not_checked(tmp_path: Path) -> None:
    w = _far("p-far-digest")
    w.begin(FAR, digest=gen.FAR_DIGEST)
    w.install(FAR, digest=gen.FAR_DIGEST)
    d = w.decision("call-01", ["agent-c"], seq=FAR, digest="sha256:" + "7" * 64)
    w.outcome(d, "call-01", committed=FAR, committed_digest="sha256:" + "6" * 64)
    answer = _run(tmp_path, w)
    assert _said(answer) == ("not_established", "revocation_chain_behind_journal")
    assert answer["faces"]["currency"] == "not_checked"


def test_an_unknown_before_release_list_is_never_failed_and_not_checked(tmp_path: Path) -> None:
    w = _far("p-far-release")
    d = w.decision("call-01", ["agent-c"], seq=1)
    w.begin(FAR, ["call-01"], digest=gen.FAR_DIGEST)
    w.outcome(d, "call-01", released=False, before=FAR)
    answer = _run(tmp_path, w)
    assert _said(answer) == ("not_established", "revocation_chain_behind_journal")
    assert answer["faces"]["admission"] == "not_checked"


# ---- a list the gateway never takes up: outcomes and the signer key ---------------------


def _never_taken_up(lists: Any, late_forward: bool) -> Any:
    w = gen.Writer("p-never-taken-up", lists=lists)
    w.begin(1, at=10)
    w.install(1, at=11)
    d = w.decision("call-01", ["agent-a"], at=1800)  # 09:30, before list 2 is issued
    if late_forward:
        d2 = w.decision("call-02", ["agent-c"], at=10800)  # 12:00
        w.outcome(d2, "call-02", committed=1, at=10801)
    w.outcome(d, "call-01", committed=1, at=10802)  # 12:00, released, list 2 never journalled
    return w


AGENT_LISTS = gen.chain((f"{DAY}T09:00:00Z", []), (f"{DAY}T10:00:00Z", [("agent", "agent-a")]))
KEY_LISTS = gen.chain(
    (f"{DAY}T09:00:00Z", []), (f"{DAY}T10:00:00Z", [("key", gen.JOURNAL_KEY.kid)])
)
BOUND = gen.trust(maxApplySeconds=300)


def test_control_a_forward_after_the_apply_deadline_is_denied(tmp_path: Path) -> None:
    answer = _run(tmp_path, _never_taken_up(AGENT_LISTS, True), t=BOUND)
    assert _said(answer) == ("deny", "list_not_applied")


def test_an_outcome_released_after_the_apply_deadline_is_denied(tmp_path: Path) -> None:
    answer = _run(tmp_path, _never_taken_up(AGENT_LISTS, False), t=BOUND)
    assert _said(answer) == ("deny", "list_not_applied")


def test_a_revoked_journal_key_signing_after_the_apply_deadline_is_denied(tmp_path: Path) -> None:
    answer = _run(tmp_path, _never_taken_up(KEY_LISTS, False), t=BOUND)
    assert _said(answer) == ("deny", "signer_key_revoked")


def test_a_revoked_journal_key_on_an_unreleased_line_after_the_deadline_is_denied(
    tmp_path: Path,
) -> None:
    w = gen.Writer("p-key-unreleased", lists=KEY_LISTS)
    w.begin(1, at=10)
    w.install(1, at=11)
    d = w.decision("call-01", ["agent-a"], at=1800)
    w.outcome(d, "call-01", released=False, at=10802)
    answer = _run(tmp_path, w, t=BOUND)
    assert _said(answer) == ("deny", "signer_key_revoked")


def test_an_in_flight_released_outcome_after_the_deadline_is_late(tmp_path: Path) -> None:
    """An outcome released with an in_flight block: bytes left when the gate opened the
    forward, so the outcome acts and is judged against the apply deadline."""
    w = gen.Writer("p-in-flight-late", lists=AGENT_LISTS)
    w.begin(1, at=10)
    w.install(1, at=11)
    d = w.decision("call-01", ["agent-c"], at=1800)
    w.outcome(d, "call-01", committed=1, in_flight=1, at=10802)
    assert _said(_run(tmp_path, w, t=BOUND)) == ("deny", "list_not_applied")


def test_a_key_revoked_by_a_begun_uninstalled_list_is_fenced_after_its_deadline(
    tmp_path: Path,
) -> None:
    """List 2 revokes the journal key and is begun within the bound, so latency holds; it is
    never installed, and a line the key signs after the deadline is still refused."""
    w = gen.Writer("p-key-begun", lists=KEY_LISTS)
    w.begin(1, at=10)
    w.install(1, at=11)
    w.begin(2, at=3660)
    w.decision("call-01", ["agent-c"], forwarded=False, block="refusal", seq=1, at=10800)
    answer = _run(tmp_path, w, t=BOUND)
    assert _said(answer) == ("deny", "signer_key_revoked")
    assert answer["faces"]["latency"] == "verified"


# ---- the latency boundary at equal and one-microsecond-later times -----------------------


@pytest.mark.parametrize(("frac", "want"), [("000000", "allow"), ("000001", "deny")])
def test_the_apply_deadline_is_inclusive(tmp_path: Path, frac: str, want: str) -> None:
    w = gen.Writer("p-boundary", lists=AGENT_LISTS)
    w.begin(1, at=10)
    w.install(1, at=11)

    def edit(p: dict[str, Any]) -> None:
        p["recorded_at"] = p["recorded_at"][:-7] + frac + "Z"

    d = w.decision("call-01", ["agent-c"], at=3900, edit=edit)  # 10:05:00 = issuedAt + 300
    w.outcome(d, "call-01", committed=1, at=3900, edit=edit)
    assert _run(tmp_path, w, t=BOUND)["decision"] == want


# ---- the record digest refusal and the currency face code are distinct stages ------------


def test_the_record_digest_refusal_judges_no_line_and_the_face_code_fails_currency() -> None:
    names = sorted(p.name for p in (tc.ROOT / "cases").iterdir() if "digest-not-in-chain" in p.name)
    assert names
    for name in names:
        answer = reader.verify(tc.ROOT / "cases" / name / "trust.json")
        assert answer["decision"] == "deny", name
        if answer["reason"] == "revocation_record_digest_not_in_chain":
            assert answer["judgedLines"] == 0
            assert set(answer["faces"].values()) == {"not_checked"}
        else:
            assert answer["reason"] == "list_digest_not_in_chain", name
            assert answer["faces"]["currency"] == "failed"


# ---- a refusal is answered inside the fault net ------------------------------------------


@pytest.mark.parametrize("index", [0, 2])
def test_a_sealed_member_with_an_empty_name_is_answered_never_raised(
    tmp_path: Path, index: int
) -> None:
    """A sealed line carrying the members "" and "." splits "." into an empty head that
    collides with "": the refusal is answered as record_malformed, never raised past
    verify(), and the command line prints it."""
    w = gen.Writer(f"p-empty-member-{index}", sealed=True)
    gen.two_lists(w)

    def add(statement: dict[str, Any]) -> None:
        statement["predicate"][""] = 5
        statement["predicate"]["."] = 1

    w.restate(index, add)
    trust = _stage(tmp_path, gen.files(w))
    answer = reader.verify(trust)
    assert _said(answer) == ("deny", "record_malformed:predicate")
    run = subprocess.run(
        [sys.executable, "-m", "agent_evidence_vectors.gatewayreplay", str(trust), "--json"],
        capture_output=True,
        text=True,
        check=False,
        env={**os.environ, "PYTHONPATH": os.pathsep.join(p for p in sys.path if p)},
    )
    assert run.returncode == 1, run.stderr
    assert json.loads(run.stdout)["reason"] == "record_malformed:predicate"


def test_a_refusal_that_faults_while_answered_is_a_reader_fault(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    w = gen.Writer("p-refusal-fault")
    gen.two_lists(w)
    trust = _stage(tmp_path, gen.files(w, t=gen.trust(maxApplySeconds=0)))

    def broken(exc: Any, skip: Any) -> Any:
        raise IndexError("a fault while answering a refusal")

    monkeypatch.setattr(reader, "_refusal", broken)
    answer = reader.verify(trust)
    assert _said(answer) == ("not_established", reader.READER_FAULT)
