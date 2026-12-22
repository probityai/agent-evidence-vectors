"""The checker judges every member under the text it is labelled with: a published
member under the published text, a proposed member under the proposed text, and
both are scored, so a member whose declared verdict its own text does not give
fails, a published one above all (release v0.39.0 shipped FR2 and PS1b with the
proposed verdict under a published label)."""

from __future__ import annotations

import contextlib
import importlib.util
import inspect
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
PROPOSED = {"revision": "draft-gilda-audit-agent-audit-record-05", "text": "docs/proposals/x.md"}


def _load(name: str, path: Path) -> Any:
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    # A dataclass resolves its module through sys.modules while the class body
    # runs, so the module is registered before it executes.
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


corpus = _load("audit_record_check_vectors", ROOT / "check_vectors.py")
from agent_evidence_vectors import auditrecord, strictjson  # noqa: E402


def test_each_member_is_judged_under_the_text_it_is_labelled_with(monkeypatch: Any) -> None:
    seen: dict[str, str] = {}

    def fails(entry: dict[str, Any], policy: Any) -> bool:
        seen[entry["draftId"]] = policy.text
        return False

    monkeypatch.setattr(corpus, "_fails", fails)
    manifest = {
        "vectors": [
            {"draftId": "FR2", "expected": {"verdict": "valid"}, "draftRevision": "x-00"},
            {"draftId": "FR28", "expected": {"verdict": "malformed"}, "proposed": PROPOSED},
        ]
    }
    assert corpus._failing(manifest) == ""
    assert seen == {"FR2": auditrecord.TEXT_PUBLISHED, "FR28": auditrecord.TEXT_PROPOSED_05}


def test_a_proposed_member_is_scored_not_left_out(monkeypatch: Any) -> None:
    monkeypatch.setattr(corpus, "_fails", lambda entry, policy: True)
    manifest = {
        "vectors": [
            {"draftId": "CS54", "expected": {"set": {}}},
            {"draftId": "CS55", "expected": {"set": {}}, "proposed": PROPOSED},
        ]
    }
    assert corpus._failing(manifest) == "CS54,CS55"


def test_the_text_of_a_member_follows_its_label() -> None:
    assert auditrecord.text_of({"draftRevision": "x-00"}) == auditrecord.TEXT_PUBLISHED
    assert auditrecord.text_of({"proposed": PROPOSED}) == auditrecord.TEXT_PROPOSED_05
    assert auditrecord.text_of(None) == auditrecord.TEXT_PUBLISHED
    policy = auditrecord.policy_for({"predicateType": "p"}, {"proposed": PROPOSED})
    assert policy.text == auditrecord.TEXT_PROPOSED_05
    named = auditrecord.policy_for(
        {"predicateType": "p"}, {"proposed": PROPOSED}, auditrecord.TEXT_PUBLISHED
    )
    assert named.text == auditrecord.TEXT_PUBLISHED


def test_a_text_the_reader_does_not_implement_is_refused() -> None:
    try:
        auditrecord.Policy("p", "k", "draft-gilda-audit-agent-audit-record-06")
    except ValueError:
        return
    raise AssertionError("Policy accepted a text no reader implements")


def _set_groups() -> list[list[dict[str, Any]]]:
    """Every ledger group of every set member the corpus carries."""
    groups: list[list[dict[str, Any]]] = []
    for entry in corpus._manifest()["vectors"]:
        if not corpus._set(entry):
            continue
        predicates = [
            strictjson.loads(auditrecord._envelope_payload(env)[1])["predicate"]
            for env in corpus._envelopes(entry)
        ]
        groups.extend(auditrecord.consumption_groups(predicates))
    return groups


def test_every_set_check_takes_the_group_and_the_text_under_every_reading() -> None:
    """consumption_set_findings calls each SET_RULES check as check(group, text).
    A reading the section sweep swaps in has to take that shape too: the
    digest-keyed stale-state reading once installed a check of the group alone,
    and the sweep raised TypeError at that row."""
    groups = _set_groups()
    assert groups, "the corpus carries no set member, so no set check runs"
    readings = [("the reader as published", contextlib.nullcontext)] + [
        (label, weaken) for label, weaken, _ in corpus.SECTION_READINGS
    ]
    default = list(auditrecord.SET_RULES)
    swapped = 0
    for label, weaken in readings:
        with weaken():
            for name, _code, check in auditrecord.SET_RULES:
                inspect.signature(check).bind(groups[0], auditrecord.TEXT_PUBLISHED)
                for text in auditrecord.TEXTS:
                    for group in groups:
                        result = check(group, text)
                        assert isinstance(result, bool), f"{label}: {name} returned {result!r}"
            swapped += auditrecord.SET_RULES != default
    assert swapped, "no reading swapped a set check, so the shape went untested"


def test_the_digest_keyed_stale_reading_runs_to_its_members() -> None:
    label = "the stale-state check keyed on the request digest rather than the operation key"
    rows = [(weaken, want) for name, weaken, want in corpus.SECTION_READINGS if name == label]
    assert len(rows) == 1
    weaken, want = rows[0]
    manifest = corpus._manifest()
    with weaken():
        assert corpus._failing(manifest) == want


def test_two_roots_for_one_log_and_size_are_refused() -> None:
    head = {"logId": "aa", "treeSize": 3, "rootHash": "01", "timestamp": "2026-09-19T11:05:00Z"}
    same_size = {"anchorTrust": {"treeHeads": [head, {**head, "rootHash": "02"}]}}
    assert corpus._tree_head_check(same_size) == [
        "anchorTrust.treeHeads pins 2 roots for log aa at treeSize 3"
    ]
    for other in ({"logId": "bb"}, {"treeSize": 4}, {"rootHash": "01"}):
        moved = {"anchorTrust": {"treeHeads": [head, {**head, "rootHash": "02", **other}]}}
        assert corpus._tree_head_check(moved) == []
    assert corpus._tree_head_check({"anchorTrust": {"treeHeads": []}})
    assert corpus._tree_head_check(corpus._manifest()) == []


def test_a_parser_that_keeps_one_occurrence_accepts_only_its_own_member() -> None:
    """Each member's signature holds for one lenient parser, so that parser is
    refused by nothing but Section 4.1.2, and the other one by the signature."""
    manifest = corpus._manifest()
    members = {e["draftId"]: e for e in manifest["vectors"] if e["draftId"] in ("T3", "T3b")}
    want = {
        ("last", "T3"): ("valid", []),
        ("last", "T3b"): ("malformed", ["signature-invalid"]),
        ("first", "T3"): ("malformed", ["signature-invalid"]),
        ("first", "T3b"): ("valid", []),
    }
    for (kept, draft_id), (verdict, codes) in want.items():
        policy = auditrecord.policy_for(manifest, members[draft_id])
        with corpus._repeated_name_kept(kept):
            report = corpus._verify(members[draft_id], policy)
        assert (report.verdict, list(report.codes)) == (verdict, codes), (kept, draft_id)
    for entry in members.values():
        report = corpus._verify(entry, auditrecord.policy_for(manifest, entry))
        assert list(report.codes) == ["duplicate-member"]
