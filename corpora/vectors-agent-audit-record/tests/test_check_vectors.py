"""The checker judges every member under the text it is labelled with: a published
member under the published text, a proposed member under the proposed text, and
both are scored, so a member whose declared verdict its own text does not give
fails, a published one above all (release v0.39.0 shipped FR2 and PS1b with the
proposed verdict under a published label)."""

from __future__ import annotations

import importlib.util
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
from agent_evidence_vectors import auditrecord  # noqa: E402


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
