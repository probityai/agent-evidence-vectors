#!/usr/bin/env python3
"""Each agent-audit-record member names the text it tests, and the label is derived.

An outside verifier written from revision 03 differed from the manifest on 38
members. Every one tested a rule of unpublished text, while the manifest labelled
15 of them revision 01 and 22 an unpublished revision 04. The labels were typed
beside each member group. They are now derived from the published texts vendored
under the corpus, and a member whose rule no published text states is
``proposed``. Revision 04 was published on 19 November 2026 and its Appendix B
prints all 68 members that were proposed for it, so none is proposed for it now;
the members of the principal, evaluated-at, deadline-boundary and delegation-root
binding proposals are proposed for revision 05. X15 is proposed for it too: -04 prints
the row, and its printed dating result is one its Section 4.7.1 does not state, so the
generator lists it as restated. Release v0.39.0 moved the expected
verdicts of the published members FR2 and PS1b to the proposed freshness boundary
while keeping their published labels; the published text prints FR2 valid and PS1b
open, so the generator now holds every published member's verdict to the latest
published text, and the proposed boundary is tested on bytes of its own (FR28,
PS1c). This test pins that:

- the row identifiers read from each vendored Appendix B are the ones it prints
  (revision 01 prints CS1 to CS9 and no CS10, revision 02 adds CS10 to CS17,
  revision 04 adds CS18 to CS54, PS3 to PS5, PR, DS and X1 to X18);
- the committed manifest labels every member with a published revision: the 38
  members and CS32 with revision 04, and X2, X3, X8 to X14 and X16, which -04 also
  prints, with -03, whose sections first stated their rules; PS6, which no
  Appendix B prints, with -04, whose Section 5.4 states its rule;
- the generator refuses a member that is published and proposed at once, a
  section member whose revision has no such section, and a section entry that
  names no revision earlier than the Appendix B that first prints the row;
- the harness refuses a manifest that labels a member with an unpublished
  revision, or whose textCounts disagree with its members;
- the generator refuses a published member whose declared verdict is not the one
  the latest published text prints: FR2 declared malformed (the v0.39.0 defect),
  PS1b settled to one verdict, a set verdict Appendix B prints otherwise, and an
  open member the text does not name open; a proposed member is not held to it.

Usage: uv run --extra generators python scripts/audit-record-text-tier-test.py
"""

from __future__ import annotations

import collections
import copy
import importlib.util
import json
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
CORPUS = REPO / "corpora" / "vectors-agent-audit-record"
sys.path.insert(0, str(REPO / "packaging"))

import run_vectors  # noqa: E402,F401
from agent_evidence_vectors import auditrecord  # noqa: E402


def _gen():  # type: ignore[no-untyped-def]
    spec = importlib.util.spec_from_file_location("gen_under_test", CORPUS / "gen_vectors.py")
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


#: The members an outside -03 verifier differed on, by the cause of each.
DIFFERED = (
    [f"CS{n}" for n in (18, 19, 20, 21, 22, 26, 27, 28, 29, 30, 31, 34, 38, 39, 40)]
    + [f"CS{n}" for n in (41, 43, 48, 49, 50, 53, 54)]
    + [f"PR{n}" for n in range(4, 12)]
    + [f"DS{n}" for n in range(4, 11)]
    + ["X6", "CS32"]
)


REV04 = "draft-gilda-audit-agent-audit-record-04"
# The text findings the manifest records: members the published text states, and members
# proposed for revision 05 by docs/proposals/audit-record-04-evaluated-at.md.
REV05 = "draft-gilda-audit-agent-audit-record-05"
PROPOSED_TEXT_FINDINGS = 33
#: Every proposed member is proposed for revision 05, by the proposal that states its rule.
PROPOSED_BY_TEXT = collections.Counter(
    {
        (REV05, "docs/proposals/audit-record-04-principal.md"): 16,
        (REV05, "docs/proposals/audit-record-04-evaluated-at.md"): 11,
        (REV05, "docs/proposals/audit-record-05-deadline-boundary.md"): 1,
        (REV05, "docs/proposals/audit-record-05-delegation-root-binding.md"): 4,
        (REV05, "docs/proposals/audit-record-05-unreadable-record.md"): 1,
    }
)


def _check_rows(gen, failures: list[str]) -> set[str]:
    rows = {
        rev: gen.appendix_b_rows(gen._published_text(rev))
        for rev, _ in gen.PUBLISHED_REVISIONS
    }
    if "CS9" not in rows["01"] or "CS10" in rows["01"]:
        failures.append("revision 01's Appendix B should print CS9 and no CS10")
    if "CS17" not in rows["02"] or "CS18" in rows["03"]:
        failures.append("revision 02 should print CS17, and revision 03 no CS18")
    if len(rows["00"]) != 99:
        failures.append(f"revision 00's Appendix B prints 99 rows, read {len(rows['00'])}")
    if "CS18" not in rows["04"] or "X18" not in rows["04"] or len(rows["04"]) != 218:
        failures.append(f"revision 04 prints 218 rows with CS18 and X18, read {len(rows['04'])}")

    # Revision 04 marks R17 as "next". A restated row tests proposed text.
    # Include rules stated in a published section before an appendix prints them.
    published: set[str] = set().union(*rows.values(), gen.SECTION_REVISION)
    return published.difference(gen.RESTATED, {"R17"})


def _check_labels(manifest: dict, published: set[str], failures: list[str]) -> None:
    by_id = {e["draftId"]: e for e in manifest["vectors"]}
    if len(DIFFERED) != 39:
        failures.append("the differing list should hold 38 members and CS32")
    for draft_id in DIFFERED:
        if by_id[draft_id].get("draftRevision") != REV04:
            failures.append(f"{draft_id} tests text revision 04 publishes and is not labelled -04")
    labelled04 = sorted(d for d, e in by_id.items() if e.get("draftRevision") == REV04)
    if len(labelled04) != 75:
        failures.append(
            "-04 first states the rules of its 68 rows, PS6, CS57, A22, A23 and X19 to X21, "
            f"read {len(labelled04)} members"
        )
    for case, section in (("X19", "4.9"), ("X20", "4.1.1"), ("X21", "4.1.1")):
        if case not in labelled04 or by_id[case].get("draftSection") != section:
            failures.append(f"{case} tests Section {section} of -04")
    if by_id["PS6"].get("draftSection") != "5.4":
        failures.append("PS6 tests a sentence of Section 5.4 of -04, which prints no row for it")
    for draft_id in ("X2", "X3", "X8", "X16"):
        if by_id[draft_id].get("draftRevision") != "draft-gilda-audit-agent-audit-record-03":
            failures.append(
                f"{draft_id}'s rule is stated by a section of -03, which -04 only prints"
            )
    _check_published(manifest, published, failures)
    _check_manifest_header(manifest, by_id, len(published), failures)


def _check_published(manifest: dict, published: set[str], failures: list[str]) -> None:
    """Compare identities as well as totals so one duplicate cannot hide a missing row."""
    observed = collections.Counter(
        e["draftId"] for e in manifest["vectors"] if "draftRevision" in e
    )
    expected = collections.Counter(published)
    if observed != expected:
        failures.append(
            f"published members differ: missing {sorted((expected - observed).elements())}, "
            f"extra {sorted((observed - expected).elements())}"
        )


def _check_manifest_header(
    manifest: dict, by_id: dict, published: int, failures: list[str]
) -> None:
    if by_id["CS10"].get("draftRevision") != "draft-gilda-audit-agent-audit-record-02":
        failures.append("CS10 is first printed by revision 02")
    counts = manifest.get("textCounts")
    if counts != {"proposed": PROPOSED_TEXT_FINDINGS, "published": published}:
        failures.append(
            f"textCounts should be {published} published and "
            f"{PROPOSED_TEXT_FINDINGS} proposed: {counts}"
        )
    members = [v["proposed"] for v in manifest["vectors"] if "proposed" in v]
    proposed_for = collections.Counter((m["revision"], m["text"]) for m in members)
    if proposed_for != PROPOSED_BY_TEXT:
        failures.append(
            f"the proposed members should be {dict(PROPOSED_BY_TEXT)}: {dict(proposed_for)}"
        )
    if manifest.get("draft") != REV04:
        failures.append(f"the manifest should name revision 04, names {manifest.get('draft')}")
    findings = auditrecord._text_findings(manifest)
    if findings:
        failures.append(f"the committed manifest has text findings: {findings}")


def _check_harness(manifest: dict, published: set[str], failures: list[str]) -> None:
    bad = copy.deepcopy(manifest)
    entries = [e for e in bad["vectors"] if "draftRevision" in e]
    entries[0]["draftId"] = entries[1]["draftId"]
    findings: list[str] = []
    _check_published(bad, published, findings)
    if not findings:
        failures.append("a duplicate published member concealed a missing one")
    rev05 = REV05
    bad = copy.deepcopy(manifest)
    bad["vectors"][0]["draftRevision"] = rev05
    if not any("not a published revision" in f for f in auditrecord._text_findings(bad)):
        failures.append("the harness accepted an unpublished draftRevision")
    bad = copy.deepcopy(manifest)
    bad["textCounts"]["proposed"] += 1
    if not any("textCounts" in f for f in auditrecord._text_findings(bad)):
        failures.append("the harness accepted textCounts that disagree with the members")
    bad = copy.deepcopy(manifest)
    bad["vectors"][0]["proposed"] = {"revision": rev05, "text": "x"}
    if not any("exactly one" in f for f in auditrecord._text_findings(bad)):
        failures.append("the harness accepted a member both published and proposed")
    bad = copy.deepcopy(manifest)
    del bad["vectors"][0]["draftRevision"]
    bad["vectors"][0]["proposed"] = {"revision": REV04, "text": "x"}
    findings = auditrecord._text_findings(bad)
    if not any("proposed names a published revision" in f for f in findings):
        failures.append(
            "the harness accepted a member proposed for revision 04, which is published"
        )


def _check_generator(gen, failures: list[str]) -> None:
    gen.define()
    gen.text_fields(gen.MEMBERS)
    if gen.PROPOSED_REVISION != "draft-gilda-audit-agent-audit-record-05":
        failures.append(f"the next revision after -04 is -05, read {gen.PROPOSED_REVISION}")

    def refused(note: str) -> None:
        try:
            gen.text_fields(gen.MEMBERS)
            failures.append(note)
        except SystemExit:
            pass

    gen.PROPOSED["CS18"] = "docs/proposals/audit-record-04-consumption-ledger.md"
    refused("the generator accepted CS18 as printed by -04 and proposed")
    del gen.PROPOSED["CS18"]
    gen.SECTION_REVISION["CS1"] = "03"
    refused("the generator accepted a section entry -03 for CS1, which -00 prints")
    del gen.SECTION_REVISION["CS1"]
    gen.SECTION_REVISION["X4"] = "03"
    refused("the generator accepted X4 under a Section 4.8 that -03 lacks")
    del gen.SECTION_REVISION["X4"]
    gen.RESTATED["FR28"] = "docs/proposals/audit-record-04-evaluated-at.md"
    refused("the generator accepted FR28 as restated, which no published Appendix B prints")
    del gen.RESTATED["FR28"]
    gen.SECTION_REVISION["X15"] = "03"
    refused("the generator accepted X15 as restated and labelled from a published section")
    del gen.SECTION_REVISION["X15"]
    restated = gen.RESTATED.pop("X15")
    printed = gen._first_printed({r: gen._published_text(r) for r, _ in gen.PUBLISHED_REVISIONS})
    if printed.get("X15") != "04" or "X15" in gen.PROPOSED:
        failures.append("X15 is first printed by -04 and is proposed only as restated")
    gen.RESTATED["X15"] = restated
    gen.text_fields(gen.MEMBERS)
    _check_printed_verdicts(gen, refused, failures)


def _check_printed_verdicts(gen, refused, failures: list[str]) -> None:  # type: ignore[no-untyped-def]
    """Each way a published member's verdict can leave the one its text prints."""
    by_id = {m["draftId"]: m for m in gen.MEMBERS}
    mutants = [
        ("FR2", {"verdict": "malformed", "codes": ["evaluation-inconsistent"]},
         "FR2 declared malformed, which Appendix B of -04 prints valid (release v0.39.0)"),
        ("PS1b", {"verdict": "valid", "readings": None},
         "PS1b settled to valid, which -04 Section 5.4 leaves open"),
        ("CS54", {"joint": {"verdict": "malformed", "codes": [], "withinLimit": [True, True]}},
         "CS54's set declared malformed, which Appendix B of -04 prints valid"),
        ("N2", {"verdict": "valid", "readings": None},
         "N2 settled to valid, which Appendix B of -04 prints indeterminate"),
        ("X15", {"verdict": "valid", "codes": []},
         "X15's record declared valid, which Appendix B of -04 prints malformed"),
        ("FR13b", {"verdict": None, "readings": [{"verdict": "valid"}, {"verdict": "malformed"}]},
         "FR13b declared open, which no published text names open"),
    ]
    for draft_id, change, note in mutants:
        saved = {key: by_id[draft_id][key] for key in change}
        by_id[draft_id].update(change)
        refused(f"the generator accepted {note}")
        by_id[draft_id].update(saved)
    # A proposed member is held to its proposed text by the reader, not to the published one.
    saved_fr28 = by_id["FR28"]["verdict"]
    by_id["FR28"]["verdict"] = "valid"
    try:
        gen.text_fields(gen.MEMBERS)
    except SystemExit as exc:
        failures.append(f"the generator held proposed FR28 to the published text: {exc}")
    by_id["FR28"]["verdict"] = saved_fr28
    gen.text_fields(gen.MEMBERS)


def main() -> int:
    failures: list[str] = []
    gen = _gen()
    published = _check_rows(gen, failures)
    manifest = json.loads((CORPUS / "MANIFEST.json").read_text(encoding="utf-8"))
    _check_labels(manifest, published, failures)
    _check_harness(manifest, published, failures)
    _check_generator(gen, failures)

    for failure in failures:
        print(f"FAIL: {failure}")
    print(f"audit-record text tiers: {len(failures)} failure(s)")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
