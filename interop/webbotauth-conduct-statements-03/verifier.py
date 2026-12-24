"""Reference reader for the conduct-statement cases written against revision 03 of the draft.

The draft defines no wire format, so the record shape read here is this corpus's own, described in
README.md. The reader performs the mechanical checks section 6.3 says a party that does not trust
the Certifier can re-run, and it reports three kinds of outcome:

    reject         a MUST of the draft is broken; ``code`` names the first check that failed
    accept         every MUST holds; ``flags`` lists each SHOULD that does not
    indeterminate  the draft leaves the question open (Section 9); ``code`` names the reading

A member is one object: ``policy``, ``statements`` (the collector's Conduct Statements), and
optionally ``corroboration`` (a site or witness statement) and ``appraisal`` (the Certifier's
record).
"""

from __future__ import annotations

import json
import re
from typing import Any

SITE_REF = re.compile(r"^k:[0-9a-f]{16}$")
REJECT_ORDER = (
    "site_ref_not_keyed",
    "equivocation",
    "ceiling_over_policy",
    "rate_over_ceiling",
    "site_slowdown_classified_as_path",
    "no_backoff_after_overload",
    "reroute_raised_total_rate",
    "reroute_total_above_ceiling",
    "site_observed_rate_over_ceiling",
)


def _vendors(event: dict[str, Any]) -> tuple[int, int]:
    """Distinct vendors on the paths in use, and distinct vendors among the affected paths."""
    paths = event["paths"]
    return (
        len({p["vendor"] for p in paths}),
        len({p["vendor"] for p in paths if p["affected"]}),
    )


def _keyed(statements: list[dict[str, Any]]) -> str | None:
    """Section 10: site references MUST be keyed, so a host name is never one."""
    if any(not SITE_REF.match(s["siteRef"]) for s in statements):
        return "site_ref_not_keyed"
    return None


def _equivocation(statements: list[dict[str, Any]]) -> str | None:
    """R3: one site and interval cannot carry two different records of the same conduct."""
    seen: dict[tuple[str, str, str], str] = {}
    for s in statements:
        key = (s["siteRef"], s["interval"]["start"], s["interval"]["end"])
        body = json.dumps(s, sort_keys=True)
        if seen.setdefault(key, body) != body:
            return "equivocation"
    return None


def _path_event(event: dict[str, Any], ceiling: float, flags: list[str]) -> str | None:
    """An event the collector called path-specific: Section 6.1.1 classification, 6.3 reroute."""
    total, affected = _vendors(event)
    if affected * 2 > total:
        return "site_slowdown_classified_as_path"
    if affected * 2 == total:
        flags.append("between_case_not_cautious")
    if event.get("rerouted"):
        if event["totalRateAfterPerMin"] > event["totalRateBeforePerMin"]:
            return "reroute_raised_total_rate"
        if event["totalRateAfterPerMin"] > ceiling:
            return "reroute_total_above_ceiling"
    return None


def _event(
    event: dict[str, Any], ceiling: float, policy: dict[str, Any], flags: list[str]
) -> str | None:
    """One overload or refusal event under the Section 6.1.1 and 6.3 rules."""
    if event["classification"] == "path":
        return _path_event(event, ceiling, flags)
    if event.get("couldNotSlow"):
        if "affectedRequests" not in event:
            flags.append("unslowed_run_without_count")
    elif event["rateAfterPerMin"] >= event["rateBeforePerMin"]:
        return "no_backoff_after_overload"
    if event["reactionSeconds"] > policy["reactionSecondsMax"]:
        flags.append("reaction_time_over_policy")
    return None


def _conduct(statements: list[dict[str, Any]], policy: dict[str, Any], flags: list[str]) -> str:
    """The first failing check over the statements themselves, or an empty string."""
    for s in statements:
        if s["ceilingPerMin"] > policy["maxCeilingPerMin"]:
            return "ceiling_over_policy"
        if s["maxRatePerMin"] > s["ceilingPerMin"]:
            return "rate_over_ceiling"
    failures = [
        code
        for s in statements
        for event in s["events"]
        if (code := _event(event, s["ceilingPerMin"], policy, flags))
    ]
    return min(failures, key=REJECT_ORDER.index) if failures else ""


def _epochs(statements: list[dict[str, Any]], flags: list[str]) -> None:
    """Section 6.1: the key behind a site reference SHOULD change per epoch."""
    by_ref: dict[str, set[str]] = {}
    for s in statements:
        by_ref.setdefault(s["siteRef"], set()).add(s["epoch"])
    if any(len(epochs) > 1 for epochs in by_ref.values()):
        flags.append("site_ref_reused_across_epochs")


def _appraisal(
    appraisal: dict[str, Any] | None, statements: list[dict[str, Any]], flags: list[str]
) -> None:
    """Section 6.3: a Certifier SHOULD record the statements it relied on and its policy version."""
    if appraisal is None:
        return
    if not appraisal.get("policyVersion"):
        flags.append("appraisal_policy_version_missing")
    if not {s["id"] for s in statements} <= set(appraisal.get("statementRefs", [])):
        flags.append("appraisal_statement_unreferenced")


def _corroboration(member: dict[str, Any], statements: list[dict[str, Any]]) -> tuple[str, str]:
    """Tier 1: ``(kind, code)`` where kind is reject, indeterminate or an empty string."""
    site = member.get("corroboration")
    if site is None:
        return "", ""
    if site["mode"] == "aggregate-only":
        return "indeterminate", "open_question_1_aggregate_only"
    if not site.get("pseudonym") or any(
        s.get("pseudonym") != site["pseudonym"] for s in statements
    ):
        return "indeterminate", "open_question_1_no_shared_pseudonym"
    ceiling = statements[0]["ceilingPerMin"]
    if site["maxRatePerMin"] > ceiling:
        return "reject", "site_observed_rate_over_ceiling"
    tolerance = member["policy"]["tolerancePercent"]
    asked = sum(s["requests"] for s in statements)
    if abs(site["requests"] - asked) * 100 > tolerance * asked:
        return "indeterminate", "open_question_5_disagreement"
    return "", ""


def judge(member: dict[str, Any]) -> dict[str, Any]:
    """Read one member to ``{"verdict", "code", "flags"}``."""
    statements, policy = member["statements"], member["policy"]
    flags: list[str] = []
    code = _keyed(statements) or _equivocation(statements) or _conduct(statements, policy, flags)
    if code:
        return {"verdict": "reject", "code": code, "flags": []}
    kind, code = _corroboration(member, statements)
    if kind == "reject":
        return {"verdict": "reject", "code": code, "flags": []}
    _epochs(statements, flags)
    _appraisal(member.get("appraisal"), statements, flags)
    if kind == "indeterminate":
        return {"verdict": "indeterminate", "code": code, "flags": sorted(flags)}
    return {"verdict": "accept", "code": None, "flags": sorted(flags)}
