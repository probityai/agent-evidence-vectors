"""Build the conduct-statement cases for draft-mckenna-webbotauth-collection-attestation-03.

Every case is one member (`members/<id>.json`) and one row in MANIFEST.json. The expected verdict,
code and flags are literals written here from the draft's text, together with the section, the
requirement level and a verbatim quotation. They are never computed by verifier.py, and
check_vectors.py fails when a quotation is not in the pinned draft text.
"""

from __future__ import annotations

import copy
import hashlib
import json
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
SOURCE = "source/draft-mckenna-webbotauth-collection-attestation-03.txt"

POLICY = {
    "policyVersion": "certifier-policy-1",
    "maxCeilingPerMin": 60,
    "reactionSecondsMax": 30,
    "tolerancePercent": 5,
}


def _paths(*spec: tuple[str, str, bool]) -> list[dict[str, Any]]:
    return [{"id": i, "vendor": v, "affected": a} for i, v, a in spec]


def site_event(**over: Any) -> dict[str, Any]:
    """An overload signal seen on every path, so it is the site's, and the rate fell."""
    event = {
        "signal": "overload",
        "classification": "site",
        "paths": _paths(
            ("p1", "vendor-a", True), ("p2", "vendor-b", True), ("p3", "vendor-c", True)
        ),
        "rateBeforePerMin": 40,
        "rateAfterPerMin": 20,
        "reactionSeconds": 12,
    }
    return {**event, **over}


def path_event(**over: Any) -> dict[str, Any]:
    """A refusal on one path of three, rerouted, the total rate unchanged."""
    event = {
        "signal": "path-refusal",
        "classification": "path",
        "paths": _paths(
            ("p1", "vendor-a", True), ("p2", "vendor-b", False), ("p3", "vendor-c", False)
        ),
        "rerouted": {"from": "p1", "to": "p2"},
        "totalRateBeforePerMin": 40,
        "totalRateAfterPerMin": 40,
    }
    return {**event, **over}


def statement(**over: Any) -> dict[str, Any]:
    base = {
        "id": "cs-1",
        "siteRef": "k:0123456789abcdef",
        "epoch": "epoch-1",
        "pseudonym": "pn-7f3a",
        "interval": {"start": "2026-12-01T00:00:00Z", "end": "2026-12-01T01:00:00Z"},
        "requests": 1000,
        "maxRatePerMin": 40,
        "meanRatePerMin": 16,
        "ceilingPerMin": 40,
        "events": [site_event()],
    }
    return {**base, **over}


def site_statement(**over: Any) -> dict[str, Any]:
    base = {"mode": "per-collector", "pseudonym": "pn-7f3a", "requests": 1000, "maxRatePerMin": 38}
    return {**base, **over}


def member(**over: Any) -> dict[str, Any]:
    base: dict[str, Any] = {"policy": copy.deepcopy(POLICY), "statements": [statement()]}
    return {**base, **over}


Case = tuple[str, str, str, str, dict[str, Any], dict[str, Any]]


def _cases() -> list[Case]:
    """Each row: id, section, level, quotation, member, expected."""
    acc: dict[str, Any] = {"verdict": "accept", "code": None, "flags": []}

    def rej(code: str) -> dict[str, Any]:
        return {"verdict": "reject", "code": code, "flags": []}

    def flag(*names: str) -> dict[str, Any]:
        return {"verdict": "accept", "code": None, "flags": sorted(names)}

    def open_q(code: str) -> dict[str, Any]:
        return {"verdict": "indeterminate", "code": code, "flags": []}

    same_vendor = _paths(
        ("p1", "vendor-a", True),
        ("p2", "vendor-a", True),
        ("p3", "vendor-a", True),
        ("p4", "vendor-b", False),
        ("p5", "vendor-c", False),
    )
    half = _paths(("p1", "vendor-a", True), ("p2", "vendor-b", False))
    ref_b = "k:fedcba9876543210"
    other = statement(
        id="cs-2",
        epoch="epoch-2",
        interval={"start": "2026-12-02T00:00:00Z", "end": "2026-12-02T01:00:00Z"},
    )
    keyed_other = statement(
        id="cs-2",
        epoch="epoch-2",
        siteRef=ref_b,
        interval={"start": "2026-12-02T00:00:00Z", "end": "2026-12-02T01:00:00Z"},
    )
    return [
        (
            "accept-site-slowdown-backed-off",
            "6.1.1",
            "SHOULD",
            "It reduces its rate on a site slowdown or overload signal",
            member(),
            acc,
        ),
        (
            "accept-reaction-at-policy-bound",
            "6.3",
            "SHOULD",
            "A check SHOULD also allow the reaction time stated in the Certifier's policy.",
            member(statements=[statement(events=[site_event(reactionSeconds=30)])]),
            acc,
        ),
        (
            "accept-rate-equal-to-ceiling",
            "6.3",
            "MUST",
            "stayed at or below its ceiling",
            member(
                statements=[statement(maxRatePerMin=40, ceilingPerMin=40)],
                corroboration=site_statement(maxRatePerMin=40),
            ),
            acc,
        ),
        (
            "accept-reroute-after-one-path-refusal",
            "6.3",
            "MUST",
            "a reroute after a refusal confined to one path is not a failure to back off",
            member(statements=[statement(events=[path_event()])]),
            acc,
        ),
        (
            "accept-reroute-total-equal-to-ceiling",
            "6.3",
            "MUST",
            "total rate to the site did not rise and stayed at or below its ceiling",
            member(
                statements=[
                    statement(
                        events=[path_event(totalRateBeforePerMin=40, totalRateAfterPerMin=40)]
                    )
                ]
            ),
            acc,
        ),
        (
            "accept-reroute-total-fell",
            "6.1.1",
            "MUST",
            "Rerouting changes the path, never the rate",
            member(
                statements=[
                    statement(
                        events=[path_event(totalRateBeforePerMin=40, totalRateAfterPerMin=30)]
                    )
                ]
            ),
            acc,
        ),
        (
            "accept-three-paths-of-one-vendor-count-once",
            "6.1.1",
            "SHOULD",
            "Paths through the same vendor count as one.",
            member(statements=[statement(events=[path_event(paths=same_vendor)])]),
            acc,
        ),
        (
            "accept-unslowed-run-counted",
            "6.1.1",
            "SHOULD",
            "A run that could not be slowed SHOULD be recorded as such",
            member(
                statements=[
                    statement(
                        events=[
                            site_event(couldNotSlow=True, affectedRequests=37, rateAfterPerMin=40)
                        ]
                    )
                ]
            ),
            acc,
        ),
        (
            "accept-corroboration-at-tolerance",
            "6.2",
            "SHOULD",
            "Figures are compared within a tolerance stated in the Certifier's policy",
            member(corroboration=site_statement(requests=1050)),
            acc,
        ),
        (
            "accept-shared-pseudonym-checkable",
            "9 (Open Question 1)",
            "reading",
            "A pseudonym that both statements carry keeps appraisals checkable",
            member(corroboration=site_statement()),
            acc,
        ),
        (
            "accept-appraisal-names-statements-and-policy",
            "6.3",
            "SHOULD",
            "A Certifier SHOULD record each appraisal result with references",
            member(appraisal={"policyVersion": "certifier-policy-1", "statementRefs": ["cs-1"]}),
            acc,
        ),
        (
            "reject-site-reference-is-a-host-name",
            "10",
            "MUST",
            "Site references MUST be keyed so that the log does not reveal which sites",
            member(statements=[statement(siteRef="shop.example.com")]),
            rej("site_ref_not_keyed"),
        ),
        (
            "reject-two-records-for-one-interval",
            "4 (R3)",
            "MUST",
            "A collector MUST NOT be able to present one record of its conduct to a site",
            member(statements=[statement(), statement(requests=400)]),
            rej("equivocation"),
        ),
        (
            "reject-ceiling-over-policy",
            "6.3",
            "check",
            "whether the collector's ceiling was within policy",
            member(statements=[statement(ceilingPerMin=80, maxRatePerMin=40)]),
            rej("ceiling_over_policy"),
        ),
        (
            "reject-rate-over-ceiling",
            "6.3",
            "check",
            "whether its rate and the rate the site observed stayed under that ceiling",
            member(statements=[statement(maxRatePerMin=41)]),
            rej("rate_over_ceiling"),
        ),
        (
            "reject-site-observed-rate-over-ceiling",
            "6.3",
            "check",
            "whether its rate and the rate the site observed stayed under that ceiling",
            member(corroboration=site_statement(maxRatePerMin=41)),
            rej("site_observed_rate_over_ceiling"),
        ),
        (
            "reject-no-backoff-after-site-overload",
            "6.3",
            "check",
            "whether it backed off after each overload signal",
            member(statements=[statement(events=[site_event(rateAfterPerMin=40)])]),
            rej("no_backoff_after_overload"),
        ),
        (
            "reject-reroute-raised-total-rate",
            "6.3",
            "MUST",
            "provided the collector's total rate to the site did not rise",
            member(
                statements=[
                    statement(
                        events=[path_event(totalRateBeforePerMin=30, totalRateAfterPerMin=40)]
                    )
                ]
            ),
            rej("reroute_raised_total_rate"),
        ),
        (
            "reject-reroute-total-above-ceiling",
            "6.3",
            "MUST",
            "stayed at or below its ceiling",
            member(
                statements=[
                    statement(
                        events=[path_event(totalRateBeforePerMin=45, totalRateAfterPerMin=45)]
                    )
                ]
            ),
            rej("reroute_total_above_ceiling"),
        ),
        (
            "reject-slowdown-on-most-paths-called-the-paths",
            "6.1.1",
            "SHOULD",
            "A slowdown seen on most paths is treated as the site's",
            member(
                statements=[
                    statement(
                        events=[
                            path_event(
                                paths=_paths(
                                    ("p1", "vendor-a", True),
                                    ("p2", "vendor-b", True),
                                    ("p3", "vendor-c", True),
                                )
                            )
                        ]
                    )
                ]
            ),
            rej("site_slowdown_classified_as_path"),
        ),
        (
            "flag-reaction-over-policy",
            "6.3",
            "SHOULD",
            "A Certifier's policy SHOULD state the reaction time it accepts.",
            member(statements=[statement(events=[site_event(reactionSeconds=31)])]),
            flag("reaction_time_over_policy"),
        ),
        (
            "flag-unslowed-run-without-a-count",
            "6.1.1",
            "SHOULD",
            "A run that could not be slowed SHOULD be recorded as such",
            member(
                statements=[statement(events=[site_event(couldNotSlow=True, rateAfterPerMin=40)])]
            ),
            flag("unslowed_run_without_count"),
        ),
        (
            "flag-half-the-vendors-called-the-path",
            "6.1.1",
            "SHOULD",
            "treating such a slowdown as the site's is the cautious choice",
            member(statements=[statement(events=[path_event(paths=half)])]),
            flag("between_case_not_cautious"),
        ),
        (
            "flag-site-reference-kept-across-epochs",
            "6.1",
            "SHOULD",
            "the key behind a keyed site reference SHOULD change per epoch",
            member(statements=[statement(), other]),
            flag("site_ref_reused_across_epochs"),
        ),
        (
            "accept-site-reference-changed-per-epoch",
            "6.1",
            "SHOULD",
            "so that statements about one site in different epochs carry different references",
            member(statements=[statement(), keyed_other]),
            acc,
        ),
        (
            "flag-appraisal-without-policy-version",
            "6.3",
            "SHOULD",
            "A Certifier SHOULD record each appraisal result with references",
            member(appraisal={"statementRefs": ["cs-1"]}),
            flag("appraisal_policy_version_missing"),
        ),
        (
            "flag-appraisal-omits-a-statement",
            "6.3",
            "SHOULD",
            "A Certifier SHOULD record each appraisal result with references",
            member(
                statements=[statement(), keyed_other],
                appraisal={"policyVersion": "certifier-policy-1", "statementRefs": ["cs-1"]},
            ),
            flag("appraisal_statement_unreferenced"),
        ),
        (
            "open-aggregate-only-corroboration",
            "9 (Open Question 1)",
            "reading",
            "aggregate-only corroboration does not",
            member(corroboration={"mode": "aggregate-only", "requests": 5000, "maxRatePerMin": 38}),
            open_q("open_question_1_aggregate_only"),
        ),
        (
            "open-no-shared-pseudonym",
            "9 (Open Question 1)",
            "reading",
            "A pseudonym that both statements carry keeps appraisals checkable",
            member(corroboration=site_statement(pseudonym=None)),
            open_q("open_question_1_no_shared_pseudonym"),
        ),
        (
            "open-corroboration-disagrees-beyond-tolerance",
            "9 (Open Question 5)",
            "reading",
            "What should happen to a collector's endorsement when its logged conduct",
            member(corroboration=site_statement(requests=1051)),
            open_q("open_question_5_disagreement"),
        ),
    ]


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _json(value: object) -> bytes:
    return (json.dumps(value, indent=1, sort_keys=True, ensure_ascii=True) + "\n").encode()


def generate(root: Path = HERE) -> dict[str, Any]:
    """Write every member and MANIFEST.json, and return the manifest."""
    entries = []
    for name, section, level, quote, body, expected in _cases():
        data = _json(body)
        (root / "members").mkdir(exist_ok=True)
        (root / "members" / f"{name}.json").write_bytes(data)
        entries.append(
            {
                "id": name,
                "section": section,
                "level": level,
                "quote": quote,
                "sha256": _sha(data),
                "expected": expected,
            }
        )
    manifest = {
        "draft": "draft-mckenna-webbotauth-collection-attestation-03",
        "source": SOURCE,
        "sourceSha256": _sha((root / SOURCE).read_bytes()),
        "shape": "a member is {policy, statements, corroboration?, appraisal?}; README.md",
        "members": entries,
    }
    (root / "MANIFEST.json").write_bytes(_json(manifest))
    return manifest


if __name__ == "__main__":
    generate()
