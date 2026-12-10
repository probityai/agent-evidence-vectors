#!/usr/bin/env python3
"""Build the frozen corpus for the MCP conformance ``checks.json`` aggregate.

Each case is a directory tree as the suite's runner leaves it (``-o`` output: one directory
per scenario, one ``checks.json`` in it), the consumer's ``expected.json`` population, and
optionally an ``expected-failures.yaml``. The answers are written out here by hand; no
reader produces them.

Two kinds of input:

* **generated**: a positive twin (``complete-run``) and negatives that each change one thing
  and say which paths changed. The aggregate must accept every positive and reject every
  negative, and a negative must reject for the reason it names alone.
* **captured**: ``corpus/captured/`` holds runs of the suite at commit 49103de6 (a complete
  active-suite run, a client scenario, a deliberately broken server and a not-applicable
  skip), copied unchanged from the run that wrote them. They are not generated, so
  ``captured.json`` pins every file by SHA-256 with the command that produced them, and this
  builder refuses a captured file that differs. Git cannot hold an empty directory, so a
  directory the runner left empty carries one empty ``.keep`` file, which no reader reads.

    python scripts/mcp-checks-build.py                 # write the corpus
    python scripts/mcp-checks-build.py --check         # exit 1 if it differs
    python scripts/mcp-checks-build.py --pin-captured  # rewrite captured.json from the tree
"""

# ruff: noqa: E501
from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path
from typing import Any

PACKAGING = Path(__file__).resolve().parents[1] / "packaging"
CORPUS = PACKAGING / "agent_evidence_vectors/mcp_checks/corpus"
CAPTURED = CORPUS / "captured"
STAMP = "2026-12-04T12-00-00-000Z"
STAMP2 = "2026-12-04T12-05-00-000Z"
TS = "2026-12-04T12:00:00.000Z"
SUITE = {
    "package": "@modelcontextprotocol/conformance",
    "revision": "49103de6ed70804e940637bf3e9e29e4a3f54e64",
}
CAPTURE_COMMAND = (
    "npm ci, then `tsx src/index.ts server --url <everything-server> --suite active -o <dir>`; "
    "client, broken-server and skip runs as in captured.json"
)
Tree = dict[str, bytes]

S1 = "input-required-result-result-type"
S2 = "input-required-result-request-state"
C1 = "auth/basic-dcr"
REQ1 = ["sep-2322-result-type-included", "wire-schema-valid"]
REQ2 = ["sep-2322-request-state-incomplete", "sep-2322-request-state-complete", "wire-schema-valid"]
K1, K2, KC = f"server:{S1}", f"server:{S2}", f"client:{C1}"


def chk(check_id: str, status: str = "SUCCESS", **extra: Any) -> dict[str, Any]:
    return {
        "id": check_id,
        "name": check_id,
        "description": f"check {check_id}",
        "status": status,
        "timestamp": TS,
        **extra,
    }


def dump(value: Any) -> bytes:
    return (json.dumps(value, indent=2) + "\n").encode("utf-8")


def d1() -> list[dict[str, Any]]:
    return [chk(i) for i in REQ1]


def d2() -> list[dict[str, Any]]:
    return [chk(i) for i in REQ2]


def dc() -> list[dict[str, Any]]:
    return [chk("token-request"), chk("pkce-s256"), chk("token-request"), chk("pkce-s256")]


def expected(scenarios: list[dict[str, Any]]) -> bytes:
    return dump({"schema": "mcp-conformance-expected/v1", "suite": SUITE, "scenarios": scenarios})


def population() -> list[dict[str, Any]]:
    return [
        {"side": "server", "scenario": S1, "required_check_ids": REQ1},
        {"side": "server", "scenario": S2, "required_check_ids": REQ2},
        {"side": "client", "scenario": C1},
    ]


def base() -> Tree:
    return {
        f"results/server-{S1}-{STAMP}/checks.json": dump(d1()),
        f"results/server-{S2}-{STAMP}/checks.json": dump(d2()),
        f"results/{C1}-{STAMP}/checks.json": dump(dc()),
        "expected.json": expected(population()),
    }


def edit(tree: Tree, **changes: bytes | None) -> Tree:
    """A copy of ``tree`` with paths replaced, or removed when the value is None."""
    out = dict(tree)
    for path, data in changes.items():
        if data is None:
            del out[path]
        else:
            out[path] = data
    return out


def with_pop(tree: Tree, scenarios: list[dict[str, Any]]) -> Tree:
    return {**tree, "expected.json": expected(scenarios)}


def f1(tree: Tree) -> str:
    return next(
        p for p in tree if p.startswith(f"results/server-{S1}-") and p.endswith("checks.json")
    )


def f2(tree: Tree) -> str:
    return next(
        p for p in tree if p.startswith(f"results/server-{S2}-") and p.endswith("checks.json")
    )


def st(state: str, *codes: str) -> dict[str, Any]:
    return {"state": state, "codes": sorted(codes)}


PASS = {K1: st("passing"), K2: st("passing"), KC: st("passing")}


def want(
    verdict: str, reasons: list[str], extra_results: list[str] | None = None, **scen: dict[str, Any]
) -> dict[str, Any]:
    scenarios = {**PASS, **{k.replace("__", ":", 1): v for k, v in scen.items()}}
    return {
        "verdict": verdict,
        "reasons": reasons,
        "scenarios": scenarios,
        "unexpected_results": extra_results or [],
    }


def with_checks(tree: Tree, path: str, text: bytes) -> Tree:
    return {**tree, path: text}


def generated() -> list[dict[str, Any]]:
    b = base()
    p = f1(b)
    p2 = f2(b)
    w = "wire-schema-valid"
    r0 = REQ1[0]
    # the suite re-emits an id when a flow loops, as it does `sep-2575-http-server-meta-invalid-400`
    # once per `_meta` test case; a required id is judged on the suite's collapse, one verdict per id
    repeated_ok = d1() + [chk(w), chk(w)]
    repeated_failure = d1() + [chk(w), chk(w, "FAILURE")]
    repeated_warning = d1() + [chk(w), chk(w, "WARNING"), chk(w)]
    skipped_then_success = [chk(r0, "SKIPPED"), chk(r0), chk(w), chk(r0, "SKIPPED")]
    success_then_skipped = [chk(r0), chk(r0, "SKIPPED"), chk(w), chk(r0, "SKIPPED")]
    only_skipped = [chk(r0, "SKIPPED"), chk(r0, "SKIPPED"), chk(w)]
    only_info = [chk(r0, "INFO"), chk(r0, "INFO"), chk(w)]
    info_and_success = [chk(r0, "INFO"), chk(r0), chk(r0, "INFO"), chk(w)]
    # ids are exact strings, as in the suite's collapse: a variant is another id, never the same one
    only_case_variant = [chk(r0), chk(w.upper()), chk(w.upper())]
    only_space_variant = [chk(r0), chk(w + " "), chk(w + " ")]
    case_variant_fails = d1() + [chk(w.upper(), "FAILURE"), chk(w.upper())]
    space_variant_fails = d1() + [chk(w + " ", "FAILURE"), chk(w + " ")]
    keep = f"results/server-tools-list-{STAMP}/.keep"
    excluded_pop = [
        *population(),
        {"side": "server", "scenario": "tools-list", "excluded": "not applicable at 2025-06-18"},
    ]
    baselined = edit(b, **{p2: dump([chk(REQ2[0], "FAILURE"), chk(REQ2[1]), chk(REQ2[2])])})
    baselined["expected-failures.yaml"] = f"server:\n  - {S2}\n".encode()
    excl = {**with_pop(b, excluded_pop), keep: b""}
    bad_json = dump(d1())[:-40]
    dup_member = b'[{"id": "a", "id": "b", "name": "n", "description": "d", "status": "SUCCESS", "timestamp": "t"}]\n'
    missing_status = d1()
    del missing_status[0]["status"]
    wrong_type = d1()
    wrong_type[0]["id"] = 7
    unknown = d1()
    unknown[0]["status"] = "PASSED"
    absent = [chk("sep-2322-result-type-included")]
    not_passing = [chk(REQ1[0], "SKIPPED"), chk(REQ1[1])]
    all_skipped = [chk(i, "SKIPPED") for i in REQ1]
    failing = d1() + [chk("extra-check", "FAILURE")]
    warning = d1() + [chk("extra-check", "WARNING")]
    stale = {**b, "expected-failures.yaml": f"server:\n  - {S1}\n".encode()}
    crashed_baselined = {**edit(baselined, **{p2: None}), f"results/server-{S2}-{STAMP}/.keep": b""}

    def case(
        case_id: str, about: str, files: Tree, answer: dict[str, Any], twin: str | None = None
    ) -> dict[str, Any]:
        return {
            "id": case_id,
            "kind": "negative" if twin else "positive",
            "about": about,
            "twin": twin,
            "files": files,
            "expected": answer,
        }

    return [
        case(
            "complete-run",
            "Two server scenarios and one client scenario, every file well formed,"
            " every required check present once and passing; a non-required id repeats, as the suite does.",
            b,
            want("accept", []),
        ),
        case(
            "excluded-not-applicable",
            "A scenario the consumer excluded with a reason leaves an"
            " empty directory and no checks.json, and stays out of the denominator.",
            excl,
            want("accept", [], **{"server__tools-list": st("excluded")}),
        ),
        case(
            "baselined-failure",
            "A required check fails in a scenario the consumer's"
            " expected-failures file lists whole; the run is accepted.",
            baselined,
            want(
                "accept",
                [],
                **{"server__" + S2: st("passing", "check_failed", "required_check_not_passing")},
            ),
        ),
        case(
            "extra-result-directory",
            "A result directory outside the population is recorded and"
            " does not change the verdict.",
            {**b, f"results/server-tools-list-{STAMP}/checks.json": dump(d1())},
            want("accept", [], [f"server-tools-list-{STAMP}"]),
        ),
        case(
            "missing-directory",
            "A scenario of the population has no directory at all.",
            edit(b, **{p: None}),
            want(
                "reject",
                ["incomplete_scenario"],
                **{"server__" + S1: st("incomplete", "directory_missing")},
            ),
            "complete-run",
        ),
        case(
            "crashed-no-checks-json",
            "A scenario's directory exists with no checks.json, which"
            " is what a thrown scenario leaves.",
            {**edit(b, **{p: None}), f"results/server-{S1}-{STAMP}/.keep": b""},
            want(
                "reject",
                ["incomplete_scenario"],
                **{"server__" + S1: st("incomplete", "checks_json_missing")},
            ),
            "complete-run",
        ),
        case(
            "malformed-json",
            "A checks.json cut short.",
            with_checks(b, p, bad_json),
            want(
                "reject",
                ["incomplete_scenario"],
                **{"server__" + S1: st("incomplete", "checks_json_unreadable")},
            ),
            "complete-run",
        ),
        case(
            "duplicate-json-member",
            "A check object with two id members.",
            with_checks(b, p, dup_member),
            want(
                "reject",
                ["incomplete_scenario"],
                **{"server__" + S1: st("incomplete", "checks_json_unreadable")},
            ),
            "complete-run",
        ),
        case(
            "not-an-array",
            "A checks.json holding an object, not the array the runner writes.",
            with_checks(b, p, dump({"checks": d1()})),
            want(
                "reject",
                ["incomplete_scenario"],
                **{"server__" + S1: st("incomplete", "checks_json_not_array")},
            ),
            "complete-run",
        ),
        case(
            "check-not-object",
            "An element of the array that is a string.",
            with_checks(b, p, dump(["ok"])),
            want(
                "reject",
                ["incomplete_scenario"],
                **{"server__" + S1: st("incomplete", "check_not_object")},
            ),
            "complete-run",
        ),
        case(
            "missing-field",
            "A check with no status member.",
            with_checks(b, p, dump(missing_status)),
            want(
                "reject",
                ["incomplete_scenario"],
                **{"server__" + S1: st("incomplete", "check_field_missing")},
            ),
            "complete-run",
        ),
        case(
            "wrong-type",
            "A check whose id is a number.",
            with_checks(b, p, dump(wrong_type)),
            want(
                "reject",
                ["incomplete_scenario"],
                **{"server__" + S1: st("incomplete", "check_field_type")},
            ),
            "complete-run",
        ),
        case(
            "unknown-status",
            "A check whose status is not one of the suite's five.",
            with_checks(b, p, dump(unknown)),
            want(
                "reject",
                ["incomplete_scenario"],
                **{"server__" + S1: st("incomplete", "check_status_unknown")},
            ),
            "complete-run",
        ),
        case(
            "repeated-required-check",
            "A required check id, emitted three times as the suite does when a flow loops, every occurrence SUCCESS: one verdict, passing.",
            with_checks(b, p, dump(repeated_ok)),
            want("accept", []),
        ),
        case(
            "repeated-required-check-failure",
            "One of the three occurrences of a required check id is FAILURE: the collapse keeps the failure, so the id fails.",
            with_checks(b, p, dump(repeated_failure)),
            want(
                "reject",
                ["unexpected_failure"],
                **{"server__" + S1: st("failing", "check_failed", "required_check_not_passing")},
            ),
            "repeated-required-check",
        ),
        case(
            "repeated-required-check-warning",
            "One of the three occurrences of a required check id is WARNING: the collapse keeps the warning, which is not a required status.",
            with_checks(b, p, dump(repeated_warning)),
            want(
                "reject",
                ["unexpected_failure"],
                **{"server__" + S1: st("failing", "check_warned", "required_check_not_passing")},
            ),
            "repeated-required-check",
        ),
        case(
            "repeated-required-check-skipped-first",
            "A required id occurs as SKIPPED, SUCCESS, SKIPPED: SUCCESS outranks SKIPPED in the suite's collapse, so the id passes.",
            with_checks(b, p, dump(skipped_then_success)),
            want("accept", []),
        ),
        case(
            "repeated-required-check-skipped-last",
            "A required id occurs as SUCCESS, SKIPPED, SKIPPED: the order does not matter, SUCCESS outranks SKIPPED.",
            with_checks(b, p, dump(success_then_skipped)),
            want("accept", []),
        ),
        case(
            "repeated-required-check-only-skipped",
            "A required id occurs only as SKIPPED, twice, in a scenario that has other SUCCESS checks: one SKIPPED verdict, not a required status.",
            with_checks(b, p, dump(only_skipped)),
            want(
                "reject",
                ["unexpected_failure"],
                **{"server__" + S1: st("failing", "required_check_not_passing")},
            ),
            "complete-run",
        ),
        case(
            "repeated-required-check-only-info",
            "A required id occurs only as INFO, twice: INFO is a log entry with no verdict of its own, so the id has no passing check.",
            with_checks(b, p, dump(only_info)),
            want(
                "reject",
                ["unexpected_failure"],
                **{"server__" + S1: st("failing", "required_check_not_passing")},
            ),
            "complete-run",
        ),
        case(
            "repeated-required-check-info-and-success",
            "A required id occurs as INFO, SUCCESS, INFO: the INFO entries are log lines and the one SUCCESS is the verdict.",
            with_checks(b, p, dump(info_and_success)),
            want("accept", []),
        ),
        case(
            "required-check-id-case-differs",
            "The required id occurs only in another case, twice: ids are exact strings, so the required id is absent.",
            with_checks(b, p, dump(only_case_variant)),
            want(
                "reject",
                ["incomplete_scenario"],
                **{"server__" + S1: st("incomplete", "required_check_absent")},
            ),
            "complete-run",
        ),
        case(
            "required-check-id-space-differs",
            "The required id occurs only with a trailing space, twice: ids are exact strings, so the required id is absent.",
            with_checks(b, p, dump(only_space_variant)),
            want(
                "reject",
                ["incomplete_scenario"],
                **{"server__" + S1: st("incomplete", "required_check_absent")},
            ),
            "complete-run",
        ),
        case(
            "required-check-case-variant-fails",
            "The required id passes; an id differing only in case fails once: a different id, so the failure does not reach the required one.",
            with_checks(b, p, dump(case_variant_fails)),
            want(
                "reject", ["unexpected_failure"], **{"server__" + S1: st("failing", "check_failed")}
            ),
            "complete-run",
        ),
        case(
            "required-check-space-variant-fails",
            "The required id passes; an id differing only by a trailing space fails once: a different id, so the failure does not reach the required one.",
            with_checks(b, p, dump(space_variant_fails)),
            want(
                "reject", ["unexpected_failure"], **{"server__" + S1: st("failing", "check_failed")}
            ),
            "complete-run",
        ),
        case(
            "required-check-absent",
            "A required check id does not appear.",
            with_checks(b, p, dump(absent)),
            want(
                "reject",
                ["incomplete_scenario"],
                **{"server__" + S1: st("incomplete", "required_check_absent")},
            ),
            "complete-run",
        ),
        case(
            "required-check-not-passing",
            "A required check is present once and skipped.",
            with_checks(b, p, dump(not_passing)),
            want(
                "reject",
                ["unexpected_failure"],
                **{"server__" + S1: st("failing", "required_check_not_passing")},
            ),
            "complete-run",
        ),
        case(
            "all-skipped",
            "Every check in a scenario is SKIPPED.",
            with_checks(b, p, dump(all_skipped)),
            want(
                "reject",
                ["incomplete_scenario"],
                **{"server__" + S1: st("incomplete", "no_verdict_checks")},
            ),
            "complete-run",
        ),
        case(
            "zero-checks",
            "A checks.json that is an empty array.",
            with_checks(b, p, dump([])),
            want(
                "reject",
                ["incomplete_scenario"],
                **{"server__" + S1: st("incomplete", "zero_checks")},
            ),
            "complete-run",
        ),
        case(
            "multiple-results",
            "Two directories for one scenario, as a rerun into the same output leaves.",
            {**b, f"results/server-{S1}-{STAMP2}/checks.json": dump(d1())},
            want(
                "reject",
                ["incomplete_scenario"],
                **{"server__" + S1: st("incomplete", "multiple_results")},
            ),
            "complete-run",
        ),
        case(
            "failing-check",
            "A non-required check fails.",
            with_checks(b, p, dump(failing)),
            want(
                "reject", ["unexpected_failure"], **{"server__" + S1: st("failing", "check_failed")}
            ),
            "complete-run",
        ),
        case(
            "warning-check",
            "A non-required check warns; the suite exits 1 on a warning.",
            with_checks(b, p, dump(warning)),
            want(
                "reject", ["unexpected_failure"], **{"server__" + S1: st("failing", "check_warned")}
            ),
            "complete-run",
        ),
        case(
            "stale-baseline",
            "The expected-failures file lists a scenario that now passes.",
            stale,
            want("reject", ["stale_baseline_entry"]),
            "complete-run",
        ),
        case(
            "baseline-does-not-excuse-a-crash",
            "A scenario the baseline lists whole has no checks.json;"
            " the baseline does not turn missing output into an expected failure.",
            crashed_baselined,
            want(
                "reject",
                ["incomplete_scenario"],
                **{"server__" + S2: st("incomplete", "checks_json_missing")},
            ),
            "baselined-failure",
        ),
        case(
            "excluded-but-present",
            "A scenario the consumer excluded has a checks.json.",
            {**excl, f"results/server-tools-list-{STAMP}/checks.json": dump(d1())},
            want(
                "reject",
                ["incomplete_scenario"],
                **{"server__tools-list": st("incomplete", "excluded_but_present")},
            ),
            "excluded-not-applicable",
        ),
        case(
            "empty-population",
            "The consumer's population names no scenario.",
            with_pop(b, []),
            {
                "verdict": "reject",
                "reasons": ["empty_population"],
                "scenarios": {},
                "unexpected_results": [
                    f"server-{S2}-{STAMP}",
                    f"server-{S1}-{STAMP}",
                    f"{C1}-{STAMP}",
                ],
            },
            "complete-run",
        ),
    ]


def tree_of(root: Path, prefix: str = "") -> Tree:
    return {
        prefix + p.relative_to(root).as_posix(): p.read_bytes()
        for p in sorted(root.rglob("*"))
        if p.is_file()
    }


def captured_tree(*names: str) -> Tree:
    out: Tree = {}
    for name in names:
        out.update(tree_of(CAPTURED / name, "results/"))
    return out


def captured_scenarios(name: str, *prefixes: str) -> Tree:
    """The captured scenario directories of one run whose names start with one of the prefixes."""
    out: Tree = {}
    for directory in sorted((CAPTURED / name).iterdir()):
        if directory.name.startswith(prefixes):
            out.update(tree_of(directory, f"results/{directory.name}/"))
    return out


def dir_scenarios(name: str, side: str) -> list[str]:
    stamp = "-2026-12-04T"
    prefix = "server-" if side == "server" else ""
    return sorted(d.name[len(prefix) : d.name.index(stamp)] for d in (CAPTURED / name).iterdir())


def captured_cases() -> list[dict[str, Any]]:
    active = dir_scenarios("suite-active", "server")
    pop_active = [
        {
            "side": "server",
            "scenario": s,
            **(
                {"required_check_ids": REQ1}
                if s == S1
                else {"required_check_ids": REQ2}
                if s == S2
                else {}
            ),
        }
        for s in active
    ]
    client_name = "sep-2322-client-request-state"
    client_pop = {
        "side": "client",
        "scenario": client_name,
        "required_check_ids": ["sep-2322-client-request-state-echoed"],
    }
    assay_pop = [
        client_pop,
        {"side": "server", "scenario": S2, "required_check_ids": REQ2},
        {"side": "server", "scenario": S1, "required_check_ids": REQ1},
    ]
    broken_pop = [
        {"side": "server", "scenario": s, "required_check_ids": ["wire-schema-valid"]}
        for s in (S1, S2)
    ]
    skip_files = captured_tree("skip")
    skip_excl = {"side": "server", "scenario": S1, "excluded": "not applicable at 2025-06-18"}
    broken_expected = {
        "verdict": "reject",
        "reasons": ["unexpected_failure"],
        "unexpected_results": [],
        "scenarios": {
            f"server:{S1}": st("failing", "check_failed", "required_check_not_passing"),
            f"server:{S2}": st("failing", "check_failed"),
        },
    }
    baselined_expected = {
        **broken_expected,
        "verdict": "accept",
        "reasons": [],
        "scenarios": {
            k: {**v, "state": "passing"} for k, v in broken_expected["scenarios"].items()
        },
    }
    baseline = f"server:\n  - {S1}\n  - {S2}\n".encode()

    def case(
        case_id: str, about: str, files: Tree, answer: dict[str, Any], twin: str | None = None
    ) -> dict[str, Any]:
        return {
            "id": case_id,
            "kind": "negative" if twin else "positive",
            "about": about,
            "twin": twin,
            "files": files,
            "expected": answer,
        }

    skipped_client = {**skip_files, **captured_tree("client")}
    return [
        case(
            "real-active-suite",
            "A complete run of the active suite at the pinned revision against its"
            " own example server, with the two input-required scenarios.",
            {**captured_tree("suite-active"), "expected.json": expected(pop_active)},
            {
                "verdict": "accept",
                "reasons": [],
                "unexpected_results": [],
                "scenarios": {f"server:{s}": st("passing") for s in active},
            },
        ),
        case(
            "real-client-scenario",
            "One client scenario, as the client runner writes it, with its"
            " stdout and stderr files beside checks.json.",
            {**captured_tree("client"), "expected.json": expected([client_pop])},
            {
                "verdict": "accept",
                "reasons": [],
                "unexpected_results": [],
                "scenarios": {f"client:{client_name}": st("passing")},
            },
        ),
        case(
            "real-assay-three-scenarios",
            "The three scenarios an Assay-style consumer pins, one client and two"
            " server, joined to the directories of the captured runs that wrote them.",
            {
                **captured_tree("client"),
                **captured_scenarios("suite-active", f"server-{S1}-", f"server-{S2}-"),
                "expected.json": expected(assay_pop),
            },
            {
                "verdict": "accept",
                "reasons": [],
                "unexpected_results": [],
                "scenarios": {
                    f"client:{client_name}": st("passing"),
                    K2: st("passing"),
                    K1: st("passing"),
                },
            },
        ),
        case(
            "real-broken-server-baselined",
            "A deliberately broken server fails both input-required"
            " scenarios; the consumer lists both whole in the expected-failures file.",
            {
                **captured_tree("broken"),
                "expected.json": expected(broken_pop),
                "expected-failures.yaml": baseline,
            },
            baselined_expected,
        ),
        case(
            "real-broken-server",
            "The same two failing scenarios with no baseline.",
            {**captured_tree("broken"), "expected.json": expected(broken_pop)},
            broken_expected,
            "real-broken-server-baselined",
        ),
        case(
            "real-skip-excluded",
            "A scenario skipped as not applicable leaves an empty directory; the"
            " consumer excludes it and the client scenario beside it carries the run.",
            {**skipped_client, "expected.json": expected([skip_excl, client_pop])},
            {
                "verdict": "accept",
                "reasons": [],
                "unexpected_results": [],
                "scenarios": {
                    f"server:{S1}": st("excluded"),
                    f"client:{client_name}": st("passing"),
                },
            },
        ),
        case(
            "real-skip-not-excluded",
            "The same skipped scenario left in the population: no checks.json,"
            " so the run is incomplete.",
            {
                **skipped_client,
                "expected.json": expected([{"side": "server", "scenario": S1}, client_pop]),
            },
            {
                "verdict": "reject",
                "reasons": ["incomplete_scenario"],
                "unexpected_results": [],
                "scenarios": {
                    f"server:{S1}": st("incomplete", "checks_json_missing"),
                    f"client:{client_name}": st("passing"),
                },
            },
            "real-skip-excluded",
        ),
    ]


def sha(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def captured_pins() -> dict[str, Any]:
    files = {p: sha(d) for p, d in tree_of(CAPTURED).items()}
    return {
        "schema": "mcp-checks-captured/v1",
        "source": {"repository": "modelcontextprotocol/conformance", "commit": SUITE["revision"]},
        "command": CAPTURE_COMMAND,
        "runs": {
            "suite-active": "server --suite active against examples/servers/typescript/everything-server.ts,"
            " then the two input-required scenarios with --spec-version draft",
            "client": "client --command everything-client.ts --scenario sep-2322-client-request-state --spec-version draft",
            "broken": "server --scenario <each input-required scenario> --spec-version draft against"
            " examples/servers/typescript/sep-2322-mrtr-broken-server.ts",
            "skip": "server --scenario input-required-result-result-type --spec-version 2025-06-18 against"
            " the everything-server; the runner skips and leaves the directory empty",
        },
        "files": files,
    }


def build() -> dict[str, bytes]:
    """Every corpus member path (relative to the corpus) and its bytes."""
    members: dict[str, bytes] = {}
    cases = []
    for case in generated() + captured_cases():
        for path, data in case["files"].items():
            members[f"runs/{case['id']}/{path}"] = data
        cases.append(
            {k: v for k, v in case.items() if k != "files"}
            | {
                "run": f"runs/{case['id']}",
                "changed": changed(case, {c["id"]: c for c in generated() + captured_cases()}),
            }
        )
    members["cases.json"] = dump({"schema": "mcp-checks-cases/v1", "suite": SUITE, "cases": cases})
    for path, data in tree_of(CAPTURED).items():
        members[f"captured/{path}"] = data
    members["captured.json"] = dump(captured_pins())
    return members


def changed(case: dict[str, Any], by_id: dict[str, dict[str, Any]]) -> list[str]:
    if case["twin"] is None:
        return []
    twin = by_id[case["twin"]]["files"]
    mine = case["files"]
    return sorted(p for p in set(twin) | set(mine) if twin.get(p) != mine.get(p))


def verify_captured() -> list[str]:
    pins = json.loads((CORPUS / "captured.json").read_text(encoding="utf-8"))["files"]
    on_disk = {p: sha(d) for p, d in tree_of(CAPTURED).items()}
    return [
        f"captured file {p} differs from captured.json"
        for p in sorted(set(pins) | set(on_disk))
        if pins.get(p) != on_disk.get(p)
    ]


def prune(wanted: set[str]) -> None:
    """Remove every corpus file the builder no longer writes, then the directories it empties."""
    for stale in sorted(CORPUS.rglob("*"), reverse=True):
        if stale.is_file() and stale.relative_to(CORPUS).as_posix() not in wanted:
            stale.unlink()
        elif stale.is_dir() and not any(stale.iterdir()):
            stale.rmdir()


def main() -> int:
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument("--check", action="store_true")
    parser.add_argument("--pin-captured", action="store_true")
    args = parser.parse_args()
    if args.pin_captured:
        (CORPUS / "captured.json").write_bytes(dump(captured_pins()))
        return 0
    problems = verify_captured()
    members = build()
    members["manifest.json"] = dump(
        {
            "schema": "mcp-checks-corpus-manifest/v1",
            "members": {p: sha(d) for p, d in sorted(members.items())},
        }
    )
    for path, data in members.items():
        target = CORPUS / path
        if args.check:
            if not target.is_file() or target.read_bytes() != data:
                problems.append(f"{path} differs from what the builder writes")
        else:
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(data)
    if not args.check:
        prune(set(members))
    if args.check:
        wanted = set(members)
        problems += [
            f"{p.relative_to(CORPUS).as_posix()} is not written by the builder"
            for p in sorted(CORPUS.rglob("*"))
            if p.is_file() and p.relative_to(CORPUS).as_posix() not in wanted
        ]
    for problem in problems:
        print(problem, file=sys.stderr)
    return int(bool(problems))


if __name__ == "__main__":
    sys.exit(main())
