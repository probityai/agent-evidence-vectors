"""Aggregate the raw ``checks.json`` files of the MCP conformance suite into one run record.

The suite's runner writes one directory per scenario and one ``checks.json`` in it, a JSON
array of check occurrences. Nothing in those files says which scenarios were selected, so
the population comes from the consumer: an ``expected.json`` that names every scenario the
run must contain. This reader joins the two and answers what the files alone cannot:

* a scenario with no directory, a directory with no ``checks.json`` (a crashed scenario and
  a not-applicable skip leave the same thing) or two directories is **incomplete**, never
  dropped from the denominator;
* a ``checks.json`` that is not JSON, not an array, has a check with a missing field or a
  field of the wrong type, holds no check, or holds no SUCCESS or FAILURE check (every
  check skipped) is **incomplete**;
* a check id is not unique within a run (the suite re-emits an id when a flow repeats), so
  every occurrence is kept and an id is refused only where the consumer named it required
  and it appears other than exactly once;
* an ``expected-failures`` baseline in the suite's own list grammar excuses a failing
  scenario or check, and never a scenario with no usable output.

``aggregate`` returns the record; its ``verdict`` is ``accept`` only for a complete
population with no unexpected failure and no stale baseline entry. The module is stdlib-only
and offline.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
from collections.abc import Callable
from pathlib import Path
from typing import Any

from ..invocation_axes.reader import MalformedInput

__all__ = [
    "CODES",
    "INCOMPLETE_CODES",
    "MalformedInput",
    "aggregate",
    "collapse_duplicate_checks",
    "parse_expected",
    "parse_expected_failures",
    "parse_strict",
    "sha256_tag",
]

SCHEMA = "mcp-checks-aggregate/v1"
EXPECTED_SCHEMA = "mcp-conformance-expected/v1"
STATUSES = ("SUCCESS", "FAILURE", "WARNING", "SKIPPED", "INFO")
SIDES = ("server", "client", "authorization-server")
PREFIXES = {"server": "server-", "client": "", "authorization-server": "authorization-server-"}
DEFAULT_REQUIRED_STATUSES = ("SUCCESS",)

#: A result directory name ends in the runner's ISO timestamp with ``:`` and ``.`` as ``-``.
_STAMP = r"\d{4}-\d{2}-\d{2}T\d{2}-\d{2}-\d{2}-\d{3}Z"
_STAMPED = re.compile(rf"-{_STAMP}$")

#: Reasons that make a scenario's evidence unusable: the denominator would shrink or lie.
INCOMPLETE_CODES = (
    "directory_missing",
    "checks_json_missing",
    "multiple_results",
    "checks_json_unreadable",
    "checks_json_not_array",
    "check_not_object",
    "check_field_missing",
    "check_field_type",
    "check_status_unknown",
    "zero_checks",
    "no_verdict_checks",
    "required_check_absent",
    "excluded_but_present",
)
#: Reasons of a complete scenario that does not pass.
FAILING_CODES = ("check_failed", "check_warned", "required_check_not_passing")
#: Run-level reasons.
RUN_CODES = (
    "empty_population",
    "incomplete_scenario",
    "unexpected_failure",
    "stale_baseline_entry",
)
CODES = INCOMPLETE_CODES + FAILING_CODES + RUN_CODES

Check = dict[str, Any]
Baseline = dict[str, list[tuple[str, str | None]]]


def sha256_tag(data: bytes) -> str:
    """The digest tag of ``data``: ``sha256:`` and 64 lowercase hex digits."""
    return "sha256:" + hashlib.sha256(data).hexdigest()


def _no_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in pairs:
        if key in out:
            raise MalformedInput(f"duplicate object member {key!r}")
        out[key] = value
    return out


def parse_strict(data: bytes) -> Any:
    """Parse UTF-8 JSON, refusing duplicate object members and non-finite numbers."""

    def refuse(token: str) -> Any:
        raise MalformedInput(f"{token} is not a JSON number")

    try:
        return json.loads(
            data.decode("utf-8"), object_pairs_hook=_no_duplicates, parse_constant=refuse
        )
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise MalformedInput(f"not valid JSON: {exc}") from exc


# ---------------------------------------------------------------- the consumer's inputs


def parse_expected(data: Any) -> dict[str, Any]:
    """Validate the consumer's population and policy; refuse anything else."""
    if not isinstance(data, dict) or data.get("schema") != EXPECTED_SCHEMA:
        raise MalformedInput(f"expected input needs schema {EXPECTED_SCHEMA!r}")
    unknown = set(data) - {"schema", "suite", "scenarios", "policy"}
    if unknown:
        raise MalformedInput(f"expected input has unknown member(s) {sorted(unknown)}")
    suite = data.get("suite")
    if (
        not isinstance(suite, dict)
        or not isinstance(suite.get("revision"), str)
        or not suite["revision"]
    ):
        raise MalformedInput("expected input needs suite.revision, a non-empty string")
    scenarios = data.get("scenarios")
    if not isinstance(scenarios, list):
        raise MalformedInput("expected input needs scenarios, a list")
    seen: set[tuple[str, str]] = set()
    for entry in scenarios:
        _check_scenario_entry(entry, seen)
    policy = data.get("policy", {})
    if not isinstance(policy, dict) or set(policy) - {"required_statuses"}:
        raise MalformedInput("policy takes only required_statuses")
    statuses = policy.get("required_statuses", list(DEFAULT_REQUIRED_STATUSES))
    if (
        not isinstance(statuses, list)
        or not statuses
        or any(s not in STATUSES for s in statuses)
        or len(set(statuses)) != len(statuses)
    ):
        raise MalformedInput("policy.required_statuses must be distinct statuses of the suite")
    return {"suite": suite, "scenarios": scenarios, "required_statuses": list(statuses)}


def _check_scenario_entry(entry: Any, seen: set[tuple[str, str]]) -> None:
    if not isinstance(entry, dict):
        raise MalformedInput("every scenarios entry must be an object")
    if set(entry) - {"side", "scenario", "excluded", "required_check_ids"}:
        raise MalformedInput(f"scenarios entry has unknown member(s) in {entry!r}")
    if entry.get("side") not in SIDES:
        raise MalformedInput(f"scenarios entry side must be one of {SIDES}")
    name = entry.get("scenario")
    if not isinstance(name, str) or not name or name.startswith("/") or ".." in name.split("/"):
        raise MalformedInput("scenarios entry needs a relative scenario name")
    key = (entry["side"], name)
    if key in seen:
        raise MalformedInput(f"scenario {entry['side']}:{name} appears twice in the population")
    seen.add(key)
    excluded = entry.get("excluded")
    if excluded is not None and (not isinstance(excluded, str) or not excluded):
        raise MalformedInput("excluded is a non-empty reason, or absent")
    ids = entry.get("required_check_ids", [])
    if (
        not isinstance(ids, list)
        or any(not isinstance(i, str) or not i for i in ids)
        or len(set(ids)) != len(ids)
    ):
        raise MalformedInput("required_check_ids is a list of distinct non-empty ids")
    if excluded is not None and ids:
        raise MalformedInput("an excluded scenario names no required check")


def parse_expected_failures(text: str) -> Baseline:
    """Read the suite's expected-failures file: ``server:`` and ``client:`` lists.

    The suite reads YAML; this reader accepts only the grammar the suite documents, one
    ``- <scenario>`` or ``- <scenario>:<check-id>`` per line under ``server:`` or
    ``client:``, with comments and quotes, and refuses everything else rather than guess.
    """
    out: Baseline = {}
    section: str | None = None
    for number, raw in enumerate(text.splitlines(), 1):
        line = re.sub(r"(^|\s)#.*$", "", raw).rstrip()
        if not line.strip():
            continue
        heading = re.fullmatch(r"(server|client):\s*(\[\])?", line)
        if heading:
            if heading.group(1) in out:
                raise MalformedInput(f"expected-failures line {number}: {heading.group(1)} twice")
            out[heading.group(1)] = []
            section = None if heading.group(2) else heading.group(1)
            continue
        item = re.fullmatch(r"\s+-\s+(.+)", line)
        if item is None or section is None:
            raise MalformedInput(f"expected-failures line {number}: unsupported syntax {raw!r}")
        out[section].append(_baseline_entry(_unquote(item.group(1).strip()), number))
    for side, entries in out.items():
        wholesale = {s for s, c in entries if c is None}
        for scenario, check in entries:
            if check is not None and scenario in wholesale:
                raise MalformedInput(
                    f"{side} entry {scenario}:{check} is redundant: {scenario} may fail whole"
                )
    return out


def _unquote(text: str) -> str:
    if len(text) >= 2 and text[0] == text[-1] and text[0] in "'\"":
        return text[1:-1]
    return text


def _baseline_entry(text: str, number: int) -> tuple[str, str | None]:
    if ": " in text:
        raise MalformedInput(f"expected-failures line {number}: no space after the colon")
    scenario, sep, check = text.partition(":")
    if not scenario or (sep and not check):
        raise MalformedInput(f"expected-failures line {number}: both sides of the colon needed")
    return scenario, (check if sep else None)


# ---------------------------------------------------------------- one checks.json


def _validate_check(index: int, check: Any) -> list[dict[str, Any]]:
    """Every defect of one check occurrence, against the suite's ``ConformanceCheck``."""
    if not isinstance(check, dict):
        return [{"index": index, "code": "check_not_object"}]
    issues: list[dict[str, Any]] = []

    def bad(code: str, field: str) -> None:
        issues.append({"index": index, "code": code, "field": field})

    for field in ("id", "name", "description", "status", "timestamp"):
        if field not in check:
            bad("check_field_missing", field)
        elif not isinstance(check[field], str) or (field == "id" and not check[field]):
            bad("check_field_type", field)
    if isinstance(check.get("status"), str) and check["status"] not in STATUSES:
        bad("check_status_unknown", "status")
    typed: dict[str, Callable[[Any], bool]] = {
        "errorMessage": lambda v: isinstance(v, str),
        "logs": lambda v: isinstance(v, list) and all(isinstance(s, str) for s in v),
        "details": lambda v: isinstance(v, dict),
        "metadata": lambda v: isinstance(v, dict),
        "source": lambda v: isinstance(v, dict),
        "specReferences": lambda v: (
            isinstance(v, list)
            and all(
                isinstance(r, dict)
                and isinstance(r.get("id"), str)
                and isinstance(r.get("url", ""), str)
                for r in v
            )
        ),
    }
    for field, ok in typed.items():
        if field in check and not ok(check[field]):
            bad("check_field_type", field)
    return issues


def collapse_duplicate_checks(checks: list[Check]) -> list[Check]:
    """The suite's collapse: one occurrence per non-INFO id, the most severe, ties last."""
    severity = {"FAILURE": 3, "WARNING": 2, "SUCCESS": 1}
    winner: dict[str, int] = {}
    for i, check in enumerate(checks):
        if check["status"] == "INFO":
            continue
        current = winner.get(check["id"])
        if current is None or severity.get(check["status"], 0) >= severity.get(
            checks[current]["status"], 0
        ):
            winner[check["id"]] = i
    return [c for i, c in enumerate(checks) if c["status"] == "INFO" or winner.get(c["id"]) == i]


def _read_checks(path: Path) -> tuple[list[Check], str | None, list[dict[str, Any]]]:
    """The checks, the file digest and the defects; the checks are empty when any defect."""
    if path.is_symlink() or not path.is_file():
        return [], None, [{"code": "checks_json_unreadable", "detail": "not a regular file"}]
    data = path.read_bytes()
    digest = sha256_tag(data)
    try:
        parsed = parse_strict(data)
    except MalformedInput as exc:
        return [], digest, [{"code": "checks_json_unreadable", "detail": str(exc)}]
    if not isinstance(parsed, list):
        return [], digest, [{"code": "checks_json_not_array"}]
    issues = [i for n, c in enumerate(parsed) for i in _validate_check(n, c)]
    return ([] if issues else parsed), digest, issues


# ---------------------------------------------------------------- the population join


def _stamped_directories(root: Path) -> list[str]:
    """Every directory below ``root`` whose name ends in the runner's timestamp."""
    found: list[str] = []
    for current, dirs, _files in os.walk(root, followlinks=False):
        dirs.sort()
        found.extend(
            (Path(current) / name).relative_to(root).as_posix()
            for name in dirs
            if _STAMPED.search(name)
        )
    return found


def _directory_name(side: str, scenario: str) -> re.Pattern[str]:
    return re.compile(rf"{re.escape(PREFIXES[side] + scenario)}-{_STAMP}")


def _scenario_record(
    root: Path, entry: dict[str, Any], dirs: list[str], required_statuses: list[str]
) -> tuple[dict[str, Any], list[Check]]:
    reasons: list[dict[str, Any]] = []
    record: dict[str, Any] = {
        "side": entry["side"],
        "scenario": entry["scenario"],
        "result_dirs": dirs,
        "reasons": reasons,
        "checks": [],
    }
    excluded = entry.get("excluded")
    if excluded is not None:
        record["excluded"] = excluded
        record["state"] = "excluded"
        if any((root / d / "checks.json").exists() for d in dirs):
            reasons.append({"code": "excluded_but_present"})
            record["state"] = "incomplete"
        return record, []
    raw: list[Check] = []
    if not dirs:
        reasons.append({"code": "directory_missing"})
    elif len(dirs) > 1:
        reasons.append({"code": "multiple_results", "directories": dirs})
    else:
        raw = _read_scenario(root / dirs[0] / "checks.json", entry, required_statuses, record)
    codes = {r["code"] for r in reasons}
    record["state"] = "incomplete" if codes & set(INCOMPLETE_CODES) else "judged"
    return record, raw


def _read_scenario(
    path: Path, entry: dict[str, Any], required_statuses: list[str], record: dict[str, Any]
) -> list[Check]:
    reasons: list[dict[str, Any]] = record["reasons"]
    if not path.exists() and not path.is_symlink():
        reasons.append({"code": "checks_json_missing"})
        return []
    checks, digest, issues = _read_checks(path)
    record["checks_json_digest"] = digest
    if issues:
        reasons.extend(issues)
        return []
    record["checks"] = [{"id": c["id"], "status": c["status"]} for c in checks]
    counts = {s: sum(1 for c in checks if c["status"] == s) for s in STATUSES}
    record["status_counts"] = counts
    record["denominator"] = counts["SUCCESS"] + counts["FAILURE"]
    seen: dict[str, int] = {}
    for check in checks:
        seen[check["id"]] = seen.get(check["id"], 0) + 1
    record["repeated_ids"] = {i: n for i, n in sorted(seen.items()) if n > 1}
    if not checks:
        reasons.append({"code": "zero_checks"})
    elif record["denominator"] == 0:
        reasons.append({"code": "no_verdict_checks"})
    else:
        _required(entry.get("required_check_ids", []), checks, required_statuses, reasons)
        if counts["FAILURE"]:
            reasons.append({"code": "check_failed", "count": counts["FAILURE"]})
        if counts["WARNING"]:
            reasons.append({"code": "check_warned", "count": counts["WARNING"]})
    return checks


def _required(
    ids: list[str], checks: list[Check], required_statuses: list[str], reasons: list[dict[str, Any]]
) -> None:
    """Judge each required id on the suite's collapse: one verdict per id, the most severe.

    A check id is not unique within a run (the suite re-emits one when a flow loops), so the
    occurrences of a required id collapse as ``collapse_duplicate_checks`` collapses them: a
    FAILURE on any occurrence fails the id, and SUCCESS beats SKIPPED. Ids are compared as exact
    strings, as the suite compares them. An id present only as INFO has no verdict of its own and
    is judged as INFO, once.
    """
    collapsed = collapse_duplicate_checks(checks)
    for check_id in ids:
        occurrences = [c for c in collapsed if c["id"] == check_id]
        verdicts = [c for c in occurrences if c["status"] != "INFO"]
        if not occurrences:
            reasons.append({"code": "required_check_absent", "check_id": check_id})
            continue
        status = verdicts[0]["status"] if verdicts else "INFO"
        if status not in required_statuses:
            reasons.append(
                {"code": "required_check_not_passing", "check_id": check_id, "status": status}
            )


# ---------------------------------------------------------------- the baseline


def _is_failure(check: Check) -> bool:
    return bool(check["status"] in ("FAILURE", "WARNING"))


def _judge_baseline(
    name: str, entries: list[tuple[str, str | None]], checks: list[Check]
) -> dict[str, list[str]]:
    """The suite's ``evaluateBaseline`` for one scenario: expected, unexpected and stale."""
    out: dict[str, list[str]] = {"expected": [], "unexpected": [], "stale": []}
    whole = any(s == name and c is None for s, c in entries)
    per_check = {c for s, c in entries if s == name and c is not None}
    failing = any(_is_failure(c) for c in checks)
    if whole:
        out["expected" if failing else "stale"].append(name)
        return out
    if not per_check:
        if failing:
            out["unexpected"].append(name)
        return out
    collapsed = collapse_duplicate_checks(checks)
    for c in collapsed:
        if _is_failure(c):
            out["expected" if c["id"] in per_check else "unexpected"].append(f"{name}:{c['id']}")
    for check_id in sorted(per_check):
        emitted = next(
            (c for c in collapsed if c["id"] == check_id and c["status"] != "INFO"), None
        )
        if emitted is not None and emitted["status"] == "SUCCESS":
            out["stale"].append(f"{name}:{check_id}")
    return out


def _judge(
    records: list[dict[str, Any]],
    baseline: Baseline | None,
    raw_by_key: dict[tuple[str, str], list[Check]],
) -> dict[str, Any]:
    """Judge each readable scenario against the baseline and set its final state.

    A scenario fails for a failure the baseline does not excuse, or for a required check
    that is not passing and is not itself baselined. A baseline never excuses a scenario
    with no usable output: those are already ``incomplete`` and are skipped here.
    """
    lists = baseline or {}
    result: dict[str, Any] = {
        "given": baseline is not None,
        "expected": [],
        "unexpected": [],
        "stale": [],
        "unmatched": [],
    }
    population = {(r["side"], r["scenario"]) for r in records}
    for side, entries in lists.items():
        result["unmatched"].extend(
            f"{side}:{s}" + (f":{c}" if c else "")
            for s, c in entries
            if (side, s) not in population
        )
    for record in records:
        if record["state"] != "judged":
            continue
        side, name = record["side"], record["scenario"]
        entries = lists.get(side, [])
        judged = _judge_baseline(name, entries, raw_by_key[(side, name)])
        record["baseline"] = judged
        whole = any(s == name and c is None for s, c in entries)
        excused_ids = {c for s, c in entries if s == name and c is not None}
        unexcused = False
        for reason in record["reasons"]:
            if reason["code"] == "required_check_not_passing":
                if whole or reason["check_id"] in excused_ids:
                    reason["excused"] = True
                else:
                    unexcused = True
        record["state"] = "failing" if judged["unexpected"] or unexcused else "passing"
        for kind in ("expected", "unexpected", "stale"):
            result[kind].extend(f"{side}:{x}" for x in judged[kind])
    return result


def aggregate(
    results_dir: Path, expected_bytes: bytes, expected_failures_text: str | None = None
) -> dict[str, Any]:
    """Join the result directories to the consumer's population and judge the run."""
    expected = parse_expected(parse_strict(expected_bytes))
    baseline = (
        None if expected_failures_text is None else parse_expected_failures(expected_failures_text)
    )
    root = Path(results_dir)
    if not root.is_dir():
        raise MalformedInput("results directory does not exist")
    stamped = _stamped_directories(root)
    claimed: set[str] = set()
    records: list[dict[str, Any]] = []
    raw_by_key: dict[tuple[str, str], list[Check]] = {}
    for entry in expected["scenarios"]:
        pattern = _directory_name(entry["side"], entry["scenario"])
        dirs = [d for d in stamped if pattern.fullmatch(d)]
        claimed.update(dirs)
        record, raw = _scenario_record(root, entry, dirs, expected["required_statuses"])
        records.append(record)
        raw_by_key[(entry["side"], entry["scenario"])] = raw
    outcome = _judge(records, baseline, raw_by_key)
    return _record(
        expected,
        expected_bytes,
        expected_failures_text,
        records,
        [d for d in stamped if d not in claimed],
        outcome,
    )


def _record(
    expected: dict[str, Any],
    expected_bytes: bytes,
    baseline_text: str | None,
    records: list[dict[str, Any]],
    unexpected_results: list[str],
    outcome: dict[str, Any],
) -> dict[str, Any]:
    def keys(state: str) -> list[str]:
        return [f"{r['side']}:{r['scenario']}" for r in records if r["state"] == state]

    incomplete, excluded, failing = keys("incomplete"), keys("excluded"), keys("failing")
    population = len(records) - len(excluded)
    reasons: list[str] = []
    if population == 0:
        reasons.append("empty_population")
    if incomplete:
        reasons.append("incomplete_scenario")
    if failing:
        reasons.append("unexpected_failure")
    if outcome["stale"]:
        reasons.append("stale_baseline_entry")
    return {
        "schema": SCHEMA,
        "suite": expected["suite"],
        "required_statuses": expected["required_statuses"],
        "expected_digest": sha256_tag(expected_bytes),
        "expected_failures_digest": (
            None if baseline_text is None else sha256_tag(baseline_text.encode("utf-8"))
        ),
        "completeness": {
            "complete": population > 0 and not incomplete,
            "population": population,
            "excluded": excluded,
            "incomplete": incomplete,
        },
        "outcome": {"failing": failing, "baseline": outcome},
        "unexpected_results": unexpected_results,
        "scenarios": records,
        "reasons": reasons,
        "verdict": "reject" if reasons else "accept",
    }
