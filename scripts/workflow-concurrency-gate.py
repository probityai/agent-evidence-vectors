#!/usr/bin/env python3
"""Refuse a workflow set that piles up runs or can leave a required check unreported.

The defect this exists for, measured 2026-10-31. Each push started about 18
workflows and none of them cancelled the run an earlier push had started, so 84
runs were waiting on GitHub-hosted runners and every pull request, ours and an
outside contributor's, waited hours for CI.

Rules, each a refusal:
  1. A workflow that runs on push, pull_request or pull_request_target declares
     a concurrency group, so a newer push supersedes the older run.
  2. No such workflow cancels in progress unconditionally on push. The group
     names the commit for a main push, so two main pushes never share it.
  3. A job a ruleset requires reports on every pull request and on every merge
     queue entry: its workflow runs on pull_request with no workflow-level path
     filter and on merge_group, and the job exists under the name the ruleset
     requires. A path-filtered workflow never starts, and a required check that
     never starts stays pending forever; so does one whose only pull request
     trigger is pull_request_target, which GitHub blocks by default in public
     repositories since 2 December 2026.
  4. The required aggregator runs always() and needs every other job of its
     workflow, so no job can fail or be cancelled without failing it.
  5. One run of a workflow asks for no more macOS jobs than the free plan runs at
     once (five). Measured 2026-11-24: a batch run asked for 22, nine of them were
     never given a runner ("not acquired by Runner of type hosted even after
     multiple attempts", run 45429763085) and the required check failed on a
     queue, not on code. A run counts the jobs of every reusable workflow it calls
     (`uses: ./.github/workflows/x.yml` runs x's jobs inside the caller's run), once
     per leg of the calling job's matrix, transitively. A matrix chosen by an
     expression counts its worst branch. Every `runs-on` form is read: a label, a
     list (macOS if any label is), a `{group, labels}` mapping (macOS if a label is,
     or if it names no label) and an expression (macOS if any value it can take is,
     or if a value is not fixed). The count is high or it is a finding: a matrix whose
     legs are not fixed under a runner that can be macOS, a reusable workflow outside
     this repository, a missing callee and a `uses:` cycle are each refused, never
     counted as 0. Job `if:` and `needs:` are not modelled, so the count is an upper
     bound on one run. The limit is per account, so five per run is necessary and
     not sufficient: runs that overlap share the same five.

Exit 0 when the set is sound, 1 on a finding, 2 when a file could not be read.
Usage: python3 scripts/workflow-concurrency-gate.py [--workflows DIR]
"""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path
from typing import Any

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parent))
import _gh_matrix  # noqa: E402

HERE = Path(__file__).resolve().parent
DEFAULT_DIR = HERE.parent / ".github" / "workflows"

# The contexts main's rulesets require, and the workflow whose job reports each.
# ci-ok is the one aggregator: it needs every other job of ci.yml, so a
# path-skipped job reports nothing and a failed one fails ci-ok. dco/sign-off is
# the check run of dco.yml's one job. Read from
# `gh api repos/probityai/agent-evidence-vectors/rules/branches/main`; change this
# table in the same pull request as the ruleset.
REQUIRED: dict[str, str] = {"ci-ok": "ci.yml", "dco/sign-off": "dco.yml"}

# pages.yml deploys the newest commit, so superseding an older deploy is the point.
CANCEL_ON_PUSH_ALLOWED = {"pages.yml"}

# Workflows owned by the site move; they come under rule 1 when they leave this directory.
RULE1_EXEMPT_PREFIX = "site"

RUN_EVENTS = {"push", "pull_request", "pull_request_target"}

# GitHub Free runs five macOS jobs at a time per account.
MACOS_SLOTS = 5
MATRIX_REF = re.compile(r"\$\{\{\s*matrix\.([\w-]+)\s*\}\}")


def triggers(doc: dict[str, Any]) -> dict[str, Any]:
    # YAML 1.1 parses the bare key "on" as boolean True.
    raw: dict[Any, Any] = dict(doc)
    on = raw.get(True, raw.get("on"))
    if isinstance(on, str):
        return {on: None}
    if isinstance(on, list):
        return {k: None for k in on}
    return dict(on or {})


def literal_entries(value: Any) -> list[dict[str, Any]]:
    """The mappings of a literal list, and nothing for an expression GitHub resolves at run time."""
    return [e for e in value if isinstance(e, dict)] if isinstance(value, list) else []


def expand_matrix(matrix: Any) -> list[dict[str, Any]]:
    """The combinations GitHub builds from the literal part of a matrix (_gh_matrix.expand):
    the product of its list axes, minus `exclude`, with each `include` merged into the
    combinations whose axis values it matches (setting its other keys, so a later include
    overwrites what an earlier one added) or added as a combination of its own."""
    if not isinstance(matrix, dict):
        return [{}]
    literal: dict[str, Any] = {
        k: v for k, v in matrix.items() if k not in ("include", "exclude") and isinstance(v, list)
    }
    for key in ("include", "exclude"):
        literal[key] = literal_entries(matrix.get(key))
    combos: list[dict[str, Any]] = list(_gh_matrix.expand(literal)[0])
    return combos or [{}]


def is_macos_label(label: Any, combo: dict[str, Any] | None = None) -> bool:
    """Whether a `runs-on` value can name a macOS runner, read in one matrix combination.

    A label after matrix substitution is macOS when it starts with `macos-` (labels are
    case-insensitive). A list is macOS when any label is; a `{group, labels}` mapping when
    a label is, or when it names none. An expression is macOS when any value it can take
    is, or when one is not fixed; an unresolved `${{ matrix.k }}` is not fixed.
    """
    if isinstance(label, list):
        return any(is_macos_label(item, combo) for item in label)
    if isinstance(label, dict):
        labels = label.get("labels")
        return labels in (None, [], "") or is_macos_label(labels, combo)
    if not isinstance(label, str):
        return True
    known = {f"matrix.{k}": v for k, v in (combo or {}).items()}
    for value in _gh_matrix.text_values(label, known):
        if value is _gh_matrix.UNKNOWN or not isinstance(value, str):
            return True
        if value.strip().lower().startswith("macos-"):
            return True
    return False


def runs_on_is_fixed_off_macos(job: dict[str, Any]) -> bool:
    """A `runs-on` with no expression and no macOS label: 0 legs, whatever its matrix."""
    return "${{" not in str(job.get("runs-on")) and not is_macos_label(job.get("runs-on"))


def job_legs(job: dict[str, Any]) -> tuple[list[list[dict[str, Any]]], str]:
    """The legs of every matrix variant of a job, or the reason they are not fixed."""
    strategy = job.get("strategy")
    matrix = strategy.get("matrix") if isinstance(strategy, dict) else None
    variants, reason = _gh_matrix.matrix_variants(matrix)
    if reason:
        return [], reason
    found: list[list[dict[str, Any]]] = []
    for variant in variants:
        if not variant:
            found.append([{}])
            continue
        combos, why = _gh_matrix.expand(variant)
        if why:
            return [], why
        found.append(combos)
    return found, ""


def job_macos(job: dict[str, Any]) -> tuple[int, str]:
    """(macOS legs of one runner job at its worst variant, the reason they are unknown)."""
    if runs_on_is_fixed_off_macos(job):
        return 0, ""
    variants, reason = job_legs(job)
    if reason:
        return 0, reason
    return max(sum(is_macos_label(job.get("runs-on"), c) for c in v) for v in variants), ""


def macos_jobs(doc: dict[str, Any]) -> int:
    """How many of one workflow's own jobs run on macOS, matrix legs counted, worst case.

    The jobs of a reusable workflow it calls are not its own; `run_macos` adds them.
    """
    total = 0
    for job in (doc.get("jobs") or {}).values():
        if isinstance(job, dict) and "uses" not in job:
            total += job_macos(job)[0]
    return total


LOCAL_CALL = re.compile(r"\./\.github/workflows/([^/@]+\.ya?ml)")


def run_macos(
    name: str, docs: dict[str, dict[str, Any]], chain: tuple[str, ...] = ()
) -> tuple[int, list[str]]:
    """(macOS jobs one run of `name` asks for, with every reusable workflow it calls, findings).

    A finding is anything that cannot be counted: an unknown leg count under a runner
    that can be macOS, a call outside this repository, a missing callee, a cycle.
    """
    found: list[str] = []
    total = 0
    for job_name, job in (docs[name].get("jobs") or {}).items():
        if not isinstance(job, dict):
            continue
        where = f"{name}: job {job_name}"
        if "uses" not in job:
            count, reason = job_macos(job)
            if reason:
                found.append(f"{where}: {reason}, so its macOS legs are not counted; an unknown "
                             "is never 0")  # fmt: skip
            total += count
            continue
        call = LOCAL_CALL.fullmatch(str(job["uses"]).strip())
        if call is None:
            found.append(f"{where} calls {job['uses']!r}, a workflow outside this repository's "
                         ".github/workflows, whose macOS jobs cannot be counted")  # fmt: skip
            continue
        callee = call.group(1)
        if callee in (*chain, name):
            found.append(f"{where} calls {callee}, which is already in the chain "
                         f"{' -> '.join((*chain, name))}: a uses: cycle")  # fmt: skip
            continue
        if callee not in docs:
            found.append(f"{where} calls {callee}, which is not in this directory")
            continue
        inner, inner_found = run_macos(callee, docs, (*chain, name))
        found.extend(inner_found)
        variants, reason = job_legs(job)
        if reason:
            if inner:
                found.append(f"{where}: {reason}, so how often it runs {callee} ({inner} macOS "
                             "jobs) is not counted")  # fmt: skip
            continue
        total += max(len(v) for v in variants) * inner
    return total, sorted(set(found))


def check_file(name: str, doc: dict[str, Any]) -> list[str]:
    found: list[str] = []
    on = triggers(doc)
    conc = doc.get("concurrency")
    if set(on) & RUN_EVENTS and not name.startswith(RULE1_EXEMPT_PREFIX) and not conc:
        found.append(f"{name}: no concurrency group, so superseded runs keep running")
    if isinstance(conc, dict) and "push" in on and name not in CANCEL_ON_PUSH_ALLOWED:
        if str(conc.get("cancel-in-progress", False)).strip().lower() == "true":
            found.append(
                f"{name}: cancel-in-progress is unconditionally true and the workflow runs on push"
            )
    return found


def check_macos(docs: dict[str, dict[str, Any]]) -> list[str]:
    """Rule 5, per workflow file: one run, its reusable workflows included."""
    found: list[str] = []
    for name in docs:
        macos, uncounted = run_macos(name, docs)
        found.extend(f for f in uncounted if f.startswith(f"{name}: "))
        if macos > MACOS_SLOTS:
            found.append(
                f"{name}: {macos} macOS jobs in one run (its own and those of the workflows it "
                f"calls), and the free plan runs {MACOS_SLOTS} at a time; the rest queue until "
                "GitHub drops them unserved. Give macOS one job that runs every row"
            )
    return found


def check_required(docs: dict[str, dict[str, Any]]) -> list[str]:
    found: list[str] = []
    for context, wf in REQUIRED.items():
        doc = docs.get(wf)
        if doc is None:
            found.append(f"required check {context!r}: workflow {wf} is missing")
            continue
        names = {str(j.get("name") or k) for k, j in (doc.get("jobs") or {}).items()}
        if context not in names:
            found.append(f"required check {context!r}: no job of that name in {wf}")
        on = triggers(doc)
        if "pull_request" not in on:
            found.append(f"required check {context!r}: {wf} does not run on pull_request")
        elif isinstance(on["pull_request"], dict) and (
            "paths" in on["pull_request"] or "paths-ignore" in on["pull_request"]
        ):
            found.append(
                f"required check {context!r}: {wf} path-filters pull_request, so it can pend"
            )
        if "merge_group" not in on:
            found.append(f"required check {context!r}: {wf} does not run on merge_group")
    return found


def check_aggregator(context: str, wf: str, doc: dict[str, Any]) -> list[str]:
    jobs = doc.get("jobs") or {}
    job = jobs.get(context)
    if not isinstance(job, dict):
        return []
    found: list[str] = []
    if "always()" not in str(job.get("if", "")):
        found.append(f"required check {context!r}: {wf} does not run it with always()")
    needs = job.get("needs") or []
    needs = [needs] if isinstance(needs, str) else list(needs)
    missing = sorted(set(jobs) - set(needs) - {context})
    if missing:
        found.append(f"required check {context!r}: it does not need {', '.join(missing)}")
    return found


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--workflows", type=Path, default=DEFAULT_DIR)
    args = ap.parse_args(argv)
    docs: dict[str, dict[str, Any]] = {}
    try:
        for path in sorted([*args.workflows.glob("*.yml"), *args.workflows.glob("*.yaml")]):
            docs[path.name] = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    except (OSError, yaml.YAMLError) as exc:
        print(f"could not read the workflows: {exc}", file=sys.stderr)
        return 2
    if not docs:
        print("no workflows found; nothing was verified", file=sys.stderr)
        return 2
    findings = [f for n, d in docs.items() for f in check_file(n, d)]
    findings += check_macos(docs)
    findings += check_required(docs)
    findings += [
        f
        for context, wf in REQUIRED.items()
        if wf in docs
        for f in check_aggregator(context, wf, docs[wf])
    ]
    for f in findings:
        print(f"FINDING: {f}")
    print(f"checked {len(docs)} workflows, {len(findings)} findings")
    return 1 if findings else 0


if __name__ == "__main__":
    sys.exit(main())
