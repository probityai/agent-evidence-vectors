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
  5. One workflow asks for no more macOS jobs than the free plan runs at once
     (five). Measured 2026-11-24: a batch run asked for 22, nine of them were
     never given a runner ("not acquired by Runner of type hosted even after
     multiple attempts", run 45429763085) and the required check failed on a
     queue, not on code. A matrix or expression this gate cannot expand counts
     nothing, so it reads low, never high.
  6. No job that a merge group or a push to main reaches asks for a macOS runner,
     through every local `uses:` call from a required workflow. Measured
     2026-12-03: hosted macOS arm64 runners were not acquired in four such runs,
     with as few as four macOS jobs asked for, and ci-ok failed on main and in
     the queue with no fault in the code. macOS runs on the nightly run, tags and
     releases. A runner list written as an expression is read only in the form
     `fromJSON(<condition> && '<json>' || ... || '<json>')`. The rule fails
     closed: a job passes only when every runner it can get on that path is a
     plain label that is not macOS. A runner from any other expression (an
     input, a variable, a job output, format(), a nested matrix key, an include
     built at run time), a runner group, or a job-level `uses:` that is not a
     workflow file of this repository is refused as not verified.
  7. Every job that judges `toJSON(needs)` runs the one judge, JUDGE below, which
     passes only success and skipped. Measured 2026-12-03: ci-ok's judge refused
     only failure and cancelled, a reusable workflow whose macOS runners were
     never acquired reported "abandoned", and a batch merged with the wheel
     tests of a crate never run (run 47182044438).

Exit 0 when the set is sound, 1 on a finding, 2 when a file could not be read.
Usage: python3 scripts/workflow-concurrency-gate.py [--workflows DIR]
"""

from __future__ import annotations

import argparse
import itertools
import json
import re
import sys
from pathlib import Path
from typing import Any

import yaml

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
    if not isinstance(value, list):
        return []
    return [e for e in value if isinstance(e, dict)]


def expand_matrix(matrix: Any) -> list[dict[str, Any]]:
    """The combinations GitHub builds from a literal matrix: the product of its
    list axes, minus `exclude`, with each `include` merged into the combinations
    it matches (never overwriting an axis) or added as a combination of its own."""
    if not isinstance(matrix, dict):
        return [{}]
    axes = {
        k: v for k, v in matrix.items() if k not in ("include", "exclude") and isinstance(v, list)
    }
    combos: list[dict[str, Any]] = (
        [dict(zip(axes, values, strict=True)) for values in itertools.product(*axes.values())]
        if axes
        else []
    )
    excludes = literal_entries(matrix.get("exclude"))
    combos = [
        c for c in combos if not any(all(c.get(k) == v for k, v in ex.items()) for ex in excludes)
    ]
    # An include merges only into a combination the axes built, never into one an
    # earlier include added, and with no axes every include is its own job.
    built = list(combos) if axes else []
    includes = literal_entries(matrix.get("include"))
    for inc in includes:
        hits = [c for c in built if all(c.get(k) == v for k, v in inc.items() if k in axes)]
        for c in hits:
            for k, v in inc.items():
                c.setdefault(k, v)
        if not hits:
            combos.append(dict(inc))
    return combos if combos else [{}]


def runner_label(runs_on: str, combo: dict[str, Any]) -> str:
    """`runs_on` with each matrix reference filled from one combination."""
    return MATRIX_REF.sub(lambda m: str(combo.get(m.group(1), "")), runs_on)


def macos_jobs(doc: dict[str, Any]) -> int:
    """How many jobs of one workflow run on a macOS label, matrix legs counted."""
    total = 0
    for job in (doc.get("jobs") or {}).values():
        if not isinstance(job, dict):
            continue
        strategy = job.get("strategy")
        for combo in expand_matrix(strategy.get("matrix") if isinstance(strategy, dict) else None):
            label = runner_label(str(job.get("runs-on", "")), combo)
            total += label.startswith("macos-")
    return total


# The two conditions rule 6 reads. A pull request condition is false on a merge
# group and on a push; the queue-path condition is true on both.
PR_CONDITION = "github.event_name == 'pull_request'"
# Parenthesised: && binds tighter than ||, so without them a merge group reads the
# whole expression as the boolean true and the matrix fails to build.
QUEUE_CONDITION = (
    "(github.event_name == 'merge_group' || "
    "github.event_name == 'push' && github.ref == 'refs/heads/main')"
)
CHOICE = re.compile(r"\$\{\{\s*fromJSON\((.*)\)\s*\}\}", re.DOTALL)
CONDITION = re.compile(r"\s*(?P<when>(?:[^&|']|'[^']*'|&&|\|\|)+?)\s*&&\s*(?='[\[{])")
LITERAL = re.compile(r"\s*'(?P<json>[^']*)'\s*(?P<more>\|\||$)")


def queue_value(value: Any) -> Any:
    """What `value` is on a merge group or a push to main. An expression this cannot
    decide is returned as it stands, so every runner it names still counts."""
    if isinstance(value, dict):
        return {k: queue_value(v) for k, v in value.items()}
    if isinstance(value, list):
        return [queue_value(v) for v in value]
    match = CHOICE.fullmatch(value.strip()) if isinstance(value, str) else None
    if match is None:
        return value
    text, at = match.group(1), 0
    while True:
        condition = CONDITION.match(text, at)
        literal = LITERAL.match(text, condition.end() if condition else at)
        if literal is None:
            return value
        when = condition.group("when") if condition else None
        if when is None or when == QUEUE_CONDITION:
            try:
                return json.loads(literal.group("json"))
            except json.JSONDecodeError:
                return value
        if when != PR_CONDITION or not literal.group("more"):
            return value
        at = literal.end()


# A runner label this gate can read: plain text, no expression left in it.
PLAIN_LABEL = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]*")
MACOS = "macos"
NOT_VERIFIED = "not verified"
# The one form a job-level `uses:` may take for the gate to follow it.
LOCAL_WORKFLOW = re.compile(r"\./\.github/workflows/([A-Za-z0-9._-]+\.ya?ml)")


def queue_combos(matrix: Any, wanted: list[str]) -> tuple[list[dict[str, Any]], str | None]:
    """The matrix legs that fill `wanted`, or why they cannot be known."""
    keys = {k for w in wanted for k in MATRIX_REF.findall(w)}
    if not keys:
        return [{}], None
    if not isinstance(matrix, dict):
        return [], f"its runner comes from the matrix {matrix!r}, which is not literal"
    for key in sorted(keys | {"include"}):
        value = matrix.get(key)
        if isinstance(value, str):
            return [], f"matrix {key} is the expression {value!r}"
    return expand_matrix(matrix), None


def queue_runners(job: dict[str, Any]) -> tuple[list[str], str | None]:
    """The runner labels a job asks for on the queue path, or why they are unknown.

    FAIL CLOSED. A label counts as known only when it is plain text after the
    queue-path choice is taken and every `${{ matrix.<key> }}` is filled from a
    literal matrix. Any other expression (an input, a variable, a job output,
    format(), a nested matrix key, an include GitHub builds at run time) could
    name macOS, so it is returned as the reason the job is not verified, never
    read as "not macOS". An exclude written as an expression can only remove
    legs, so the literal axes still bound what runs.
    """
    strategy = job.get("strategy")
    if strategy is not None and not isinstance(strategy, dict):
        return [], f"its strategy is the expression {strategy!r}"
    runs_on = queue_value(job.get("runs-on"))
    if isinstance(runs_on, str):
        wanted = [runs_on]
    elif isinstance(runs_on, list) and all(isinstance(v, str) for v in runs_on):
        wanted = list(runs_on)
    else:
        return [], f"runs-on is {runs_on!r}, not a label or a list of labels"
    combos, unknown = queue_combos(queue_value((strategy or {}).get("matrix")), wanted)
    if unknown is not None:
        return [], unknown
    labels: list[str] = []
    for combo in combos:
        for w in wanted:
            values = {k: combo.get(k) for k in MATRIX_REF.findall(w)}
            unfilled = [k for k, v in values.items() if not isinstance(v, (str, int, float))]
            if unfilled:
                return [], f"matrix {', '.join(unfilled)} is not a plain value in every leg"
            label = runner_label(w, combo)
            if not PLAIN_LABEL.fullmatch(label):
                return [], f"runner {label!r} is not a plain label"
            labels.append(label)
    return labels, None


def asks_macos(job: dict[str, Any]) -> str | None:
    """MACOS when a job asks for macOS on the queue path, NOT_VERIFIED with the
    reason when its runners cannot be read, and None only when every runner it
    can get is a plain label that is not macOS."""
    labels, unknown = queue_runners(job)
    if unknown is not None:
        return f"{NOT_VERIFIED}: {unknown}"
    # Runner labels are not case sensitive.
    if any(MACOS in label.lower() for label in labels):
        return MACOS
    return None


def queue_macos(docs: dict[str, dict[str, Any]], root: str) -> list[str]:
    """Every job reached from `root` that asks for macOS on the queue path, or
    whose runner this gate cannot prove is not macOS."""
    found: list[str] = []
    todo, seen = [root], set()
    while todo:
        name = todo.pop()
        if name in seen:
            continue
        seen.add(name)
        if name not in docs:
            found.append(f"{name}: called on the queue path and not found, so {NOT_VERIFIED}")
            continue
        for key, job in (docs[name].get("jobs") or {}).items():
            if not isinstance(job, dict):
                found.append(f"{name}: job {key} is not a mapping, so {NOT_VERIFIED}")
                continue
            if "uses" in job:
                local = LOCAL_WORKFLOW.fullmatch(str(job["uses"]))
                if local is None:
                    # A workflow in another repository, or at another ref of this
                    # one, is not the file this gate read.
                    found.append(
                        f"{name}: job {key} calls {job['uses']!r}, which this gate cannot "
                        f"read, so {NOT_VERIFIED}"
                    )
                else:
                    todo.append(local.group(1))
                continue
            verdict = asks_macos(job)
            if verdict == MACOS:
                found.append(
                    f"{name}: job {key} asks for macOS on a merge group or a push to main, "
                    "where a runner GitHub never provides fails the required check"
                )
            elif verdict is not None:
                found.append(
                    f"{name}: job {key} runner on a merge group or a push to main is "
                    f"{verdict}"
                )
    return found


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
    macos = macos_jobs(doc)
    if macos > MACOS_SLOTS:
        found.append(
            f"{name}: {macos} macOS jobs in one run, and the free plan runs {MACOS_SLOTS} at a "
            "time; the rest queue until GitHub drops them unserved. Give macOS one job that runs "
            "every row"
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


# THE ONE JUDGE OF A NEEDS RESULT. An allowlist: GitHub reports success,
# failure, cancelled and skipped for a job, and other words for a called
# workflow it gave up on ("abandoned"), so a judge that lists the bad results
# passes the next word nobody listed. A skipped job is one whose `if` was false
# or whose need failed; that need is itself in `needs` (rule 4), so its failure
# is what fails the judge.
JUDGE = """python3 - <<'PY'
import json, os, sys
needs = json.loads(os.environ["NEEDS"])
for name, job in sorted(needs.items()):
    print(f"{name}: {job['result']}")
bad = {n: j["result"] for n, j in needs.items() if j["result"] not in ("success", "skipped")}
if bad:
    sys.exit(f"failed: {bad}")
print("every needed job passed or was not needed")
PY
"""
NEEDS_JSON = re.compile(r"\$\{\{\s*toJSON\(\s*needs\s*\)\s*\}\}")
NEEDS_RESULTS = re.compile(r"needs\s*\.\s*\*\s*\.\s*result")


def check_judges(name: str, doc: dict[str, Any]) -> list[str]:
    """Rule 7: a job that reads every need's result judges it with JUDGE."""
    found: list[str] = []
    for key, job in (doc.get("jobs") or {}).items():
        if not isinstance(job, dict):
            continue
        reads = NEEDS_JSON.search(str(job.get("env", ""))) is not None
        steps = [s for s in job.get("steps") or [] if isinstance(s, dict)]
        judged = False
        for step in steps:
            env = step.get("env") or {}
            if any(NEEDS_JSON.search(str(v)) for v in env.values()) or NEEDS_JSON.search(
                str(step.get("run", ""))
            ):
                reads = True
                judged = judged or (
                    env.get("NEEDS") is not None
                    and NEEDS_JSON.fullmatch(str(env["NEEDS"]).strip()) is not None
                    and step.get("run") == JUDGE
                )
        # The expression form of the same judgement, `contains(needs.*.result, 'failure')`,
        # is a denylist by construction, so it is refused wherever it appears.
        if NEEDS_RESULTS.search(str(job)):
            found.append(
                f"{name}: job {key} judges needs.*.result in an expression; judge "
                "toJSON(needs) with the one allowlist judge instead"
            )
        if reads and not judged:
            found.append(
                f"{name}: job {key} reads toJSON(needs) and does not judge it with the one "
                "allowlist judge (scripts/workflow-concurrency-gate.py JUDGE), so a result "
                "nobody listed can pass"
            )
    return found


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--workflows", type=Path, default=DEFAULT_DIR)
    args = ap.parse_args(argv)
    docs: dict[str, dict[str, Any]] = {}
    try:
        for path in sorted(args.workflows.glob("*.yml")):
            docs[path.name] = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    except (OSError, yaml.YAMLError) as exc:
        print(f"could not read the workflows: {exc}", file=sys.stderr)
        return 2
    if not docs:
        print("no workflows found; nothing was verified", file=sys.stderr)
        return 2
    findings = [f for n, d in docs.items() for f in check_file(n, d)]
    findings += check_required(docs)
    findings += [
        f
        for context, wf in REQUIRED.items()
        if wf in docs
        for f in check_aggregator(context, wf, docs[wf])
    ]
    findings += [
        f for wf in sorted(set(REQUIRED.values())) if wf in docs for f in queue_macos(docs, wf)
    ]
    findings += [f for n, d in docs.items() for f in check_judges(n, d)]
    for f in findings:
        print(f"FINDING: {f}")
    print(f"checked {len(docs)} workflows, {len(findings)} findings")
    return 1 if findings else 0


if __name__ == "__main__":
    sys.exit(main())
