#!/usr/bin/env python3
"""dco.yml fails, never skips, a pull request into another branch; dco-judges.yml only reads.

dco/sign-off is the check main's ruleset requires. A run against a base other
than the default branch checks out that branch's copy of dco-check.sh, which
can be an older and more lenient judge, so dco.yml's first step refuses such
a run before anything is checked out. A skipped job reads as a pass, so the
job and its steps carry no condition and no continue-on-error. This test reads
both workflows as YAML and holds those properties, then runs the refusal
step's own script under bash against a table of events.

Exit 0 when every case holds, 1 on a failed case, 2 when a workflow cannot be
read.
"""

from __future__ import annotations

import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

import yaml

HERE = Path(__file__).resolve().parent
WORKFLOWS = HERE.parent / ".github" / "workflows"
DCO = WORKFLOWS / "dco.yml"
JUDGES = WORKFLOWS / "dco-judges.yml"
CONTEXT = "dco/sign-off"
MARKER_STEP = "Refuse a judge older than the base-branch refusal"
MARKER_LINE = "grep -qxF 'base_is_default() {' .github/scripts/dco-check.sh"

STEP0_ENV = {
    "EVENT_NAME": "${{ github.event_name }}",
    "PR_BASE_REF": "${{ github.event.pull_request.base.ref }}",
    "QUEUE_BASE_REF": "${{ github.event.merge_group.base_ref }}",
    "DEFAULT_BRANCH": "${{ github.event.repository.default_branch }}",
}

# (event, pull_request.base.ref, merge_group.base_ref, default branch, exit status, label)
REFUSAL_CASES: list[tuple[str, str, str, str, int, str]] = [
    ("pull_request", "main", "", "main", 0, "a pull request into the default branch"),
    ("merge_group", "", "refs/heads/main", "main", 0, "a queue entry for the default branch"),
    ("pull_request", "trunk", "", "trunk", 0, "the rule is the default branch, not the name main"),
    ("pull_request", "x", "", "main", 2, "a pull request into another branch"),
    ("pull_request", "", "", "main", 2, "an empty base"),
    ("pull_request", "main", "", "", 2, "an empty default branch"),
    ("merge_group", "", "refs/heads/x", "main", 2, "a queue entry for another branch"),
    ("pull_request", "Main", "", "main", 2, "refs are case-sensitive"),
    ("pull_request", "refs/heads/main", "", "main", 2, "a branch named refs/heads/main"),
    ("merge_group", "", "main", "main", 2, "a queue base without its refs/heads/ prefix"),
    ("merge_group", "", "refs/heads/refs/heads/main", "main", 2, "a doubled prefix"),
    (
        "merge_group",
        "main",
        "refs/heads/main",
        "main",
        2,
        "a queue event naming a pull request base",
    ),
    (
        "pull_request",
        "main",
        "refs/heads/main",
        "main",
        2,
        "a pull request event naming a queue base",
    ),
    ("push", "", "", "main", 2, "any other event"),
    ("pull_request_target", "main", "", "main", 2, "pull_request_target is not an event it judges"),
    ("pull_request", "main ", "", "main", 2, "a trailing space"),
    ("pull_request", "main\n", "", "main", 2, "a trailing newline"),
    ("pull_request", "mаin", "", "main", 2, "a Cyrillic a"),
]


def triggers(doc: dict[Any, Any]) -> dict[str, Any]:
    # YAML 1.1 parses the bare key "on" as boolean True.
    on = doc.get(True, doc.get("on"))
    if isinstance(on, str):
        return {on: None}
    if isinstance(on, list):
        return {k: None for k in on}
    return dict(on or {})


def has_key(node: Any, key: str) -> bool:
    if isinstance(node, dict):
        return key in node or any(has_key(v, key) for v in node.values())
    if isinstance(node, list):
        return any(has_key(v, key) for v in node)
    return False


def job_findings(dco: dict[Any, Any]) -> list[str]:
    """The required job runs unconditionally and refuses before it checks out."""
    found: list[str] = []
    job = dco["jobs"]["dco"]
    steps = job["steps"]
    if job.get("name") != CONTEXT:
        found.append(f"jobs.dco.name is {job.get('name')!r}, not {CONTEXT!r}")
    if "if" in job or any("if" in s for s in steps):
        found.append("the dco job or one of its steps has an if: a skipped job reads as a pass")
    if has_key(job, "continue-on-error"):
        found.append("the dco job holds continue-on-error: a failed refusal would read as a pass")
    if len(dco["jobs"]) != 1:
        found.append(f"dco.yml has {len(dco['jobs'])} jobs; the required check is its one job")
    first = steps[0]
    checkouts = [
        i for i, s in enumerate(steps) if str(s.get("uses", "")).startswith("actions/checkout@")
    ]
    if first.get("id") != "base" or "uses" in first:
        found.append("step 0 is not the base refusal (id base, a run step)")
    if not checkouts or checkouts[0] == 0:
        found.append("no checkout after the base refusal")
    if first.get("env") != STEP0_ENV:
        found.append(f"step 0's env is {first.get('env')!r}, not {STEP0_ENV!r}")
    if "${{" in str(first.get("run", "")):
        found.append("step 0's script interpolates an expression; values must come through env")
    return found


def marker_findings(dco: dict[Any, Any]) -> list[str]:
    """Right after the checkout, the job refuses a script without the base refusal."""
    found: list[str] = []
    steps = dco["jobs"]["dco"]["steps"]
    checkouts = [
        i for i, s in enumerate(steps) if str(s.get("uses", "")).startswith("actions/checkout@")
    ]
    marker = [i for i, s in enumerate(steps) if s.get("name") == MARKER_STEP]
    runs_script = [
        i
        for i, s in enumerate(steps)
        if "dco-check.sh" in str(s.get("run", "")) and i not in marker
    ]
    if len(marker) != 1 or not checkouts or marker[0] != checkouts[0] + 1:
        found.append("the judge-marker step is not the step right after the checkout")
    elif MARKER_LINE not in str(steps[marker[0]].get("run", "")):
        found.append("the judge-marker step does not test for the base_is_default line")
    elif any(i < marker[0] for i in runs_script):
        found.append("a step runs dco-check.sh before the judge-marker step")
    return found


def trigger_findings(dco: dict[Any, Any], others: dict[str, Any]) -> list[str]:
    """dco.yml re-judges a base change, and no other workflow can stand in for its job."""
    found: list[str] = []
    on = triggers(dco)
    types = (on.get("pull_request") or {}).get("types") or []
    if "edited" not in types:
        found.append("pull_request types lack edited: a base change would not be re-judged")
    if set(on) != {"pull_request", "merge_group"}:
        found.append(f"dco.yml triggers are {sorted(on)}, not pull_request and merge_group")
    for name, doc in others.items():
        for job_id, other in (doc.get("jobs") or {}).items():
            if isinstance(other, dict) and str(other.get("name", "")).strip() == CONTEXT:
                found.append(f"{name} job {job_id} is also named {CONTEXT}")
    return found


def judges_findings(judges: dict[Any, Any]) -> list[str]:
    """The sweep runs only main's copy and holds a read-only token."""
    found: list[str] = []
    jon = triggers(judges)
    if set(jon) != {"schedule", "workflow_dispatch"}:
        found.append(f"dco-judges.yml triggers are {sorted(jon)}, not schedule and dispatch")
    if judges.get("permissions") != {"contents": "read"}:
        found.append(f"dco-judges.yml permissions are {judges.get('permissions')!r}")
    if has_key(judges.get("jobs"), "permissions"):
        found.append("a dco-judges.yml job sets its own permissions")
    return found


def refusal(script: str) -> list[str]:
    bash = shutil.which("bash")
    if bash is None:
        return ["bash is not installed"]
    found: list[str] = []
    for event, pr_base, queue_base, default, want, label in REFUSAL_CASES:
        env = {
            "PATH": "/usr/bin:/bin",
            "EVENT_NAME": event,
            "PR_BASE_REF": pr_base,
            "QUEUE_BASE_REF": queue_base,
            "DEFAULT_BRANCH": default,
        }
        got = subprocess.run(
            [bash, "-c", script], env=env, capture_output=True, text=True, check=False
        )
        refused_text = "::error::dco/sign-off judges only pull requests into the default branch"
        ok = got.returncode == want and ((refused_text in got.stdout) == (want != 0))
        print(("ok    " if ok else "FAIL  ") + label + ("" if ok else f": status {got.returncode}"))
        if not ok:
            found.append(label)
    return found


def main() -> int:
    try:
        dco = yaml.safe_load(DCO.read_text(encoding="utf-8"))
        judges = yaml.safe_load(JUDGES.read_text(encoding="utf-8"))
        others = {
            p.name: yaml.safe_load(p.read_text(encoding="utf-8"))
            for p in sorted(WORKFLOWS.glob("*.y*ml"))
            if p.name != DCO.name
        }
        script = dco["jobs"]["dco"]["steps"][0]["run"]
        found = (
            job_findings(dco)
            + marker_findings(dco)
            + trigger_findings(dco, others)
            + judges_findings(judges)
        )
    except (OSError, KeyError, IndexError, TypeError, AttributeError, yaml.YAMLError) as exc:
        print(f"could not read the workflows: {exc!r}", file=sys.stderr)
        return 2
    for line in found:
        print(f"FAIL  {line}")
    if not found:
        print("ok    the dco job is unconditional and refuses before it checks out")
        print("ok    dco-judges.yml runs on a schedule or by hand with a read-only token")
    found += refusal(str(script))
    print("dco-workflow-test: " + ("FAILED" if found else "ok"))
    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main())
