#!/usr/bin/env python3
"""Refuse a Windows workflow step that reads a POSIX variable under PowerShell.

A Windows runner runs a `run` step under PowerShell unless the step, the job or the workflow
names another shell. PowerShell reads `$GITHUB_WORKSPACE` as an empty variable of its own, so
`sh "$GITHUB_WORKSPACE/scripts/fetch-retry.sh" ...` ran `/scripts/fetch-retry.sh` and failed
with "No such file or directory" (the remora_e7_reader windows job, 10 Dec 2026). The step must
name `shell: bash`, or use the `${{ github.workspace }}` expression, which is expanded before
any shell reads the line.

Judged: every `run` step of every job whose `runs-on` names a Windows runner, in every workflow
under .github/workflows, that carries a `$GITHUB_*` or `$RUNNER_*` variable (bare or braced)
and sets no shell of its own, in the step, its job's defaults or the workflow's defaults.
Usage: workflow-windows-shell-gate.py [workflow-dir]
"""

from __future__ import annotations

import pathlib
import re
import sys
from typing import Any

import yaml

POSIX_VARIABLE = re.compile(r"\$(?:\{)?(?:GITHUB|RUNNER)_[A-Z_]+")


def _shell_of(node: Any) -> str | None:
    defaults = (node or {}).get("defaults") or {}
    run = defaults.get("run") or {}
    shell = run.get("shell")
    return str(shell) if shell else None


def findings_for(workflow: dict[str, Any], name: str) -> list[str]:
    found = []
    workflow_shell = _shell_of(workflow)
    for job_id, job in (workflow.get("jobs") or {}).items():
        if "windows" not in str(job.get("runs-on", "")).lower():
            continue
        job_shell = _shell_of(job) or workflow_shell
        for index, step in enumerate(job.get("steps") or []):
            run = step.get("run")
            if not isinstance(run, str) or step.get("shell") or job_shell:
                continue
            if POSIX_VARIABLE.search(run):
                label = step.get("name") or f"step {index + 1}"
                found.append(f"{name}: job {job_id}, {label}: a POSIX variable under the default PowerShell")
    return found


def main(argv: list[str]) -> int:
    root = pathlib.Path(argv[1] if len(argv) > 1 else ".github/workflows")
    found: list[str] = []
    files = sorted([*root.glob("*.yml"), *root.glob("*.yaml")])
    for path in files:
        document = yaml.safe_load(path.read_text(encoding="utf-8"))
        if isinstance(document, dict):
            found += findings_for(document, path.name)
    if not files:
        print(f"FAIL no workflow under {root}: a gate that read nothing proves nothing")
        return 1
    for line in found:
        print(f"FAIL {line}")
    print(f"PASS {len(files)} workflow(s) read, no Windows step reads a POSIX variable under PowerShell" if not found else "")
    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
