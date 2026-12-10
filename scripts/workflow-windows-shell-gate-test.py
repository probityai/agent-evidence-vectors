#!/usr/bin/env python3
"""The Windows shell gate refuses the step that failed on 10 Dec 2026 and passes its repairs."""

from __future__ import annotations

import importlib.util
import pathlib
import subprocess
import sys
import tempfile

HERE = pathlib.Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("gate", HERE / "workflow-windows-shell-gate.py")
assert spec and spec.loader
gate = importlib.util.module_from_spec(spec)
spec.loader.exec_module(gate)

RUN = 'sh "$GITHUB_WORKSPACE/scripts/fetch-retry.sh" python -m pip install pytest'


def workflow(runs_on: str, step: dict, job_defaults: dict | None = None, defaults: dict | None = None) -> dict:
    job = {"runs-on": runs_on, "steps": [step]}
    if job_defaults:
        job["defaults"] = job_defaults
    document = {"jobs": {"j": job}}
    if defaults:
        document["defaults"] = defaults
    return document


def main() -> int:
    bash = {"run": {"shell": "bash"}}
    cases = [
        ("windows step, no shell", workflow("windows-2022", {"name": "x", "run": RUN}), 1),
        ("braced variable", workflow("windows-latest", {"run": "echo ${RUNNER_TEMP}/x"}), 1),
        ("step shell bash", workflow("windows-2022", {"shell": "bash", "run": RUN}), 0),
        ("job default bash", workflow("windows-2022", {"run": RUN}, job_defaults=bash), 0),
        ("workflow default bash", workflow("windows-2022", {"run": RUN}, defaults=bash), 0),
        ("expression form", workflow("windows-2022", {"run": "python ${{ github.workspace }}/x.py"}), 0),
        ("linux step", workflow("ubuntu-24.04", {"run": RUN}), 0),
        ("no variable", workflow("windows-2022", {"run": "python -m pytest -q"}), 0),
    ]
    failures = []
    for name, document, want in cases:
        got = len(gate.findings_for(document, "w.yml"))
        if got != want:
            failures.append(f"{name}: {got} finding(s), want {want}")
    with tempfile.TemporaryDirectory() as tmp:
        directory = pathlib.Path(tmp)
        (directory / "bad.yml").write_text(
            "jobs:\n  j:\n    runs-on: windows-2022\n    steps:\n      - run: echo $GITHUB_WORKSPACE\n",
            encoding="utf-8",
        )
        refused = subprocess.run([sys.executable, str(HERE / "workflow-windows-shell-gate.py"), tmp], capture_output=True, text=True)
        if refused.returncode != 1 or "FAIL bad.yml" not in refused.stdout:
            failures.append(f"the command line did not refuse a bad workflow: {refused.returncode} {refused.stdout!r}")
    for line in failures:
        print(f"FAIL {line}")
    if not failures:
        print(f"PASS {len(cases) + 1} cases")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
