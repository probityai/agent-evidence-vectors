"""Every actions/download-artifact step is tried twice: an artifact service reset must not fail a job."""

import re
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
WORKFLOWS = sorted((ROOT / ".github" / "workflows").glob("*.yml"))
DOWNLOAD = re.compile(r"^actions/download-artifact@[0-9a-f]{40}")


def download_steps(workflow: Path) -> list[tuple[str, list[dict]]]:
    """Return (job name, steps) for every job that downloads an artifact."""
    document = yaml.safe_load(workflow.read_text())
    found = []
    for name, job in (document.get("jobs") or {}).items():
        steps = job.get("steps") or []
        if any(DOWNLOAD.match(str(s.get("uses", ""))) for s in steps):
            found.append((name, steps))
    return found


def test_the_workflows_that_download_artifacts_are_found():
    names = {w.name for w in WORKFLOWS if download_steps(w)}
    assert {"crate-jcs-admit.yml", "release.yml", "pages.yml", "family-pin-guard.yml"} <= names


def test_every_download_has_a_twin_that_runs_only_after_a_failure():
    for workflow in WORKFLOWS:
        for job, steps in download_steps(workflow):
            for index, step in enumerate(steps):
                if not DOWNLOAD.match(str(step.get("uses", ""))):
                    continue
                if "if" in step:
                    continue  # this one is the retry; its first try is checked below
                where = f"{workflow.name}:{job}"
                assert step.get("continue-on-error") is True, where
                assert step.get("id"), where
                twin = steps[index + 1]
                assert twin["uses"] == step["uses"], where
                assert twin["with"] == step["with"], where
                assert twin["if"] == f"steps.{step['id']}.outcome == 'failure'", where
                assert "continue-on-error" not in twin, where
