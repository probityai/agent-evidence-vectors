"""Tests for scripts/fetch-retry.sh, the bounded retry around registry fetches.

x-registry-429-retried: a fetch that gets HTTP 429 and then succeeds passes.
x-retry-bounded: a fetch that fails with 429 every time stops at the attempt
bound and returns the command's own status.
x-real-divergence-not-retried: a failure without a registry signature (a corpus
mismatch, a test failure that prints a bare 429 or 503) runs once.
"""

from __future__ import annotations

import os
import pathlib
import re
import subprocess

import pytest

ROOT = pathlib.Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "scripts" / "fetch-retry.sh"

THROTTLE = (
    "Could not GET 'https://repo.maven.apache.org/maven2/x.pom'. "
    "Received status code 429 from server: Too Many Requests"
)


def run(
    tmp_path: pathlib.Path, body: str, attempts: int = 4, extra: dict[str, str] | None = None
) -> tuple[subprocess.CompletedProcess[str], int]:
    """Run the wrapper around a fake fetch; return the result and how often it ran."""
    counter = tmp_path / "count"
    counter.write_text("0")
    fake = tmp_path / "fetch.sh"
    fake.write_text(
        f'#!/bin/sh\nn=$(cat "{counter}"); n=$((n + 1)); echo $n > "{counter}"\n{body}\n'
    )
    fake.chmod(0o755)
    env = dict(os.environ)
    env.update(
        FETCH_RETRY_ATTEMPTS=str(attempts),
        FETCH_RETRY_BASE_DELAY="0",
        FETCH_RETRY_MAX_DELAY="0",
        FETCH_RETRY_DEADLINE="60",
    )
    env.update(extra or {})
    proc = subprocess.run(
        ["sh", str(SCRIPT), str(fake)],
        capture_output=True,
        text=True,
        env=env,
        check=False,
    )
    return proc, int(counter.read_text())


def test_x_registry_429_retried(tmp_path: pathlib.Path) -> None:
    body = f'if [ "$n" -lt 3 ]; then echo "{THROTTLE}"; exit 1; fi; echo fetched; exit 0'
    proc, runs = run(tmp_path, body)
    assert proc.returncode == 0
    assert runs == 3
    assert proc.stdout == ""  # only stderr: a caller reading stdout never sees a retry
    assert "fetched" in proc.stderr


@pytest.mark.parametrize(
    "line",
    [
        "npm error 503 Service Unavailable - GET https://registry.npmjs.org/x",
        "ERROR: HTTP error 502 while getting https://files.pythonhosted.org/x",
        "toomanyrequests: You have reached your pull rate limit",
        "error: failed to get `x` ... HTTP status 429 (Too Many Requests)",
        "E: Failed to fetch https://packages.microsoft.com/ubuntu/26.04/prod/dists/resolute/InRelease  403  Forbidden",
        "E: The repository 'https://packages.microsoft.com/ubuntu/26.04/prod resolute InRelease' is no longer signed.",
        "E: Failed to fetch http://archive.ubuntu.com/x  Hash Sum mismatch",
        "Temporary failure resolving 'archive.ubuntu.com'",
        "npm error code ECONNRESET",
        "curl: (7) Connection refused",
    ],
)
def test_other_registry_signatures_retried(tmp_path: pathlib.Path, line: str) -> None:
    proc, runs = run(tmp_path, f'if [ "$n" -lt 2 ]; then echo "{line}"; exit 1; fi; exit 0')
    assert proc.returncode == 0
    assert runs == 2


def test_x_retry_bounded(tmp_path: pathlib.Path) -> None:
    proc, runs = run(tmp_path, f'echo "{THROTTLE}"; exit 7', attempts=3)
    assert runs == 3
    assert proc.returncode == 7
    assert "giving up" in proc.stderr


def test_wait_budget_bounds_total_time(tmp_path: pathlib.Path) -> None:
    proc, runs = run(
        tmp_path,
        f'echo "{THROTTLE}"; exit 9',
        attempts=50,
        extra={
            "FETCH_RETRY_BASE_DELAY": "30",
            "FETCH_RETRY_MAX_DELAY": "30",
            "FETCH_RETRY_DEADLINE": "1",
        },
    )
    assert runs == 1
    assert proc.returncode == 9
    assert "waiting budget" in proc.stderr


@pytest.mark.parametrize(
    "body",
    [
        'echo "corpus mismatch: A3-004 canonical bytes differ"; exit 1',
        'echo "FAILED test_x: expected 429 items, got 503"; exit 1',
        'echo "compile error: line 429 column 503"; exit 2',
        "exit 3",
    ],
)
def test_x_real_divergence_not_retried(tmp_path: pathlib.Path, body: str) -> None:
    proc, runs = run(tmp_path, body)
    assert runs == 1
    assert proc.returncode != 0
    assert "retrying" not in proc.stderr


def test_apt_fault_retries_then_gives_up_in_plain_words(tmp_path: pathlib.Path) -> None:
    body = 'echo "E: Failed to fetch http://m.example/x  503  Service Unavailable"; exit 100'
    proc, runs = run(tmp_path, body, attempts=3)
    assert runs == 3
    assert proc.returncode == 100
    assert "giving up" in proc.stderr
    assert "package-mirror fault" in proc.stderr


def test_stdin_is_not_passed_to_the_command(tmp_path: pathlib.Path) -> None:
    proc, _ = run(tmp_path, "cat | wc -c")
    assert proc.returncode == 0
    assert proc.stderr.strip().endswith("0")


def test_no_command_is_a_usage_error() -> None:
    proc = subprocess.run(["sh", str(SCRIPT)], capture_output=True, text=True, check=False)
    assert proc.returncode == 64


RUNNERS = re.compile(
    r"fetch-retry(?:\.sh)?\"?[ \t]+(?:\S+=\S+[ \t]+)*"
    r"(?:\S*/)?(?:pytest|go test|cargo test|npm test|npm run test|vitest|jest|mvn test"
    r"|gradle test|\S+ -m pytest|python3? \S*driver\.py)\b"
)


def wrapped_sources() -> list[pathlib.Path]:
    paths = [ROOT / "action.yml", ROOT / "interop" / "mcp-sdks" / "run-all.sh"]
    paths += sorted((ROOT / ".github" / "workflows").glob("*.yml"))
    paths += sorted((ROOT / "interop" / "mcp-sdks").glob("*/run.sh"))
    return [p for p in paths if p.exists()]


def test_no_wrapped_command_is_a_test_runner() -> None:
    """The wrapper may retry a fetch, never a test: a test is judged once."""
    hits = [
        f"{p.relative_to(ROOT)}: {m.group(0)}"
        for p in wrapped_sources()
        for m in RUNNERS.finditer(p.read_text())
    ]
    assert hits == []


def test_harness_run_scripts_wrap_their_fetch() -> None:
    for run_sh in sorted((ROOT / "interop" / "mcp-sdks").glob("*/run.sh")):
        assert "fetch-retry" in run_sh.read_text(), run_sh


def test_every_fetch_step_on_windows_runs_under_bash() -> None:
    """A step that calls the wrapper through "$GITHUB_WORKSPACE" needs bash; the
    Windows default shell expands the variable to nothing and the step fails at once."""
    import yaml

    bad = []
    for wf in sorted((ROOT / ".github" / "workflows").glob("*.yml")):
        doc = yaml.safe_load(wf.read_text())
        for name, job in (doc.get("jobs") or {}).items():
            runs_on = str(job.get("runs-on", "")) + str(job.get("strategy", ""))
            if "windows" not in runs_on:
                continue
            default = ((job.get("defaults") or {}).get("run") or {}).get("shell")
            for step in job.get("steps") or []:
                uses_wrapper = "fetch-retry" in str(step.get("run", ""))
                if uses_wrapper and (step.get("shell") or default) != "bash":
                    bad.append(f"{wf.name}:{name}:{step.get('name', step.get('run'))}")
    assert bad == []


def test_playwright_browser_install_is_wrapped() -> None:
    for wf in ("crate-jcs-admit-npm.yml", "crate-dsse-npm.yml"):
        text = (ROOT / ".github" / "workflows" / wf).read_text()
        for line in text.splitlines():
            if "playwright install" in line:
                assert "fetch-retry.sh" in line, (wf, line)
