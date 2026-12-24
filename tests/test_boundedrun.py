"""A verifier's deadline ends its whole process tree, not only the process started."""

from __future__ import annotations

import importlib
import os
import subprocess
import sys
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "packaging"))

boundedrun = importlib.import_module("agent_evidence_vectors.boundedrun")

# Starts a grandchild that sleeps, records its pid, then answers or hangs.
PARENT = """
import subprocess, sys, time
pid_file, mode = sys.argv[1], sys.argv[2]
child = subprocess.Popen(
    [sys.executable, "-c", "import time; time.sleep(60)"],
    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
)
with open(pid_file, "w") as handle:
    handle.write(str(child.pid))
print("answer")
sys.stdout.flush()
if mode == "hang":
    time.sleep(60)
"""


def _running(pid: int) -> bool:
    """Whether ``pid`` is a live process; a zombie awaiting its reaper is not."""
    try:
        with open(f"/proc/{pid}/stat", encoding="utf-8") as handle:
            state = handle.read().rsplit(")", 1)[1].split()[0]
    except (FileNotFoundError, ProcessLookupError):  # it can end between the open and the read
        return False
    return state not in ("Z", "X")


def _gone_within(pid: int, seconds: float) -> bool:
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        if not _running(pid):
            return True
        time.sleep(0.05)
    return not _running(pid)


def _parent(tmp_path: Path) -> tuple[Path, Path]:
    script = tmp_path / "parent.py"
    script.write_text(PARENT, encoding="utf-8")
    return script, tmp_path / "child.pid"


def test_a_grandchild_left_behind_after_an_answer_is_ended(tmp_path: Path) -> None:
    script, pid_file = _parent(tmp_path)
    # The grandchild's output goes to /dev/null, so the answer arrives at once.
    done = boundedrun.run(
        [sys.executable, str(script), str(pid_file), "answer"],
        capture_output=True, text=True, timeout=30,
    )
    assert done.returncode == 0 and done.stdout.strip() == "answer"
    assert _gone_within(int(pid_file.read_text()), 5)


def test_a_deadline_ends_the_grandchild_too(tmp_path: Path) -> None:
    script, pid_file = _parent(tmp_path)
    started = time.monotonic()
    with pytest.raises(subprocess.TimeoutExpired):
        boundedrun.run(
            [sys.executable, str(script), str(pid_file), "hang"],
            capture_output=True, timeout=2,
        )
    assert time.monotonic() - started < 20
    assert _gone_within(int(pid_file.read_text()), 5)


def test_the_subprocess_run_arguments_keep_their_meaning(tmp_path: Path) -> None:
    done = boundedrun.run(
        [sys.executable, "-c", "import os, sys; print(sys.stdin.read(), os.environ['X'])"],
        input="in", capture_output=True, text=True, timeout=30,
        env={**os.environ, "X": "env"}, cwd=tmp_path,
    )
    assert done.stdout.strip() == "in env"
    with pytest.raises(subprocess.CalledProcessError):
        boundedrun.run([sys.executable, "-c", "raise SystemExit(3)"], timeout=30, check=True)
    with pytest.raises(ValueError):
        boundedrun.run(["true"], timeout=1, capture_output=True, stdout=subprocess.PIPE)
    with pytest.raises(ValueError):
        boundedrun.run(["true"], timeout=1, input="x", stdin=subprocess.PIPE)


def test_binary_mode_preserves_non_utf8_input() -> None:
    payload = bytes([0, 255, 13, 10])
    done = boundedrun.run(
        [sys.executable, "-c", "import sys; sys.stdout.buffer.write(sys.stdin.buffer.read())"],
        input=payload,
        capture_output=True,
        timeout=30,
        check=True,
    )
    assert done.stdout == payload
    assert done.stderr == b""


def test_a_missing_executable_raises_as_subprocess_run_does(tmp_path: Path) -> None:
    with pytest.raises(OSError):
        boundedrun.run([str(tmp_path / "absent")], timeout=5)


def test_a_long_lived_verifier_started_in_a_group_is_ended_with_it(tmp_path: Path) -> None:
    # The held-out adapter and the uncertain-effect runtime keep a verifier up
    # across exchanges, so they start it with new_group and end it with end_group.
    script, pid_file = _parent(tmp_path)
    proc = subprocess.Popen(
        [sys.executable, str(script), str(pid_file), "hang"],
        **boundedrun.new_group({"stdout": subprocess.PIPE}),
    )
    assert proc.stdout is not None and proc.stdout.readline().strip() == b"answer"
    boundedrun.end_group(proc)
    proc.wait(timeout=10)
    proc.stdout.close()
    assert _gone_within(int(pid_file.read_text()), 5)
