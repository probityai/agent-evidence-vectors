"""Run a named verifier under a deadline that ends its whole process tree.

``subprocess.run(..., timeout=...)`` kills only the process it started. A
verifier that backgrounds a helper, or a shell wrapper whose child does the
work, leaves those descendants running after the deadline, and one of them is
left behind for every member of a corpus. ``run`` below takes the same
arguments and returns the same ``CompletedProcess``, but starts the verifier as
the leader of a process group of its own (a new session on POSIX, a new process
group on Windows) and ends that group:

* at the deadline, before the leader is reaped, and then raises
  ``subprocess.TimeoutExpired`` as ``subprocess.run`` does;
* after a normal exit, so a descendant that outlived the answer is not left
  behind either.

On Windows the tree is ended with ``taskkill /T``, which walks the parent links
of a live leader; after the leader has exited that walk finds nothing, so on
Windows only the deadline case reaches the descendants.

A descendant that starts a session of its own leaves the group and is out of
reach of a group signal; nothing short of a container reaches it. Standard
library only, like the rest of the rail.
"""

from __future__ import annotations

import os
import signal
import subprocess
import sys
from collections.abc import Sequence
from typing import Any

_WINDOWS = sys.platform == "win32"


def _start(args: Sequence[str], options: dict[str, Any]) -> subprocess.Popen[Any]:
    """Start the verifier in its own group. The caller's options select text or bytes."""
    return subprocess.Popen(args, **new_group(options))  # noqa: S603 - the caller's verifier


def run(
    args: Sequence[str],
    *,
    timeout: float,
    input: str | bytes | None = None,  # noqa: A002 - the subprocess.run spelling
    capture_output: bool = False,
    check: bool = False,
    **kwargs: Any,
) -> subprocess.CompletedProcess[Any]:
    """``subprocess.run`` with a deadline that ends the verifier's process group."""
    if capture_output:
        if "stdout" in kwargs or "stderr" in kwargs:
            raise ValueError("stdout and stderr may not be used with capture_output")
        kwargs["stdout"] = subprocess.PIPE
        kwargs["stderr"] = subprocess.PIPE
    if input is not None:
        if "stdin" in kwargs:
            raise ValueError("stdin and input may not both be used")
        kwargs["stdin"] = subprocess.PIPE
    with _start(args, kwargs) as proc:
        try:
            stdout, stderr = proc.communicate(input, timeout=timeout)
        except subprocess.TimeoutExpired:
            # The leader is not reaped yet, so its process group id is still
            # held and cannot name another group.
            end_group(proc)
            proc.wait()
            raise
        except BaseException:
            end_group(proc)
            raise
        # The leader has exited and been reaped. Its group id stays reserved
        # while any member of the group lives, so the signal reaches exactly
        # the descendants that outlived it. With none left, the id is free and
        # would name another group only if the kernel handed the same pid out
        # again, and made it a group leader, in the microseconds since the reap.
        end_group(proc, reaped=True)
    code = proc.returncode
    if check and code:
        raise subprocess.CalledProcessError(code, proc.args, output=stdout, stderr=stderr)
    return subprocess.CompletedProcess(proc.args, code, stdout, stderr)


def new_group(kwargs: dict[str, Any]) -> dict[str, Any]:
    """``Popen`` keyword arguments that make the child the leader of a group of its own.

    For a verifier that must stay up across several exchanges, where ``run``
    does not fit: start it with these and end it with ``end_group``.
    """
    out = dict(kwargs)
    if sys.platform == "win32":  # spelled out so a type checker narrows it
        out["creationflags"] = out.get("creationflags", 0) | subprocess.CREATE_NEW_PROCESS_GROUP
    else:
        out["start_new_session"] = True
    return out


def end_group(proc: subprocess.Popen[Any], *, reaped: bool = False) -> None:
    """Kill every process left in the group ``proc`` leads; a group already gone is fine.

    ``reaped`` says the leader has already been waited for, so on Windows,
    where the tree is found through the leader, there is nothing left to walk.
    """
    if _WINDOWS:
        if not reaped:
            subprocess.run(  # noqa: S603, S607 - a fixed system tool
                ["taskkill", "/F", "/T", "/PID", str(proc.pid)],
                capture_output=True,
                check=False,
            )
            proc.kill()
        return
    try:
        os.killpg(proc.pid, signal.SIGKILL)
    except (ProcessLookupError, PermissionError):
        # ProcessLookupError: no member is left. PermissionError: on macOS a
        # group whose members are all zombies refuses the signal; none of them
        # runs.
        pass
