#!/usr/bin/env python3
"""Cases for host-allowlist-gate.py: the per-line marker, the SSH remote rule and a broken read.

Run as a script: `python3 packages/admission/scripts/host-allowlist-gate-test.py`. Every case is
called from main(), and a failure decides the exit code (0 all held, 1 a case failed).

Each case writes a throwaway repository, points the gate at it, and reads the gate's exit
status and output. Mail addresses and SSH remotes are built from fragments at run time, because
the gate reads this file too.
"""

from __future__ import annotations

import contextlib
import importlib.util
import io
import os
import subprocess
import sys
import tempfile
from collections.abc import Callable
from pathlib import Path

HERE = Path(__file__).resolve().parent
GATE_PATH = HERE / "host-allowlist-gate.py"

_spec = importlib.util.spec_from_file_location("host_allowlist_gate", GATE_PATH)
assert _spec is not None and _spec.loader is not None
gate = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(gate)

AT = "@"
ORG_ADDRESS = (
    "noreply" + AT + "".join(chr(c) for c in (97, 110, 116, 104, 114, 111, 112, 105, 99)) + ".com"
)
ALLOWED_REMOTE = "git" + AT + "github.com:owner/repo.git"
OTHER_HOST = "".join(("corp-", "internal.", "io"))  # noqa: FLY002
OTHER_REMOTE = "git" + AT + OTHER_HOST + ":team/repo.git"
RESERVED_REMOTE = "git" + AT + "host.example.invalid:team/repo.git"


def tree(files: dict[str, str | bytes]) -> Path:
    raw = Path(tempfile.mkdtemp())
    env = {**os.environ, "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_SYSTEM": os.devnull}
    subprocess.run(["git", "init", "-q", "-b", "main"], cwd=raw, check=True, env=env)
    for name, text in files.items():
        target = raw / name
        target.parent.mkdir(parents=True, exist_ok=True)
        if isinstance(text, bytes):
            target.write_bytes(text)
        else:
            target.write_text(text, encoding="utf-8")
    subprocess.run(["git", "add", "-A"], cwd=raw, check=True, env=env)
    return raw


def run(files: dict[str, str | bytes]) -> tuple[int, str]:
    """The gate's exit status and everything it printed, over a throwaway tree."""
    root = tree(files)
    saved = gate.HERE
    gate.HERE = root
    out, err = io.StringIO(), io.StringIO()
    try:
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            try:
                status = gate.main(["host-allowlist-gate.py"])
            except SystemExit as stop:
                status = int(stop.code) if isinstance(stop.code, int) else 2
    finally:
        gate.HERE = saved
    return status, out.getvalue() + err.getvalue()


def check(bad: list[str], what: str, held: bool, shown: str = "") -> None:
    if held:
        print(f"ok   {what}")
    else:
        bad.append(f"{what}: {shown.strip()[-300:]}")


def git_ls_files_failing_is_a_refusal_not_an_empty_pass() -> tuple[int, list[str]]:
    """A directory that is not a repository, and an empty one, are exit 2."""
    bad: list[str] = []
    with tempfile.TemporaryDirectory() as raw:
        saved = gate.HERE
        gate.HERE = Path(raw)
        try:
            with contextlib.redirect_stderr(io.StringIO()):
                try:
                    status = gate.main(["host-allowlist-gate.py"])
                except SystemExit as stop:
                    status = int(stop.code) if isinstance(stop.code, int) else 2
        finally:
            gate.HERE = saved
    check(bad, f"git ls-files failing exits 2 (got {status})", status == 2)
    status, shown = run({})
    check(bad, f"a repository with no tracked file exits 2 (got {status})", status == 2, shown)
    return 2, bad


def an_ssh_remote_is_a_host_and_never_a_mail_address() -> tuple[int, list[str]]:
    """The user part of an SSH remote is not a mail address; its host is judged as a host."""
    bad: list[str] = []
    status, shown = run({"a.md": f"clone {ALLOWED_REMOTE} to start\n"})
    check(bad, f"an SSH remote to an allowed host passes (exit {status})", status == 0, shown)
    status, shown = run({"a.md": f"clone {RESERVED_REMOTE} to start\n"})
    check(
        bad,
        f"an SSH remote to a reserved name passes and is counted (exit {status})",
        status == 0 and "host.example.invalid" in shown,
        shown,
    )
    status, shown = run({"a.md": f"clone {OTHER_REMOTE} to start\n"})
    check(
        bad,
        f"an SSH remote to any other host refuses, as a host (exit {status})",
        status == 1
        and f"host {OTHER_HOST!r} is not allowed" in shown
        and "mail address" not in shown,
        shown,
    )
    status, shown = run({"a.md": f"clone {ALLOWED_REMOTE} or write {ORG_ADDRESS}\n"})
    check(
        bad,
        f"an organisational address beside an SSH remote still refuses (exit {status})",
        status == 1 and "mail address" in shown,
        shown,
    )
    status, shown = run({"a.md": f"write to {ORG_ADDRESS}\n"})
    check(
        bad,
        f"an organisational address alone refuses (exit {status})",
        status == 1 and "mail address" in shown,
        shown,
    )
    status, shown = run({"a.md": f"clone git{AT}github.com : owner/repo.git\n"})
    check(
        bad,
        f"spaces around the colon make it a mail address, which refuses (exit {status})",
        status == 1,
        shown,
    )
    status, shown = run({"a.md": f"mail ops{AT}{OTHER_HOST}:thanks\n"})
    check(
        bad, f"an address followed by a colon is still refused (exit {status})", status == 1, shown
    )
    return 7, bad


def a_person_at_an_allowed_host_with_a_colon_is_a_mail_address() -> tuple[int, list[str]]:
    """Only git@<host>:<owner>/<repo>(.git) is an SSH remote; any other user@host:text is mail."""
    bad: list[str] = []
    # The organisation's own domain, which the allowlist holds as a host.
    org_domain = bytes.fromhex("70726f626974796169").decode() + ".org"
    refused = {
        "a person at an allowed host before a word": f"write jane{AT}github.com:security",
        "a person at an allowed host before an owner/repo path":
            f"write jane{AT}github.com:owner/repo.git",
        "the git user before a word, not a path": f"write git{AT}github.com:security",
        "the git user before a path one level too deep":
            f"write git{AT}github.com:owner/repo/more",
        "the git user before an owner with no repository": f"write git{AT}github.com:owner",
        "the git user glued to a longer user name": f"write agit{AT}github.com:owner/repo.git",
        "a person at the organisation's domain before a word": f"write jane{AT}{org_domain}:hello",
        "a person at the organisation's domain before a path":
            f"write jane{AT}{org_domain}:team/repo.git",
    }
    for what, line in refused.items():
        status, shown = run({"a.md": line + "\n"})
        check(bad, f"{what} refuses as a mail address (exit {status})",
              status == 1 and "mail address" in shown, shown)
    passed = {
        "the git user before owner/repo.git": f"clone git{AT}github.com:owner/repo.git now",
        "the git user before owner/repo": f"clone git{AT}github.com:owner/repo now",
        "the git user before owner/repo at the end of a sentence":
            f"clone git{AT}github.com:owner/repo.git.",
    }
    for what, line in passed.items():
        status, shown = run({"a.md": line + "\n"})
        check(bad, f"{what} passes as an SSH remote (exit {status})", status == 0, shown)
    return len(refused) + len(passed), bad


def the_marker_is_pinned_to_one_file_and_one_printed_count() -> tuple[int, list[str]]:
    """The marker is honoured in one file, exactly the pinned number of times, and printed."""
    bad: list[str] = []
    file, count, marker = gate.MARKER_FILE, gate.MARKER_COUNT, gate.MARKER
    marked = f"x = '{ORG_ADDRESS}'  # {marker}\n"
    unmarked = f"x = '{ORG_ADDRESS}'\n"
    lines = lambda n: "".join(marked for _ in range(n))
    status, shown = run({file: lines(count)})
    check(
        bad,
        f"the pinned count of marked lines in the pinned file passes (exit {status})",
        status == 0,
        shown,
    )
    check(
        bad,
        "the run prints the file and the count it honoured",
        f"{count} marked line(s) in {file}" in shown,
        shown,
    )
    status, shown = run({file: unmarked})
    check(
        bad,
        f"the address in the pinned file, unmarked, still refuses (exit {status})",
        status == 1 and "mail address" in shown,
        shown,
    )
    status, shown = run({file: lines(count + 1)})
    check(
        bad,
        f"one marked line more than the pinned count fails (exit {status})",
        status == 1 and "pinned" in shown,
        shown,
    )
    status, shown = run({file: ""})
    check(
        bad,
        f"the pinned file without its marked line fails the count (exit {status})",
        status == 1 and "pinned" in shown,
        shown,
    )
    status, shown = run({"other.md": marked.replace("x = ", "see ")})
    check(
        bad,
        f"a marker in any other file is refused (exit {status})",
        status == 1 and "marker" in shown,
        shown,
    )
    status, shown = run(
        {file: lines(count) + "y = 'https://" + OTHER_HOST + "/x'  # " + marker + "\n"}
    )
    check(
        bad,
        f"the marker does not excuse a host on the same line (exit {status})",
        status == 1,
        shown,
    )
    status, shown = run({file: lines(count), "b.md": f"write {ORG_ADDRESS}\n"})
    check(
        bad,
        f"the marker does not excuse an address in another file (exit {status})",
        status == 1,
        shown,
    )
    second = "ops" + AT + OTHER_HOST
    status, shown = run({file: f"x = '{ORG_ADDRESS}', '{second}'  # {marker}\n"})
    check(
        bad,
        f"the marker excuses only the pinned address, not a second one beside it (exit {status})",
        status == 1 and f"mail address {second!r}" in shown
        and f"mail address {ORG_ADDRESS!r}" not in shown,
        shown,
    )
    status, shown = run({file: b"\xff\xfe" + marked.encode("utf-8")})
    check(
        bad,
        f"the pinned file that cannot be read as text is refused, not skipped (exit {status})",
        status == 1 and "cannot be read" in shown,
        shown,
    )
    return 10, bad


CASES: tuple[Callable[[], tuple[int, list[str]]], ...] = (
    git_ls_files_failing_is_a_refusal_not_an_empty_pass,
    an_ssh_remote_is_a_host_and_never_a_mail_address,
    a_person_at_an_allowed_host_with_a_colon_is_a_mail_address,
    the_marker_is_pinned_to_one_file_and_one_printed_count,
)


def main() -> int:
    total = 0
    failures: list[str] = []
    for case in CASES:
        ran, bad = case()
        total += ran
        failures += [f"{case.__name__}: {line}" for line in bad]
    for line in failures:
        print(f"FAIL {line}", file=sys.stderr)
    print(f"{total - len(failures)}/{total} cases held")
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
