#!/usr/bin/env python3
"""A change that touches a check's paths selects that check, however git has to spell it.

The `changes` job of ci.yml starts a check when the diff touches the paths the check declares.
Each case here plants a real git history and runs the selector exactly as the workflow writes
it, because a check the selector leaves out ends skipped, and the required ci-ok counts a
skipped job as passing. The histories are the ones a list of changed names loses: a move out of
a check's paths (rename detection drops the source), a name git quotes or a split on white
space cuts, and a merge queue that builds one entry on another, where a group's base_sha is the
unmerged head of the entry ahead and the queue can land both on the later entry's green run.

The two commit-range steps (the commit-message lint in ci.yml and package-vocabulary.yml) and
scripts/workspace.py are run on the same histories for the same reason.

Usage: uv run python scripts/ci-select-diff-test.py
Exit 0 when every case holds; 1 on a summary of failures.
"""

from __future__ import annotations

import importlib.util
import json
import os
import subprocess
import sys
import tempfile
from collections.abc import Callable
from pathlib import Path
from typing import Any

import yaml

ROOT = Path(__file__).resolve().parent.parent
WORKFLOWS = ROOT / ".github" / "workflows"
INSIDE = "packaging/agent_evidence_vectors/trade_booking"
CHECK = "trade_booking"
ZERO = "0" * 40


def load_workflow(name: str) -> dict[str, Any]:
    doc = yaml.safe_load((WORKFLOWS / name).read_text(encoding="utf-8"))
    assert isinstance(doc, dict), name
    return doc


def select_step() -> tuple[str, dict[str, str]]:
    steps = load_workflow("ci.yml")["jobs"]["changes"]["steps"]
    step = next(s for s in steps if s.get("id") == "select")
    body = step["run"].split("<<'PY'\n", 1)[1].rsplit("\nPY", 1)[0]
    return body, {k: str(v) for k, v in step["env"].items()}


class Repo:
    """A planted history whose first commit is what origin/main holds."""

    def __init__(self, tmp: str) -> None:
        self.path = Path(tmp)
        self.git("init", "--quiet", "-b", "main")
        self.write(f"{INSIDE}/data.json", "1\n")
        self.write(f"{INSIDE}/kept.json", "kept\n")
        self.write(".github/notes.txt", "notes\n")
        self.write("attic/readme.txt", "attic\n")
        self.main = self.commit("seed")
        self.git("update-ref", "refs/remotes/origin/main", self.main)

    def git(self, *args: str) -> str:
        env = {
            **os.environ,
            "GIT_CONFIG_GLOBAL": os.devnull,
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_AUTHOR_NAME": "t",
            "GIT_AUTHOR_EMAIL": "t@example.invalid",
            "GIT_COMMITTER_NAME": "t",
            "GIT_COMMITTER_EMAIL": "t@example.invalid",
        }
        done = subprocess.run(
            ["git", *args], cwd=self.path, env=env, capture_output=True, text=True, check=False
        )
        assert done.returncode == 0, (args, done.stderr)
        return done.stdout.strip()

    def write(self, name: str, text: str) -> None:
        target = self.path / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text, encoding="utf-8")

    def move(self, old: str, new: str) -> None:
        (self.path / new).parent.mkdir(parents=True, exist_ok=True)
        self.git("mv", "--", old, new)

    def remove(self, name: str) -> None:
        self.git("rm", "--quiet", "--", name)

    def commit(self, message: str) -> str:
        self.git("add", "-A")
        self.git("commit", "--quiet", "--allow-empty", "-m", message)
        return self.git("rev-parse", "HEAD")


def select(repo: Repo, event: str, base: str, head: str, **extra: str) -> dict[str, bool]:
    body, env = select_step()
    with tempfile.TemporaryDirectory() as tmp:
        out = Path(tmp) / "out"
        out.touch()
        values = {
            **env,
            "EVENT": event,
            "CRON": "",
            "BASE": base,
            "HEAD": head,
            "BASE_REF": "refs/heads/main" if event == "merge_group" else "",
            "REF": "refs/heads/x",
            **extra,
            "GITHUB_OUTPUT": str(out),
        }
        done = subprocess.run(
            [sys.executable, "-c", body],
            cwd=repo.path,
            env={**os.environ, **values},
            capture_output=True,
            text=True,
            check=False,
        )
        assert done.returncode == 0, done.stderr[-800:]
        run = json.loads(out.read_text().split("run=", 1)[1])
    assert isinstance(run, dict)
    return run


def filters() -> dict[str, dict[str, Any]]:
    loaded = json.loads(select_step()[1]["FILTERS"])
    assert isinstance(loaded, dict)
    return loaded


def everything(event: str) -> set[str]:
    key = "push" if event == "push" else "pr"
    return {name for name, rule in filters().items() if rule[key]}


def chosen(run: dict[str, bool]) -> set[str]:
    return {name for name, on in run.items() if on}


CASES: list[Callable[[Repo], None]] = []


def case(fn: Callable[[Repo], None]) -> Callable[[Repo], None]:
    CASES.append(fn)
    return fn


def both_events(repo: Repo, head: str) -> list[tuple[str, dict[str, bool]]]:
    return [(e, select(repo, e, repo.main, head)) for e in ("merge_group", "push")]


@case
def a_deletion_inside_the_paths_selects_the_check_and_nothing_unrelated(repo: Repo) -> None:
    repo.remove(f"{INSIDE}/data.json")
    for event, run in both_events(repo, repo.commit("delete")):
        assert run[CHECK], event
        assert chosen(run) != everything(event), f"{event}: a plain change selected every check"


@case
def an_unrelated_plain_change_does_not_select_the_check(repo: Repo) -> None:
    repo.write("attic/readme.txt", "changed\n")
    for event, run in both_events(repo, repo.commit("unrelated")):
        assert not run[CHECK], event


@case
def a_move_out_of_the_paths_selects_the_check(repo: Repo) -> None:
    repo.move(f"{INSIDE}/data.json", "attic/data.json")
    for event, run in both_events(repo, repo.commit("move out")):
        assert run[CHECK], event


@case
def a_move_into_the_paths_selects_the_check(repo: Repo) -> None:
    repo.move("attic/readme.txt", f"{INSIDE}/readme.txt")
    for event, run in both_events(repo, repo.commit("move in")):
        assert run[CHECK], event


@case
def a_move_out_of_the_workflow_directory_selects_every_check(repo: Repo) -> None:
    repo.move(".github/notes.txt", "attic/notes.txt")
    for event, run in both_events(repo, repo.commit("move out of .github")):
        assert chosen(run) == everything(event), event


def odd_name(label: str, name: str) -> None:
    def planted(repo: Repo) -> None:
        repo.write(name, "x\n")
        for event, run in both_events(repo, repo.commit(label)):
            assert chosen(run) == everything(event), (event, name)

    planted.__name__ = f"{label}_selects_every_check"
    CASES.append(planted)


odd_name("a_non_ascii_name", f"{INSIDE}/café.json")
odd_name("a_name_with_a_space", f"{INSIDE}/two words.json")
odd_name("a_name_with_a_tab", f"{INSIDE}/a\tb.json")
odd_name("a_name_with_a_newline", f"{INSIDE}/a\nb.json")
odd_name("a_name_with_a_quote", f'{INSIDE}/a"b.json')
odd_name("a_name_with_a_backslash", f"{INSIDE}/a\\b.json")
odd_name("an_odd_name_outside_every_path", "attic/café.txt")


@case
def a_group_built_on_another_answers_for_the_entry_ahead(repo: Repo) -> None:
    repo.write(f"{INSIDE}/data.json", "2\n")
    ahead = repo.commit("entry ahead")
    repo.write("attic/readme.txt", "second\n")
    head = repo.commit("this entry")
    run = select(repo, "merge_group", ahead, head)
    assert run[CHECK], "the entry ahead lands on this group's run, so its check must start"


@case
def a_change_a_later_entry_reverts_still_selects_its_check(repo: Repo) -> None:
    repo.write(f"{INSIDE}/data.json", "2\n")
    first = repo.commit("first changes")
    repo.write("attic/readme.txt", "middle\n")
    second = repo.commit("second is unrelated")
    repo.write(f"{INSIDE}/data.json", "1\n")
    third = repo.commit("third reverts the first")
    assert select(repo, "merge_group", second, third)[CHECK]
    repo.write("attic/readme.txt", "fourth\n")
    fourth = repo.commit("fourth is unrelated")
    run = select(repo, "merge_group", third, fourth)
    assert run[CHECK], "a queued commit's own change is in no wider diff"
    assert first != second


@case
def a_fork_that_cannot_be_read_selects_every_check(repo: Repo) -> None:
    repo.write("attic/readme.txt", "changed\n")
    head = repo.commit("unrelated")
    for ref in ("", "refs/heads/no-such-branch"):
        run = select(repo, "merge_group", repo.main, head, BASE_REF=ref)
        assert chosen(run) == everything("merge_group"), ref


@case
def an_unreadable_base_selects_every_check(repo: Repo) -> None:
    head = repo.commit("empty")
    for base in ("", ZERO, "1" * 40):
        for event in ("merge_group", "push"):
            run = select(repo, event, base, head)
            assert chosen(run) == everything(event), (event, base)


@case
def the_workspace_listing_keeps_both_ends_of_a_move_and_every_name(repo: Repo) -> None:
    repo.move(f"{INSIDE}/data.json", "attic/data.json")
    repo.write("attic/café two.txt", "x\n")
    head = repo.commit("move and odd name")
    spec = importlib.util.spec_from_file_location("workspace", ROOT / "scripts" / "workspace.py")
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    names = set(module.changed_between(repo.main, head, repo.path))
    assert names == {f"{INSIDE}/data.json", "attic/data.json", "attic/café two.txt"}, names


def lint_range(workflow: str, repo: Repo, env: dict[str, str]) -> str:
    """The range a workflow's commit-message step lints, with the hook replaced by an echo."""
    steps = [
        step
        for job in load_workflow(workflow)["jobs"].values()
        for step in job.get("steps", [])
        if step.get("name") == "Lint the commit messages this event introduces"
    ]
    assert len(steps) == 1, workflow
    repo.write(".githooks/commit-msg", '#!/bin/sh\necho "checked $2"\n')
    (repo.path / ".githooks" / "commit-msg").chmod(0o755)
    done = subprocess.run(
        ["bash", "-c", steps[0]["run"]],
        cwd=repo.path,
        env={**os.environ, **env},
        capture_output=True,
        text=True,
        check=False,
    )
    assert done.returncode == 0, done.stderr
    return done.stdout.rsplit("checked ", 1)[1].strip()


@case
def a_merge_group_lints_every_queued_commit(repo: Repo) -> None:
    repo.write("attic/readme.txt", "first\n")
    ahead = repo.commit("entry ahead")
    repo.write("attic/readme.txt", "second\n")
    head = repo.commit("this entry")
    queue = {
        "PUSH_BEFORE": "",
        "PUSH_REF": f"refs/heads/gh-readonly-queue/main/pr-2-{ahead}",
        "DEFAULT_BRANCH": "main",
        "PR_BASE": "",
        "PR_AUTHOR": "",
        "PUSH_ACTOR": "t",
    }
    for workflow, extra in (
        ("ci.yml", {}),
        ("package-vocabulary.yml", {"PR_BASE_REF": "refs/heads/main"}),
    ):
        rng = lint_range(workflow, repo, {**queue, **extra})
        listed = repo.git("rev-list", rng).split()
        assert set(listed) == {ahead, head}, (workflow, rng, listed)


@case
def no_step_reads_a_merge_group_base_as_its_range(repo: Repo) -> None:
    del repo
    selector_env = select_step()[1]
    found = []
    for path in sorted(WORKFLOWS.glob("*.yml")):
        for job_id, job in (load_workflow(path.name).get("jobs") or {}).items():
            for step in job.get("steps", []):
                env = step.get("env") or {}
                if env == selector_env:
                    continue
                for key, value in env.items():
                    if "merge_group.base_sha" in str(value):
                        found.append(f"{path.name} {job_id} {key}")
    assert not found, found


def main() -> int:
    failed: list[str] = []
    for planted in CASES:
        with tempfile.TemporaryDirectory() as tmp:
            try:
                planted(Repo(tmp))
            except Exception as exc:  # noqa: BLE001 -- a case that cannot run has not held
                failed.append(f"FAIL {planted.__name__}: {type(exc).__name__}: {str(exc)[:200]}")
                continue
        print(f"ok   {planted.__name__}")
    for line in failed:
        print(line)
    print(f"ci select diff: {len(CASES) - len(failed)} of {len(CASES)} cases hold")
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
