#!/usr/bin/env python3
"""Tests for scripts/derived-untouched.py and its wiring.

A pull request leaves every derived file (the `derived` attribute in .gitattributes) as its
base has it; derived-refresh.yml rebuilds them on main after each merge. Each case builds a
small repository with one derived path and judges a pull request the way the pre-queue run
does: against the merge base with its base branch, so a merge of the base that brings
derived changes in is not counted as the pull request's own, and with the attribute read at
that merge base.

Usage: python3 scripts/derived-untouched-test.py
"""

from __future__ import annotations

import importlib.util
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any

import yaml

REPO = Path(__file__).resolve().parent.parent
SCRIPT = REPO / "scripts" / "derived-untouched.py"


def git(root: Path, *args: str) -> str:
    done = subprocess.run(
        ["git", "-C", str(root), "-c", "user.name=t", "-c", "user.email=t@example.invalid",
         "-c", "commit.gpgsign=false", *args],
        capture_output=True, text=True, check=True,
    )
    return done.stdout.strip()


class Repo:
    """A repository whose `gen/` directory is derived and whose `src/` is hand-written."""

    def __init__(self, root: Path) -> None:
        self.root = root
        git(root, "init", "-q", "-b", "main")
        (root / ".gitattributes").write_text("gen/** derived\n", encoding="utf-8")
        self.write("src/a.txt", "a\n")
        self.write("gen/a.txt", "A\n")
        self.commit("base")

    def write(self, rel: str, text: str) -> None:
        path = self.root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")

    def commit(self, message: str) -> str:
        git(self.root, "add", "-A")
        git(self.root, "commit", "-q", "-m", message)
        return git(self.root, "rev-parse", "HEAD")


SAME = ("--head-repo", "probityai/agent-evidence-vectors",
        "--base-repo", "probityai/agent-evidence-vectors")
FORK = ("--head-repo", "someone/agent-evidence-vectors",
        "--base-repo", "probityai/agent-evidence-vectors")


def run(root: Path, *args: str) -> subprocess.CompletedProcess[str]:
    env = {k: v for k, v in os.environ.items() if k not in ("HEAD_REPO", "GITHUB_REPOSITORY")}
    return subprocess.run(
        [sys.executable, str(SCRIPT), *args], cwd=root, capture_output=True, text=True,
        env={**env, "GIT_CONFIG_NOSYSTEM": "1"},
    )


class Judgement(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.repo = Repo(Path(self.tmp.name))
        git(self.repo.root, "checkout", "-q", "-b", "topic")

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_a_change_to_hand_written_files_only_passes(self) -> None:
        self.repo.write("src/a.txt", "b\n")
        self.repo.commit("change the source")
        done = run(self.repo.root, "main")
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)

    def test_an_edited_derived_file_is_refused_and_named(self) -> None:
        self.repo.write("src/a.txt", "b\n")
        self.repo.write("gen/a.txt", "B\n")
        self.repo.commit("change the source and regenerate")
        done = run(self.repo.root, "main")
        self.assertEqual(done.returncode, 1, done.stdout + done.stderr)
        self.assertIn("gen/a.txt", done.stdout + done.stderr)

    def test_an_added_derived_file_is_refused(self) -> None:
        self.repo.write("gen/b.txt", "B\n")
        self.repo.commit("add a generated file")
        self.assertEqual(run(self.repo.root, "main").returncode, 1)

    def test_a_deleted_derived_file_is_refused(self) -> None:
        (self.repo.root / "gen/a.txt").unlink()
        self.repo.commit("delete a generated file")
        self.assertEqual(run(self.repo.root, "main").returncode, 1)

    def test_a_merge_of_the_base_that_brings_derived_changes_passes(self) -> None:
        self.repo.write("src/a.txt", "b\n")
        self.repo.commit("change the source")
        git(self.repo.root, "checkout", "-q", "main")
        self.repo.write("gen/a.txt", "C\n")
        self.repo.commit("the refresh pull request rebuilds main")
        git(self.repo.root, "checkout", "-q", "topic")
        git(self.repo.root, "-c", "user.name=t", "merge", "-q", "--no-edit", "main")
        done = run(self.repo.root, "main")
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)

    def test_a_branch_behind_a_refreshed_base_passes_without_merging_it(self) -> None:
        self.repo.write("src/a.txt", "b\n")
        self.repo.commit("change the source")
        git(self.repo.root, "checkout", "-q", "main")
        self.repo.write("gen/a.txt", "C\n")
        self.repo.commit("the refresh pull request rebuilds main")
        git(self.repo.root, "checkout", "-q", "topic")
        done = run(self.repo.root, "main")
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)

    def test_a_rename_out_of_a_derived_path_is_refused(self) -> None:
        git(self.repo.root, "mv", "gen/a.txt", "src/moved.txt")
        self.repo.commit("move a generated file out")
        done = run(self.repo.root, "main")
        self.assertEqual(done.returncode, 1, done.stdout + done.stderr)
        self.assertIn("gen/a.txt", done.stderr)

    def test_dropping_the_attribute_does_not_free_the_file(self) -> None:
        self.repo.write(".gitattributes", "")
        self.repo.write("gen/a.txt", "B\n")
        self.repo.commit("drop the attribute and edit the file")
        done = run(self.repo.root, "main")
        self.assertEqual(done.returncode, 1, done.stdout + done.stderr)
        self.assertIn("gen/a.txt", done.stderr)

    def test_an_added_file_is_put_back_by_removing_it(self) -> None:
        self.repo.write("gen/b.txt", "B\n")
        self.repo.commit("add a generated file")
        done = run(self.repo.root, "main")
        self.assertIn("git rm -- gen/b.txt", done.stderr)

    def test_the_refresh_branch_of_this_repository_may_change_them(self) -> None:
        self.repo.write("gen/a.txt", "B\n")
        self.repo.commit("rebuild the derived files")
        done = run(self.repo.root, "main", "--head-ref", "derived-refresh/main", *SAME)
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)

    def test_a_fork_branch_named_like_the_refresh_branch_gets_no_exemption(self) -> None:
        self.repo.write("gen/a.txt", "B\n")
        self.repo.commit("rebuild the derived files")
        self.assertEqual(
            run(self.repo.root, "main", "--head-ref", "derived-refresh/main", *FORK).returncode, 1)
        self.assertEqual(
            run(self.repo.root, "main", "--head-ref", "derived-refresh/main").returncode, 1,
            "an unknown head repository gets no exemption")

    def test_another_branch_name_gets_no_exemption(self) -> None:
        self.repo.write("gen/a.txt", "B\n")
        self.repo.commit("rebuild the derived files")
        for ref in ("feature/derived-refresh", "derived-refreshx/main", "x/derived-refresh/main",
                    "derived-refresh/main2", ""):
            self.assertEqual(run(self.repo.root, "main", "--head-ref", ref, *SAME).returncode, 1,
                             ref)

    def test_a_release_cut_of_this_repository_may_change_them(self) -> None:
        self.repo.write("release/CORPUS-DIGESTS.txt.sig", "signature\n")
        self.repo.write("gen/a.txt", "B\n")
        self.repo.commit("chore(release): cut v9.9.9")
        done = run(self.repo.root, "main", "--head-ref", "release-v9.9.9", *SAME)
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertEqual(run(self.repo.root, "main", "--head-ref", "release-v9.9.9",
                             *FORK).returncode, 1, "a fork's signature change exempts nothing")

    def test_an_unknown_base_checks_nothing_and_says_so(self) -> None:
        done = run(self.repo.root, "no-such-branch")
        self.assertEqual(done.returncode, 2, done.stdout + done.stderr)
        self.assertIn("nothing was checked", done.stderr)


class Wiring(unittest.TestCase):
    def ci(self) -> dict[str, Any]:
        loaded: dict[str, Any] = yaml.safe_load(
            (REPO / ".github/workflows/ci.yml").read_text(encoding="utf-8"))
        return loaded

    def test_a_pull_request_lets_derived_files_be_stale(self) -> None:
        expr = self.ci()["env"]["DERIVED_STALE_OK"]
        self.assertIn("github.event_name == 'pull_request'", expr)
        self.assertIn("github.event_name == 'merge_group'", expr)
        self.assertNotIn("schedule", expr, "the nightly run stays strict")
        self.assertNotIn("workflow_dispatch", expr, "a manual run stays strict")
        self.assertNotIn("refs/tags", expr, "a release tag stays strict")
        self.assertIn("github.ref == 'refs/heads/main'", expr,
                      "a push is lenient only on main, so a tag push stays strict")

    def test_the_batch_prequeue_accepts_stale_files_and_never_regenerates(self) -> None:
        text = (REPO / ".github/workflows/prequeue.yml").read_text(encoding="utf-8")
        self.assertIn("scripts/regenerate-derived.py --stale-ok", text)
        self.assertNotIn("regenerate-derived.py --check", text)
        self.assertNotIn("git diff --cached --binary", text, "no derived patch for a pull request")

    def test_the_pre_queue_run_holds_a_pull_request_to_untouched_derived_files(self) -> None:
        spec = importlib.util.spec_from_file_location(
            "pre_queue", REPO / "scripts" / "pre-queue.py")
        assert spec and spec.loader
        pre_queue: Any = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(pre_queue)
        found = [
            pre_queue.find_command(pre_queue.load_jobs(), job, step, only)
            for label, job, step, only in pre_queue.CHECKS
            if label == "derived files untouched"
        ]
        self.assertEqual(len(found), 1, "pre-queue.py runs the untouched check once")
        self.assertIn("scripts/derived-untouched.py", found[0])

    def test_the_committed_intake_listing_case_skips_where_derived_files_may_be_stale(self) -> None:
        name = "IntakeListing.test_the_committed_records_name_the_compiled_files"
        done = subprocess.run(
            [sys.executable, str(REPO / "scripts" / "regenerate-derived-test.py"), name],
            cwd=REPO, capture_output=True, text=True,
            env={**os.environ, "DERIVED_STALE_OK": "1"},
        )
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertIn("skipped", done.stderr)


if __name__ == "__main__":
    unittest.main(verbosity=2)
