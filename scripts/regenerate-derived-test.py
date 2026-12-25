#!/usr/bin/env python3
"""Tests for scripts/regenerate-derived.py and the layout it relies on.

Each case fails on the layout this repository had before the script existed:
a hand-kept corpus list in the ruff step, a shared-source lock nothing refreshed
during regeneration, and generated records resolved by hand at every merge.

Usage: python3 scripts/regenerate-derived-test.py
"""

from __future__ import annotations

import importlib.util
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import tomllib
import unittest
from pathlib import Path
from unittest import mock

REPO = Path(__file__).resolve().parent.parent
SCRIPT = REPO / "scripts" / "regenerate-derived.py"
LOCK_DIR = "interop/agentavow-signed-map-v1"


def load():
    spec = importlib.util.spec_from_file_location("regenerate_derived", SCRIPT)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def load_coverage():
    spec = importlib.util.spec_from_file_location(
        "reference_coverage", REPO / "scripts" / "reference-coverage.py")
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def git(root: Path, *args: str, check: bool = True) -> subprocess.CompletedProcess[str]:
    done = subprocess.run(["git", "-C", str(root), *args], capture_output=True, text=True)
    if check and done.returncode != 0:
        raise AssertionError(f"git {' '.join(args)}: {done.stderr}")
    return done


def ci_text() -> str:
    return (REPO / ".github/workflows/ci.yml").read_text(encoding="utf-8")


class Layout(unittest.TestCase):
    def test_every_derived_file_carries_the_attribute(self) -> None:
        tracked = git(REPO, "ls-files", "release", LOCK_DIR + "/source-lock.json").stdout.split()
        derived = [p for p in tracked if p.startswith("release/intake/")
                   or p in ("release/CORPUS-DIGESTS.txt", LOCK_DIR + "/source-lock.json")]
        self.assertGreater(len(derived), 100)
        module = load()
        missing = [p for p in derived if not module.is_derived(REPO, p)]
        self.assertEqual(missing, [])

    def test_hand_written_files_do_not_carry_it(self) -> None:
        module = load()
        for path in ("scripts/gen-intake-records.py", "pyproject.toml", "release/cosign.pub"):
            self.assertFalse(module.is_derived(REPO, path), path)

    def test_the_ruff_step_names_no_corpus(self) -> None:
        step = re.search(r"- name: ruff\n\s+run: (uv run ruff check [^\n]*)", ci_text())
        assert step, "the ruff step is missing"
        self.assertNotRegex(step.group(1), r"vectors-[a-z]", "a corpus is listed by name")
        self.assertIn("corpora/vectors-*", step.group(1))

    def test_ruff_excludes_name_existing_paths(self) -> None:
        text = (REPO / "pyproject.toml").read_text(encoding="utf-8")
        config = tomllib.loads(text)["tool"]["ruff"]
        self.assertTrue(config["force-exclude"])
        stale = [p for p in config["extend-exclude"] if not (REPO / p).exists()]
        self.assertEqual(stale, [], "an exclusion names a path that is gone; delete it")

    def test_ci_checks_every_derived_file_in_one_step(self) -> None:
        text = ci_text()
        self.assertIn("scripts/regenerate-derived.py --check", text)
        self.assertNotIn("scripts/gen-intake-records.py --check", text)

    def test_the_lock_is_a_regeneration_step(self) -> None:
        scripts = [script for _, script in load().STEPS]
        self.assertIn(LOCK_DIR + "/lock_sources.py", scripts)
        for script in scripts:
            self.assertTrue((REPO / script).is_file(), script)

    def test_the_jcsvectors_copies_are_a_regeneration_step(self) -> None:
        scripts = [script for _, script in load().STEPS]
        self.assertIn("scripts/gen-jcsvectors-data.py", scripts)
        module = load()
        for path in ("jcsvectors/digests.go", "crates/jcsvectors/src/files.rs",
                     "crates/jcsvectors/npm/digests.mjs",
                     "jcsvectors/jcs-byte-vectors/cases.json",
                     "crates/jcsvectors/data/jcs-byte-vectors/cases.json",
                     "crates/jcsvectors/npm/data/jcs-byte-vectors/cases.json"):
            self.assertTrue(module.is_derived(REPO, path), path)
        for path in ("jcsvectors/jcsvectors.go", "crates/jcsvectors/src/lib.rs"):
            self.assertFalse(module.is_derived(REPO, path), path)

    def test_the_reference_coverage_is_the_last_regeneration_step(self) -> None:
        """A train that adds a corpus changes every N of M; its files are a regeneration family.

        24 Nov 2026: batch pull request 729 went red at "the reference coverage shields match
        the reference verifier" because no regeneration wrote those files. The step is last
        because it reads whatever the other generators refreshed.
        """
        scripts = [script for _, script in load().STEPS]
        self.assertEqual(scripts[-1], "scripts/reference-coverage.py")
        self.assertEqual(scripts.count("scripts/reference-coverage.py"), 1)

    def test_every_file_the_reference_coverage_writes_is_derived(self) -> None:
        module, coverage = load(), load_coverage()
        status = json.loads((REPO / coverage.STATUS).read_text(encoding="utf-8"))
        written = sorted(coverage.render(status))
        registry = tomllib.loads((REPO / "corpora/REGISTRY.toml").read_text(encoding="utf-8"))
        # The committed status may be stale (DERIVED_STALE_OK in ci.yml): a pull request that adds
        # or removes a corpus leaves it as its base has it, so a shield is missing or left over
        # until the refresh. The count is held only where the status must be current.
        if os.environ.get("DERIVED_STALE_OK") != "1":
            self.assertEqual(len(written), len(registry["corpus"]) + 2)
        missing = [str(p) for p in written if not module.is_derived(REPO, str(p))]
        self.assertEqual(missing, [])
        # the shield of a corpus nobody has added yet is derived before it exists
        self.assertTrue(module.is_derived(
            REPO, str(coverage.PER_CORPUS / "vectors-not-yet-added.svg")))

    def test_every_regeneration_command_names_the_group_the_reference_verifier_is_in(self) -> None:
        """One environment runs every step, so each command that runs them names that group."""
        module = load()
        self.assertIn("--group crosscheck", module.REGENERATE_HINT)
        for name in (".github/workflows/ci.yml", "scripts/repairs.toml"):
            text = (REPO / name).read_text(encoding="utf-8")
            lines = [line for line in text.splitlines()
                     if "regenerate-derived" in line and re.search(r"uv\W+run", line)]
            self.assertTrue(lines, f"{name} runs no regeneration through uv")
            for line in lines:
                self.assertRegex(
                    line, r"--group\W+crosscheck",
                    f"{name} runs a regeneration without the crosscheck group: {line.strip()}")

    def test_a_stale_lock_is_refused(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for rel in (
                LOCK_DIR + "/lock_sources.py",
                LOCK_DIR + "/source-lock.json",
                LOCK_DIR + "/selection.json",
                "interop/agentavow-live-mcp/definition_pin.py",
                "packaging/run_vectors.py",
            ):
                (root / rel).parent.mkdir(parents=True, exist_ok=True)
                shutil.copy(REPO / rel, root / rel)
            lock = root / LOCK_DIR / "lock_sources.py"
            # Start from a current lock, not the committed one: a merge group and a
            # push to main may carry it stale (DERIVED_STALE_OK in ci.yml).
            subprocess.run([sys.executable, str(lock)], check=True, capture_output=True)
            ran = subprocess.run([sys.executable, str(lock), "--check"], capture_output=True)
            self.assertEqual(ran.returncode, 0, ran.stdout)
            with (root / "packaging/run_vectors.py").open("a", encoding="utf-8") as handle:
                handle.write("# changed\n")
            ran = subprocess.run([sys.executable, str(lock), "--check"], capture_output=True)
            self.assertEqual(ran.returncode, 1)
            subprocess.run([sys.executable, str(lock)], check=True)
            ran = subprocess.run([sys.executable, str(lock), "--check"], capture_output=True)
            self.assertEqual(ran.returncode, 0)


class RunSteps(unittest.TestCase):
    def fake_repo(self, root: Path, exits: list[int]) -> list[tuple[str, str]]:
        """One script per exit status; each records that it ran."""
        steps = []
        for index, code in enumerate(exits):
            script = root / f"step{index}.py"
            script.write_text(
                "import pathlib, sys\n"
                "ran = pathlib.Path(sys.argv[0]).with_suffix('.ran')\n"
                "ran.write_text(' '.join(sys.argv[1:]))\n"
                f"raise SystemExit({code})\n",
                encoding="utf-8",
            )
            steps.append((f"step {index}", script.name))
        return steps

    def test_a_check_runs_every_step_after_a_failure(self) -> None:
        module = load()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            steps = self.fake_repo(root, [0, 1, 1])
            self.assertEqual(module.run_steps(root, True, steps), 1)
            for index in range(3):
                ran = root / f"step{index}.ran"
                self.assertTrue(ran.exists(), f"step {index} did not run")
                self.assertEqual(ran.read_text(encoding="utf-8"), "--check")

    def test_a_write_stops_at_the_first_failure(self) -> None:
        module = load()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            steps = self.fake_repo(root, [0, 1, 0])
            self.assertEqual(module.run_steps(root, False, steps), 1)
            self.assertTrue((root / "step1.ran").exists())
            self.assertFalse((root / "step2.ran").exists())

    def test_a_clean_check_passes(self) -> None:
        module = load()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            steps = self.fake_repo(root, [0, 0])
            self.assertEqual(module.run_steps(root, True, steps), 0)

class ReferenceCoverageFamily(unittest.TestCase):
    """The family step writes the shields, refuses a stale set, and mends it."""

    COPIED = (
        "scripts/reference-coverage.py",
        "scripts/action-reference-stage.py",
        "scripts/make-badge.py",
        "corpora/vectors-done-receipt/crosscheck_probity_verify.py",
    )
    #: The scripts above put <root>/packaging on sys.path and import from the package, and which
    #: modules they import changes with every release, so the tree takes all of its source.
    PACKAGE = "packaging/agent_evidence_vectors"

    def tree(self, root: Path) -> None:
        for rel in self.COPIED:
            (root / rel).parent.mkdir(parents=True, exist_ok=True)
            shutil.copy(REPO / rel, root / rel)
        (root / self.PACKAGE).mkdir(parents=True)
        for source in sorted((REPO / self.PACKAGE).glob("*.py")):
            shutil.copy(source, root / self.PACKAGE / source.name)
        self.register(root, ["alpha"])

    def register(self, root: Path, ids: list[str]) -> None:
        rows = "".join(f'[[corpus]]\nid = "{i}"\npath = "corpora/{i}"\n\n' for i in ids)
        (root / "corpora").mkdir(exist_ok=True)
        (root / "corpora/REGISTRY.toml").write_text(rows, encoding="utf-8")
        for i in ids:
            (root / "corpora" / i).mkdir(exist_ok=True)
            (root / "corpora" / i / "MANIFEST.json").write_text(
                json.dumps({"vectors": [{"id": "m1", "path": "m1.json", "expected": {}}]}),
                encoding="utf-8")

    def test_a_corpus_added_without_regenerating_is_refused_and_then_mended(self) -> None:
        module = load()
        steps = [s for s in module.STEPS if s[1] == "scripts/reference-coverage.py"]
        self.assertEqual(len(steps), 1)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self.tree(root)
            self.assertEqual(module.run_steps(root, False, steps), 0)
            self.assertEqual(module.run_steps(root, True, steps), 0)
            self.register(root, ["alpha", "beta"])
            self.assertEqual(module.run_steps(root, True, steps), 1)
            self.assertFalse((root / "assets/status/reference/beta.svg").exists())
            self.assertEqual(module.run_steps(root, False, steps), 0)
            self.assertEqual(module.run_steps(root, True, steps), 0)
            self.assertTrue((root / "assets/status/reference/beta.svg").is_file())
            status = json.loads((root / "docs/status/reference-coverage.json").read_text("utf-8"))
            self.assertEqual([c["id"] for c in status["corpora"]], ["alpha", "beta"])


class ResolveMerge(unittest.TestCase):
    def repo_with_two_branches(self, root: Path, extra: bool) -> None:
        git(root, "init", "-q", "-b", "main")
        git(root, "config", "user.email", "t@example.org")
        git(root, "config", "user.name", "t")
        (root / ".gitattributes").write_text("gen/** derived\n", encoding="utf-8")
        (root / "gen").mkdir()
        (root / "gen/a.json").write_text('{"pin": "base"}\n', encoding="utf-8")
        (root / "hand.txt").write_text("base\n", encoding="utf-8")
        git(root, "add", "-A")
        git(root, "commit", "-q", "-m", "base")
        git(root, "switch", "-q", "-c", "side")
        (root / "gen/a.json").write_text('{"pin": "side"}\n', encoding="utf-8")
        if extra:
            (root / "hand.txt").write_text("side\n", encoding="utf-8")
        git(root, "commit", "-qam", "side")
        git(root, "switch", "-q", "main")
        (root / "gen/a.json").write_text('{"pin": "main"}\n', encoding="utf-8")
        if extra:
            (root / "hand.txt").write_text("main\n", encoding="utf-8")
        git(root, "commit", "-qam", "main")
        self.assertNotEqual(git(root, "merge", "side", check=False).returncode, 0)

    def test_derived_only_conflicts_are_regenerated_and_staged(self) -> None:
        module = load()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self.repo_with_two_branches(root, extra=False)
            calls: list[int] = []

            def regenerate() -> int:
                calls.append(1)
                (root / "gen/a.json").write_text('{"pin": "derived"}\n', encoding="utf-8")
                return 0

            self.assertEqual(module.resolve_merge(root, regenerate), 0)
            self.assertEqual(calls, [1])
            self.assertEqual(module.unmerged(root), [])
            self.assertEqual(git(root, "show", ":gen/a.json").stdout, '{"pin": "derived"}\n')

    def test_a_conflict_in_a_hand_written_file_is_refused_untouched(self) -> None:
        module = load()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self.repo_with_two_branches(root, extra=True)
            before = sorted(module.unmerged(root))

            def regenerate() -> int:
                raise AssertionError("must not regenerate over a hand conflict")

            self.assertEqual(module.resolve_merge(root, regenerate), 1)
            self.assertEqual(sorted(module.unmerged(root)), before)

    def test_a_failed_regeneration_is_reported(self) -> None:
        module = load()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self.repo_with_two_branches(root, extra=False)
            self.assertEqual(module.resolve_merge(root, lambda: 1), 1)


def load_intake():
    spec = importlib.util.spec_from_file_location(
        "gen_intake_records", REPO / "scripts" / "gen-intake-records.py")
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class IntakeListing(unittest.TestCase):
    """The intake records pin the Go files the build compiles, and only those.

    Before this, the listing walked whole directories, so a new _test.go file
    made every intake record stale while aee-verify compiled the same bytes.
    """

    def tree(self, root: Path) -> None:
        files = {
            "go.mod": "module example\n",
            "aee/a.go": "package aee\n",
            "aee/a_test.go": "package aee\n",
            "aee/_scratch.go": "package aee\n",
            "cmd/aee-verify/main.go": "package main\n",
            "corpusreaders/r.go": "package corpusreaders\n",
            "corpusreaders/r_internal_test.go": "package corpusreaders\n",
            "corpusreaders/testdata/case.json": "{}\n",
            "corpusreaders/testdata/helper.go": "package testdata\n",
        }
        for rel, body in files.items():
            (root / rel).parent.mkdir(parents=True, exist_ok=True)
            (root / rel).write_text(body, encoding="utf-8")

    def digest(self, module, root: Path) -> str:
        return module.w3cintake.source_listing(str(root), module.go_source(root))

    def test_only_compiled_files_are_listed(self) -> None:
        module = load_intake()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self.tree(root)
            self.assertEqual(module.go_source(root), [
                "aee/a.go", "cmd/aee-verify/main.go", "corpusreaders/r.go", "go.mod"])

    def test_a_test_file_or_testdata_change_leaves_the_listing(self) -> None:
        module = load_intake()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self.tree(root)
            before = self.digest(module, root)
            (root / "aee/a_test.go").write_text("package aee // changed\n", encoding="utf-8")
            (root / "corpusreaders/new_test.go").write_text("package corpusreaders\n",
                                                            encoding="utf-8")
            (root / "corpusreaders/testdata/case.json").write_text("[]\n", encoding="utf-8")
            self.assertEqual(self.digest(module, root), before)

    def test_a_compiled_file_change_moves_the_listing(self) -> None:
        module = load_intake()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self.tree(root)
            before = self.digest(module, root)
            (root / "corpusreaders/r.go").write_text("package corpusreaders // x\n",
                                                     encoding="utf-8")
            self.assertNotEqual(self.digest(module, root), before)
            (root / "corpusreaders/added.go").write_text("package corpusreaders\n",
                                                         encoding="utf-8")
            self.assertIn("corpusreaders/added.go", module.go_source(root))

    def test_the_committed_records_name_the_compiled_files(self) -> None:
        # A pull request, a merge group and a push to main carry the records stale
        # (DERIVED_STALE_OK in ci.yml): a pull request that adds a Go file leaves them as its
        # base has them, and derived-refresh.yml relists the files after the merge.
        if os.environ.get("DERIVED_STALE_OK") == "1":
            self.skipTest("the committed records may be stale here (DERIVED_STALE_OK)")
        module = load_intake()
        record = json.loads((REPO / "release/intake/vectors.intake.json").read_text("utf-8"))
        self.assertEqual(record["checker"]["revision"]["paths"], module.go_source())
        self.assertEqual(record["checker"]["shared-verification-code"], module.go_source())

    def test_the_listing_covers_every_package_the_checker_compiles(self) -> None:
        """GO_PACKAGES is written by hand; the Go toolchain says what the build reads."""
        module = load_intake()
        prefix = "github.com/probityai/agent-evidence-vectors/"
        out = subprocess.run(
            ["go", "list", "-deps", "-f",
             "{{if .Module}}{{if .Module.Main}}{{.ImportPath}}{{end}}{{end}}", "./cmd/aee-verify"],
            cwd=REPO, capture_output=True, text=True, check=True, timeout=300,
        ).stdout.split()
        compiled = {path.removeprefix(prefix) for path in out}
        self.assertTrue(compiled, "go list named no package of this module")
        self.assertEqual(sorted(compiled - set(module.GO_PACKAGES)), [],
                         "compiled by cmd/aee-verify and absent from GO_PACKAGES, so a change "
                         "to it would leave every intake record claiming the code that ran")


class IntakeRun(unittest.TestCase):
    """The intake run shares what it reads and runs its corpora side by side."""

    def test_jobs_follow_the_cores_given_and_the_corpora_there_are(self) -> None:
        module = load_intake()
        with mock.patch.dict(os.environ):
            os.environ.pop("INTAKE_JOBS", None)
            with mock.patch.object(module.os, "process_cpu_count", create=True, return_value=64):
                self.assertEqual(module.workers(200), module.JOBS_MAX)
                self.assertEqual(module.workers(3), 3)
            with mock.patch.object(module.os, "process_cpu_count", create=True, return_value=2):
                self.assertEqual(module.workers(200), 2)
            with mock.patch.object(module.os, "process_cpu_count", create=True, return_value=None):
                self.assertEqual(module.workers(200), 1)
            os.environ["INTAKE_JOBS"] = "1"
            self.assertEqual(module.workers(200), 1)
            os.environ["INTAKE_JOBS"] = "0"
            self.assertEqual(module.workers(200), 1)

    def test_a_pin_moves_only_in_the_files_that_hold_it(self) -> None:
        module = load_intake()
        old, new = b"old artifact", b"swapped artifact"
        pin, moved = module.sha(old).encode(), module.sha(new).encode()
        files = {
            "c/MANIFEST.json": json.dumps({"corpusDigest": "d", "pin": module.sha(old)}).encode(),
            "c/holds.txt": b"sha256 " + pin + b"\n",
            "c/holds-twice.txt": pin + b" " + pin,
            "c/silent.txt": b"no pin here\n",
            "c/artifact.bin": old,
        }
        written: dict[str, bytes] = {}

        class Farm:
            directory = "c"

            def __init__(self, root: Path) -> None:
                self.root = root

            def write(self, rel: str, body: bytes) -> None:
                written[rel] = body

        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "c").mkdir()
            (Path(tmp) / "c/MANIFEST.json").write_bytes(files["c/MANIFEST.json"])
            with mock.patch.object(module, "tracked", return_value=sorted(files)), \
                    mock.patch.object(module, "read", side_effect=files.__getitem__), \
                    mock.patch.object(module, "where", return_value="c"), \
                    mock.patch.object(module, "corpus_digest_of", return_value="d"):
                changed, state = module.repin(Farm(Path(tmp)), "c/artifact.bin", old, new)
        self.assertEqual(changed, ["c/MANIFEST.json", "c/holds-twice.txt", "c/holds.txt"])
        self.assertEqual(state, "unchanged")
        self.assertEqual(written["c/holds.txt"], b"sha256 " + moved + b"\n")
        self.assertEqual(written["c/holds-twice.txt"], moved + b" " + moved)
        self.assertNotIn("c/silent.txt", written)
        self.assertNotIn("c/artifact.bin", written)

    def run_build(self, jobs: str, failing: tuple[str, ...] = ()) -> dict[str, bytes]:
        """build() over four stand-in corpora, the later ones finishing first."""
        module = load_intake()
        listed = [(name, "suite", "digest") for name in ("a", "b", "c", "d")]
        delays = {"a": 0.4, "b": 0.3, "c": 0.2, "d": 0.0}

        def files(binary: str, directory: str, suite: str, digest: str, paths: list[str]):
            time.sleep(delays[directory])
            if directory in failing:
                raise SystemExit(f"FAIL: {directory}")
            return {f"release/intake/{directory}.intake.json": directory.encode()}

        done = subprocess.CompletedProcess([], 0, stdout="go version go1.26.1 linux/amd64",
                                           stderr="")
        with mock.patch.dict(os.environ, {"INTAKE_JOBS": jobs}), \
                mock.patch.object(module, "PYTHON_RUNTIME", sys.version_info[:2]), \
                mock.patch.object(module.subprocess, "run", return_value=done), \
                mock.patch.object(module, "corpora", return_value=listed), \
                mock.patch.object(module, "read", return_value=b'{"vectors": []}'), \
                mock.patch.object(module, "where", side_effect=lambda d: d), \
                mock.patch.object(module, "population", return_value={}), \
                mock.patch.object(module, "artifact_paths", return_value=[]), \
                mock.patch.object(module, "corpus_files", side_effect=files):
            return module.build()

    def test_records_come_back_in_corpus_order_however_the_corpora_finish(self) -> None:
        serial = self.run_build("1")
        side_by_side = self.run_build("4")
        self.assertEqual(list(serial), [f"release/intake/{n}.intake.json" for n in "abcd"])
        self.assertEqual(list(side_by_side), list(serial))
        self.assertEqual(side_by_side, serial)

    def test_the_first_refusal_in_corpus_order_is_the_one_reported(self) -> None:
        for jobs in ("1", "4"):
            with self.assertRaises(SystemExit) as caught:
                self.run_build(jobs, failing=("b", "d"))
            self.assertEqual(str(caught.exception), "FAIL: b")


if __name__ == "__main__":
    unittest.main(verbosity=2)
