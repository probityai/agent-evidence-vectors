#!/usr/bin/env python3
"""Tests for the wheel-membership rule of scripts/corpus-registry.py.

1 Dec 2026: batch pull request 791 left the merge queue because the installed wheel
lacked `copy-loader.py`, a member of vectors-model-preservation that the wheel's
`.py` exclusion dropped as code. Only the installed replay in the merge group could
see it. Each case below fails on the registry as it stood then.

Usage: uv run --locked --extra dev python scripts/corpus-registry-test.py
"""

from __future__ import annotations

import importlib.util
import json
import tempfile
import unittest
from pathlib import Path
from types import ModuleType

REPO = Path(__file__).resolve().parent.parent
CORPUS = "vectors-model-preservation"


def load() -> ModuleType:
    spec = importlib.util.spec_from_file_location(
        "corpus_registry", REPO / "scripts/corpus-registry.py")
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class WheelMembers(unittest.TestCase):
    def setUp(self) -> None:
        self.module = load()
        self.registry = self.module.load(REPO)

    def test_every_member_of_every_wheel_corpus_ships(self) -> None:
        self.assertEqual(self.module.member_errors(self.registry, REPO), [])

    def test_a_member_with_a_code_suffix_is_refused_by_path(self) -> None:
        """The layout of 1 Dec 2026: a loader script stored as a .py member."""
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            case = repo / "corpora/vectors-x/cases/extra"
            case.mkdir(parents=True)
            (case / "case.json").write_text("{}", encoding="utf-8")
            (case / "copy-loader.py").write_text("print('x')\n", encoding="utf-8")
            (repo / "corpora/vectors-x/gen_vectors.py").write_text("", encoding="utf-8")
            (repo / "corpora/vectors-x/MANIFEST.json").write_text(
                json.dumps({"vectors": [{"id": "extra", "path": "cases/extra"}]}),
                encoding="utf-8")
            registry = {"build": self.registry["build"],
                        "corpus": [{"id": "vectors-x", "path": "corpora/vectors-x", "wheel": True}]}
            errors = self.module.member_errors(registry, repo)
            self.assertEqual(len(errors), 1, errors)
            self.assertIn("corpora/vectors-x/cases/extra/copy-loader.py", errors[0])
            registry["corpus"][0]["wheel"] = False
            self.assertEqual(self.module.member_errors(registry, repo), [])

    def test_the_wheel_ships_no_corpus_directory_script(self) -> None:
        """What scripts/installed-wheel-replay.sh refuses, read from the packaging block."""
        block = self.module.pyproject_block(self.registry)
        self.assertIn(f'"corpora/{CORPUS}/**/*.py"', block, "code stays excluded")
        forced = [line for line in block.split("[tool.hatch.build.targets.wheel.force-include]")[1]
                  .split("[tool.hatch.build.targets.sdist]")[0].splitlines()
                  if "agent_evidence_vectors/corpora/" in line and line.rstrip('"').endswith(".py")]
        self.assertEqual(forced, [])

    def test_the_loader_is_stored_as_data(self) -> None:
        case = REPO / "corpora" / CORPUS / "cases/reference-copy-extra-file"
        mapping = json.loads((case / "case.json").read_text(encoding="utf-8"))["copy"]
        self.assertEqual(mapping["loader.py"], "copy-loader.py.bytes")
        self.assertTrue((case / "copy-loader.py.bytes").is_file())
        self.assertFalse((case / "copy-loader.py").exists())

    def test_a_member_under_a_build_exclusion_is_refused(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            case = repo / "corpora/vectors-x/cases/a"
            (case / "__pycache__").mkdir(parents=True)
            (case / "__pycache__" / "m.json").write_text("{}", encoding="utf-8")
            (case / "case.json").write_text("{}", encoding="utf-8")
            (repo / "corpora/vectors-x/MANIFEST.json").write_text(
                json.dumps({"vectors": [{"id": "a", "path": "cases/a"}]}), encoding="utf-8")
            registry = {"build": self.registry["build"],
                        "corpus": [{"id": "vectors-x", "path": "corpora/vectors-x", "wheel": True}]}
            errors = self.module.member_errors(registry, repo)
            self.assertEqual(len(errors), 1, errors)
            self.assertIn("cases/a/__pycache__/m.json", errors[0])

    def test_the_member_rule_is_the_intake_rule(self) -> None:
        """The files read here are the files every committed intake record lists."""
        checked = 0
        for row in self.registry["corpus"]:
            record = REPO / "release/intake" / f"{row['id']}.intake.json"
            if not row["wheel"] or not record.is_file():
                continue
            listed = sorted({f["path"] for m in json.loads(record.read_text(encoding="utf-8"))
                             ["members"] for f in m["files"]})
            self.assertEqual(self.module.member_files(row, REPO), listed, row["id"])
            checked += 1
        self.assertGreater(checked, 90)


if __name__ == "__main__":
    unittest.main(verbosity=2)
