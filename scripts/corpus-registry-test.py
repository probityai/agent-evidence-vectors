#!/usr/bin/env python3
"""Tests for the wheel-membership rule of scripts/corpus-registry.py.

1 Dec 2026: batch pull request 791 left the merge queue because the installed wheel
lacked `copy-loader.py`, a member of vectors-model-preservation that the wheel's
`.py` exclusion dropped as code. Only the installed replay in the merge group could
see it. Each case below fails on the registry as it stood then.

Usage: uv run --locked --extra dev python scripts/corpus-registry-test.py
"""

from __future__ import annotations

import copy
import importlib.util
import json
import tempfile
import unittest
from pathlib import Path
from types import ModuleType
from typing import Any

REPO = Path(__file__).resolve().parent.parent
LOADER = "cases/reference-copy-extra-file/copy-loader.py"
CORPUS = "vectors-model-preservation"


def load() -> ModuleType:
    spec = importlib.util.spec_from_file_location(
        "corpus_registry", REPO / "scripts/corpus-registry.py")
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def row_of(registry: dict[str, Any], ident: str) -> dict[str, Any]:
    row: dict[str, Any] = next(row for row in registry["corpus"] if row["id"] == ident)
    return row


class WheelMembers(unittest.TestCase):
    def setUp(self) -> None:
        self.module = load()
        self.registry = self.module.load(REPO)

    def test_every_member_of_every_wheel_corpus_ships(self) -> None:
        self.assertEqual(self.module.member_errors(self.registry, REPO), [])

    def test_an_undeclared_py_member_is_refused_by_path(self) -> None:
        registry = copy.deepcopy(self.registry)
        del row_of(registry, CORPUS)["py_data"]
        errors = self.module.member_errors(registry, REPO)
        self.assertEqual(len(errors), 1, errors)
        self.assertIn(f"corpora/{CORPUS}/{LOADER}", errors[0])
        self.assertIn("py_data", errors[0])

    def test_py_data_that_is_no_member_is_refused(self) -> None:
        registry = copy.deepcopy(self.registry)
        row_of(registry, CORPUS)["py_data"] = [LOADER, "gen_vectors.py"]
        errors = self.module.member_errors(registry, REPO)
        self.assertEqual(len(errors), 1, errors)
        self.assertIn("gen_vectors.py is not a member file", errors[0])

    def test_py_data_on_a_corpus_outside_the_wheel_is_refused(self) -> None:
        registry = copy.deepcopy(self.registry)
        row = row_of(registry, CORPUS)
        row["wheel"] = False
        errors = self.module.member_errors(registry, REPO)
        self.assertEqual(errors, [f"{CORPUS}: py_data on a corpus the wheel does not carry"])

    def test_the_wheel_force_includes_the_member_at_its_place(self) -> None:
        block = self.module.pyproject_block(self.registry)
        source = f"corpora/{CORPUS}/{LOADER}"
        target = f"agent_evidence_vectors/corpora/{CORPUS}/{LOADER}"
        self.assertIn(f'"{source}" = "{target}"', block)
        self.assertIn(f'"corpora/{CORPUS}/**/*.py"', block, "code stays excluded")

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
