#!/usr/bin/env python3
"""Tests for comparison-declaration-gate.py: the gate must go red for each way a declaration fails.

Every case builds a one-corpus tree in a temporary directory, so a defect is introduced into a
manifest and the gate is asked about it, never into the real corpora. The last case runs the gate
over this repository's own tree.
"""

from __future__ import annotations

import importlib.util
import json
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
SPEC = importlib.util.spec_from_file_location(
    "comparison_declaration_gate", HERE / "comparison-declaration-gate.py"
)
assert SPEC and SPEC.loader
gate = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(gate)

ROW = (
    'suite = "demo/v1"\nscope = "expected"\nverdict = ["decision", "reason"]\n'
    'comparison = ["single-case"]\n'
)
SURFACE = {
    "verdictFields": ["decision", "reason"],
    "fieldScope": "expected",
    "comparison": ["single-case"],
}
MEMBERS = [
    {"id": "a", "expected": {"decision": "accept", "reason": "ok"}},
    {"id": "b", "expected": {"decision": "refuse", "reason": "bad"}},
]


def build(
    root: Path, surface: object, members: list, table: str = '["vectors-demo"]\n' + ROW
) -> None:
    corpus = root / "corpora" / "vectors-demo"
    corpus.mkdir(parents=True)
    (root / "corpora" / "COMPARISON.toml").write_text(table, encoding="utf-8")
    manifest: dict = {"suite": "demo/v1", "vectors": members}
    if surface is not None:
        manifest["comparisonSurface"] = surface
    (corpus / "MANIFEST.json").write_text(json.dumps(manifest), encoding="utf-8")


class GateTest(unittest.TestCase):
    def problems(
        self, surface: object, members: list = MEMBERS, table: str = '["vectors-demo"]\n' + ROW
    ) -> list[str]:
        with tempfile.TemporaryDirectory() as tmp:
            build(Path(tmp), surface, members, table)
            return gate.run(Path(tmp))

    def test_declared_corpus_passes(self) -> None:
        self.assertEqual(self.problems(SURFACE), [])

    def test_existing_normative_and_measured_keys_pass_through(self) -> None:
        self.assertEqual(
            self.problems(
                {**SURFACE, "normative": ["decision"], "measured": ["reason"], "note": "n"}
            ),
            [],
        )

    def test_missing_block_is_refused(self) -> None:
        self.assertTrue(any("no comparisonSurface" in p for p in self.problems(None)))

    def test_old_style_block_without_the_declaration_is_refused(self) -> None:
        self.assertTrue(
            any(
                "verdictFields" in p
                for p in self.problems({"normative": ["verdict"], "measured": ["codes"]})
            )
        )

    def test_unknown_comparison_kind_is_refused(self) -> None:
        self.assertTrue(
            any("comparison" in p for p in self.problems({**SURFACE, "comparison": ["fuzzy"]}))
        )

    def test_unknown_scope_is_refused(self) -> None:
        self.assertTrue(
            any("fieldScope" in p for p in self.problems({**SURFACE, "fieldScope": "elsewhere"}))
        )

    def test_block_that_drifted_from_its_row_is_refused(self) -> None:
        drifted = {**SURFACE, "comparison": ["set"]}
        self.assertTrue(
            any("differs from its COMPARISON.toml row" in p for p in self.problems(drifted))
        )

    def test_field_no_member_holds_is_refused(self) -> None:
        table = '["vectors-demo"]\n' + ROW.replace('["decision", "reason"]', '["verdictx"]')
        surface = {**SURFACE, "verdictFields": ["verdictx"]}
        self.assertTrue(
            any(
                "carries none of the declared verdict fields" in p
                for p in self.problems(surface, table=table)
            )
        )

    def test_member_missing_the_field_is_refused(self) -> None:
        members = MEMBERS + [{"id": "c", "expected": {"decision": "accept"}}]
        self.assertTrue(any("member 'c'" in p for p in self.problems(SURFACE, members)))

    def test_member_answering_in_another_shape_passes_only_when_declared(self) -> None:
        members = MEMBERS + [{"id": "c", "expected": {"canonicalSha256": "ab"}}]
        self.assertTrue(any("member 'c'" in p for p in self.problems(SURFACE, members)))
        table = '["vectors-demo"]\n' + ROW + 'also = ["canonicalSha256"]\n'
        self.assertEqual(
            self.problems({**SURFACE, "otherAnswerFields": ["canonicalSha256"]}, members, table), []
        )

    def test_row_matching_no_manifest_is_refused(self) -> None:
        table = (
            '["vectors-demo"]\n'
            + ROW
            + '["vectors-ghost"]\nsuite = "ghost/v1"\nscope = "expected"\n'
            + 'verdict = ["verdict"]\ncomparison = ["single-case"]\n'
        )
        self.assertTrue(
            any("matches no manifest" in p for p in self.problems(SURFACE, table=table))
        )

    def test_nested_path_is_followed(self) -> None:
        members = [{"id": "a", "expected": {"contract": {"verdict": "valid"}}}]
        table = '["vectors-demo"]\n' + ROW.replace('["decision", "reason"]', '["contract.verdict"]')
        surface = {**SURFACE, "verdictFields": ["contract.verdict"]}
        self.assertEqual(self.problems(surface, members, table), [])

    def test_vendored_corpus_needs_no_block_but_keeps_its_members_held(self) -> None:
        table = '["vectors-demo"]\nvendored = true\n' + ROW
        self.assertEqual(self.problems(None, table=table), [])
        members = MEMBERS + [{"id": "c", "expected": {"decision": "accept"}}]
        self.assertTrue(any("member 'c'" in p for p in self.problems(None, members, table)))

    def test_unvendored_corpus_without_a_block_is_still_refused(self) -> None:
        self.assertTrue(any("no comparisonSurface" in p for p in self.problems(None)))

    def test_this_repository_declares_every_corpus(self) -> None:
        self.assertEqual(gate.run(HERE.parent), [])


if __name__ == "__main__":
    unittest.main()
