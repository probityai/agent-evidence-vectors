#!/usr/bin/env python3
"""Tests for how scripts/gen-intake-records.py reads a Python checker's summary line.

A corpus judged by its own Python checker has its intake aggregate read from the one
line that checker prints, and its counts from the corpus manifest. Each case fails on
a reader that accepts a near-miss line (another case, spacing or order), takes a total
the manifest does not declare, or leaves a Python-checked corpus unregistered.

Usage: uv run --locked --extra generators python scripts/gen-intake-records-test.py
"""

from __future__ import annotations

import importlib.util
import json
import sys
import unittest
from pathlib import Path
from types import SimpleNamespace

REPO = Path(__file__).resolve().parent.parent


def load():
    spec = importlib.util.spec_from_file_location(
        "gen_intake_records", REPO / "scripts" / "gen-intake-records.py")
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


G = load()


def manifest_counts(directory: str) -> dict[str, int]:
    path = REPO / G.where(directory) / "MANIFEST.json"
    return json.loads(path.read_text())["counts"]


def aggregate(directory: str, output: str) -> dict:
    return G.aggregate_of(directory, SimpleNamespace(stdout=output.encode("utf-8")))


class GatewaySummary(unittest.TestCase):
    def total(self) -> int:
        return sum(manifest_counts(G.GATEWAY).values())

    def line(self, total: int | None = None) -> str:
        n = self.total() if total is None else total
        return f"answered {n} of {n} cases"

    def test_the_counts_come_from_the_manifest(self) -> None:
        declared = manifest_counts(G.GATEWAY)
        result = aggregate(G.GATEWAY, self.line() + "\n")
        self.assertEqual(result["counts"], {
            "accept": declared["allow"], "reject": declared["deny"],
            "indeterminate": declared["not_established"]})
        self.assertEqual(result["total"], self.total())
        self.assertEqual(result["line"], self.line())

    def test_a_total_the_manifest_does_not_declare_is_refused(self) -> None:
        for total in (self.total() - 1, self.total() + 1, 0):
            with self.assertRaises(SystemExit, msg=str(total)):
                aggregate(G.GATEWAY, self.line(total) + "\n")

    def test_a_near_miss_line_is_refused(self) -> None:
        good = self.line()
        for text in (
            good.upper(), good.capitalize(),                    # encoding-case
            " " + good, good + " ", good.replace(" of ", "  of "),  # whitespace
            good + "\r\n", good.replace(" ", " "),
            good + "\n" + good, good + "\nextra", "extra\n" + good,  # order, duplicates
            "", "\n",
            good.replace(str(self.total()), "\u0661" * len(str(self.total())), 1),  # non-ASCII
        ):
            with self.assertRaises(SystemExit, msg=repr(text)):
                aggregate(G.GATEWAY, text)

    def test_a_run_that_answered_fewer_than_every_case_is_refused(self) -> None:
        n = self.total()
        for text in (f"answered {n} of {n + 1} cases\n", f"answered {n - 1} of {n} cases\n",
                     f"answered {n} of 0 cases\n"):
            with self.assertRaises(SystemExit, msg=text):
                aggregate(G.GATEWAY, text)
        delegation = sum(manifest_counts(G.DELEGATION).values())
        for text in (f"answered {delegation} of {delegation + 1} cases\n",
                     f"answered {delegation - 1} of {delegation} cases\n"):
            with self.assertRaises(SystemExit, msg=text):
                aggregate(G.DELEGATION, text)

    def test_the_total_is_read_as_an_integer_of_one_width(self) -> None:
        with self.assertRaises(SystemExit):
            aggregate(G.GATEWAY, f"answered {self.total()}.0 of {self.total()} cases\n")
        with self.assertRaises(SystemExit):
            aggregate(G.GATEWAY, f"answered -{self.total()} of {self.total()} cases\n")


class EveryPythonCheckedCorpusIsRegistered(unittest.TestCase):
    def test_each_one_has_a_reader_for_its_summary_line(self) -> None:
        for directory in G.PYTHON_CHECKERS:
            self.assertTrue(
                directory in G.MANIFEST_COUNTED or directory == G.SCITT, directory)

    def test_each_manifest_counted_corpus_names_counts_its_manifest_declares(self) -> None:
        registered = G.registry_paths()
        for directory, (_pattern, verdicts) in G.MANIFEST_COUNTED.items():
            if directory not in registered:
                # A corpus whose reader is declared before its corpus lands: its
                # own pull request adds the registry row and so brings it here.
                self.assertIn(directory, (G.HOLDER_BOUND, G.ASSURANCE, G.DESTINATION_EXCHANGE))
                continue
            declared = manifest_counts(directory)
            for name in verdicts.values():
                self.assertIn(name, declared, f"{directory}: {name}")

    def test_the_delegation_and_registration_forms_are_unchanged(self) -> None:
        delegation = manifest_counts(G.DELEGATION)
        total = delegation["allow"] + delegation["deny"]
        result = aggregate(G.DELEGATION, f"answered {total} of {total} cases\n")
        self.assertEqual(result["counts"], {"accept": delegation["allow"],
                                            "reject": delegation["deny"]})
        self.assertEqual(result["total"], total)
        registration = manifest_counts(G.REGISTRATION)
        total = registration["registration_credit"] + registration["no_registration_credit"]
        result = aggregate(G.REGISTRATION, f"CLASSIFICATION_PASS {total} generated cases; ok\n")
        self.assertEqual(result["total"], total)
        with self.assertRaises(SystemExit):
            aggregate(G.REGISTRATION, f"CLASSIFICATION_PASS {total + 1} generated cases; ok\n")

    def test_the_scitt_line_reads_three_counts(self) -> None:
        result = aggregate(G.SCITT, "OK 3 accept, 4 reject, 5 indeterminate, signed\n")
        self.assertEqual(result["counts"], {"accept": 3, "reject": 4, "indeterminate": 5})
        self.assertEqual(result["total"], 12)
        with self.assertRaises(SystemExit):
            aggregate(G.SCITT, "OK 3 accept, 4 reject, indeterminate, signed\n")


if __name__ == "__main__":
    unittest.main()
