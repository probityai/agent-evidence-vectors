#!/usr/bin/env python3
"""Hold version-pins.toml's historical exclusions to a planted stale pin.

Each exclusion in version-pins.toml names pages that record a past release as a fact. A
stale pin planted in one of them must pass `version-pins.py check`, and the same pin in a
live page must fail it; otherwise the exclusion guards nothing or the check is blind.

The checker is the single copy in probityai/.github. Set VERSION_PINS_SCRIPT to its path
(CI checks it out at the commit the workflow pins); the default is a sibling checkout.
Standard library only; run with `python3 scripts/version-pins-config-test.py`.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
import tempfile
import tomllib
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parent
SCRIPT = Path(
    os.environ.get("VERSION_PINS_SCRIPT") or REPO.parent / ".github" / "scripts" / "version-pins.py"
)
STALE = "pip install agent-evidence-vectors==0.12.0"

# (path, text) for every page the config declares historical, with one stale pin inside.
HISTORICAL = [
    ("interop/x-2026-10-01/source-lock.json", f'{{"note": "{STALE}"}}\n'),
    ("interop/w3c-v01-appendix/main.tex", f"\\providecommand{{\\aevreadrelease}}{{{STALE}}}\n"),
    ("interop/x-2026-10-01/README.md", f"Tested with `{STALE}`.\n"),
    ("docs/paper/w3c-v01/README.md", f"| Producer | `{STALE}` |\n"),
    ("docs/USED-BY.md", "| adopter | Pins `agent-evidence-vectors==0.20.0` |\n"),
    ("packages/admission/README.md", "Installed as `agent-evidence-vectors==0.30.0`.\n"),
    ("corpora/vectors-uncertain-effect/README.md", "pip install agent-evidence-vectors==0.30.0\n"),
    ("packages/vocabulary/docs/aimm-levels.md", "pip install agent-evidence-vectors==0.20.0\n"),
    (
        "docs/W3C-V01-CONFORMANCE-APPENDIX.md",
        "written by `uvx agent-evidence-vectors==0.12.0 --emit`\n",
    ),
]
LIVE = [
    ("README.md", f"Install with `{STALE}`.\n"),
    ("docs/guides/install.md", f"Install with `{STALE}`.\n"),
]


def check(files: dict[str, str]) -> subprocess.CompletedProcess[str]:
    root = Path(tempfile.mkdtemp(prefix="vectors-pins-"))
    try:
        shutil.copy(REPO / "version-pins.toml", root / "version-pins.toml")
        # Every package the config owns reads its version from a manifest of this repository.
        config = tomllib.loads((REPO / "version-pins.toml").read_text(encoding="utf-8"))
        for item in config.get("own", []):
            (root / item["manifest"]).parent.mkdir(parents=True, exist_ok=True)
            shutil.copy(REPO / item["manifest"], root / item["manifest"])
        for rel, text in files.items():
            (root / rel).parent.mkdir(parents=True, exist_ok=True)
            (root / rel).write_text(text, encoding="utf-8")
        subprocess.run(["git", "-C", str(root), "init", "-q"], check=True)
        subprocess.run(["git", "-C", str(root), "add", "-A"], check=True)
        return subprocess.run(
            [sys.executable, "-B", str(SCRIPT), "check", "--root", str(root)],
            capture_output=True,
            text=True,
            check=False,
        )
    finally:
        shutil.rmtree(root)


class HistoricalExclusions(unittest.TestCase):
    def test_the_checker_is_present(self):
        self.assertTrue(SCRIPT.is_file(), f"set VERSION_PINS_SCRIPT; {SCRIPT} is missing")

    def test_each_historical_page_may_name_an_old_release(self):
        for rel, text in HISTORICAL:
            with self.subTest(page=rel):
                done = check({rel: text})
                self.assertEqual(done.returncode, 0, done.stdout + done.stderr)

    def test_a_live_page_may_not(self):
        for rel, text in LIVE:
            with self.subTest(page=rel):
                done = check({rel: text})
                self.assertEqual(done.returncode, 1, done.stdout + done.stderr)
                self.assertIn(rel, done.stdout + done.stderr)

    def test_a_historical_page_keeps_its_pin_when_the_live_one_is_wrong(self):
        done = check({HISTORICAL[0][0]: HISTORICAL[0][1], LIVE[0][0]: LIVE[0][1]})
        self.assertEqual(done.returncode, 1)
        self.assertNotIn("source-lock.json", done.stdout + done.stderr)


class RegistryStepToken(unittest.TestCase):
    """The registry check in ci.yml reads GitHub with the workflow token, never anonymously."""

    def test_the_registry_step_carries_the_workflow_token(self):
        text = (REPO / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
        start = text.index("\n  version_pins__registry:\n")
        following = text.find("\n  ", start + 1)
        while following != -1 and text[following + 3] == " ":
            following = text.find("\n  ", following + 1)
        job = text[start:following] if following != -1 else text[start:]
        steps = job.split("\n      - ")
        registry = [s for s in steps if "actions/version-pins@" in s and "command: registry" in s]
        self.assertEqual(len(registry), 1, job)
        token = (
            r"\n        env:\n(?:          .*\n)*?          GH_TOKEN: \$\{\{ github\.token \}\}\n"
        )
        self.assertRegex(registry[0], token)


if __name__ == "__main__":
    unittest.main(verbosity=2)
