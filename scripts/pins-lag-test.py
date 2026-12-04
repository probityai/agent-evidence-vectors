#!/usr/bin/env python3
"""Tests for scripts/pins-lag.py, against a throwaway git repository and a fake releases API."""

from __future__ import annotations

import importlib.util
import subprocess
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
spec = importlib.util.spec_from_file_location("pins_lag", HERE / "pins-lag.py")
assert spec is not None and spec.loader is not None
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)

GRACE = timedelta(hours=24)
NOW = datetime(2026, 12, 5, 12, 0, tzinfo=timezone.utc)


def git(root: Path, *args: str) -> None:
    subprocess.run(
        ["git", "-C", str(root), "-c", "user.email=t@example.invalid", "-c", "user.name=t",
         "-c", "commit.gpgSign=false", "-c", "tag.gpgSign=false", *args],
        capture_output=True, text=True, check=True,
    )  # fmt: skip


def citation(version: str) -> str:
    return f"version: {version}\npreferred-citation:\n  type: software\n  version: {version}\n"


class PinsLagTest(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        git(self.root, "init", "-q")
        (self.root / "CITATION.cff").write_text(citation("0.39.0"))
        git(self.root, "add", "-A")
        git(self.root, "commit", "-q", "-m", "release 0.39.0")
        git(self.root, "tag", "-a", "v0.39.0", "-m", "published")
        git(self.root, "commit", "-q", "--allow-empty", "-m", "cut 0.40.0")
        git(self.root, "tag", "-a", "v0.40.0", "-m", "cut")
        git(self.root, "commit", "-q", "--allow-empty", "-m", "an unrelated change")

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def run_judge(self, state: str, detail: str = "") -> tuple[int, str]:
        return mod.judge(self.root, "o/r", GRACE, lambda repo, tag: (state, detail), NOW)

    def test_an_unpublished_release_never_fails(self) -> None:
        code, line = self.run_judge(mod.UNPUBLISHED)
        self.assertEqual(code, 0)
        self.assertIn("no published release yet", line)

    def test_a_release_published_inside_the_grace_passes(self) -> None:
        when = (NOW - timedelta(hours=3)).isoformat().replace("+00:00", "Z")
        self.assertEqual(self.run_judge(mod.PUBLISHED, when)[0], 0)

    def test_a_release_published_past_the_grace_fails_while_the_pins_lag(self) -> None:
        when = (NOW - timedelta(hours=30)).isoformat().replace("+00:00", "Z")
        code, line = self.run_judge(mod.PUBLISHED, when)
        self.assertEqual(code, 1)
        self.assertIn("still name v0.39.0", line)

    def test_an_unread_release_is_not_a_pass(self) -> None:
        code, line = self.run_judge(mod.UNREAD, "HTTP 403")
        self.assertEqual(code, 2)
        self.assertIn("nothing was judged", line)

    def test_pins_that_follow_the_newest_tag_pass_without_a_read(self) -> None:
        (self.root / "CITATION.cff").write_text(citation("0.40.0"))

        def refuse(repo: str, tag: str) -> tuple[str, str]:
            raise AssertionError("the releases API was read though nothing lags")

        self.assertEqual(mod.judge(self.root, "o/r", GRACE, refuse, NOW)[0], 0)

    def test_a_checkout_without_tags_is_not_judged(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            git(Path(raw), "init", "-q")
            (Path(raw) / "CITATION.cff").write_text(citation("0.1.0"))
            self.assertEqual(mod.judge(Path(raw), "o/r", GRACE, fetch_unused, NOW)[0], 2)


def fetch_unused(repo: str, tag: str) -> tuple[str, str]:
    raise AssertionError("no read expected")


if __name__ == "__main__":
    unittest.main()
