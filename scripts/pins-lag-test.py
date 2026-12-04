#!/usr/bin/env python3
"""Tests for scripts/pins-lag.py, against a throwaway git repository and a fake releases API."""

from __future__ import annotations

import importlib.util
import subprocess
import sys
import tempfile
import unittest
from datetime import UTC, datetime, timedelta
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
spec = importlib.util.spec_from_file_location("pins_lag", HERE / "pins-lag.py")
assert spec is not None and spec.loader is not None
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)

GRACE = timedelta(hours=24)
NOW = datetime(2026, 12, 5, 12, 0, tzinfo=UTC)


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

    def test_the_tagged_commit_does_not_excuse_a_release_published_past_the_grace(self) -> None:
        git(self.root, "checkout", "-q", "v0.40.0")  # HEAD is the tagged commit; the citation lags
        when = (NOW - timedelta(hours=30)).isoformat().replace("+00:00", "Z")
        self.assertEqual(self.run_judge(mod.PUBLISHED, when)[0], 1)

    def test_a_malformed_time_is_not_judged(self) -> None:
        code, line = self.run_judge(mod.PUBLISHED, "yesterday")
        self.assertEqual(code, 2)
        self.assertIn("nothing was judged", line)

    def test_a_stray_higher_tag_does_not_hide_a_published_release(self) -> None:
        git(self.root, "tag", "-a", "v0.41.0", "-m", "stray, never released")
        old = (NOW - timedelta(hours=30)).isoformat().replace("+00:00", "Z")
        answers = {"v0.41.0": (mod.UNPUBLISHED, ""), "v0.40.0": (mod.PUBLISHED, old)}
        code, line = mod.judge(self.root, "o/r", GRACE, lambda r, t: answers[t], NOW)
        self.assertEqual(code, 1, line)
        self.assertIn("v0.40.0 was published", line)

    def test_an_unread_older_tag_is_not_a_pass(self) -> None:
        git(self.root, "tag", "-a", "v0.41.0", "-m", "stray, never released")
        answers = {"v0.41.0": (mod.UNPUBLISHED, ""), "v0.40.0": (mod.UNREAD, "HTTP 403")}
        code, _ = mod.judge(self.root, "o/r", GRACE, lambda r, t: answers[t], NOW)
        self.assertEqual(code, 2)

    def test_a_lightweight_tag_is_not_a_release(self) -> None:
        git(self.root, "tag", "v9.9.9")
        asked: list[str] = []

        def fetch(repo: str, tag: str) -> tuple[str, str]:
            asked.append(tag)
            return mod.UNPUBLISHED, ""

        mod.judge(self.root, "o/r", GRACE, fetch, NOW)
        self.assertEqual(asked, ["v0.40.0"])

    def test_a_checkout_without_tags_is_not_judged(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            git(Path(raw), "init", "-q")
            (Path(raw) / "CITATION.cff").write_text(citation("0.1.0"))
            self.assertEqual(mod.judge(Path(raw), "o/r", GRACE, fetch_unused, NOW)[0], 2)


class Done:
    def __init__(self, code: int, out: str = "", err: str = "") -> None:
        self.returncode, self.stdout, self.stderr = code, out, err


class FetchReleaseTest(unittest.TestCase):
    def fetch(self, done: Done | Exception) -> tuple[str, str]:
        def run(*args: object, **kwargs: object) -> Done:
            if isinstance(done, Exception):
                raise done
            return done

        return mod.fetch_release("o/r", "v1.0.0", run)

    def test_only_a_404_or_a_draft_is_unpublished(self) -> None:
        self.assertEqual(self.fetch(Done(1, "", "gh: Not Found (HTTP 404)"))[0], mod.UNPUBLISHED)
        self.assertEqual(self.fetch(Done(0, '{"draft": true}'))[0], mod.UNPUBLISHED)

    def test_every_other_answer_is_unread(self) -> None:
        for done in (
            Done(1, "", "HTTP 403"),
            Done(1, "", "HTTP 502"),
            Done(0, "not json"),
            Done(0, "[1]"),
            Done(0, '{"published_at": null}'),
            FileNotFoundError("gh"),
        ):
            self.assertEqual(self.fetch(done)[0], mod.UNREAD, done)

    def test_a_release_with_a_time_is_published(self) -> None:
        self.assertEqual(
            self.fetch(Done(0, '{"published_at": "2026-12-04T14:56:47Z"}')),
            (mod.PUBLISHED, "2026-12-04T14:56:47Z"),
        )


def fetch_unused(repo: str, tag: str) -> tuple[str, str]:
    raise AssertionError("no read expected")


if __name__ == "__main__":
    unittest.main()
