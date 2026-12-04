#!/usr/bin/env python3
"""Tests for scripts/sync-install-pins.py, against a throwaway git repository."""

from __future__ import annotations

import contextlib
import importlib.util
import io
import subprocess
import sys
import tempfile
import unittest
from collections.abc import Iterator
from datetime import UTC, datetime
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
spec = importlib.util.spec_from_file_location("sync_install_pins", HERE / "sync-install-pins.py")
assert spec is not None and spec.loader is not None
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)

README = (
    "uv add agent-evidence-vectors==0.26.0 and pip install probityai==0.1.0\n"
    "go install x/cmd/aee-verify@v0.26.0\n"
    "[r](https://github.com/o/agent-evidence-vectors/releases/tag/v0.26.0)\n"
    "uses: probityai/agent-evidence-vectors@v0.22.0\n"
)
CITATION = """version: 0.26.0
date-released: "2026-10-01"
preferred-citation:
  type: software
  url: https://github.com/probityai/agent-evidence-vectors/releases/tag/v0.26.0
  version: 0.26.0
  commit: 0000000000000000000000000000000000000000
  date-released: "2026-10-01"
  identifiers:
    - type: url
      value: https://api.github.com/repos/probityai/agent-evidence-vectors/git/tags/1111111111111111111111111111111111111111
"""


def git(root: Path, *args: str) -> str:
    done = subprocess.run(
        ["git", "-C", str(root), "-c", "user.email=t@example.invalid", "-c", "user.name=t",
         "-c", "commit.gpgSign=false", "-c", "tag.gpgSign=false", *args],
        capture_output=True, text=True, check=True,
    )  # fmt: skip
    return done.stdout.strip()


class SyncTest(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        (self.root / "docs" / "guides").mkdir(parents=True)
        for rel, text in {
            "README.md": README,
            "DISTRIBUTION.md": "git checkout v0.26.0\n",
            "docs/guides/runner.md": "uses: p/agent-evidence-vectors@v0.26.0\n",
            "docs/reference/release-verification.md": "git checkout v0.26.0\n",
            "docs/reference/citing.md": "version = {0.26.0}\n",
            "CITATION.cff": CITATION,
        }.items():
            path = self.root / rel
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text)
        git(self.root, "init", "-q")
        git(self.root, "add", "-A")
        git(self.root, "commit", "-q", "-m", "release 0.30.0 source")
        git(self.root, "tag", "-a", "v0.9.0", "-m", "older")
        git(self.root, "tag", "-a", "v0.26.0", "-m", "cited")
        git(self.root, "tag", "-a", "v0.30.0", "-m", "newest")
        git(self.root, "commit", "-q", "--allow-empty", "-m", "after the release")

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_check_reports_stale_files_without_writing(self) -> None:
        stale = mod.sync(self.root, "0.30.0", apply=False)
        self.assertIn("README.md", stale)
        self.assertIn("CITATION.cff", stale)
        self.assertEqual((self.root / "README.md").read_text(), README)

    def test_apply_moves_pins_and_citation_to_the_tag(self) -> None:
        mod.sync(self.root, "0.30.0", apply=True)
        text = (self.root / "README.md").read_text()
        self.assertIn("agent-evidence-vectors==0.30.0", text)
        self.assertIn("aee-verify@v0.30.0", text)
        self.assertIn("probityai==0.1.0", text)
        self.assertIn("agent-evidence-vectors@v0.22.0", text)
        citing = self.root / "docs/reference/citing.md"
        self.assertEqual(citing.read_text(), "version = {0.30.0}\n")
        cff = (self.root / "CITATION.cff").read_text()
        commit = git(self.root, "rev-parse", "v0.30.0^{commit}")
        tag_object = git(self.root, "rev-parse", "v0.30.0")
        self.assertIn(f"  commit: {commit}", cff)
        self.assertIn(f"git/tags/{tag_object}", cff)
        self.assertIn("  version: 0.30.0", cff)

    def test_second_run_is_clean(self) -> None:
        mod.sync(self.root, "0.30.0", apply=True)
        self.assertEqual(mod.sync(self.root, "0.30.0", apply=False), [])

    def main(self, *argv: str) -> int:
        original = mod.ROOT
        mod.ROOT = self.root
        try:
            with contextlib.redirect_stdout(io.StringIO()) as out:
                code: int = mod.main(list(argv))
        finally:
            mod.ROOT = original
        self.output = out.getvalue()
        return code

    def test_check_compares_with_the_cited_release_not_the_newest_tag(self) -> None:
        # setUp's pages and citation name 0.26.0 while a newer tag v0.30.0 exists, unpublished
        # or not: --check is about agreement with the citation and passes.
        mod.sync(self.root, "0.26.0", apply=True)
        self.assertEqual(self.main("--check"), 0, self.output)
        (self.root / "DISTRIBUTION.md").write_text("git checkout v0.20.0\n")
        self.assertEqual(self.main("--check"), 1, self.output)
        self.assertIn("DISTRIBUTION.md", self.output)

    def test_the_tag_commit_is_checked_too(self) -> None:
        # A release commit whose pin names neither release: once exempt, now refused.
        mod.sync(self.root, "0.26.0", apply=True)
        (self.root / "DISTRIBUTION.md").write_text("pip install agent-evidence-vectors==0.0.1\n")
        git(self.root, "add", "-A")
        git(self.root, "commit", "-q", "-m", "release 0.31.0 whose pin names neither release")
        git(self.root, "tag", "-a", "v0.31.0", "-m", "v0.31.0")
        self.assertEqual(self.main("--check"), 1, self.output)
        self.assertIn("DISTRIBUTION.md", self.output)

    def test_check_refuses_a_citation_that_is_not_a_release(self) -> None:
        for cited in ("v0.26.0", "0.26", ""):
            text = CITATION.replace("  version: 0.26.0", f"  version: {cited}")
            (self.root / "CITATION.cff").write_text(text)
            self.assertEqual(self.main("--check"), 1, (cited, self.output))

    def test_check_without_the_cited_tag_is_not_judged(self) -> None:
        git(self.root, "tag", "-d", "v0.26.0")
        self.assertEqual(self.main("--check"), 2, self.output)
        self.assertIn("fetch the tags", self.output)

    def published(self, answer: object) -> contextlib.AbstractContextManager[None]:
        import _release_source

        @contextlib.contextmanager
        def patched() -> Iterator[None]:
            def read(*args: object, **kwargs: object) -> object:
                if isinstance(answer, BaseException):
                    raise answer
                return answer

            original = _release_source.read_published
            _release_source.read_published = read  # type: ignore[assignment]
            try:
                yield
            finally:
                _release_source.read_published = original

        return patched()

    def test_a_rewrite_moves_to_the_newest_published_release(self) -> None:
        import _release_source

        V = _release_source.Version.parse
        when = datetime(2026, 12, 4, tzinfo=UTC)
        with self.published({V("0.26.0"): when, V("0.30.0"): when}):
            self.assertEqual(self.main(), 0, self.output)
        self.assertIn("agent-evidence-vectors==0.30.0", (self.root / "README.md").read_text())
        self.assertIn("  version: 0.30.0", (self.root / "CITATION.cff").read_text())

    def test_a_rewrite_never_moves_to_an_unpublished_tag(self) -> None:
        import _release_source

        when = datetime(2026, 12, 4, tzinfo=UTC)
        with self.published({_release_source.Version.parse("0.26.0"): when}):
            self.assertEqual(self.main(), 0, self.output)
        self.assertIn("agent-evidence-vectors==0.26.0", (self.root / "README.md").read_text())

    def test_a_rewrite_refuses_a_release_with_no_local_tag(self) -> None:
        import _release_source

        when = datetime(2026, 12, 4, tzinfo=UTC)
        with self.published({_release_source.Version.parse("0.31.0"): when}):
            self.assertEqual(self.main(), 1, self.output)
        self.assertEqual((self.root / "README.md").read_text(), README)

    def test_a_rewrite_refuses_an_unread_pypi(self) -> None:
        import _release_source

        with self.published(_release_source.Unread("HTTP 503")):
            self.assertEqual(self.main(), 2, self.output)
        with self.published({}):
            self.assertEqual(self.main(), 2, self.output)
        self.assertEqual((self.root / "README.md").read_text(), README)

    def test_repo_pins_follow_the_release_they_cite(self) -> None:
        # The live pages agree with the release CITATION.cff names (the --check rule).
        import _release_source

        cited = _release_source.cited_version((mod.ROOT / "CITATION.cff").read_text())
        self.assertEqual(mod.sync(mod.ROOT, str(cited), apply=False), [])


if __name__ == "__main__":
    unittest.main()
