#!/usr/bin/env python3
"""Tests for scripts/pins-lag.py and the PyPI reader in scripts/_release_source.py.

The judge is tested against throwaway git repositories and an explicit publication map;
the reader against the captured Simple API answer (scripts/testdata/, 4 Dec 2026) and
synthetic answers. Nothing here reads the network: the CLI is tested by forcing the real
reader through a proxy that refuses, which must give exit 2.
"""

from __future__ import annotations

import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
import urllib.error
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import _release_source as rs  # noqa: E402

FIXTURE = HERE / "testdata" / "pypi-simple-agent-evidence-vectors.json"
NOW = datetime(2026, 12, 5, 12, 0, tzinfo=UTC)
V = rs.Version.parse


def git(root: Path, *args: str, date: str = "") -> str:
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    env.update({"GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull})
    if date:
        env["GIT_COMMITTER_DATE"] = date
    return subprocess.run(
        ["git", "-C", str(root), "-c", "user.email=t@example.invalid", "-c", "user.name=t",
         "-c", "commit.gpgSign=false", "-c", "tag.gpgSign=false", *args],
        capture_output=True, text=True, check=True, env=env,
    ).stdout.strip()  # fmt: skip


def citation(version: str) -> str:
    return (
        "cff-version: 1.2.0\nversion: 9.9.9\npreferred-citation:\n  type: software\n"
        f"  version: {version}\n"
    )


def repo(root: Path, tags: list[str], after: bool, cited: str = "1.0.0") -> Path:
    """One commit and one annotated tag per release, oldest first; optionally one more commit."""
    git(root, "init", "-q")
    (root / "CITATION.cff").write_text(citation(cited))
    git(root, "add", "-A")
    for tag in tags:
        git(root, "commit", "-q", "--allow-empty", "-m", f"release {tag}")
        git(root, "tag", "-a", tag, "-m", tag)
    if after:
        git(root, "commit", "-q", "--allow-empty", "-m", "after the release")
    return root


def ago(**delta: float) -> datetime:
    return NOW - timedelta(**delta)


class JudgeTest(unittest.TestCase):
    """The layouts of SPEC 1.4, oldest tag first; P published, U not on PyPI."""

    def judge(
        self, tags: list[str], after: bool, published: dict[str, datetime], cited: str = "1.0.0"
    ) -> tuple[int, str]:
        with tempfile.TemporaryDirectory() as raw:
            root = repo(Path(raw), tags, after, cited)
            answer = {V(k): v for k, v in published.items()}
            return rs.judge(root, lambda: answer, NOW)

    # Row 1 (D1): HEAD is v1.2.0's commit and the citation skips a published v1.1.0.
    def test_release_commit_skipping_a_published_release_is_refused(self) -> None:
        code, line = self.judge(
            ["v1.0.0", "v1.1.0", "v1.2.0"], False, {"1.0.0": ago(days=40), "1.1.0": ago(days=20)}
        )
        self.assertEqual(code, 1, line)
        self.assertIn("must cite v1.1.0", line)

    # Row 2 (D1): the same, v1.1.0 published an hour ago: no grace on a release commit.
    def test_release_commit_has_no_grace(self) -> None:
        code, line = self.judge(
            ["v1.0.0", "v1.1.0", "v1.2.0"], False, {"1.0.0": ago(days=40), "1.1.0": ago(hours=1)}
        )
        self.assertEqual(code, 1, line)

    # Row 3 (D1 no regression): v1.1.0 failed, the repair v1.1.1's own tag push passes.
    def test_repair_release_commit_after_a_failed_attempt_passes(self) -> None:
        code, line = self.judge(["v1.0.0", "v1.1.0", "v1.1.1"], False, {"1.0.0": ago(days=40)})
        self.assertEqual(code, 0, line)

    # Row 3 again, rerun after the repair itself is published: its own version never counts.
    def test_release_commit_rerun_after_its_own_publication_passes(self) -> None:
        published = {"1.0.0": ago(days=40), "1.1.1": ago(days=3)}
        code, line = self.judge(["v1.0.0", "v1.1.0", "v1.1.1"], False, published)
        self.assertEqual(code, 0, line)

    # Row 4 (D3): a failed attempt and an unpublished repair never block a later commit.
    def test_failed_attempt_and_pending_repair_pass(self) -> None:
        code, line = self.judge(["v1.0.0", "v1.1.0", "v1.1.1"], True, {"1.0.0": ago(days=40)})
        self.assertEqual(code, 0, line)
        self.assertIn("newest published release", line)

    # Row 5: the repair published two hours ago is inside the grace.
    def test_one_newer_release_inside_the_grace_passes(self) -> None:
        published = {"1.0.0": ago(days=40), "1.1.1": ago(hours=2)}
        code, line = self.judge(["v1.0.0", "v1.1.0", "v1.1.1"], True, published)
        self.assertEqual(code, 0, line)
        self.assertIn("GRACE", line)

    # Row 6: thirty hours is past the grace.
    def test_one_newer_release_past_the_grace_is_refused(self) -> None:
        published = {"1.0.0": ago(days=40), "1.1.1": ago(hours=30)}
        code, line = self.judge(["v1.0.0", "v1.1.0", "v1.1.1"], True, published)
        self.assertEqual(code, 1, line)
        self.assertIn("sync-install-pins.py", line)

    def test_the_grace_ends_at_exactly_24_hours(self) -> None:
        tags = ["v1.0.0", "v1.1.0"]
        inside = {"1.0.0": ago(days=40), "1.1.0": NOW - rs.GRACE + timedelta(seconds=1)}
        self.assertEqual(self.judge(tags, True, inside)[0], 0)
        at = {"1.0.0": ago(days=40), "1.1.0": NOW - rs.GRACE}
        self.assertEqual(self.judge(tags, True, at)[0], 1)

    # Row 7: two newer releases never pass, however recent.
    def test_two_newer_releases_are_refused(self) -> None:
        published = {"1.0.0": ago(days=40), "1.1.0": ago(hours=2), "1.1.1": ago(hours=1)}
        code, line = self.judge(["v1.0.0", "v1.1.0", "v1.1.1"], True, published)
        self.assertEqual(code, 1, line)
        self.assertIn("v1.1.0", line)
        self.assertIn("v1.1.1", line)

    # Row 8 (D1 control): two published releases behind, past the tags.
    def test_two_behind_off_the_release_commit_is_refused(self) -> None:
        published = {"1.0.0": ago(days=40), "1.1.0": ago(days=20), "1.2.0": ago(days=10)}
        self.assertEqual(self.judge(["v1.0.0", "v1.1.0", "v1.2.0"], True, published)[0], 1)

    # Row 9 (D3 class): a citation of a failed attempt is a citation of no release.
    def test_a_cited_unpublished_tag_is_refused(self) -> None:
        code, line = self.judge(
            ["v1.0.0", "v1.1.0", "v1.1.1"], True, {"1.0.0": ago(days=40)}, cited="1.1.0"
        )
        self.assertEqual(code, 1, line)
        self.assertIn("no published release", line)

    def test_a_higher_unpublished_tag_does_not_hide_a_published_one(self) -> None:
        published = {"1.0.0": ago(days=40), "1.1.0": ago(days=20)}
        self.assertEqual(self.judge(["v1.0.0", "v1.1.0", "v9.0.0"], True, published)[0], 1)

    def test_a_lightweight_tag_on_head_is_not_a_release_commit(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            root = repo(Path(raw), ["v1.0.0", "v1.1.0"], True)
            git(root, "tag", "v1.2.0")
            self.assertEqual(rs.own_release_versions(root), set())
            answer = {V("1.0.0"): ago(days=40), V("1.1.0"): ago(days=20)}
            self.assertEqual(rs.judge(root, lambda: answer, NOW)[0], 1)

    # L1: the tagger date is never read; the verdict is the same with it in 2030 or 2020.
    def test_the_tagger_date_does_not_change_the_verdict(self) -> None:
        for published, want in (({"1.0.0": ago(days=40)}, 0),
                                ({"1.0.0": ago(days=40), "1.1.0": ago(days=30)}, 1)):  # fmt: skip
            for date in ("2030-01-01T00:00:00+0000", "2020-01-01T00:00:00+0000"):
                with tempfile.TemporaryDirectory() as raw:
                    root = repo(Path(raw), ["v1.0.0"], False)
                    git(root, "commit", "-q", "--allow-empty", "-m", "r2")
                    git(root, "tag", "-a", "v1.1.0", "-m", "v1.1.0", date=date)
                    git(root, "commit", "-q", "--allow-empty", "-m", "after")
                    answer = {V(k): v for k, v in published.items()}
                    with self.subTest(published=published, date=date):
                        self.assertEqual(rs.judge(root, answer.copy, NOW)[0], want)

    # L2: a citation that is not X.Y.Z is refused, never read as a pass.
    def test_a_malformed_citation_is_refused(self) -> None:
        published = {"1.0.0": ago(days=40), "1.1.0": ago(days=30)}
        for cited in ("v1.0.0", "1.0", "1.0.0.0", "", "'1.0.0", "01.0.0", "1.0.0-rc1"):
            with self.subTest(cited=cited):
                code, line = self.judge(["v1.0.0", "v1.1.0"], True, published, cited=cited)
                self.assertEqual(code, 1, line)
                self.assertIn("does not name a published release", line)
        self.assertEqual(self.judge(["v1.0.0", "v1.1.0"], True, published)[0], 1)  # control
        quoted = self.judge(["v1.0.0", "v1.1.0"], True, {"1.0.0": ago(days=1)}, cited='"1.0.0"')
        self.assertEqual(quoted[0], 0, quoted[1])

    def test_a_checkout_without_the_cited_tag_is_not_judged(self) -> None:
        def unread() -> dict[rs.Version, datetime]:
            raise AssertionError("PyPI was read before the checkout was")

        with tempfile.TemporaryDirectory() as raw:
            root = repo(Path(raw), ["v1.1.0"], True)
            code, line = rs.judge(root, unread, NOW)
            self.assertEqual(code, 2, line)
            self.assertIn("fetch the tags", line)

    def test_an_unread_answer_is_not_judged(self) -> None:
        def unread() -> dict[rs.Version, datetime]:
            raise rs.Unread("HTTP 503")

        with tempfile.TemporaryDirectory() as raw:
            code, line = rs.judge(repo(Path(raw), ["v1.0.0"], True), unread, NOW)
            self.assertEqual(code, 2, line)
            self.assertIn("nothing was judged", line)


class Answer:
    def __init__(self, body: bytes, status: int = 200) -> None:
        self.status, self.body = status, body

    def read(self) -> bytes:
        return self.body

    def __enter__(self) -> Answer:
        return self

    def __exit__(self, *exc: object) -> None:
        return None


def page(files: list[dict[str, Any]], api: str = "1.4") -> bytes:
    return json.dumps({"meta": {"api-version": api}, "files": files}).encode()


def wheel(version: str, when: str = "2026-12-04T14:55:21Z", **extra: Any) -> dict[str, Any]:
    name = f"agent_evidence_vectors-{version}-py3-none-any.whl"
    return {"filename": name, "upload-time": when, "yanked": False, **extra}


class ReaderTest(unittest.TestCase):
    def read(self, answer: Answer | BaseException, attempts: list[int] | None = None) -> Any:
        def opener(request: Any, timeout: float) -> Answer:
            self.assertEqual(request.full_url, rs.SIMPLE_URL)
            self.assertEqual(request.get_header("Accept"), rs.SIMPLE_ACCEPT)
            if attempts is not None:
                attempts.append(1)
            if isinstance(answer, BaseException):
                raise answer
            return answer

        return rs.read_published(opener, sleep=lambda s: None)

    def test_the_captured_answer_gives_47_releases(self) -> None:
        found = rs.parse_simple(FIXTURE.read_bytes())
        self.assertEqual(len(found), 47)
        # The first of its two files: the wheel at 14:55:18, three seconds before the sdist.
        self.assertEqual(found[V("0.40.0")], datetime(2026, 12, 4, 14, 55, 18, 450328, UTC))
        self.assertNotIn(V("0.36.1"), found)  # a failed attempt: tagged, never on PyPI
        self.assertIn(V("0.29.0"), found)  # on PyPI with no GitHub release

    def test_a_200_answer_maps_every_release_to_its_first_upload(self) -> None:
        files = [wheel("1.0.0", "2026-01-02T00:00:00Z"), wheel("1.0.0", "2026-01-01T00:00:00Z")]
        files.append({"filename": "agent-evidence-vectors-1.1.0.tar.gz",
                      "upload-time": "2026-02-01T00:00:00+00:00", "yanked": False})  # fmt: skip
        found = self.read(Answer(page(files)))
        self.assertEqual(found, {V("1.0.0"): datetime(2026, 1, 1, tzinfo=UTC),
                                 V("1.1.0"): datetime(2026, 2, 1, tzinfo=UTC)})  # fmt: skip

    def test_a_fully_yanked_release_is_not_published(self) -> None:
        files = [wheel("1.0.0"), wheel("1.1.0", yanked=True), wheel("1.2.0", yanked="broken")]
        self.assertEqual(set(self.read(Answer(page(files)))), {V("1.0.0")})

    def test_a_partly_yanked_release_dates_from_its_other_files(self) -> None:
        files = [wheel("1.0.0", "2026-01-01T00:00:00Z", yanked=True),
                 wheel("1.0.0", "2026-01-05T00:00:00Z")]  # fmt: skip
        self.assertEqual(
            self.read(Answer(page(files))), {V("1.0.0"): datetime(2026, 1, 5, tzinfo=UTC)}
        )

    def test_pre_releases_are_ignored(self) -> None:
        files = [wheel("1.0.0"), wheel("1.1.0rc1"), wheel("1.1.0.dev2"), wheel("1.0.0.post1")]
        self.assertEqual(set(self.read(Answer(page(files)))), {V("1.0.0")})

    def test_the_filename_may_be_normalised_any_way(self) -> None:
        for name in (
            "Agent.Evidence-Vectors-1.0.0.tar.gz",
            "AGENT_EVIDENCE_VECTORS-1.0.0-py3-none-any.whl",
        ):
            files = [{"filename": name, "upload-time": "2026-01-01T00:00:00Z", "yanked": False}]
            self.assertEqual(set(self.read(Answer(page(files)))), {V("1.0.0")}, name)

    def test_every_doubt_is_unread(self) -> None:
        bad: list[Answer | BaseException] = [
            Answer(b"", 404),
            Answer(page([wheel("1.0.0")]), 203),
            urllib.error.HTTPError(rs.SIMPLE_URL, 404, "Not Found", None, io.BytesIO()),  # type: ignore[arg-type]
            urllib.error.HTTPError(rs.SIMPLE_URL, 500, "Error", None, io.BytesIO()),  # type: ignore[arg-type]
            Answer(b"<html>not json</html>"),
            Answer(b"[]"),
            Answer(page([wheel("1.0.0")], api="1.0")),
            Answer(page([wheel("1.0.0")], api="one")),
            Answer(json.dumps({"meta": {"api-version": "1.4"}}).encode()),
            Answer(page([{"filename": "agent_evidence_vectors-1.0.0.tar.gz", "yanked": False}])),
            Answer(page([wheel("1.0.0", "yesterday")])),
            Answer(page([wheel("1.0.0", "2026-01-01T00:00:00")])),
            Answer(page([wheel("1.0.0", yanked=None)])),
            Answer(
                page(
                    [
                        {
                            "filename": "something-else-1.0.0.zip",
                            "upload-time": "2026-01-01T00:00:00Z",
                        }
                    ]
                )
            ),
            Answer(page(["agent_evidence_vectors-1.0.0.tar.gz"])),  # type: ignore[list-item]
            TimeoutError("timed out"),
            urllib.error.URLError("refused"),
        ]
        for answer in bad:
            with self.subTest(answer=getattr(answer, "status", answer)):
                with self.assertRaises(rs.Unread):
                    self.read(answer)

    def test_a_network_error_is_retried_three_times_and_no_more(self) -> None:
        attempts: list[int] = []
        with self.assertRaises(rs.Unread):
            self.read(urllib.error.URLError("refused"), attempts)
        self.assertEqual(len(attempts), 3)
        attempts.clear()
        with self.assertRaises(rs.Unread):
            self.read(Answer(b"", 404), attempts)
        self.assertEqual(len(attempts), 1)


class CommandTest(unittest.TestCase):
    def test_an_unreachable_pypi_exits_2_with_nothing_judged(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            root = repo(Path(raw), ["v1.0.0"], True)
            env = {k: v for k, v in os.environ.items() if "proxy" not in k.lower()}
            env["HTTPS_PROXY"] = "http://127.0.0.1:9"
            done = subprocess.run(
                [sys.executable, "-I", str(HERE / "pins-lag.py"), "--root", str(root)],
                capture_output=True, text=True, env=env, check=False,
            )  # fmt: skip
            self.assertEqual(done.returncode, 2, done.stdout + done.stderr)
            self.assertIn("nothing was judged", done.stdout)

    def test_a_checkout_without_the_cited_tag_exits_2(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            root = repo(Path(raw), [], True)
            done = subprocess.run(
                [sys.executable, "-I", str(HERE / "pins-lag.py"), "--root", str(root)],
                capture_output=True, text=True, check=False,
            )  # fmt: skip
            self.assertEqual(done.returncode, 2, done.stdout + done.stderr)
            self.assertIn("fetch the tags", done.stdout)


if __name__ == "__main__":
    unittest.main()
