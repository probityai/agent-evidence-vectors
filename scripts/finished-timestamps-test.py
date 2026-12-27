#!/usr/bin/env python3
"""Tests for scripts/finished-timestamps.py: what it keeps, and what it refuses to keep.

Each case runs the real script in a throwaway repository with real tags. `ots` is a
stand-in that reads a one-line proof ("<digest> <heights> <answer>"), so no case
depends on a calendar or claims anything about a real proof.
"""

from __future__ import annotations

import base64
import hashlib
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

SCRIPT = Path(__file__).with_name("finished-timestamps.py")
NAME = "CORPUS-DIGESTS.txt.sig.ots"
KEPT = "release/timestamps"

OTS = """#!/usr/bin/env python3
import sys
from pathlib import Path
command, path = sys.argv[1], Path(sys.argv[2])
digest, heights, answer = path.read_text().split()
if command == "info":
    print(f"File sha256 hash: {digest}")
    for height in filter(None, heights.strip("-").split(",")):
        print(f"    verify BitcoinBlockHeaderAttestation({height})")
elif answer == "finishes":
    path.write_text(f"{digest} 900001 {answer}")
else:
    print({"pending": "Calendar x: Pending confirmation in Bitcoin blockchain",
           "down": "Calendar x: Connection refused"}[answer], file=sys.stderr)
    raise SystemExit(1)
"""


class FinishedTimestamps(unittest.TestCase):
    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.base = Path(temporary.name)
        self.repo = self.base / "repo"
        (self.repo / "scripts").mkdir(parents=True)
        shutil.copyfile(SCRIPT, self.repo / "scripts" / SCRIPT.name)
        tools = self.base / "tools"
        tools.mkdir()
        (tools / "ots").write_text(OTS)
        (tools / "ots").chmod(0o755)
        self.environment = {**os.environ, "PATH": f"{tools}{os.pathsep}{os.environ['PATH']}"}
        self.out = self.base / "out"
        self.git("init", "-q")

    def git(self, *args: str) -> None:
        identity = (
            "-c",
            "user.name=fixture",
            "-c",
            "user.email=fixture@example.invalid",
            "-c",
            "commit.gpgsign=false",
        )
        subprocess.run(
            ["git", "-C", str(self.repo), *identity, *args], check=True, capture_output=True
        )

    def release(self, tag: str, answer: str, heights: str = "-") -> str:
        """Tag a release whose proof covers its signature; return the signature's digest."""
        raw = f"signature of {tag}".encode()
        digest = hashlib.sha256(raw).hexdigest()
        release = self.repo / "release"
        release.mkdir(exist_ok=True)
        (release / "CORPUS-DIGESTS.txt.sig").write_bytes(base64.b64encode(raw))
        (release / NAME).write_text(f"{digest} {heights} {answer}")
        self.git("add", ".")
        self.git("commit", "-qm", tag)
        self.git("tag", tag)
        return digest

    def run_script(self, *args: str) -> subprocess.CompletedProcess[str]:
        script = self.repo / "scripts" / SCRIPT.name
        return subprocess.run(
            [sys.executable, str(script), *args],
            env=self.environment,
            capture_output=True,
            text=True,
            check=False,
        )

    def keep(self, tag: str, content: str, root: Path | None = None) -> Path:
        path = (root or self.repo / KEPT) / tag / NAME
        path.parent.mkdir(parents=True)
        path.write_text(content)
        return path

    def refuses(self, done: subprocess.CompletedProcess[str], reason: str, code: int = 1) -> None:
        self.assertEqual(done.returncode, code, done.stdout + done.stderr)
        self.assertIn(reason, done.stderr)

    def test_fetch_keeps_what_finished_and_names_what_did_not(self) -> None:
        self.release("v0.1.0", "pending", heights="800000")
        self.release("v0.2.0", "finishes")
        self.release("v0.10.0", "pending")
        self.release("part-v0.3.0", "finishes")
        done = self.run_script("fetch", str(self.out))
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual([p.parent.name for p in self.out.rglob(NAME)], ["v0.2.0"])
        self.assertIn("v0.2.0: finished, names Bitcoin block 900001", done.stdout)
        self.assertIn("v0.10.0: pending", done.stdout)
        self.assertNotIn("v0.1.0", done.stdout)

    def test_fetch_keeps_the_finished_ones_when_no_calendar_answers_for_another(self) -> None:
        self.release("v0.1.0", "down")
        self.release("v0.2.0", "finishes")
        self.refuses(self.run_script("fetch", str(self.out)), "nothing learned about v0.1.0;")
        self.assertTrue((self.out / "v0.2.0" / NAME).is_file())

    def test_fetch_goes_past_a_release_whose_own_proof_is_unreadable(self) -> None:
        self.release("v0.1.0", "finishes")
        (self.repo / "release" / NAME).write_text(f"{'0' * 64} - finishes")
        self.git("commit", "-qam", "damaged")
        self.git("tag", "-f", "v0.1.0")
        self.release("v0.2.0", "finishes")
        done = self.run_script("fetch", str(self.out))
        self.refuses(done, "nothing learned about v0.1.0;")
        self.assertIn("v0.1.0: refused: the proof is over other bytes", done.stdout)
        self.assertTrue((self.out / "v0.2.0" / NAME).is_file())

    def test_fetch_skips_a_release_already_kept(self) -> None:
        digest = self.release("v0.1.0", "finishes")
        self.keep("v0.1.0", f"{digest} 900001 finishes")
        self.assertEqual(self.run_script("fetch", str(self.out)).returncode, 0)
        self.assertFalse(self.out.exists())

    def test_add_then_check_then_status(self) -> None:
        self.release("v0.1.0", "finishes")
        self.release("v0.2.0", "pending")
        self.run_script("fetch", str(self.out))
        self.assertEqual(self.run_script("add", str(self.out)).returncode, 0)
        self.assertEqual(self.run_script("check").returncode, 0)
        status = self.run_script("status").stdout.splitlines()
        self.assertEqual(
            status, [f"v0.1.0: names Bitcoin block 900001, in {KEPT}/v0.1.0", "v0.2.0: pending"]
        )

    def test_add_never_replaces_a_kept_proof_and_then_adds_nothing(self) -> None:
        kept = self.keep("v0.2.0", "kept")
        self.keep("v0.1.0", "new", self.out)
        self.keep("v0.2.0", "other", self.out)
        self.refuses(self.run_script("add", str(self.out)), "never replaced")
        self.assertEqual(kept.read_text(), "kept")
        self.assertFalse((self.repo / KEPT / "v0.1.0").exists())

    def test_add_refuses_any_other_path(self) -> None:
        for relative in ("v0.1.0/other.ots", f"latest/{NAME}", f"v0.1.0/deep/{NAME}", NAME):
            with self.subTest(path=relative):
                source = self.base / hashlib.sha256(relative.encode()).hexdigest()
                (source / relative).parent.mkdir(parents=True)
                (source / relative).write_text("x")
                self.refuses(self.run_script("add", str(source)), "not <release tag>/")
        link = self.base / "link"
        (link / "v0.1.0").mkdir(parents=True)
        (link / "v0.1.0" / NAME).symlink_to(SCRIPT)
        self.refuses(self.run_script("add", str(link)), "a symlink")
        self.assertFalse((self.repo / KEPT).exists())

    def test_check_refuses_what_is_not_a_finished_proof_of_its_tag(self) -> None:
        digest = self.release("v0.1.0", "pending")
        for content, reason in (
            (f"{digest} - pending", "still pending"),
            (f"{'0' * 64} 900001 finishes", "other bytes"),
        ):
            with self.subTest(reason=reason):
                shutil.rmtree(self.repo / KEPT, ignore_errors=True)
                self.keep("v0.1.0", content)
                self.refuses(self.run_script("check"), reason)

    def test_check_refuses_a_stray_file(self) -> None:
        self.release("v0.1.0", "pending")
        (self.repo / KEPT).mkdir(parents=True)
        (self.repo / KEPT / "notes.txt").write_text("x")
        self.refuses(self.run_script("check"), "not a regular file at")

    def test_an_absent_tag_or_tool_is_not_a_pass(self) -> None:
        digest = self.release("v0.1.0", "pending")
        self.keep("v0.9.0", f"{digest} 900001 finishes")
        self.refuses(self.run_script("check"), "v0.9.0: no tag of that name", code=2)
        self.git("tag", "-d", "v0.1.0")
        self.refuses(self.run_script("fetch", str(self.out)), "no release tag with a proof", code=2)
        shutil.rmtree(self.repo / KEPT)
        self.keep("v0.1.0", f"{digest} 900001 finishes")
        self.git("tag", "v0.1.0")
        only_git = self.base / "only-git"
        only_git.mkdir()
        git = shutil.which("git")
        assert git is not None
        (only_git / "git").symlink_to(git)
        self.environment["PATH"] = str(only_git)
        self.refuses(self.run_script("check"), "ots is not on PATH", code=2)


if __name__ == "__main__":
    unittest.main()
