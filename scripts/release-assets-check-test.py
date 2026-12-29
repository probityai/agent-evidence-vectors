#!/usr/bin/env python3
"""Tests for the check of the files attached to a corpus GitHub release.

A release once carried the signature and timestamps of an earlier release beside
the current digest list. The tag tree was correct, so every check that read the
checkout passed. These cases therefore read what is ATTACHED:

1. scripts/release-assets-check.py against a directory of downloaded assets, one
   case per way the four files can be wrong.
2. The two publish steps of release.yml, run as written with a stand-in `gh` that
   keeps a release on disk: nothing is uploaded to a registry, and no draft is
   published, unless the attached files verify.

The files under release/ on a branch are signed only when a release is cut, so the
fixture signs its own list with a throwaway key, stamps it with a throwaway
timestamp authority and writes a pending OpenTimestamps proof. `cosign`,
`openssl` and `ots` must be present; a missing one fails the run.

Usage: uv run --locked --extra dev --with opentimestamps-client==0.7.2 \
           python scripts/release-assets-check-test.py
Exit 0 when every case holds; 1 otherwise.
"""

from __future__ import annotations

import atexit
import base64
import functools
import hashlib
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any

import yaml
from _workflow_test_fixture import fixture_git

REPO_ROOT = Path(__file__).resolve().parent.parent
CHECK = REPO_ROOT / "scripts" / "release-assets-check.py"
WORKFLOW = REPO_ROOT / ".github" / "workflows" / "release.yml"

LIST = "CORPUS-DIGESTS.txt"
SIG = "CORPUS-DIGESTS.txt.sig"
TSR = "CORPUS-DIGESTS.txt.sig.tsr"
OTS = "CORPUS-DIGESTS.txt.sig.ots"
ASSETS = (LIST, SIG, TSR, OTS)
TAG = "v0.0.0-assets-test"

#: What the two steps and the check read from the tree, beside the signed files.
TREE = (
    "scripts/release-assets-check.py",
    "scripts/release-gate.py",
    "scripts/release-timestamps.sh",
    "scripts/fetch-retry.sh",
    *(f"scripts/{path.name}" for path in (REPO_ROOT / "scripts").glob("_*.py")),
)

#: A pending OpenTimestamps proof: header, SHA-256, the digest, one calendar.
OTS_HEADER = bytes.fromhex("004f70656e54696d657374616d7073000050726f6f6600bf89e2e884e892940108")
OTS_PENDING = bytes.fromhex("0083dfe30d2ef90c8e")
CALENDAR = b"https://calendar.invalid"

TSA_CONFIG = """
[tsa]
default_tsa = test
[test]
serial = {dir}/serial
signer_digest = sha256
default_policy = 1.2.3.4
digests = sha256
[ext]
extendedKeyUsage = critical,timeStamping
basicConstraints = CA:false
"""


def openssl(*args: str) -> None:
    subprocess.run(["openssl", *args], check=True, capture_output=True)


def sign_release(tree: Path, work: Path, listed: str = "vectors/a.json") -> None:
    """A digest list with its key, signature, token, pinned root and proof.

    A second call with the same work directory signs with the same key and
    authority, which is what an earlier release of this repository looks like.
    """
    release, spec = tree / "release", tree / "spec"
    release.mkdir(parents=True)
    spec.mkdir()
    (release / LIST).write_bytes(b"0" * 64 + f"  {listed}\n".encode())
    key, raw = work / "key.pem", work / "signature.raw"
    root, root_cert, tsa_key, tsa_csr, tsa = (
        work / n for n in ("root.key", "root.pem", "tsa.key", "tsa.csr", "tsa.pem")
    )
    config = work / "tsa.cnf"
    if not key.exists():
        openssl("genpkey", "-algorithm", "ed25519", "-out", str(key))
        config.write_text(TSA_CONFIG.format(dir=work), encoding="utf-8")
        (work / "serial").write_text("01\n", encoding="utf-8")
        openssl(
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-days",
            "2",
            "-subj",
            "/CN=test root",
            "-keyout",
            str(root),
            "-out",
            str(root_cert),
        )
        openssl(
            "req",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-subj",
            "/CN=test tsa",
            "-keyout",
            str(tsa_key),
            "-out",
            str(tsa_csr),
        )
        openssl(
            "x509",
            "-req",
            "-in",
            str(tsa_csr),
            "-CA",
            str(root_cert),
            "-CAkey",
            str(root),
            "-set_serial",
            "2",
            "-days",
            "2",
            "-extfile",
            str(config),
            "-extensions",
            "ext",
            "-out",
            str(tsa),
        )
    shutil.copy(root_cert, spec / "tsa-roots.pem")
    openssl("pkey", "-in", str(key), "-pubout", "-out", str(release / "cosign.pub"))
    openssl(
        "pkeyutl",
        "-sign",
        "-rawin",
        "-inkey",
        str(key),
        "-in",
        str(release / LIST),
        "-out",
        str(raw),
    )
    (release / SIG).write_bytes(base64.b64encode(raw.read_bytes()))
    query = work / "request.tsq"
    openssl("ts", "-query", "-data", str(raw), "-sha256", "-cert", "-out", str(query))
    openssl(
        "ts",
        "-reply",
        "-config",
        str(config),
        "-queryfile",
        str(query),
        "-signer",
        str(tsa),
        "-inkey",
        str(tsa_key),
        "-out",
        str(release / TSR),
    )
    pending = bytes([len(CALENDAR)]) + CALENDAR
    (release / OTS).write_bytes(
        OTS_HEADER
        + hashlib.sha256(raw.read_bytes()).digest()
        + OTS_PENDING
        + bytes([len(pending)])
        + pending
    )


#: A stand-in for `gh release`: one release, kept in $GH_STATE.
FAKE_GH = """#!/usr/bin/env python3
import os, pathlib, shutil, sys
state = pathlib.Path(os.environ["GH_STATE"])
args = sys.argv[1:]
assert args[0] == "release", args
verb, rest = args[1], args[3:]
with open(state / "calls", "a") as log:
    log.write(" ".join(args[1:]) + "\\n")
files = [a for a in rest if a.startswith("release/")]
exists = (state / "assets").is_dir()
if verb == "view":
    if not exists:
        sys.exit("release not found")
    print("true" if (state / "draft").exists() else "false")
elif verb in ("create", "upload"):
    if verb == "create":
        if exists:
            sys.exit("already_exists")
        (state / "assets").mkdir()
        if "--draft" in rest:
            (state / "draft").touch()
    for name in files:
        shutil.copy(name, state / "assets")
elif verb == "download":
    out = pathlib.Path(rest[rest.index("--dir") + 1])
    out.mkdir(parents=True, exist_ok=True)
    for path in (state / "assets").iterdir():
        shutil.copy(path, out)
elif verb == "edit":
    if "--draft=false" in rest:
        (state / "draft").unlink(missing_ok=True)
else:
    sys.exit("unknown verb " + verb)
"""


@functools.cache
def signed() -> Path:
    """The current release and an earlier one, signed once for the whole run."""
    base = Path(tempfile.mkdtemp(prefix="release-assets-"))
    atexit.register(shutil.rmtree, base, ignore_errors=True)
    (base / "work").mkdir()
    sign_release(base / "current", base / "work")
    sign_release(base / "earlier", base / "work", "vectors/earlier.json")
    return base


def copy_tree(to: Path) -> Path:
    for rel in TREE:
        target = to / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy(REPO_ROOT / rel, target)
    for part in ("release", "spec"):
        shutil.copytree(signed() / "current" / part, to / part)
    return to


def other_signature() -> bytes:
    """A well-formed signature that is not over this list."""
    return base64.b64encode(os.urandom(64))


def flip(path: Path, offset: int) -> None:
    data = bytearray(path.read_bytes())
    data[offset] ^= 0x01
    path.write_bytes(bytes(data))


def attach_earlier_release(assets: Path) -> None:
    """All four files of an earlier release: consistent, and not this one."""
    for name in ASSETS:
        shutil.copy(signed() / "earlier" / "release" / name, assets / name)


NOT_THIS_LIST = f"is not release/{LIST}"
BAD_SIGNATURE = f"attached {SIG}: the signature"

#: name of the case -> (what the message must say, how the attached files go wrong)
BAD: dict[str, tuple[str, Any]] = {
    "signature of another list": (
        BAD_SIGNATURE,
        lambda d: (d / SIG).write_bytes(other_signature()),
    ),
    "timestamp token over other bytes": ("time evidence", lambda d: flip(d / TSR, -1)),
    "proof over another signature": ("time evidence", lambda d: flip(d / OTS, 40)),
    "digest list of another release": (NOT_THIS_LIST, lambda d: (d / LIST).write_bytes(b"x\n")),
    "every file of an earlier release": (NOT_THIS_LIST, attach_earlier_release),
    **{
        f"{name} not attached": (
            f"not attached to the release: {name}\n",
            lambda d, name=name: (d / name).unlink(),
        )
        for name in ASSETS
    },
}


class CheckerTest(unittest.TestCase):
    def check(
        self, mutate: Any = None, *, committed: bytes | None = None
    ) -> subprocess.CompletedProcess[str]:
        with tempfile.TemporaryDirectory() as tmp:
            root = copy_tree(Path(tmp) / "tree")
            if committed:
                (root / "release" / SIG).write_bytes(committed)
            assets = Path(tmp) / "assets"
            assets.mkdir()
            for name in ASSETS:
                shutil.copy(root / "release" / name, assets / name)
            if mutate:
                mutate(assets)
            return subprocess.run(
                [sys.executable, str(CHECK), "--assets", str(assets), "--root", str(root)],
                capture_output=True,
                text=True,
                check=False,
            )

    def test_the_signed_files_pass(self) -> None:
        done = self.check()
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)

    def test_each_wrong_attachment_is_refused_and_named(self) -> None:
        for case, (named, mutate) in BAD.items():
            with self.subTest(case=case):
                done = self.check(mutate)
                self.assertEqual(done.returncode, 1, done.stdout + done.stderr)
                self.assertIn(named, done.stderr)

    def test_agreeing_with_the_tree_is_not_verifying(self) -> None:
        done = self.check(committed=other_signature())
        self.assertEqual(done.returncode, 1, done.stdout + done.stderr)
        self.assertIn(BAD_SIGNATURE, done.stderr)


def publish_steps() -> list[dict[str, Any]]:
    return yaml.safe_load(WORKFLOW.read_text(encoding="utf-8"))["jobs"]["publish"]["steps"]


def step(identifier: str) -> dict[str, Any]:
    found = [s for s in publish_steps() if s.get("id") == identifier]
    if len(found) != 1:
        raise AssertionError(f"publish has {len(found)} steps with id {identifier!r}, want 1")
    return found[0]


class WorkflowTest(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        base = Path(tmp.name)
        self.root = copy_tree(base / "tree")
        fixture_git(self.root, "init", "--quiet")
        self.state = base / "state"
        self.state.mkdir()
        (base / "bin").mkdir()
        (base / "bin" / "gh").write_text(FAKE_GH, encoding="utf-8")
        (base / "bin" / "gh").chmod(0o755)
        (base / "runner").mkdir()
        self.env = {
            **os.environ,
            "PATH": f"{base / 'bin'}{os.pathsep}{os.environ['PATH']}",
            "GH_STATE": str(self.state),
            "GITHUB_REF_NAME": TAG,
            "RUNNER_TEMP": str(base / "runner"),
        }

    def run_step(self, identifier: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            ["bash", "--noprofile", "--norc", "-e", "-c", step(identifier)["run"]],
            cwd=self.root,
            env=self.env,
            capture_output=True,
            text=True,
            check=False,
        )

    def release(self, *, draft: bool, signature: bytes | None = None) -> None:
        (self.state / "assets").mkdir()
        for name in ASSETS:
            shutil.copy(self.root / "release" / name, self.state / "assets" / name)
        if signature:
            (self.state / "assets" / SIG).write_bytes(signature)
        if draft:
            (self.state / "draft").touch()

    def calls(self) -> str:
        log = self.state / "calls"
        return log.read_text(encoding="utf-8") if log.exists() else ""

    def assert_ok(self, done: subprocess.CompletedProcess[str]) -> None:
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)

    def assert_refused(self, done: subprocess.CompletedProcess[str]) -> None:
        self.assertNotEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertIn(SIG, done.stderr)

    def test_a_new_release_is_staged_as_a_draft_then_published(self) -> None:
        self.assert_ok(self.run_step("release-assets"))
        self.assertTrue((self.state / "draft").exists(), "staged release is not a draft")
        self.assertIn("download", self.calls())
        self.assert_ok(self.run_step("release-publish"))
        self.assertFalse((self.state / "draft").exists())

    def test_a_published_release_with_a_wrong_signature_stops_the_job(self) -> None:
        wrong = other_signature()
        self.release(draft=False, signature=wrong)
        self.assert_refused(self.run_step("release-assets"))
        self.assertEqual((self.state / "assets" / SIG).read_bytes(), wrong, "overwritten")

    def test_a_leftover_draft_takes_the_files_of_this_checkout(self) -> None:
        self.release(draft=True, signature=other_signature())
        self.assert_ok(self.run_step("release-assets"))

    def test_a_draft_that_turned_wrong_is_not_published(self) -> None:
        self.release(draft=True, signature=other_signature())
        self.assert_refused(self.run_step("release-publish"))
        self.assertTrue((self.state / "draft").exists(), "a wrong release was published")
        self.assertNotIn("--draft=false", self.calls())

    def test_a_release_changed_after_staging_is_not_published(self) -> None:
        self.assert_ok(self.run_step("release-assets"))
        (self.state / "assets" / SIG).write_bytes(other_signature())
        self.assert_refused(self.run_step("release-publish"))
        self.assertTrue((self.state / "draft").exists())

    def test_the_assets_are_checked_before_any_registry_upload(self) -> None:
        steps = publish_steps()
        staged = steps.index(step("release-assets"))
        published = steps.index(step("release-publish"))
        uploads = [
            index
            for index, s in enumerate(steps)
            if "gh-action-pypi-publish" in s.get("uses", "")
            or "publish-hf-dataset.py upload" in s.get("run", "")
        ]
        self.assertTrue(uploads, "the publish job uploads nothing")
        self.assertLess(staged, min(uploads))
        self.assertGreater(published, max(uploads))
        for identifier in ("release-assets", "release-publish"):
            self.assertNotIn("if", step(identifier))
            self.assertNotIn("continue-on-error", step(identifier))


if __name__ == "__main__":
    unittest.main()
