#!/usr/bin/env python3
"""Tests for scripts/gen-offline-verify-pins.py.

The offline verification page pins a hash-locked verifier. Those pins used to be
a hand-kept file that a Dependabot pull request edited on its own, so the pins,
the page's stated version and the recorded transcripts drifted apart from
uv.lock. Each case below fails on that layout:

* the file is written from uv.lock's closure of the verifier, with every hash,
  and without the interpreter marker the lock's group carries;
* the check is red when a pin or a hash differs from what the lock writes and
  green once the file is regenerated;
* the committed file is what uv.lock writes now;
* regenerate-derived.py runs the generator, .gitattributes marks the file
  derived, and Dependabot no longer edits it;
* a pull request that changes a file the transcripts bind records them again,
  with a read-only token, and the page types no recording date of its own.

Usage: python3 scripts/gen-offline-verify-pins-test.py
"""

from __future__ import annotations

import importlib.util
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import yaml

REPO = Path(__file__).resolve().parent.parent
SCRIPT = REPO / "scripts" / "gen-offline-verify-pins.py"

PYC_TAIL = "implementation_name != 'PyPy' and platform_python_implementation != 'PyPy'"

#: What `uv export` prints for the crosscheck group, shortened to two hashes a package, plus a
#: package that the verifier does not need.
EXPORT = """\
agent-evidence-verify==0.14.0 ; python_full_version >= '3.12' \\
    --hash=sha256:aaaa \\
    --hash=sha256:bbbb
agent-evidence-vocabulary==0.9.0 ; python_full_version >= '3.12' \\
    --hash=sha256:cccc \\
    --hash=sha256:dddd
    # via agent-evidence-verify
cffi==2.1.1 ; python_full_version >= '3.12' and platform_python_implementation != 'PyPy' \\
    --hash=sha256:eeee \\
    --hash=sha256:ffff
    # via cryptography
cryptography==50.0.2 ; python_full_version >= '3.12' \\
    --hash=sha256:1111 \\
    --hash=sha256:2222
    # via agent-evidence-verify
pycparser==3.0 ; python_full_version >= '3.12' and @PYC_TAIL@ \\
    --hash=sha256:3333
    # via cffi
pyyaml==6.0.3 ; python_full_version >= '3.12' \\
    --hash=sha256:4444
    # via agent-evidence-verify
unrelated==1.0 ; python_full_version >= '3.12' \\
    --hash=sha256:9999
    # via some-other-package
""".replace("@PYC_TAIL@", PYC_TAIL)


def load():
    spec = importlib.util.spec_from_file_location("gen_offline_verify_pins", SCRIPT)
    assert spec and spec.loader, "scripts/gen-offline-verify-pins.py is missing"
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class Render(unittest.TestCase):
    def setUp(self) -> None:
        self.module = load()
        self.text = self.module.render(EXPORT)

    def test_keeps_the_verifiers_closure_and_nothing_else(self) -> None:
        names = re.findall(r"^([a-z0-9-]+)==", self.text, re.M)
        self.assertEqual(names, ["agent-evidence-verify", "agent-evidence-vocabulary", "cffi",
                                 "cryptography", "pycparser", "pyyaml"])

    def test_drops_the_groups_interpreter_marker_and_keeps_the_others(self) -> None:
        self.assertNotIn("python_full_version", self.text)
        self.assertIn("agent-evidence-verify==0.14.0 \\\n", self.text)
        self.assertIn("cffi==2.1.1 ; platform_python_implementation != 'PyPy' \\\n", self.text)
        self.assertIn("pycparser==3.0 ; implementation_name != 'PyPy' and "
                      "platform_python_implementation != 'PyPy' \\\n", self.text)

    def test_keeps_every_hash_and_names_its_source(self) -> None:
        hashes = re.findall(r"--hash=sha256:(\w+)", self.text)
        want = "aaaa bbbb cccc dddd eeee ffff 1111 2222 3333 4444".split()
        self.assertEqual(sorted(hashes), sorted(want))
        header = "# Derived from uv.lock by scripts/gen-offline-verify-pins.py"
        self.assertTrue(self.text.startswith(header))

    def test_a_lock_without_the_verifier_is_refused(self) -> None:
        with self.assertRaises(SystemExit):
            self.module.render(EXPORT.replace("agent-evidence-verify==", "other-package=="))


class Check(unittest.TestCase):
    """--check is red when the file drifts from the lock and green once it is regenerated."""

    def run_main(self, module, argv: list[str], target: Path) -> int:
        with mock.patch.object(module, "export", return_value=EXPORT), \
                mock.patch.object(module, "TARGET", target), \
                mock.patch.object(sys, "argv", ["gen-offline-verify-pins.py", *argv]), \
                mock.patch.object(module, "REPO", target.parent):
            return module.main()

    def test_red_on_a_drifted_pin_and_green_after_regenerating(self) -> None:
        module = load()
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "requirements.txt"
            self.assertEqual(self.run_main(module, [], target), 0)
            self.assertEqual(self.run_main(module, ["--check"], target), 0)
            good = target.read_text(encoding="utf-8")
            for name, drifted in {
                "a version": good.replace("cryptography==50.0.2", "cryptography==51.0.0"),
                "a hash": good.replace("sha256:1111", "sha256:0000"),
                "a dropped hash": good.replace("    --hash=sha256:1111 \\\n", ""),
                "a hand-added package": good + "extra==1.0 \\\n    --hash=sha256:7777\n",
                "an empty file": "",
            }.items():
                with self.subTest(drift=name):
                    target.write_text(drifted, encoding="utf-8")
                    self.assertEqual(self.run_main(module, ["--check"], target), 1)
                    self.assertEqual(self.run_main(module, [], target), 0)
                    self.assertEqual(self.run_main(module, ["--check"], target), 0)
                    self.assertEqual(target.read_text(encoding="utf-8"), good)

    def test_the_committed_file_is_what_uv_lock_writes_now(self) -> None:
        done = subprocess.run([sys.executable, str(SCRIPT), "--check"], cwd=REPO,
                              capture_output=True, text=True)
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)


class Wiring(unittest.TestCase):
    def test_regenerate_derived_runs_the_generator(self) -> None:
        text = (REPO / "scripts" / "regenerate-derived.py").read_text(encoding="utf-8")
        self.assertIn('"scripts/gen-offline-verify-pins.py"', text)

    def test_the_file_carries_the_derived_attribute(self) -> None:
        done = subprocess.run(["git", "-C", str(REPO), "check-attr", "derived", "--",
                               "docs/guides/offline-verify/requirements.txt"],
                              capture_output=True, text=True)
        self.assertTrue(done.stdout.strip().endswith(": derived: set"), done.stdout + done.stderr)

    def test_dependabot_no_longer_edits_the_file(self) -> None:
        text = (REPO / ".github" / "dependabot.yml").read_text(encoding="utf-8")
        prefix = "- /docs/guides/offline-verify"
        listed = [ln for ln in text.splitlines() if ln.strip().startswith(prefix)]
        self.assertEqual(listed, [])
        # One place says why the folder is not listed, so no second comment can send a
        # reader back to moving the pin by hand.
        self.assertEqual(text.count("docs/guides/offline-verify"), 1)

    def test_a_pull_request_that_moves_a_bound_file_records_the_transcripts(self) -> None:
        """The recorder is new, so a manual start alone could not run it before it lands."""
        path = REPO / ".github" / "workflows" / "offline-verify-record.yml"
        events = yaml.load(path.read_text(encoding="utf-8"), Loader=yaml.BaseLoader)["on"]
        runner = (REPO / "scripts" / "offline-verify-run.sh").read_text(encoding="utf-8")
        bound = re.search(r"cd \"\$here\" && sha256sum ([^|]+) \|", runner)
        assert bound, "scripts/offline-verify-run.sh no longer digests the page's folder"
        want = {f"docs/guides/offline-verify/{name}" for name in bound.group(1).split()}
        want |= {"scripts/offline-verify-run.sh", ".github/workflows/offline-verify-record.yml"}
        self.assertEqual(set(events["pull_request"]["paths"]), want)
        self.assertIn("workflow_dispatch", events)

    def test_the_recorder_runs_a_pull_requests_code_with_a_read_only_token(self) -> None:
        """A fork's pull request runs its own scripts here, so the job holds nothing to misuse."""
        path = REPO / ".github" / "workflows" / "offline-verify-record.yml"
        text = path.read_text(encoding="utf-8")
        doc = yaml.load(text, Loader=yaml.BaseLoader)
        self.assertEqual(set(doc["on"]), {"pull_request", "workflow_dispatch"})
        self.assertEqual(doc["permissions"], {"contents": "read"})
        self.assertNotIn("permissions", doc["jobs"]["record"])
        self.assertNotRegex(text, r"\bsecrets\b|github\.token|GITHUB_TOKEN")
        checkout = doc["jobs"]["record"]["steps"][0]
        self.assertEqual(checkout["with"]["persist-credentials"], "false")

    def test_the_page_leaves_the_recording_date_to_the_transcript(self) -> None:
        """A date typed into the page goes stale each time the transcripts are recorded again."""
        page = (REPO / "docs" / "guides" / "offline-verify.md").read_text(encoding="utf-8")
        recorded = page.split("## The recorded run", 1)[1].split("\n## ", 1)[0]
        self.assertNotRegex(recorded, r"\b20\d\d-\d\d-\d\d\b")


if __name__ == "__main__":
    unittest.main()
