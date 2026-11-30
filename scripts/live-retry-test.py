#!/usr/bin/env python3
"""Hold every live read a check makes to a bounded retry that never turns into a pass.

Three things are held. The classification and the retry loop in scripts/live_retry.py;
each caller, driven end to end against a fake host that is slow once, down for good, or
answers "not found"; and a census of every place a tracked script or workflow opens a URL,
so a new bare read fails here instead of in the merge queue.

No network and no real wait.

    uv run --extra dev python scripts/live-retry-test.py
"""

from __future__ import annotations

import contextlib
import email.message
import errno
import hashlib
import http.client
import importlib.util
import io
import json
import os
import socket
import ssl
import subprocess
import sys
import tempfile
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from types import ModuleType
from typing import Any
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.append(str(ROOT / "scripts"))

import live_retry  # noqa: E402

ATTEMPTS = len(live_retry.DELAYS) + 1


def load(relative: str) -> ModuleType:
    """Import a script by its path; its own directory is importable while it loads."""
    path = ROOT / relative
    name = "live_retry_case_" + path.stem.replace("-", "_")
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.path.append(str(path.parent))
    try:
        spec.loader.exec_module(module)
    finally:
        sys.path.remove(str(path.parent))
    return module


def http_error(code: int, retry_after: str | None = None) -> urllib.error.HTTPError:
    headers = email.message.Message()
    if retry_after is not None:
        headers["Retry-After"] = retry_after
    return urllib.error.HTTPError("https://example.invalid/x", code, "status", headers, None)


class Reply:
    """A response whose body is read once; ``failure`` is raised by the read."""

    def __init__(self, body: bytes = b"", failure: BaseException | None = None) -> None:
        self.stream = io.BytesIO(body)
        self.failure = failure

    def __enter__(self) -> Reply:
        return self

    def __exit__(self, *exc: object) -> None:
        return None

    def read(self, count: int = -1) -> bytes:
        if self.failure is not None:
            raise self.failure
        return self.stream.read(count)

    def geturl(self) -> str:
        return "https://example.invalid/x"


def slow_body() -> Reply:
    """The 30 November failure: the connection opens and reading the body times out."""
    return Reply(failure=TimeoutError("The read operation timed out"))


class Host:
    """A fake urlopen: ``answer(url, n)`` gives the n-th reply, or raises, for a URL."""

    def __init__(self, answer: Any) -> None:
        self.answer = answer
        self.asked: dict[str, int] = {}

    def __call__(self, request: Any, *args: Any, **kwargs: Any) -> Reply:
        url = request if isinstance(request, str) else request.full_url
        self.asked[url] = self.asked.get(url, 0) + 1
        got = self.answer(url, self.asked[url])
        if isinstance(got, BaseException):
            raise got
        assert isinstance(got, Reply)
        return got


def slow_once(body: bytes) -> Host:
    return Host(lambda url, n: slow_body() if n == 1 else Reply(body))


def down() -> Host:
    return Host(lambda url, n: http_error(503))


def not_found() -> Host:
    return Host(lambda url, n: http_error(404))


class Case(unittest.TestCase):
    def setUp(self) -> None:
        self.waits: list[float] = []
        patcher = mock.patch.object(live_retry.time, "sleep", self.waits.append)
        patcher.start()
        self.addCleanup(patcher.stop)
        quiet = contextlib.redirect_stderr(io.StringIO())
        quiet.__enter__()
        self.addCleanup(quiet.__exit__, None, None, None)

    def served(self, host: Host) -> Any:
        return mock.patch.object(urllib.request, "urlopen", host)

    def assert_asked(self, host: Host, times: int) -> None:
        self.assertTrue(host.asked)
        self.assertEqual(set(host.asked.values()), {times}, host.asked)


class Classification(Case):
    def test_failures_a_later_attempt_can_clear(self) -> None:
        cases: list[BaseException] = [
            *(http_error(code) for code in (408, 429, 500, 502, 503, 504, 522, 599)),
            TimeoutError("timed out"),
            urllib.error.URLError(TimeoutError("timed out")),
            urllib.error.URLError(socket.gaierror(-3, "temporary failure in name resolution")),
            urllib.error.URLError(ConnectionRefusedError(111, "refused")),
            urllib.error.URLError(OSError(errno.ENETUNREACH, "network is unreachable")),
            urllib.error.URLError(ssl.SSLEOFError("eof in violation of protocol")),
            ConnectionResetError(104, "reset"),
            http.client.IncompleteRead(b"half"),
            http.client.RemoteDisconnected("closed without response"),
        ]
        for error in cases:
            with self.subTest(error=repr(error)):
                self.assertTrue(live_retry.transient(error))

    def test_every_other_failure_is_an_answer(self) -> None:
        cases: list[BaseException] = [
            *(http_error(code) for code in (301, 400, 401, 403, 404, 410, 422, 451)),
            urllib.error.URLError("unknown url type: htp"),
            urllib.error.URLError(FileNotFoundError(2, "no such file")),
            urllib.error.URLError(ssl.SSLCertVerificationError("certificate verify failed")),
            ssl.SSLCertVerificationError("certificate verify failed"),
            http.client.InvalidURL("nonnumeric port"),
            FileExistsError(17, "exists"),
            PermissionError(13, "denied"),
            OSError(errno.ENOSPC, "no space left on device"),
            ValueError("not JSON"),
            KeyError("tree"),
        ]
        for error in cases:
            with self.subTest(error=repr(error)):
                self.assertFalse(live_retry.transient(error))


class Loop(Case):
    def attempts(self, *answers: Any) -> tuple[Any, list[int]]:
        left, calls = list(answers), []

        def attempt() -> Any:
            calls.append(1)
            got = left.pop(0)
            if isinstance(got, BaseException):
                raise got
            return got

        return attempt, calls

    def test_a_transient_failure_then_an_answer(self) -> None:
        attempt, calls = self.attempts(TimeoutError(), http_error(502), "body")
        self.assertEqual(live_retry.call(attempt, "x"), "body")
        self.assertEqual((len(calls), self.waits), (3, [2.0, 5.0]))

    def test_the_last_error_is_raised_unchanged_after_the_bound(self) -> None:
        errors = [TimeoutError(f"attempt {n}") for n in range(ATTEMPTS + 1)]
        attempt, calls = self.attempts(*errors)
        with self.assertRaises(TimeoutError) as caught:
            live_retry.call(attempt, "x")
        self.assertIs(caught.exception, errors[ATTEMPTS - 1])
        self.assertEqual((len(calls), self.waits), (ATTEMPTS, list(live_retry.DELAYS)))

    def test_not_found_is_asked_once(self) -> None:
        attempt, calls = self.attempts(http_error(404), "a later answer that must not be read")
        with self.assertRaises(urllib.error.HTTPError):
            live_retry.call(attempt, "x")
        self.assertEqual((len(calls), self.waits), (1, []))

    def test_retry_after_is_honoured_and_capped(self) -> None:
        attempt, _ = self.attempts(http_error(429, "7"), http_error(503, "3600"), "body")
        live_retry.call(attempt, "x")
        self.assertEqual(self.waits, [7.0, live_retry.RETRY_AFTER_CAP_S])
        self.assertEqual(live_retry.retry_after(http_error(503, "soon")), 0.0)
        self.assertEqual(live_retry.retry_after(http_error(503, "-4")), 0.0)

    def test_no_attempt_starts_past_the_deadline(self) -> None:
        attempt, calls = self.attempts(TimeoutError(), "too late")
        with mock.patch.object(live_retry.time, "monotonic", return_value=100.0), \
                self.assertRaises(TimeoutError):
            live_retry.call(attempt, "x", deadline=101.0)
        self.assertEqual((len(calls), self.waits), (1, []))

    def test_a_timeout_while_reading_the_body_is_retried(self) -> None:
        host = slow_once(b"whole body")
        with self.served(host):
            self.assertEqual(live_retry.read("https://example.invalid/x", timeout=1), b"whole body")
        self.assert_asked(host, 2)

    def test_read_honours_the_size_limit(self) -> None:
        with self.served(Host(lambda url, n: Reply(b"0123456789"))):
            got = live_retry.read("https://example.invalid/x", timeout=1, limit=4)
        self.assertEqual(got, b"0123")


class Git(Case):
    def run_git(self, *results: tuple[int, str]) -> tuple[int, int]:
        left, calls = list(results), []

        def fake(argv: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
            calls.append(argv)
            code, said = left.pop(0)
            return subprocess.CompletedProcess(argv, code, None, said)

        with mock.patch.object(live_retry.subprocess, "run", fake):
            return live_retry.main(["git", "clone", "u", "d"]), len(calls)

    def test_a_server_error_is_retried(self) -> None:
        said = "fatal: unable to access 'u': The requested URL returned error: 503"
        self.assertEqual(self.run_git((128, said), (0, "")), (0, 2))

    def test_a_missing_repository_or_commit_is_asked_once(self) -> None:
        for said in ("remote: Repository not found.\nfatal: repository 'u' not found",
                     "fatal: remote error: upload-pack: not our ref 0000",
                     "fatal: unable to access 'u': The requested URL returned error: 403"):
            with self.subTest(said=said):
                self.assertEqual(self.run_git((128, said), (0, "")), (128, 1))

    def test_a_host_that_stays_down_still_fails(self) -> None:
        said = "fatal: unable to access 'u': Could not resolve host: github.com"
        self.assertEqual(self.run_git(*[(128, said)] * (ATTEMPTS + 1)), (128, ATTEMPTS))

    def test_a_wrong_command_line_is_refused(self) -> None:
        self.assertEqual(live_retry.main(["clone"]), 2)


class OpenCre(Case):
    checker = load("packages/vocabulary/scripts/check_opencre_links.py")

    def catalogue(self, url: str) -> Reply:
        cre = url.rsplit("/", 1)[1]
        return Reply(json.dumps({"data": {"id": cre, "doctype": "CRE", "name": "n"}}).encode())

    def run_live(self, host: Host) -> int:
        with self.served(host), contextlib.redirect_stdout(io.StringIO()):
            code: int = self.checker.main(["--live"])
        return code

    def test_every_id_slow_once_passes(self) -> None:
        host = Host(lambda url, n: slow_body() if n == 1 else self.catalogue(url))
        self.assertEqual(self.run_live(host), 0)
        self.assert_asked(host, 2)

    def test_a_catalogue_that_stays_down_is_not_checked(self) -> None:
        for host in (down(), Host(lambda url, n: slow_body())):
            self.assertEqual(self.run_live(host), 2)
            self.assert_asked(host, ATTEMPTS)

    def test_an_unknown_id_is_a_finding_on_the_first_answer(self) -> None:
        host = not_found()
        self.assertEqual(self.run_live(host), 1)
        self.assert_asked(host, 1)

    def test_a_wrong_record_and_a_refusal_are_asked_once(self) -> None:
        for answer, want in ((lambda u, n: Reply(b'{"data": {"id": "000-000"}}'), 1),
                             (lambda u, n: Reply(b"<html>"), 2),
                             (lambda u, n: http_error(403), 2)):
            host = Host(answer)
            self.assertEqual(self.run_live(host), want)
            self.assert_asked(host, 1)

    def test_a_body_cut_short_for_good_is_not_checked(self) -> None:
        host = Host(lambda url, n: Reply(failure=http.client.IncompleteRead(b"{")))
        self.assertEqual(self.run_live(host), 2)


class AimmLevels(Case):
    checker = load("packages/vocabulary/scripts/check_aimm_levels.py")
    parsed = ("v1", "a" * 40, {"corpora/x"}, set())

    def run_main(self, host: Host) -> int:
        page = mock.patch.object(self.checker, "parse", return_value=self.parsed)
        with self.served(host), page, contextlib.redirect_stdout(io.StringIO()):
            code: int = self.checker.main()
        return code

    def test_slow_once_passes(self) -> None:
        host = slow_once(b'{"tree": [{"path": "corpora/x"}]}')
        self.assertEqual(self.run_main(host), 0)
        self.assert_asked(host, 2)

    def test_down_and_not_found_are_never_a_pass(self) -> None:
        for host, times in ((down(), ATTEMPTS), (not_found(), 1)):
            self.assertEqual(self.run_main(host), 2)
            self.assert_asked(host, times)


class EngineAdvisories(Case):
    gate = load("packages/admission/scripts/engine-advisory-gate.py")

    def run_main(self, host: Host) -> int:
        pins = {variable: "1.0.0" for variable in self.gate.ENGINES}
        with self.served(host), mock.patch.dict(os.environ, pins), \
                mock.patch.object(self.gate, "load_dispositions", return_value={}), \
                mock.patch.object(sys, "argv", ["gate"]), \
                contextlib.redirect_stdout(io.StringIO()):
            code: int = self.gate.main()
        return code

    def test_slow_once_passes(self) -> None:
        host = slow_once(b"{}")
        self.assertEqual(self.run_main(host), 0)

    def test_down_and_not_found_are_never_a_pass(self) -> None:
        for host, times in ((down(), ATTEMPTS), (not_found(), 1)):
            self.assertEqual(self.run_main(host), 2)
            self.assert_asked(host, times)

    def test_an_advisory_is_never_asked_again(self) -> None:
        host = Host(lambda url, n: Reply(b'{"vulns": [{"id": "GO-1"}]}'))
        self.assertEqual(self.run_main(host), 1)
        self.assertEqual(sum(host.asked.values()), len(self.gate.ENGINES))


class PinnedFetchers(Case):
    """Each fetcher takes only the pinned bytes, so a retry cannot admit anything else."""

    BODY = b'{"canonicalCases": [], "rejectCases": []}'
    SHA = hashlib.sha256(BODY).hexdigest()

    def check(self, fetch: Any) -> None:
        host = slow_once(self.BODY)
        with self.served(host):
            fetch()
        self.assert_asked(host, 2)
        for host, times, error in ((down(), ATTEMPTS, urllib.error.HTTPError),
                                   (not_found(), 1, urllib.error.HTTPError),
                                   (Host(lambda u, n: slow_body()), ATTEMPTS, TimeoutError)):
            with self.served(host), self.assertRaises(error):
                fetch()
            self.assertEqual(next(iter(host.asked.values())), times)
        changed = Host(lambda url, n: Reply(b"other bytes"))
        with self.served(changed), self.assertRaises((Exception, SystemExit)):
            fetch()
        self.assert_asked(changed, 1)

    def scratch(self) -> Path:
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        return Path(directory.name)

    def test_signed_map_fixture(self) -> None:
        module = load("interop/agentavow-signed-map-v1/fetch_fixture.py")
        lock = json.dumps({"fixture": {"url": "https://example.invalid/f", "sha256": self.SHA}})
        root = self.scratch()
        (root / "source-lock.json").write_text(lock)
        outputs = iter(range(100))
        with mock.patch.object(module, "ROOT", root):
            self.check(lambda: module.fetch(root / f"out-{next(outputs)}"))

    def test_audit_record_reader_inputs(self) -> None:
        module = load("interop/wimse-agent-audit-record-reader-2026-10-01/fetch_inputs.py")
        pins = {"reader": {"repo": "o/r", "commit": "c", "sha256": {"f": self.SHA}}}
        with mock.patch.object(module, "PINS", pins), \
                mock.patch.object(module, "HERE", self.scratch()), \
                contextlib.redirect_stdout(io.StringIO()):
            self.check(lambda: module.fetch("reader"))

    def test_trace_anchor_sources(self) -> None:
        module = load("interop/trace-anchor-tr-anc/compare.py")
        pin = {"commit": "c", "label": "p", "sha256": {"f": self.SHA}}
        into = self.scratch()
        self.check(lambda: module.fetch(pin, {"f": "f"}, "https://github.com/o/r", into))

    def test_mcp_sdk_corpus(self) -> None:
        module = load("interop/mcp-sdks/driver.py")
        with mock.patch.object(module, "CORPUS_SHA256", self.SHA), \
                mock.patch.dict(os.environ, {"JCS_CORPUS_PATH": ""}):
            self.check(module.load_corpus)


class SelectedArchive(Case):
    consumer = load("packages/admission/consumers/policy-vocabulary/consumer.py")

    def download(self, host: Host) -> Path:
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        output = Path(directory.name) / "packet.zip"
        selected = {"archive": {"url": "https://example.invalid/p.zip", "bytes": 6}}
        with self.served(host), \
                mock.patch.object(self.consumer, "selection", return_value=selected), \
                mock.patch.object(self.consumer, "authenticate_archive"):
            try:
                self.consumer.download(output)
            except BaseException:
                self.assertFalse(output.exists(), "a failed download left bytes behind")
                raise
        return output

    def test_slow_once_leaves_the_whole_file(self) -> None:
        host = slow_once(b"native")
        self.assertEqual(self.download(host).read_bytes(), b"native")
        self.assert_asked(host, 2)

    def test_down_and_not_found_leave_nothing(self) -> None:
        for host, times in ((down(), ATTEMPTS), (not_found(), 1)):
            with self.assertRaises(urllib.error.HTTPError):
                self.download(host)
            self.assert_asked(host, times)

    def test_a_short_archive_is_asked_once(self) -> None:
        host = Host(lambda url, n: Reply(b"nat"))
        with self.assertRaises(ValueError):
            self.download(host)
        self.assert_asked(host, 1)

    def test_the_expired_budget_is_never_retried(self) -> None:
        # What the SIGALRM handler raises, however early the alarm fired.
        host = Host(lambda url, n: live_retry.BudgetExhausted("exceeded 90 seconds")
                    if n == 1 else Reply(b"native"))
        with self.assertRaises(TimeoutError):
            self.download(host)
        self.assert_asked(host, 1)

    def test_a_retry_never_starts_past_the_90_second_budget(self) -> None:
        host = Host(lambda url, n: TimeoutError("timed out"))
        clock = iter([0.0])  # the download starts at 0; every later reading is past it
        late = mock.patch.object(live_retry.time, "monotonic", lambda: next(clock, 1e12))
        with late, self.assertRaises(TimeoutError):
            self.download(host)
        self.assert_asked(host, 1)


class AppendixRerun(Case):
    rerun = load("interop/w3c-v01-appendix/rerun.py")

    def test_a_timeout_and_a_500_are_retried(self) -> None:
        answers = [slow_body(), http_error(500), Reply(b"served")]
        host = Host(lambda url, n: answers[n - 1])
        with self.served(host):
            got = self.rerun.fetch_url("https://example.invalid/x", sleep=self.waits.append)
        self.assertEqual(got, b"served")
        self.assert_asked(host, 3)


#: Every tracked non-test file that opens a URL itself, with how many places do and why
#: each is safe. A new one fails the census: read through scripts/live_retry.py, or add a
#: row here saying why a single failed read cannot fail a merge-queue job.
URL_OPENERS: dict[str, tuple[int, str]] = {
    "scripts/live_retry.py": (1, "the bounded retry itself"),
    "interop/w3c-v01-appendix/rerun.py": (1, "retries on live_retry.transient with its own waits"),
    "packages/admission/consumers/policy-vocabulary/consumer.py": (1, "inside live_retry.call"),
    "scripts/fetch-tool.py": (1, "retries, then a second route; takes only pinned bytes"),
    "actions/admission/run.py": (1, "retries transient failures, then a second route"),
    "scripts/identifier-pages-gate.py": (1, "settled_status retries transient answers"),
    ".github/workflows/ci.yml": (1, "the fail_fast watcher, which decides no verdict"),
    "scripts/merge-group-fail-fast.py": (1, "the same watcher"),
    "packages/vocabulary/scripts/validate_crosswalks.py": (1, "a failed probe only warns"),
    "scripts/archived-repo-gate.py": (1, "live only under --live, which no workflow passes"),
    "scripts/field-readiness.py": (1, "live only on a schedule or a manual run"),
    "scripts/vantage-grid-gate.py": (1, "live only under --network, which no workflow passes"),
    "scripts/airgap-bundle.py": (1, "only the lock subcommand, which no workflow runs"),
    "packages/admission/python/src/agent_evidence_admission/digest_check.py":
        (1, "shipped library; its CI tests replace urlopen"),
    "packages/admission/python/src/agent_evidence_admission/issuer_pin.py":
        (1, "shipped library; its CI tests replace urlopen"),
    "corpora/vectors-acs-core/wire-probes/acs_wire_probes.py": (2, "talks to a local server"),
    ".github/workflows/conformance.yml": (2, "mints a signing token outside the merge queue"),
    "scripts/check_uris_resolve.py": (3, "uris-network.yml, outside the merge queue"),
    "scripts/family_pin_guard.py": (1, "family-pin-guard.yml, outside the merge queue"),
    "scripts/indexnow.py": (1, "publication, outside the merge queue"),
    "scripts/publish-hf-dataset.py": (2, "publication to the dataset host, on release"),
    "scripts/refresh-badges.py": (1, "scheduled badge refresh"),
    "scripts/registry_links.py": (1, "release tooling"),
    "scripts/release_links.py": (1, "release tooling"),
    "scripts/sitemap_changed.py": (1, "publication, outside the merge queue"),
    "scripts/verify_pypi_upload.py": (1, "release tooling"),
}
_OPENS = r"urlopen\(|build_opener\("


def openers() -> dict[str, int]:
    """Lines that open a URL, per tracked Python or workflow file that is not a test."""
    done = subprocess.run(
        ["git", "-C", str(ROOT), "grep", "--cached", "-c", "-E", _OPENS, "--",
         "*.py", ".github/*.yml", ".github/*.yaml"],
        capture_output=True, text=True, check=True)
    found = {}
    for line in done.stdout.splitlines():
        path, _, count = line.rpartition(":")
        name = Path(path).name
        if "/tests/" in path or name.startswith("test_") or name.endswith(("-test.py", "_test.py")):
            continue
        found[path] = int(count)
    return found


class Census(unittest.TestCase):
    maxDiff = None

    def test_no_new_bare_read(self) -> None:
        self.assertEqual(openers(), {path: count for path, (count, _) in URL_OPENERS.items()})

    def test_every_row_says_why(self) -> None:
        for path, (_, why) in URL_OPENERS.items():
            self.assertTrue(why.strip(), path)

    def test_the_reads_the_merge_queue_makes_go_through_the_retry(self) -> None:
        for path in (".github/workflows/ci.yml",
                     "packages/vocabulary/scripts/check_opencre_links.py",
                     "packages/vocabulary/scripts/check_aimm_levels.py",
                     "packages/admission/scripts/engine-advisory-gate.py"):
            self.assertIn("live_retry.read(", (ROOT / path).read_text(encoding="utf-8"), path)


if __name__ == "__main__":
    unittest.main()
