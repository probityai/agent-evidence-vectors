"""Refusal paths of the appendix harness: a pin that does not hold fails the row."""

from __future__ import annotations

import hashlib
import email.message
import http.client
import json
import socket
import ssl
import sys
import urllib.error
from pathlib import Path
from typing import Callable

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import rerun  # noqa: E402


def test_every_row_has_a_handler_messages_and_a_command() -> None:
    assert set(rerun.ROWS["rows"]) == set(rerun.HANDLERS)
    for row_id, row in rerun.ROWS["rows"].items():
        assert row["messages"], row_id
        assert row["command"], row_id
        assert row["kind"] in {"rerun", "comparison", "no-command"}, row_id


def test_every_commit_pin_is_a_full_sha() -> None:
    def walk(value: object) -> list[str]:
        if isinstance(value, dict):
            return [s for k, v in value.items() for s in
                    ([v] if k in {"commit"} and isinstance(v, str) else walk(v))]
        if isinstance(value, list):
            return [s for v in value for s in walk(v)]
        return []
    pins = walk(rerun.ROWS["rows"]) + list(rerun.ROWS["aev_tags"].values())
    pins += rerun.ROWS["rows"]["R6"]["pins"]["commits"]
    assert pins
    for pin in pins:
        assert len(pin) == 40 and int(pin, 16) >= 0, pin


def test_short_commit_is_refused(tmp_path: Path) -> None:
    with pytest.raises(rerun.Refused, match="not a full commit SHA"):
        rerun.fetch_commit("probityai/agent-evidence-vectors", "82b8bb6", tmp_path / "x",
                           tmp_path / "log.txt")


def _seed_attachment(cache: Path, name: str, data: bytes) -> None:
    path = cache / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)


def test_attachment_with_other_bytes_is_refused(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    name = "att-0063/disensor-w3c-v01-dbdb651.zip"
    _seed_attachment(tmp_path, name, b"not the posted zip")
    with pytest.raises(rerun.Refused, match="posted"):
        rerun.attachment(name, tmp_path)


def test_text_attachment_drops_only_the_archive_newline(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    body = b"v1\nv2\n"
    name = "att-9999/ids.txt"
    monkeypatch.setitem(rerun.ROWS["attachments"], name,
                        {"sha256": hashlib.sha256(body).hexdigest(), "text": True})
    _seed_attachment(tmp_path, name, body + b"\n")
    assert rerun.attachment(name, tmp_path) == body
    _seed_attachment(tmp_path, name, body + b"x\n\n")
    with pytest.raises(rerun.Refused):
        rerun.attachment(name, tmp_path)


def test_compare_trees_fails_on_a_changed_missing_or_extra_file() -> None:
    posted = {"a.json": "1", "b.json": "2", "run.json": "3"}
    allowed = {"run.json": "carries the runner"}
    assert rerun.compare_trees(posted, dict(posted), allowed)["ok"]
    assert rerun.compare_trees(posted, {**posted, "run.json": "9"}, allowed)["ok"]
    assert not rerun.compare_trees(posted, {**posted, "a.json": "9"}, allowed)["ok"]
    assert not rerun.compare_trees(posted, {"a.json": "1", "run.json": "3"}, allowed)["ok"]
    assert not rerun.compare_trees(posted, {**posted, "new.json": "4"}, allowed)["ok"]
    beside = rerun.compare_trees(posted, {**posted, "evaluation/t.json": "4"}, allowed,
                                 {"evaluation/": "traces"})
    assert beside["ok"] and beside["outside_record_set"]["files"] == 1


def test_expect_files_reports_the_observed_digest(tmp_path: Path) -> None:
    (tmp_path / "report.json").write_bytes(b"{}")
    detail = rerun.expect_files(tmp_path, {"report.json": "0" * 64})
    assert not detail["ok"]
    assert detail["files"][0]["observed"] == hashlib.sha256(b"{}").hexdigest()


def test_a_row_that_does_not_reproduce_exits_nonzero(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setitem(rerun.HANDLERS, "R1", lambda w, log, row: (False, {"observed": "x"}))
    status = rerun.rerun("R1", tmp_path / "work", tmp_path / "results")
    assert status == rerun.DIFFERS
    written = json.loads((tmp_path / "results" / "R1.json").read_text())
    assert written["status"] == "differs" and written["detail"] == {"observed": "x"}


def test_a_refused_pin_is_an_error_not_a_pass(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    def refuse(w: Path, log: Path, row: dict) -> tuple[bool, dict]:
        raise rerun.Refused("pin moved")
    monkeypatch.setitem(rerun.HANDLERS, "R15", refuse)
    assert rerun.rerun("R15", tmp_path / "work", tmp_path / "results") == rerun.ERROR


def test_unittest_summary_counts_runs_and_skips() -> None:
    assert rerun.unittest_summary("Ran 18 tests in 0.3s\n\nOK\n") == {"ran": 18, "skipped": 0, "ok": True}
    assert rerun.unittest_summary("Ran 6 tests in 0.1s\n\nOK (skipped=2)\n")["skipped"] == 2
    assert not rerun.unittest_summary("Ran 6 tests in 0.1s\n\nFAILED (failures=1)\n")["ok"]
    assert rerun.unittest_summary("no tests here")["ran"] is None


def test_attachment_url_keeps_october_default_and_reads_a_named_month() -> None:
    base = rerun.ROWS["archive"]
    assert rerun.attachment_url("att-0039/x.tar.gz") == base + "2026Oct/att-0039/x.tar.gz"
    assert rerun.attachment_url("2026Nov/att-0000/y.zip") == base + "2026Nov/att-0000/y.zip"


R8_PRINTED = """judged 169 | selected 165 {'accept': 82, 'reject': 83} | excluded families ['w3c-f-22']
numbered 96 | agree 92
  differs vb expected reject ['W3C-R-006'] reader ['accept', '-']
  differs va expected accept [] reader ['cannot-tell', '-']
unnumbered 69 | accept 23 | reject 2 | cannot-tell 44 | of which name W3C-R-016 43
"""


def test_r8_figures_reads_every_count_the_script_prints() -> None:
    got = rerun.r8_figures(R8_PRINTED)
    assert got == {"judged": 169, "selected": 165, "numbered": 96, "agree": 92,
                   "differs": ["va", "vb"],
                   "unnumbered": {"total": 69, "accept": 23, "reject": 2, "cannot-tell": 44,
                                  "cannot-tell under W3C-R-016": 43}}


def test_r8_figures_refuses_output_without_figures() -> None:
    with pytest.raises(rerun.Refused, match="no figures"):
        rerun.r8_figures("Traceback (most recent call last):\n")


def test_section10_selection_needs_report_subject_and_every_requirement_agreed() -> None:
    manifest = {"requirements": [{"id": "A", "status": "agreed"}, {"id": "P", "status": "proposed"}],
                "vectors": [{"id": "in", "subjectType": "report", "requirements": ["A"]},
                            {"id": "proposed", "subjectType": "report", "requirements": ["A", "P"]},
                            {"id": "not-report", "subjectType": "check", "requirements": ["A"]},
                            {"id": "unknown", "subjectType": "report", "requirements": ["Z"]}]}
    assert rerun.section10_selection(manifest) == {"in"}


def test_r3_v01_refuses_without_the_r3_rerun(tmp_path: Path) -> None:
    w = tmp_path / "R3-v01"
    w.mkdir()
    with pytest.raises(rerun.Refused, match="run R3 first"):
        rerun.row_r3_v01(w, w / "log.txt", rerun.ROWS["rows"]["R3-v01"])


def test_r6_v01_refuses_without_the_r6_rerun(tmp_path: Path) -> None:
    w = tmp_path / "R6-v01"
    w.mkdir()
    with pytest.raises(rerun.Refused, match="run R6 first"):
        rerun.row_r6_v01(w, w / "log.txt", rerun.ROWS["rows"]["R6-v01"])



def _recount_inputs(tmp_path: Path) -> tuple[Path, Path]:
    """Two declared checks of one seed, one of them failed by a control."""
    records = tmp_path / "records"
    records.mkdir()
    checks = [{"case": "C1", "site": "s", "check_id": "action.scope"},
              {"case": "C1", "site": "s", "check_id": "action.algorithm"}]
    (records / "run-report.json").write_text(json.dumps({"records": checks}))
    (records / "control-results.json").write_text(
        json.dumps([{"seed_record": {"case": "C1"}, "site": "s", "check_id": "action.scope"}]))
    report = tmp_path / "run-report-v01.json"
    report.write_text(json.dumps({"roll-up": {"negative-capable": {"control": {
        "checks": ["C1/s/action.scope"], "not-covered": ["C1/s/action.algorithm"]}}}}))
    return records, report


def test_r3_v01_recount_matches_the_posted_lines(tmp_path: Path) -> None:
    records, report = _recount_inputs(tmp_path)
    pin = dict(rerun.ROWS["rows"]["R3-v01"]["recount"],
               prints=["2 1 1 1 True", "True True", "{'action.algorithm': 1}"])
    detail = rerun.r3_v01_recount(Path(sys.executable), records, report, tmp_path,
                                  tmp_path / "log.txt", pin)
    assert detail["ok"], detail


def test_r3_v01_recount_fails_when_a_line_differs(tmp_path: Path) -> None:
    records, report = _recount_inputs(tmp_path)
    detail = rerun.r3_v01_recount(Path(sys.executable), records, report, tmp_path,
                                  tmp_path / "log.txt", rerun.ROWS["rows"]["R3-v01"]["recount"])
    assert not detail["ok"]
    assert detail["observed"][0] == "2 1 1 1 True"


def test_r3_v01_recount_refuses_an_edited_program(tmp_path: Path) -> None:
    records, report = _recount_inputs(tmp_path)
    pin = dict(rerun.ROWS["rows"]["R3-v01"]["recount"], sha256="0" * 64)
    with pytest.raises(rerun.Refused, match="not the pinned recount program"):
        rerun.r3_v01_recount(Path(sys.executable), records, report, tmp_path,
                             tmp_path / "log.txt", pin)


class _Response:
    def __init__(self, body: bytes) -> None:
        self.body = body

    def __enter__(self) -> "_Response":
        return self

    def __exit__(self, *exc: object) -> None:
        return None

    def read(self) -> bytes:
        return self.body


def _http_error(code: int, retry_after: str | None = None) -> urllib.error.HTTPError:
    headers = email.message.Message()
    if retry_after is not None:
        headers["Retry-After"] = retry_after
    return urllib.error.HTTPError("https://example.invalid/x", code, "status", headers, None)


def _opener(answers: list[bytes | Exception]) -> tuple[Callable[..., _Response], list[int]]:
    calls: list[int] = []

    def urlopen(request: object, timeout: float) -> _Response:
        calls.append(1)
        answer = answers.pop(0)
        if isinstance(answer, Exception):
            raise answer
        return _Response(answer)

    return urlopen, calls


def test_fetch_url_retries_429_and_503_then_returns(monkeypatch: pytest.MonkeyPatch) -> None:
    urlopen, calls = _opener([_http_error(429, "3"), _http_error(503), b"served"])
    monkeypatch.setattr(rerun.urllib.request, "urlopen", urlopen)
    waits: list[float] = []
    assert rerun.fetch_url("https://example.invalid/x", sleep=waits.append) == b"served"
    assert len(calls) == 3
    assert waits == [3.0, 4.0]


def test_fetch_url_gives_up_after_the_last_attempt(monkeypatch: pytest.MonkeyPatch) -> None:
    answers: list[bytes | Exception] = [_http_error(429) for _ in range(rerun.FETCH_ATTEMPTS)]
    urlopen, calls = _opener(answers)
    monkeypatch.setattr(rerun.urllib.request, "urlopen", urlopen)
    waits: list[float] = []
    with pytest.raises(urllib.error.HTTPError) as caught:
        rerun.fetch_url("https://example.invalid/x", sleep=waits.append)
    assert caught.value.code == 429
    assert len(calls) == rerun.FETCH_ATTEMPTS
    assert len(waits) == rerun.FETCH_ATTEMPTS - 1


def test_fetch_url_does_not_retry_a_refusal(monkeypatch: pytest.MonkeyPatch) -> None:
    urlopen, calls = _opener([_http_error(404)])
    monkeypatch.setattr(rerun.urllib.request, "urlopen", urlopen)
    with pytest.raises(urllib.error.HTTPError):
        rerun.fetch_url("https://example.invalid/x", sleep=lambda s: None)
    assert len(calls) == 1


def test_retry_after_is_capped_and_a_date_falls_back_to_backoff() -> None:
    assert rerun.retry_after_seconds("3600", 0) == rerun.FETCH_WAIT_CAP_S
    assert rerun.retry_after_seconds("Wed, 21 Oct 2026 07:28:00 GMT", 1) == 4.0
    assert rerun.retry_after_seconds(None, 0) == 2.0
    assert rerun.retry_after_seconds("-5", 2) == 8.0


#: Lines the tools print for a failed transfer; the first two are from main CI run 48148921681.
TRANSPORT_LINES = [
    "  cause: failed to lookup address information: nodename nor servname provided, or not known",
    "  cause: error sending request for url (https://files.pythonhosted.org/packages/x)",
    "error: HTTP status server error (503 Service Unavailable) for url (https://pypi.org/x)",
    "fatal: unable to access 'https://github.com/a/b.git/': Could not resolve host: github.com",
    "fatal: unable to access 'https://github.com/a/b.git/': Failed to connect to github.com port 443",
    "error: RPC failed; curl 92 HTTP/2 stream 0 was not closed cleanly",
    "fatal: unable to access 'https://github.com/a/b.git/': The requested URL returned error: 502",
    "warning: spurious network error (3 tries remaining): [6] Couldn't resolve host name",
    "dial tcp: lookup proxy.golang.org: no such host",
    "read tcp 10.0.0.1:1->10.0.0.2:443: read: connection reset by peer",
    "net/http: TLS handshake timeout",
    "urllib.error.URLError: <urlopen error [Errno -3] Temporary failure in name resolution>",
    "urllib.error.URLError: <urlopen error [Errno -2] Name or service not known>",
]
OTHER_FAILURE_LINES = [
    "  x No solution found when resolving dependencies:",
    "fatal: remote error: upload-pack: not our ref 0000000000000000000000000000000000000000",
    "fatal: unable to access 'https://github.com/a/b.git/': The requested URL returned error: 404",
    "error: HTTP status client error (404 Not Found) for url (https://pypi.org/x)",
    "AssertionError: digest differs",
    "ssl.SSLCertVerificationError: certificate verify failed",
]


def _command(tmp_path: Path, line: str, failures: int) -> list[str]:
    """A command that prints ``line`` and exits 2 for its first ``failures`` runs."""
    count = tmp_path / "count"
    code = ("import pathlib,sys\n"
            f"p = pathlib.Path({str(count)!r})\n"
            "n = int(p.read_text()) if p.exists() else 0\n"
            "p.write_text(str(n + 1))\n"
            f"if n < {failures}:\n"
            f"    print({line!r}, file=sys.stderr); sys.exit(2)\n")
    return [sys.executable, "-c", code]


def _waits(monkeypatch: pytest.MonkeyPatch) -> list[float]:
    waits: list[float] = []
    monkeypatch.setattr(rerun.time, "sleep", waits.append)
    return waits


@pytest.mark.parametrize("line", TRANSPORT_LINES)
def test_a_command_that_fails_in_transport_runs_again(
        line: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    waits = _waits(monkeypatch)
    assert rerun.run(_command(tmp_path, line, 2), tmp_path, tmp_path / "log.txt") == 0
    assert (tmp_path / "count").read_text() == "3"
    assert waits == [5.0, 15.0]


@pytest.mark.parametrize("line", OTHER_FAILURE_LINES)
def test_any_other_failure_runs_once(
        line: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    waits = _waits(monkeypatch)
    assert rerun.run(_command(tmp_path, line, 9), tmp_path, tmp_path / "log.txt") == 2
    assert (tmp_path / "count").read_text() == "1"
    assert waits == []


def test_a_transport_failure_that_stays_is_returned(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    waits = _waits(monkeypatch)
    cmd = _command(tmp_path, TRANSPORT_LINES[0], 99)
    assert rerun.run(cmd, tmp_path, tmp_path / "log.txt") == 2
    assert (tmp_path / "count").read_text() == str(len(rerun.TRANSPORT_WAITS_S) + 1)
    assert waits == list(rerun.TRANSPORT_WAITS_S)


def test_an_earlier_transport_line_in_the_log_does_not_retry_a_later_command(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    waits = _waits(monkeypatch)
    log = tmp_path / "log.txt"
    log.write_text(TRANSPORT_LINES[0] + "\n", encoding="utf-8")
    assert rerun.run(_command(tmp_path, OTHER_FAILURE_LINES[0], 9), tmp_path, log) == 2
    assert waits == []


def test_a_transport_failure_in_merged_output_is_seen(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    waits = _waits(monkeypatch)
    out = tmp_path / "out.txt"
    cmd = _command(tmp_path, TRANSPORT_LINES[1], 1)
    assert rerun.run(cmd, tmp_path, tmp_path / "log.txt", stdout=out, merge=True) == 0
    assert waits == [5.0]
    assert out.read_bytes() == b""


def test_the_matrix_runner_retries_too(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.syspath_prepend(str(Path(rerun.__file__).parent / "matrix"))
    import matrix
    waits = _waits(monkeypatch)
    cmd = _command(tmp_path, TRANSPORT_LINES[8], 1)
    assert matrix._run(cmd, tmp_path, tmp_path / "log.txt") == 0
    assert waits == [5.0]


@pytest.mark.parametrize("error", [
    urllib.error.URLError(socket.gaierror(8, "nodename nor servname provided")),
    urllib.error.URLError(ConnectionRefusedError()),
    TimeoutError(),
    ConnectionResetError(),
    http.client.IncompleteRead(b""),
])
def test_fetch_url_retries_a_transport_error(
        error: Exception, monkeypatch: pytest.MonkeyPatch) -> None:
    urlopen, calls = _opener([error, b"served"])
    monkeypatch.setattr(rerun.urllib.request, "urlopen", urlopen)
    waits: list[float] = []
    assert rerun.fetch_url("https://example.invalid/x", sleep=waits.append) == b"served"
    assert len(calls) == 2
    assert waits == [5.0]


def test_fetch_url_does_not_retry_a_certificate_failure(monkeypatch: pytest.MonkeyPatch) -> None:
    urlopen, calls = _opener([urllib.error.URLError(ssl.SSLCertVerificationError("bad"))])
    monkeypatch.setattr(rerun.urllib.request, "urlopen", urlopen)
    with pytest.raises(urllib.error.URLError):
        rerun.fetch_url("https://example.invalid/x", sleep=lambda s: None)
    assert len(calls) == 1


def test_fetch_url_gives_up_on_a_transport_error_that_stays(monkeypatch: pytest.MonkeyPatch) -> None:
    urlopen, calls = _opener([TimeoutError() for _ in range(rerun.FETCH_ATTEMPTS)])
    monkeypatch.setattr(rerun.urllib.request, "urlopen", urlopen)
    waits: list[float] = []
    with pytest.raises(TimeoutError):
        rerun.fetch_url("https://example.invalid/x", sleep=waits.append)
    assert len(calls) == rerun.FETCH_ATTEMPTS
    assert waits == list(rerun.TRANSPORT_WAITS_S)


def test_a_download_that_never_succeeds_is_a_row_error(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    def unreachable(w: Path, log: Path, row: dict[str, object]) -> tuple[bool, dict[str, object]]:
        raise urllib.error.URLError("unreachable")

    monkeypatch.setitem(rerun.HANDLERS, "R1", unreachable)
    assert rerun.rerun("R1", tmp_path / "w", tmp_path / "results") == rerun.ERROR
    recorded = json.loads((tmp_path / "results" / "R1.json").read_text(encoding="utf-8"))
    assert recorded["detail"]["failed"].startswith("URLError")
