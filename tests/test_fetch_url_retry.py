"""Tests for scripts/_fetch_retry.py and scripts/curl-retry.sh, the retry around downloads.

Both helpers hold one policy: connection faults, timeouts and HTTP 429, 500, 502, 503 and 504
are retried; every other answer is final at once; a Retry-After header is the least wait,
with up to 10 seconds of jitter on top so parallel jobs do not return together; six
attempts and 240 seconds of waiting are the bounds; the last status is what fails the run.
Every answer here comes from a server on 127.0.0.1, and no test waits.
"""

from __future__ import annotations

import http.server
import importlib.util
import os
import pathlib
import socket
import ssl
import subprocess
import threading
import urllib.error
from collections.abc import Iterator
from email.utils import formatdate
from types import ModuleType
from typing import Any

import pytest

ROOT = pathlib.Path(__file__).resolve().parent.parent
SHELL = ROOT / "scripts" / "curl-retry.sh"
BODY = b"pinned bytes\n"
RETRIED = [429, 500, 502, 503, 504]
FINAL = [400, 401, 403, 404, 410, 501]

Answer = tuple[int, dict[str, str]]


def helper() -> ModuleType:
    spec = importlib.util.spec_from_file_location("_fetch_retry", ROOT / "scripts/_fetch_retry.py")
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class Server:
    """A local server that gives the scripted answers in order, then the last one again."""

    def __init__(self) -> None:
        self.answers: list[Answer] = [(200, {})]
        self.seen = 0
        outer = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                status, headers = outer.answers[min(outer.seen, len(outer.answers) - 1)]
                outer.seen += 1
                body = BODY if status == 200 else b"no\n"
                declared = len(body) + (100 if headers.get("X-Cut") else 0)
                self.send_response(status)
                for name, value in headers.items():
                    self.send_header(name, value)
                self.send_header("Content-Length", str(declared))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args: Any) -> None:
                pass

        self.http = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.http.server_port}/file"
        threading.Thread(target=self.http.serve_forever, daemon=True).start()


@pytest.fixture
def server() -> Iterator[Server]:
    made = Server()
    yield made
    made.http.shutdown()
    made.http.server_close()


@pytest.fixture(autouse=True)
def direct(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in ("http_proxy", "https_proxy", "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY"):
        monkeypatch.delenv(name, raising=False)


def get(url: str, rand: float = 0.5) -> tuple[bytes, list[float]]:
    waits: list[float] = []
    with helper().urlopen(url, timeout=10, sleep=waits.append, rand=lambda: rand) as reply:
        return reply.read(), waits


def failing(url: str, rand: float = 0.5) -> tuple[BaseException, list[float]]:
    waits: list[float] = []
    with pytest.raises((urllib.error.URLError, OSError)) as caught:
        helper().urlopen(url, timeout=10, sleep=waits.append, rand=lambda: rand)
    return caught.value, waits


@pytest.mark.parametrize("status", RETRIED)
def test_a_busy_server_is_asked_again(server: Server, status: int) -> None:
    server.answers = [(status, {}), (200, {})]
    body, waits = get(server.url)
    assert (body, server.seen, waits) == (BODY, 2, [5.0])


@pytest.mark.parametrize("status", FINAL)
def test_any_other_status_is_final(server: Server, status: int) -> None:
    server.answers = [(status, {}), (200, {})]
    error, waits = failing(server.url)
    assert isinstance(error, urllib.error.HTTPError) and error.code == status
    assert (server.seen, waits) == (1, [])


def test_retry_after_seconds_is_the_least_wait(server: Server) -> None:
    server.answers = [(429, {"Retry-After": "7"}), (200, {})]
    assert get(server.url, rand=0.0)[1] == [7.0]
    server.seen = 0
    assert get(server.url, rand=0.5)[1] == [12.0]


def test_retry_after_date_is_the_least_wait(server: Server) -> None:
    import time

    server.answers = [(503, {"Retry-After": formatdate(time.time() + 60, usegmt=True)}), (200, {})]
    (wait,) = get(server.url)[1]
    assert 55 < wait <= 66


def test_backoff_doubles_up_to_the_cap(server: Server) -> None:
    server.answers = [(503, {})]
    error, waits = failing(server.url, rand=1.0)
    assert waits == [10.0, 20.0, 40.0, 80.0, 90.0]
    assert server.seen == 6 and sum(waits) == 240


def test_full_jitter_scales_each_wait(server: Server) -> None:
    server.answers = [(503, {})]
    assert failing(server.url, rand=0.25)[1] == [2.5, 5.0, 10.0, 20.0, 22.5]


def test_the_last_status_is_the_failure(server: Server) -> None:
    server.answers = [(503, {})] * 5 + [(502, {})]
    error, _ = failing(server.url)
    assert isinstance(error, urllib.error.HTTPError) and error.code == 502
    assert server.seen == 6


def test_a_huge_retry_after_cannot_pass_the_budget(server: Server) -> None:
    server.answers = [(503, {"Retry-After": "86400"})]
    _, waits = failing(server.url)
    assert waits == [240.0]
    assert server.seen == 2


def test_a_cut_body_is_asked_again(server: Server) -> None:
    server.answers = [(200, {"X-Cut": "1"}), (200, {})]
    body, waits = get(server.url)
    assert (body, server.seen, len(waits)) == (BODY, 2, 1)


def test_a_refused_connection_is_retried_to_the_bound() -> None:
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    _, waits = failing(f"http://127.0.0.1:{port}/file")
    assert len(waits) == 5


@pytest.mark.parametrize(
    "error",
    [TimeoutError("slow"), socket.gaierror(-3, "try again"), ConnectionResetError()],
)
def test_transport_faults_are_retried(monkeypatch: pytest.MonkeyPatch, error: OSError) -> None:
    calls: list[str] = []

    def opener(request: object, timeout: float) -> None:
        calls.append("x")
        raise urllib.error.URLError(error)

    monkeypatch.setattr("urllib.request.urlopen", opener)
    failing("https://example.invalid/x")
    assert len(calls) == 6


@pytest.mark.parametrize(
    "reason", [ssl.SSLCertVerificationError("bad"), FileNotFoundError("gone"), "unknown url type"]
)
def test_a_fault_that_cannot_pass_is_final(
    monkeypatch: pytest.MonkeyPatch, reason: object
) -> None:
    calls: list[str] = []

    def opener(request: object, timeout: float) -> None:
        calls.append("x")
        raise urllib.error.URLError(reason)  # type: ignore[arg-type]

    monkeypatch.setattr("urllib.request.urlopen", opener)
    failing("https://example.invalid/x")
    assert len(calls) == 1


def test_each_retry_is_logged_without_the_query(
    server: Server, capsys: pytest.CaptureFixture[str]
) -> None:
    server.answers = [(503, {}), (200, {})]
    get(server.url + "?sig=secret")
    line = capsys.readouterr().err
    assert server.url in line and "HTTP 503" in line and "5.0s" in line
    assert "secret" not in line


def test_the_read_limit_is_kept(server: Server) -> None:
    with helper().urlopen(server.url, timeout=10, max_bytes=3) as reply:
        assert reply.read() == BODY[:4]


def shell(
    tmp_path: pathlib.Path, args: list[str], draw: int = 32768
) -> tuple[subprocess.CompletedProcess[bytes], list[int]]:
    """Run curl-retry.sh with a sleep that only records and a fixed random draw."""
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir(exist_ok=True)
    record = tmp_path / "waits"
    record.write_text("")
    (bin_dir / "sleep").write_text(f'#!/bin/sh\necho "$1" >>"{record}"\n')
    (bin_dir / "od").write_text(f"#!/bin/sh\necho {draw}\n")
    for tool in bin_dir.iterdir():
        tool.chmod(0o755)
    env = dict(os.environ, PATH=f"{bin_dir}{os.pathsep}{os.environ['PATH']}")
    done = subprocess.run(
        ["sh", str(SHELL), *args], capture_output=True, env=env, check=False, timeout=60
    )
    return done, [int(x) for x in record.read_text().split()]


def fetch_args(server: Server, out: pathlib.Path) -> list[str]:
    return ["-sSfL", "--max-time", "10", "-o", str(out), server.url]


@pytest.mark.parametrize("status", RETRIED)
def test_shell_busy_server_is_asked_again(
    server: Server, tmp_path: pathlib.Path, status: int
) -> None:
    server.answers = [(status, {}), (200, {})]
    done, waits = shell(tmp_path, fetch_args(server, tmp_path / "out"))
    assert done.returncode == 0, done.stderr
    assert (tmp_path / "out").read_bytes() == BODY
    assert (server.seen, waits) == (2, [5])
    assert f"HTTP {status}".encode() in done.stderr and server.url.encode() in done.stderr


@pytest.mark.parametrize("status", FINAL)
def test_shell_any_other_status_is_final(
    server: Server, tmp_path: pathlib.Path, status: int
) -> None:
    server.answers = [(status, {}), (200, {})]
    done, waits = shell(tmp_path, fetch_args(server, tmp_path / "out"))
    assert done.returncode == 22
    assert (server.seen, waits) == (1, [])


def test_shell_retry_after_is_the_least_wait(server: Server, tmp_path: pathlib.Path) -> None:
    server.answers = [(429, {"Retry-After": "7"}), (200, {})]
    assert shell(tmp_path, fetch_args(server, tmp_path / "out"), draw=0)[1] == [7]
    server.seen = 0
    assert shell(tmp_path, fetch_args(server, tmp_path / "out"))[1] == [12]


def test_shell_gives_up_at_the_bound(server: Server, tmp_path: pathlib.Path) -> None:
    server.answers = [(503, {})] * 5 + [(502, {})]
    done, waits = shell(tmp_path, fetch_args(server, tmp_path / "out"), draw=65535)
    assert done.returncode == 22
    assert waits == [10, 20, 40, 80, 90]
    assert server.seen == 6
    assert b"giving up" in done.stderr and b"HTTP 502" in done.stderr.splitlines()[-1]


def test_shell_huge_retry_after_cannot_pass_the_budget(
    server: Server, tmp_path: pathlib.Path
) -> None:
    server.answers = [(503, {"Retry-After": "86400"})]
    done, waits = shell(tmp_path, fetch_args(server, tmp_path / "out"))
    assert done.returncode != 0
    assert (waits, server.seen) == ([240], 2)


def test_shell_probe_prints_only_the_final_answer(server: Server, tmp_path: pathlib.Path) -> None:
    server.answers = [(503, {}), (200, {})]
    args = ["-sS", "-o", os.devnull, "-w", "%{http_code}", server.url]
    done, _ = shell(tmp_path, args)
    assert (done.returncode, done.stdout) == (0, b"200")


def test_shell_busy_to_the_end_fails_without_dash_f(server: Server, tmp_path: pathlib.Path) -> None:
    server.answers = [(503, {})]
    done, _ = shell(tmp_path, ["-sS", "-o", os.devnull, "-w", "%{http_code}", server.url])
    assert done.returncode == 22
    assert server.seen == 6


def test_shell_keeps_the_callers_header_dump(server: Server, tmp_path: pathlib.Path) -> None:
    server.answers = [(503, {}), (200, {})]
    dump = tmp_path / "headers"
    done, _ = shell(tmp_path, ["--dump-header", str(dump), *fetch_args(server, tmp_path / "out")])
    assert done.returncode == 0
    assert dump.read_text().startswith("HTTP/1.0 200")


def test_shell_refused_connection_is_retried(tmp_path: pathlib.Path) -> None:
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    done, waits = shell(tmp_path, ["-sS", "-o", os.devnull, f"http://127.0.0.1:{port}/x"])
    assert done.returncode == 7
    assert len(waits) == 5


def test_a_body_cut_short_of_the_read_limit_is_asked_again(server: Server) -> None:
    server.answers = [(200, {"X-Cut": "1"}), (200, {})]
    waits: list[float] = []
    with helper().urlopen(server.url, timeout=10, max_bytes=1000, sleep=waits.append) as reply:
        assert reply.read() == BODY
    assert (server.seen, len(waits)) == (2, 1)


def test_shell_cut_body_is_asked_again(server: Server, tmp_path: pathlib.Path) -> None:
    server.answers = [(200, {"X-Cut": "1"}), (200, {})]
    done, waits = shell(tmp_path, fetch_args(server, tmp_path / "out"))
    assert done.returncode == 0, done.stderr
    assert (tmp_path / "out").read_bytes() == BODY
    assert (server.seen, len(waits)) == (2, 1)
