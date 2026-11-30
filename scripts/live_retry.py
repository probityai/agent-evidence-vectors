"""Bounded retry for a CI step that reads a live host.

A required check that reads a live host fails its job on one slow reply, and in the merge
queue that removes the pull request. This module asks again while the failure is one a
later attempt can clear: a timeout, a dropped or refused connection, a name that did not
resolve, a body cut short, HTTP 408, 429 or any 5xx.

It changes when a read gives up, never what the caller concludes. The last error is raised
unchanged, so a caller that could not read still fails. Every other answer is raised on the
first attempt: a 404 or another 4xx, a certificate that does not verify, a bad URL, a local
file error and a reply the caller cannot parse.

Standard library only, because several callers run before anything is installed.
"""

from __future__ import annotations

import errno
import http.client
import socket
import ssl
import subprocess
import sys
import time
import urllib.error
import urllib.request
from collections.abc import Callable, Sequence
from typing import TypeVar

# A TypeVar, not the 3.12 syntax: callers run this under whatever python3 the job has.
T = TypeVar("T")

# The waits between attempts, so a read is tried at most len(DELAYS) + 1 times.
DELAYS = (2.0, 5.0, 10.0)
# The longest wait a host's Retry-After can ask for.
RETRY_AFTER_CAP_S = 60.0
_RETRYABLE_4XX = frozenset({408, 429})
# Network errors Python raises as a plain OSError. A full disk is a plain OSError too, so
# the number decides.
_NETWORK_ERRNOS = frozenset({errno.ENETDOWN, errno.ENETUNREACH, errno.ENETRESET,
                             errno.EHOSTDOWN, errno.EHOSTUNREACH, errno.EADDRNOTAVAIL})
# What git prints for a fetch a later attempt can clear. A missing repository, ref or
# commit and a refused credential print none of these.
_GIT_TRANSIENT = (
    "the requested url returned error: 429",
    "the requested url returned error: 5",
    "could not resolve host",
    "failed to connect",
    "connection timed out",
    "connection reset",
    "operation timed out",
    "the remote end hung up unexpectedly",
    "early eof",
    "unexpected disconnect",
    "tls connection was non-properly terminated",
    "gnutls recv error",
    "ssl_error_syscall",
)


class BudgetExhausted(TimeoutError):
    """The caller's overall time budget ran out. Never retried, unlike one slow read."""


def transient(error: BaseException) -> bool:
    """Whether a later attempt can clear this failure."""
    if isinstance(error, BudgetExhausted):
        return False
    if isinstance(error, urllib.error.HTTPError):
        return error.code in _RETRYABLE_4XX or 500 <= error.code <= 599
    if isinstance(error, urllib.error.URLError):
        # The reason is the socket-level error, or a string for a URL urllib cannot open.
        reason = error.reason
        return isinstance(reason, BaseException) and transient(reason)
    if isinstance(error, ssl.SSLCertVerificationError):
        return False
    return isinstance(
        error,
        (TimeoutError, ConnectionError, socket.gaierror, ssl.SSLError,
         http.client.IncompleteRead, http.client.BadStatusLine),
    ) or (isinstance(error, OSError) and error.errno in _NETWORK_ERRNOS)


def retry_after(error: BaseException) -> float:
    """The wait in seconds a Retry-After header names, capped; 0 when it names none."""
    if not isinstance(error, urllib.error.HTTPError) or not error.headers:
        return 0.0
    try:
        named = float(str(error.headers.get("Retry-After", "")).strip())
    except ValueError:
        return 0.0
    return min(named, RETRY_AFTER_CAP_S) if named > 0 else 0.0


def call(  # noqa: UP047 - see T above
    attempt: Callable[[], T],
    what: str,
    *,
    delays: Sequence[float] = DELAYS,
    deadline: float | None = None,
    sleep: Callable[[float], None] | None = None,
) -> T:
    """Run ``attempt``, again after each wait while it fails transiently.

    ``attempt`` must hold the whole read, so that a timeout while reading the body is
    retried too. No further attempt starts at or after ``deadline``, a ``time.monotonic``
    value. The error of the last attempt is raised unchanged.
    """
    for number, delay in enumerate(delays, start=1):
        try:
            return attempt()
        except Exception as error:
            if not transient(error):
                raise
            wait = max(delay, retry_after(error))
            if deadline is not None and time.monotonic() + wait >= deadline:
                raise
            print(f"live-retry: attempt {number} of {len(delays) + 1} failed, again in "
                  f"{wait:g} s: {what}: {error}", file=sys.stderr)
            (sleep or time.sleep)(wait)
    return attempt()


def read(
    request: str | urllib.request.Request,
    *,
    timeout: float,
    limit: int | None = None,
    deadline: float | None = None,
    sleep: Callable[[float], None] | None = None,
) -> bytes:
    """The body at ``request``, at most ``limit`` bytes of it, retried as ``call`` does."""
    def attempt() -> bytes:
        with urllib.request.urlopen(request, timeout=timeout) as reply:  # noqa: S310 - caller's URL
            body: bytes = reply.read() if limit is None else reply.read(limit)
            return body

    what = request if isinstance(request, str) else request.full_url
    return call(attempt, what, deadline=deadline, sleep=sleep)


def git(argv: Sequence[str], sleep: Callable[[float], None] | None = None) -> int:
    """Run one git network command, again while its own message names a transient failure.

    Returns git's exit status from the last attempt.
    """
    for number in range(len(DELAYS) + 1):
        done = subprocess.run(["git", *argv], stderr=subprocess.PIPE, text=True,
                              errors="replace", check=False)
        sys.stderr.write(done.stderr)
        said = done.stderr.lower()
        if done.returncode == 0 or number == len(DELAYS) \
                or not any(mark in said for mark in _GIT_TRANSIENT):
            break
        print(f"live-retry: git attempt {number + 1} of {len(DELAYS) + 1} failed, again in "
              f"{DELAYS[number]:g} s", file=sys.stderr)
        (sleep or time.sleep)(DELAYS[number])
    return done.returncode


def main(argv: list[str]) -> int:
    if len(argv) < 2 or argv[0] != "git":
        print("usage: live_retry.py git <git arguments>", file=sys.stderr)
        return 2
    return git(argv[1:])


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
