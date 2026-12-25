"""Retry a download when the server is busy or unreachable, and only then.

One CI run starts about two hundred jobs, many of which fetch from the same host at once,
so a fixed delay sends them all back together and hits the same connection limit again.
Each wait here is drawn at random up to a doubling ceiling (full jitter).

Retried: a connection that was refused, reset or cut, a name that did not resolve, a
timeout, and HTTP 429, 500, 502, 503 and 504. Any other answer, a certificate failure
included, is raised at once. A Retry-After header is the least wait, with a little jitter
on top. After ATTEMPTS tries, or BUDGET_S seconds of waiting, the last error is raised
as it came, so a caller handles it as it handled urllib's own.

scripts/curl-retry.sh holds the same policy for shell steps.
"""

from __future__ import annotations

import errno
import http.client
import io
import os
import random
import socket
import ssl
import sys
import time
import urllib.error
import urllib.request
from collections.abc import Callable
from email.utils import parsedate_to_datetime
from typing import Any, TypeVar

RETRY_STATUS = frozenset({429, 500, 502, 503, 504})
ATTEMPTS = 6
BASE_S = 10.0
CAP_S = 90.0
BUDGET_S = 240.0
_NETWORK_ERRNO = frozenset({errno.ENETDOWN, errno.ENETUNREACH, errno.EHOSTUNREACH})

T = TypeVar("T")


def is_transient(error: BaseException) -> bool:
    """Whether asking again can give another answer."""
    if isinstance(error, urllib.error.HTTPError):
        return error.code in RETRY_STATUS
    reason: object = error.reason if isinstance(error, urllib.error.URLError) else error
    if isinstance(reason, ssl.SSLCertVerificationError):
        return False
    transport = (socket.gaierror, TimeoutError, ConnectionError, ssl.SSLEOFError,
                 http.client.IncompleteRead)
    if isinstance(reason, transport):
        return True
    return isinstance(reason, OSError) and reason.errno in _NETWORK_ERRNO


def retry_after_s(error: BaseException) -> float | None:
    """The seconds a Retry-After header asks for, as a number or a date; None without one."""
    headers = getattr(error, "headers", None)
    value = headers.get("Retry-After") if headers is not None else None
    if value is None:
        return None
    text = str(value).strip()
    if text.isdigit():
        return float(text)
    try:
        return max(0.0, parsedate_to_datetime(text).timestamp() - time.time())
    except (TypeError, ValueError):
        return None


def call(  # noqa: UP047 -- hosted runners run these scripts on Python before 3.12
    attempt: Callable[[], T],
    url: str,
    *,
    sleep: Callable[[float], None] | None = None,
    rand: Callable[[], float] | None = None,
    transient: Callable[[BaseException], bool] = is_transient,
) -> T:
    """The result of ``attempt``, which runs again while it fails in a transient way."""
    # scripts/fetch-retry.sh reads the same variable; a test of a fault handler sets 1.
    attempts = int(os.environ.get("FETCH_RETRY_ATTEMPTS") or ATTEMPTS)
    waited = 0.0
    number = 1
    while True:
        try:
            return attempt()
        except (OSError, http.client.HTTPException) as error:
            if not transient(error) or number >= attempts or waited >= BUDGET_S:
                raise
            draw = (rand or random.random)()
            asked = retry_after_s(error)
            if asked is None:
                wait = draw * min(CAP_S, BASE_S * 2 ** (number - 1))
            else:
                wait = asked + draw * BASE_S
            wait = min(wait, BUDGET_S - waited)
            status = (f"HTTP {error.code}" if isinstance(error, urllib.error.HTTPError)
                      else f"{type(error).__name__}: {error}")
            # The query is left out: a signed URL carries its credential there.
            print(f"fetch-retry: {url.split('?')[0]} failed with {status}; attempt {number} of "
                  f"{attempts}, waiting {wait:.1f}s", file=sys.stderr, flush=True)
            (sleep or time.sleep)(wait)
            waited += wait
            number += 1


class Reply(io.BytesIO):
    """A whole answer, already read, with the fields of urllib's response."""

    def __init__(self, body: bytes, response: Any) -> None:
        super().__init__(body)
        self.status: Any = getattr(response, "status", None)
        self.headers: Any = getattr(response, "headers", None)
        final = getattr(response, "geturl", None)
        self.url = final() if final else None

    def geturl(self) -> str | None:
        return self.url

    def getcode(self) -> int | None:
        return self.status


def urlopen(
    request: str | urllib.request.Request,
    timeout: float = 30.0,
    *,
    max_bytes: int | None = None,
    opener: Callable[..., Any] | None = None,
    sleep: Callable[[float], None] | None = None,
    rand: Callable[[], float] | None = None,
    transient: Callable[[BaseException], bool] = is_transient,
) -> Reply:
    """urllib.request.urlopen with retries, the body read inside the retried attempt.

    ``max_bytes`` reads at most one byte more than that, so a caller can still refuse an
    answer that is too long.
    """
    url = request.full_url if isinstance(request, urllib.request.Request) else request

    def once() -> Reply:
        with (opener or urllib.request.urlopen)(request, timeout=timeout) as response:
            body = response.read() if max_bytes is None else response.read(max_bytes + 1)
            # A read with a limit returns short on a cut connection instead of raising.
            unread = getattr(response, "length", None)
            if max_bytes is not None and unread and len(body) <= max_bytes:
                raise http.client.IncompleteRead(body, unread)
            return Reply(body, response)

    return call(once, url, sleep=sleep, rand=rand, transient=transient)
