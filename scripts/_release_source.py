"""The published release: what PyPI lists, read from its Simple API, and the one rule on it.

A release is published when PyPI has a file for it. Neither a git tag nor a GitHub
release decides it: a tag is cut before its release is approved, a failed attempt keeps
its tag (RELEASING.md), and GitHub releases were backfilled for five tags that never
reached PyPI and are missing for four that did. The install pins name the PyPI
distribution (`uvx agent-evidence-vectors==X.Y.Z`), so PyPI is the source.

`read_published` asks the PyPI Simple API in JSON (PEP 691, with the PEP 700 upload
times) for every X.Y.Z version that has at least one file that is not yanked, and the
time of its first such upload. Any answer it cannot fully read raises `Unread`, which
the callers turn into exit 2: a failed read is never an empty or a partial list.

`judge` is the one rule, applied by scripts/pins-lag.py:

1. The preferred citation in CITATION.cff names X.Y.Z, or exit 1.
2. The cited tag is in the checkout, or exit 2 (fetch the tags; nothing was judged).
3. PyPI was read, or exit 2.
4. The cited version is published, or exit 1.
5. On a release commit (an annotated vX.Y.Z tag on HEAD), every version published between
   the citation and HEAD's own tag must be cited: exit 1 when one is newer than the
   citation, else exit 0. No grace applies, and versions at or above HEAD's own tag never
   count, so the verdict on a release commit does not change with time.
6. Elsewhere, exit 0 when nothing newer is published, or when exactly one version is newer
   and its first upload is less than GRACE ago; otherwise exit 1.

An unpublished tag, pending approval or a failed attempt, never counts, so no tag needs a
clock and the tagger date is never read. The only clock is GRACE, started by PyPI's own
upload time, the same quantity and the same 24 hours as probityai/.github
scripts/version-pins.py.
"""

from __future__ import annotations

import json
import re
import subprocess
import sys
import time
import urllib.error
import urllib.request
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))
import _fetch_retry  # noqa: E402

GRACE = timedelta(hours=24)
SIMPLE_URL = "https://pypi.org/simple/agent-evidence-vectors/"
SIMPLE_ACCEPT = "application/vnd.pypi.simple.v1+json"
ATTEMPTS = 3

_VERSION = re.compile(r"(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)")
_TAG = re.compile(r"v(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)")
# A file of this distribution: the name normalised any of the ways PEP 427 and PEP 625 allow,
# then the version, then a wheel's tags or the sdist suffix.
_FILE = re.compile(
    r"agent[-_.]evidence[-_.]vectors-(?P<version>[^-]+?)(?:-[^/]+\.whl|\.tar\.gz)",
    re.IGNORECASE,
)


@dataclass(frozen=True, order=True)
class Version:
    """A release version, exactly X.Y.Z with no prefix, suffix or leading zero."""

    major: int
    minor: int
    patch: int

    @classmethod
    def parse(cls, text: str) -> Version:
        found = _VERSION.fullmatch(text)
        if found is None:
            raise ValueError(f"{text!r} is not a release version X.Y.Z")
        return cls(int(found[1]), int(found[2]), int(found[3]))

    def __str__(self) -> str:
        return f"{self.major}.{self.minor}.{self.patch}"


class Unread(Exception):
    """PyPI's answer could not be read in full, so nothing may be judged from it."""


def cited_version(citation: str) -> Version:
    """The version CITATION.cff's `preferred-citation` names. Raises ValueError otherwise."""
    block = re.search(r"(?m)^preferred-citation:\n((?:[ \t]+[^\n]*\n|\n)*)", citation)
    found = re.findall(r"(?m)^  version:[ \t]*(.*?)[ \t]*$", block.group(1)) if block else []
    if len(found) != 1:
        raise ValueError(
            f"CITATION.cff has {len(found)} preferred-citation `version:` lines; exactly one "
            "names the published release"
        )
    text = str(found[0])
    if len(text) >= 2 and text[0] == text[-1] and text[0] in "'\"":
        text = text[1:-1]
    return Version.parse(text)


Opener = Callable[[urllib.request.Request, float], Any]


def _urlopen(request: urllib.request.Request, timeout: float) -> Any:
    # Only a busy server is retried here; read_published retries a network error itself,
    # and two loops over one fault would multiply their bounds.
    return _fetch_retry.urlopen(
        request, timeout,
        transient=lambda error: isinstance(error, urllib.error.HTTPError)
        and _fetch_retry.is_transient(error),
    )


def _fetch(opener: Opener) -> bytes:
    request = urllib.request.Request(SIMPLE_URL, headers={"Accept": SIMPLE_ACCEPT})
    try:
        response = opener(request, 30.0)
        with response:
            status = getattr(response, "status", None)
            if status != 200:
                raise Unread(f"PyPI answered HTTP {status} for {SIMPLE_URL}")
            body: bytes = response.read()
            return body
    except urllib.error.HTTPError as exc:
        raise Unread(f"PyPI answered HTTP {exc.code} for {SIMPLE_URL}") from exc


def read_published(
    opener: Opener = _urlopen, sleep: Callable[[float], None] = time.sleep
) -> dict[Version, datetime]:
    """Every published X.Y.Z version and its first upload time, read from PyPI.

    A network error is retried, ATTEMPTS times in all; any other failure raises Unread at
    once. The opener is a parameter only so tests can answer without a network.
    """
    last = ""
    for attempt in range(ATTEMPTS):
        try:
            return parse_simple(_fetch(opener))
        except Unread:
            raise
        except (OSError, TimeoutError, urllib.error.URLError) as exc:
            last = f"{type(exc).__name__}: {exc}"
            if attempt + 1 < ATTEMPTS:
                sleep(0.5 * (attempt + 1))
    raise Unread(f"PyPI could not be reached after {ATTEMPTS} attempts ({last})")


def _when(text: Any, filename: str) -> datetime:
    if not isinstance(text, str):
        raise Unread(f"{filename} has no upload-time")
    try:
        when = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError as exc:
        raise Unread(f"{filename} has the upload-time {text!r}, which is not a time") from exc
    if when.tzinfo is None:
        raise Unread(f"{filename} has the upload-time {text!r}, which names no time zone")
    return when


def _files(body: bytes) -> list[Any]:
    """The file list of one Simple API JSON answer at api-version 1.1 or later."""
    try:
        page = json.loads(body)
    except ValueError as exc:
        raise Unread(f"PyPI's answer is not JSON: {exc}") from exc
    if not isinstance(page, dict):
        raise Unread("PyPI's answer is not a JSON object")
    meta = page.get("meta")
    api = meta.get("api-version") if isinstance(meta, dict) else None
    level = re.fullmatch(r"(\d+)\.(\d+)", api) if isinstance(api, str) else None
    if level is None or (int(level[1]), int(level[2])) < (1, 1):
        raise Unread(f"PyPI's answer has api-version {api!r}; upload times need 1.1 or later")
    files = page.get("files")
    if not isinstance(files, list):
        raise Unread("PyPI's answer has no list of files")
    return files


def _published_file(entry: Any) -> tuple[Version, datetime] | None:
    """(version, upload time) of one file, None when yanked or not X.Y.Z; Unread for doubt."""
    if not isinstance(entry, dict) or not isinstance(entry.get("filename"), str):
        raise Unread(f"PyPI lists a file entry with no filename: {entry!r}")
    name = entry["filename"]
    found = _FILE.fullmatch(name)
    if found is None:
        raise Unread(f"PyPI lists {name!r}, which no release version can be read from")
    when = _when(entry.get("upload-time"), name)
    yanked = entry.get("yanked", False)
    if not isinstance(yanked, (bool, str)):
        raise Unread(f"{name} has the yanked value {yanked!r}")
    if yanked is not False:
        return None  # True, or a string giving the reason, both mean yanked (PEP 592)
    try:
        return Version.parse(found["version"]), when
    except ValueError:
        return None  # a pre-release, development or post release is not an X.Y.Z release


def parse_simple(body: bytes) -> dict[Version, datetime]:
    """The published versions in one Simple API JSON answer; Unread for any doubt."""
    published: dict[Version, datetime] = {}
    for entry in _files(body):
        found = _published_file(entry)
        if found is None:
            continue
        version, when = found
        if version not in published or when < published[version]:
            published[version] = when
    return published


def _git(root: Path, *args: str) -> str | None:
    done = subprocess.run(
        ["git", "-C", str(root), *args], capture_output=True, text=True, check=False
    )
    return done.stdout.strip() if done.returncode == 0 else None


def tag_facts(root: Path, version: Version) -> dict[str, str] | None:
    """Commit, annotated tag object and commit date of `v<version>`, or None."""
    ref = f"refs/tags/v{version}"
    if _git(root, "cat-file", "-t", ref) != "tag":
        return None
    commit = _git(root, "rev-parse", "--verify", f"{ref}^{{commit}}")
    tag_object = _git(root, "rev-parse", "--verify", ref)
    date = _git(root, "log", "-1", "--format=%cs", f"{ref}^{{commit}}")
    if not (commit and tag_object and date):
        return None
    return {"commit": commit, "object": tag_object, "date": date}


def own_release_versions(root: Path) -> set[Version]:
    """The versions of the annotated vX.Y.Z tags whose commit is HEAD."""
    head = _git(root, "rev-parse", "HEAD")
    listed = _git(
        root, "for-each-ref", "--format=%(objecttype) %(refname:strip=2) %(*objectname)",
        "refs/tags/v*",
    )  # fmt: skip
    found: set[Version] = set()
    for line in (listed or "").splitlines():
        kind, name, peeled = (line.split(" ") + ["", "", ""])[:3]
        if kind == "tag" and peeled == head and (m := _TAG.fullmatch(name)):
            found.add(Version(int(m[1]), int(m[2]), int(m[3])))
    return found


def _age(delta: timedelta) -> str:
    hours = delta.total_seconds() / 3600
    return f"{hours:.1f} h"


def judge(
    root: Path,
    read: Callable[[], Mapping[Version, datetime]] = read_published,
    now: datetime | None = None,
) -> tuple[int, str]:
    """The exit status (0 follows, 1 refused, 2 not judged) and the one line that says why."""
    try:
        cited = cited_version((root / "CITATION.cff").read_text(encoding="utf-8"))
    except OSError as exc:
        return 1, f"CITATION.cff could not be read: {exc}"
    except ValueError as exc:
        return 1, f"CITATION.cff does not name a published release: {exc}"
    if tag_facts(root, cited) is None:
        return 2, (
            f"the cited v{cited} is not an annotated tag here; fetch the tags; nothing was judged"
        )
    try:
        published = dict(read())
    except Unread as exc:
        return 2, f"{exc}; nothing was judged"
    if cited not in published:
        return 1, f"the citation names v{cited}, which has no published release on PyPI"
    own = own_release_versions(root)
    if own:
        ceiling = max(own)
        between = sorted(v for v in published if cited < v < ceiling)
        if between:
            return 1, (
                f"the release commit v{ceiling} must cite v{between[-1]}, the newest release "
                f"published before it; CITATION.cff names v{cited}"
            )
        return 0, f"the release commit v{ceiling} cites v{cited}, the newest release before it"
    newer = sorted(v for v in published if v > cited)
    if not newer:
        return 0, f"the citation and the pins follow v{cited}, the newest published release"
    clock = now or datetime.now(UTC)
    if len(newer) == 1 and clock - published[newer[0]] < GRACE:
        return 0, (
            f"GRACE: v{newer[0]} was first uploaded {_age(clock - published[newer[0]])} ago, "
            f"inside the {_age(GRACE)} grace; the citation and pins still name v{cited}"
        )
    ages = ", ".join(f"v{v} ({_age(clock - published[v])} ago)" for v in newer)
    return 1, (
        f"published after the cited v{cited}: {ages}; run python3 scripts/sync-install-pins.py "
        "and commit the result"
    )
