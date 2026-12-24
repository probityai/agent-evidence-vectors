#!/usr/bin/env python3
"""Every identifier a record, corpus or package names under the Pages host resolves to a page.

An identifier (a predicate type, a contract, a schema, an evaluator, a verifier) is written inside
bytes a third party signs or reads, so it cannot move after publication, and one that returns 404
reads to a verifier exactly like one that was withdrawn. ``predicate/v1/self-reported-record`` was
named 18 times and inside every signed member of its corpus and returned 404; later, 48 of the 120
identifiers the public repositories name answered 404, because this gate read only the predicate
prefix of one host in one repository and the site build publishes only what its sources list.

This gate reads every tracked file of the repository (and of every ``--also`` checkout, for example
the public ``probity`` repository whose packages emit identifiers), in plain text and inside every
base64 ``payload`` a signature covers, and finds each identifier under the Pages host
``https://probityai.github.io/<site>/<family>/...`` with ``<family>`` one of predicate, contract,
schema, evaluator or verifiers. Each must be one of:

* served by this site: the site build writes its page, under both routings a static host may use
  (``<path>.html`` and ``<path>/index.html``);
* served by the organisation site and listed in ``spec/identifiers-served-elsewhere.txt``, with the
  organisation site publishing its page;
* a negative vector and listed in ``spec/identifiers-unresolved.txt``: an identifier a test
  case names to be refused as unknown, which must never resolve.

Both listings are read by one parser (``read_listings``). A line is blank, a comment (first
non-blank character ``#``), or an entry: one identifier in its canonical spelling, then optionally
spaces or tabs, ``#`` and a comment. Another spelling and a second line of one identifier are
refused. A listed identifier no tracked file names is refused as stale, unless its comment is
exactly ``pending until YYYY-MM-DD: <the sibling pull request>`` (printable ASCII), so the listing
may merge before the sibling pull request: it passes through its UTC date, at most
``PENDING_HORIZON_DAYS`` ahead, and is refused from the next day unless some checkout names it. Any
other comment that mentions ``pending``, or a date that is not a calendar date, is refused by name.

``--live`` (after a Pages deploy) fetches every one: served identifiers must answer 200, negative
vectors 404, pending or not. The listings are the review point: a new identifier that is in
neither file fails here.

    python3 scripts/identifier-pages-gate.py
    python3 scripts/identifier-pages-gate.py --also ../probity
    python3 scripts/identifier-pages-gate.py --live
"""

from __future__ import annotations

import argparse
import base64
import binascii
import datetime
import json
import re
import subprocess
import sys
import tempfile
import time
import unicodedata
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable
from pathlib import Path
from typing import Any, NamedTuple

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "packaging"))
from agent_evidence_vectors.identifiers import (  # noqa: E402
    IDENTIFIER_HOST,
    RECOGNISED_HOSTS,
    canonical_identifier,
)

sys.path.insert(0, str(Path(__file__).resolve().parent))
import _fetch_retry  # noqa: E402

ORIGIN = f"https://{IDENTIFIER_HOST}"
SITE = "agent-evidence-vectors"
FAMILIES = ("predicate", "contract", "schema", "evaluator", "verifiers")
SEGMENT = r"[A-Za-z0-9][A-Za-z0-9._-]*"
URI_RE = re.compile(
    "https://(?:"
    + "|".join(re.escape(host) for host in RECOGNISED_HOSTS)
    + ")"
    + r"/(?:agent-evidence-vectors|agent-evidence-observer|agent-evidence|probity)/(?:"
    + "|".join(FAMILIES)
    + r")(?:/"
    + SEGMENT
    + r")+"
)
PAYLOAD_RE = re.compile(r'"payload"\s*:\s*"([A-Za-z0-9+/=]+)"')
SERVED_ELSEWHERE = ROOT / "spec" / "identifiers-served-elsewhere.txt"
UNRESOLVED = ROOT / "spec" / "identifiers-unresolved.txt"
#: Answers that say nothing about the page: the host was busy or failing for that one request.
TRANSIENT = frozenset({429, 500, 502, 503, 504})
#: Seconds waited before each further request for an address that gave a transient answer.
RETRY_DELAYS = (2.0, 5.0, 10.0)
#: The furthest a pending marker's date may lie after today: the time one pull request stays open.
PENDING_HORIZON_DAYS = 60
#: An entry line: an identifier, then optionally spaces or tabs and a ``#`` comment.
ENTRY_RE = re.compile(r"[ \t]*(?P<uri>[^ \t#]+)[ \t]*(?:#(?P<comment>.*))?")
#: The one spelling of a pending marker, read from the comment after ``#`` and any spaces or tabs.
#: Its sibling reference is printable ASCII (an invisible character is no reference); trailing
#: spaces are dropped.
MARKER_RE = re.compile(r"pending until ([0-9]{4})-([0-9]{2})-([0-9]{2}):[ \t]+([!-~][ -~]*)")
MARKER_FORM = "# pending until YYYY-MM-DD: <the sibling pull request>"


def tracked_files(root: Path) -> list[Path]:
    listed = subprocess.run(
        ["git", "-C", str(root), "ls-files", "-z"], capture_output=True, check=True
    ).stdout.decode("utf-8", "replace")
    return [root / rel for rel in listed.split("\0") if rel]


def _payloads(value: Any) -> list[str]:
    """Every string under a ``payload`` key, at any depth.

    Walked with a stack of its own: a recursive walk dies at the interpreter's recursion limit on a
    document the parser itself accepts, and a vector may be nested that deep on purpose.
    """
    out: list[str] = []
    stack = [value]
    while stack:
        node = stack.pop()
        if isinstance(node, dict):
            for key, item in node.items():
                if key == "payload" and isinstance(item, str):
                    out.append(item)
                else:
                    stack.append(item)
        elif isinstance(node, list):
            stack.extend(node)
    return out


def clean(uri: str) -> str:
    """Drop the punctuation a sentence leaves after a URI."""
    return uri.rstrip(".-_")


def uris_in(path: Path) -> set[str]:
    """Every identifier a file names, in plain text or inside a base64 payload. A text search alone
    misses the second, which is where the identifier a signature covers usually sits."""
    try:
        text = path.read_text(encoding="utf-8")
    except (UnicodeDecodeError, OSError):
        return set()
    found = {canonical_identifier(clean(u)) for u in URI_RE.findall(text)}
    if path.suffix in (".json", ".jsonl"):
        for line in text.splitlines() if path.suffix == ".jsonl" else [text]:
            try:
                payloads = _payloads(json.loads(line))
            except RecursionError:
                # Nested past what the interpreter will parse, a document still carries its
                # payloads; read them out of the text, since no parsed tree can hold them.
                payloads = PAYLOAD_RE.findall(line)
            except ValueError:
                continue
            for payload in payloads:
                try:
                    decoded = base64.b64decode(payload, validate=True).decode("utf-8", "replace")
                except (binascii.Error, ValueError):
                    continue
                found |= {canonical_identifier(clean(u)) for u in URI_RE.findall(decoded)}
    return found


def referenced(roots: list[Path]) -> dict[str, list[str]]:
    refs: dict[str, list[str]] = {}
    for root in roots:
        for path in tracked_files(root):
            if path in (SERVED_ELSEWHERE, UNRESOLVED):
                continue
            for uri in uris_in(path):
                refs.setdefault(uri, []).append(f"{root.name}/{path.relative_to(root)}")
    return refs


def shown(path: Path) -> str:
    """A listing's path as a reviewer finds it: relative to the tree when it is inside it."""
    try:
        return path.relative_to(ROOT).as_posix()
    except ValueError:
        return str(path)


class Entry(NamedTuple):
    """One entry line of a listing, as the one parser read it."""

    uri: str
    path: Path
    line: int
    #: The pending marker's date, or None for an entry with no marker (or a refused one).
    until: datetime.date | None
    #: The sibling reference after the marker's colon, or None.
    sibling: str | None
    #: The line already carries a refusal (spelling or marker), so nothing more is judged on it.
    refused: bool

    @property
    def where(self) -> str:
        return f"{shown(self.path)}:{self.line}"


class Listings(NamedTuple):
    """Both listings, read once: entries, refusals of lines, and whether one is unreadable."""

    served: list[Entry]
    unresolved: list[Entry]
    problems: list[str]
    unreadable: bool


def spelling_problem(uri: str) -> str | None:
    """Why an entry's identifier is not in its one canonical spelling, else None.

    The canonical spelling is the form ``uris_in`` gives the identifier a tracked file names, so an
    entry that is not canonical would never compare equal to the reference it stands for.
    """
    prefix = URI_RE.match(uri)
    if prefix is None:
        return f"{uri!r} is not an identifier under a recognised host"
    canonical = canonical_identifier(clean(prefix.group(0)))
    if uri != canonical or URI_RE.fullmatch(uri) is None:
        return f"{uri!r} is not the canonical spelling of its identifier; write {canonical}"
    return None


def marker(comment: str) -> tuple[datetime.date | None, str | None, str | None]:
    """(the pending date, the sibling reference, None) for a comment that is a pending marker;
    (None, None, why) for one that mentions ``pending`` in any other form or names no calendar
    date; (None, None, None) for any other comment, which is free text."""
    text = comment.lstrip(" \t")
    match = MARKER_RE.fullmatch(text)
    if match is None:
        if "pending" in unicodedata.normalize("NFKC", text).casefold():
            shown_comment = "#" + comment
            why = f"malformed pending marker {shown_comment!r}; the form is `{MARKER_FORM}`"
            return None, None, why
        return None, None, None
    year, month, day, sibling = match.groups()
    try:
        until = datetime.date(int(year), int(month), int(day))
    except ValueError:
        return None, None, f"pending until {year}-{month}-{day} is not a calendar date"
    return until, sibling.rstrip(" "), None


def parse_line(path: Path, number: int, line: str) -> tuple[Entry | None, list[str]]:
    """The entry one listing line holds, if any, and the refusals the line earns."""
    if not line.strip(" \t") or line.lstrip(" \t").startswith("#"):
        return None, []
    where = f"{shown(path)}:{number}"
    match = ENTRY_RE.fullmatch(line)
    if match is None:
        return None, [
            f"{where}: {line!r} is not a listing line; write one identifier, "
            "optionally followed by spaces or tabs and a `#` comment"
        ]
    uri = match["uri"]
    problems = []
    spelling = spelling_problem(uri)
    if spelling:
        problems.append(f"{where}: {spelling}")
    until, sibling, malformed = marker(match["comment"] or "")
    if malformed:
        problems.append(f"{where}: {malformed}")
    return Entry(uri, path, number, until, sibling, bool(problems)), problems


def parse_listing(path: Path) -> tuple[list[Entry], list[str], bool]:
    """(entries, refusals, unreadable) of one listing: the one parser both readers use.

    Lines end at LF, with one CR before it dropped; no other character ends a line, so a form
    feed or a line separator stays inside the line it is on and fails the line's grammar.
    """
    try:
        text = path.read_bytes().decode("utf-8")
    except FileNotFoundError:
        return [], [f"{shown(path)}: the listing is missing"], True
    except UnicodeDecodeError as err:
        return [], [f"{shown(path)}: the listing is not UTF-8 (byte {err.start})"], True
    except OSError as err:
        return [], [f"{shown(path)}: the listing cannot be read ({err.strerror or err})"], True
    entries: list[Entry] = []
    problems: list[str] = []
    for number, line in enumerate(text.split("\n"), start=1):
        entry, refused = parse_line(path, number, line.removesuffix("\r"))
        problems.extend(refused)
        if entry is not None:
            entries.append(entry)
    return entries, problems, False


def read_listings() -> Listings:
    """Both listings through the one parser; hermetic() and live() read nothing else of them."""
    served, served_problems, served_unreadable = parse_listing(SERVED_ELSEWHERE)
    unresolved, unresolved_problems, unresolved_unreadable = parse_listing(UNRESOLVED)
    return Listings(
        served,
        unresolved,
        served_problems + unresolved_problems,
        served_unreadable or unresolved_unreadable,
    )


def own_path(uri: str) -> str | None:
    """The path of an identifier under this site, else None."""
    prefix = f"{ORIGIN}/{SITE}/"
    return uri.removeprefix(prefix) if uri.startswith(prefix) else None


def pages_dir_serves(uri: str) -> bool:
    """True for an identifier the organisation site serves from this repository's ``pages/``.

    ``pages/`` holds the identifier pages of ``agent-evidence/predicate/v1/``, which the
    organisation site copies; a page present there is a page served.
    """
    prefix = f"{ORIGIN}/agent-evidence/"
    if not uri.startswith(prefix):
        return False
    return (ROOT / "pages" / uri.removeprefix(prefix) / "index.html").is_file()


def utc_now() -> datetime.datetime:
    """The clock a pending date is held to: UTC, so no verdict depends on the runner's zone."""
    return datetime.datetime.now(datetime.UTC)


def utc_today(clock: Callable[[], datetime.datetime]) -> datetime.date:
    """The UTC date of ``clock``'s time, which must carry its offset."""
    now = clock()
    if now.utcoffset() is None:
        raise ValueError("the clock gave a time with no offset, so its UTC date is unknown")
    return now.astimezone(datetime.UTC).date()


def by_line(entry: Entry) -> tuple[str, int]:
    return shown(entry.path), entry.line


def stale_listings(
    entries: list[Entry],
    named: set[str],
    today: datetime.date | None = None,
    clock: Callable[[], datetime.datetime] = utc_now,
) -> list[str]:
    """Each listed identifier no tracked file names, unless its pending date is today or later,
    and each pending date more than PENDING_HORIZON_DAYS after today, named or not.

    ``today`` is the date given on the command line, else the UTC date of ``clock``. An entry the
    parser already refused is not judged again.
    """
    today = today if today is not None else utc_today(clock)
    room = (datetime.date.max - today).days
    horizon = today + datetime.timedelta(days=min(PENDING_HORIZON_DAYS, room))
    failures = []
    for entry in sorted(entries, key=by_line):
        if entry.refused:
            continue
        if entry.until is not None and entry.until > horizon:
            failures.append(
                f"{entry.where}: {entry.uri} is pending until {entry.until}, more than "
                f"{PENDING_HORIZON_DAYS} days after {today}; a pending line waits for one open "
                f"pull request, so give a date no later than {horizon}"
            )
        elif entry.uri in named:
            continue
        elif entry.until is None:
            failures.append(
                f"{entry.uri} is listed but no tracked file names it; delete the line "
                f"({entry.where})"
            )
        elif entry.until < today:
            failures.append(
                f"{entry.uri} was listed as pending until {entry.until} and still no tracked "
                f"file names it ({entry.where}); delete the line, or move the date if the "
                "sibling pull request is still open"
            )
    return failures


def duplicate_listings(entries: list[Entry]) -> list[str]:
    """One refusal per identifier on two or more entry lines, naming every line, in line order."""
    lines: dict[str, list[Entry]] = {}
    for entry in entries:
        lines.setdefault(canonical_identifier(clean(entry.uri)), []).append(entry)
    failures = []
    for uri, group in sorted(lines.items()):
        if len(group) < 2:
            continue
        where = ", ".join(entry.where for entry in sorted(group, key=by_line))
        if len({entry.path for entry in group}) > 1:
            failures.append(f"{uri} is listed as both served and unresolved ({where}); keep one")
        else:
            failures.append(f"{uri} is listed {len(group)} times ({where}); keep one line")
    return failures


def judge_listings(
    listings: Listings,
    named: set[str],
    today: datetime.date | None = None,
    clock: Callable[[], datetime.datetime] = utc_now,
) -> list[str]:
    """Every refusal of the listings themselves: line grammar, spelling, markers, duplicates and
    stale or overdue entries."""
    entries = listings.served + listings.unresolved
    return [
        *listings.problems,
        *duplicate_listings(entries),
        *stale_listings(entries, named, today, clock),
    ]


def build_site(out: str) -> str | None:
    """Build the site into ``out``: the tail of the build's error output if it fails, else None."""
    build = subprocess.run(
        [sys.executable, str(ROOT / "docs" / "site" / "build.py"), "--out", out],
        capture_output=True,
        text=True,
        check=False,
    )
    return None if build.returncode == 0 else build.stderr.strip()[-400:]


def page_failure(uri: str, where: list[str], listed_uris: set[str], site: Path) -> str | None:
    """Why an identifier a tracked file names has no page, else None."""
    if uri in listed_uris or pages_dir_serves(uri):
        return None
    rel = own_path(uri)
    if rel is None:
        return (
            f"{uri} is named in {len(where)} file(s) ({', '.join(where[:3])}) on a host "
            "this site does not serve and is in neither "
            "spec/identifiers-served-elsewhere.txt nor "
            "spec/identifiers-unresolved.txt"
        )
    # A family listing (predicate/v1) is a directory page; an identifier has both routings.
    routes = (f"{rel}/index.html",) if rel.count("/") < 2 else (f"{rel}.html", f"{rel}/index.html")
    for route in routes:
        if not (site / route).is_file():
            return (
                f"{uri} is named in {len(where)} file(s) ({', '.join(where[:3])}) and "
                f"the site build writes no {route}, so the identifier returns 404; "
                "register it "
                "(predicates: spec/predicates/REGISTRY.md; schemas: spec/schemas/; "
                "contracts: "
                "a corpus manifest contractId) or list it as a negative vector in "
                "spec/identifiers-unresolved.txt"
            )
    return None


def hermetic(roots: list[Path], today: datetime.date | None = None) -> list[str]:
    listings = read_listings()
    if listings.unreadable:
        return listings.problems
    refs = referenced(roots)
    failures = judge_listings(listings, set(refs), today)
    if not refs:
        broken = "no identifier under the Pages host was found at all; the scan is broken"
        return [*failures, broken]
    elsewhere = {entry.uri for entry in listings.served}
    unresolved = {entry.uri for entry in listings.unresolved}
    with tempfile.TemporaryDirectory() as tmp:
        build_error = build_site(tmp)
        if build_error is not None:
            return [*failures, f"the site build failed: {build_error}"]
        for uri, where in sorted(refs.items()):
            failure = page_failure(uri, where, elsewhere | unresolved, Path(tmp))
            if failure:
                failures.append(failure)
    print(
        f"{len(refs)} identifier(s) named in tracked files of {len(roots)} checkout(s); "
        f"{len(unresolved)} negative vector(s), {len(elsewhere)} served by the organisation site"
    )
    return failures


def status(url: str) -> int | str:
    try:
        with _fetch_retry.urlopen(url, timeout=30) as response:  # noqa: S310 -- a fixed https host
            return int(response.status)
    except urllib.error.HTTPError as err:
        return err.code
    except (urllib.error.URLError, TimeoutError, ValueError) as err:
        # ValueError: a listing line the parser refused may hold no fetchable URL at all; the
        # live check names it rather than dying on it.
        return f"the request did not complete ({err})"


def fetchable(uri: str) -> bool:
    """True for an https URL under a recognised host: the only kind live() asks a server for."""
    parts = urllib.parse.urlsplit(uri)
    return parts.scheme == "https" and parts.netloc in RECOGNISED_HOSTS


def settled_status(
    url: str,
    fetch: Callable[[str], int | str] = status,
    sleep: Callable[[float], None] = time.sleep,
) -> int | str:
    """The host's answer, asking again while it is transient. The last answer stands."""
    got = fetch(url)
    for delay in RETRY_DELAYS:
        if not (isinstance(got, str) or got in TRANSIENT):
            break
        print(f"retrying in {delay:g} s after {got}: {url}")
        sleep(delay)
        got = fetch(url)
    return got


def built_identifiers() -> set[str]:
    """Every identifier-family URL in the sitemap of the site this tree builds."""
    with tempfile.TemporaryDirectory() as tmp:
        build_error = build_site(tmp)
        if build_error is not None:
            raise SystemExit(f"FAIL: the site build failed: {build_error}")
        sitemap = (Path(tmp) / "sitemap.xml").read_text(encoding="utf-8")
    family = "|".join(FAMILIES)
    pattern = re.escape(f"{ORIGIN}/{SITE}/") + rf"(?:{family})/[^<\s]+"
    return {clean(u.rstrip("/")) for u in re.findall(pattern, sitemap)}


def live(
    roots: list[Path],
    fetch: Callable[[str], int | str] = status,
    sleep: Callable[[float], None] = time.sleep,
    built: Callable[[], set[str]] = built_identifiers,
) -> list[str]:
    """Fetch every identifier the tree names, every entry of both listings the one parser admits
    (pending or not; a refused line is reported, never fetched) and every identifier page the site
    builds, each only when it is an https URL under a recognised host."""
    listings = read_listings()
    failures = list(listings.problems)
    if listings.unreadable:
        return failures
    unresolved = {entry.uri for entry in listings.unresolved}
    admitted = {e.uri for e in listings.served + listings.unresolved if not e.refused}
    wanted = set(referenced(roots)) | admitted | built()
    for uri in sorted(wanted):
        if not fetchable(uri):
            failures.append(f"{uri}: not an https URL under a recognised host; not fetched")
            continue
        got = settled_status(uri, fetch, sleep)
        want = 404 if uri in unresolved else 200
        print(f"{got} {uri}")
        if isinstance(got, str):
            failures.append(f"{uri}: {got}; nothing was established")
        elif got != want:
            failures.append(f"{uri} answered {got}, expected {want}")
    return failures


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=(__doc__ or "").split("\n\n")[0])
    parser.add_argument(
        "--live", action="store_true", help="fetch each identifier from the published host"
    )
    parser.add_argument(
        "--also", type=Path, action="append", default=[], help="another checkout to scan"
    )
    parser.add_argument(
        "--today",
        type=datetime.date.fromisoformat,
        default=None,
        help="the date a pending listing line is held to (default: today's UTC date); for tests",
    )
    args = parser.parse_args(argv)
    roots = [ROOT, *[p.resolve() for p in args.also]]
    failures = live(roots) if args.live else hermetic(roots, args.today)
    for failure in failures:
        print(f"FAIL: {failure}")
    if not failures:
        print(
            "OK: every identifier resolves"
            + (" on the published host" if args.live else " as listed")
        )
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
