#!/usr/bin/env python3
"""The identifier gate passes on this tree and refuses an identifier with no page.

The refusal is proved on a copy of the tree: a URI is removed from the
registry, a schema identifier is planted with no schema behind it, and a new
URI is planted only inside a base64 payload, where a text search cannot see
it, also in a document nested too deep to parse. Each must fail, and the tree
as committed must pass. Set IDENTIFIER_GATE_ALSO to a checkout of the public
probity repository, which the gate scans with this one.

    python3 scripts/identifier-pages-gate-test.py
"""

from __future__ import annotations

import base64
import datetime
import functools
import importlib.util
import inspect
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any, assert_type

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "packaging"))
from agent_evidence_vectors.identifiers import canonical_identifier  # noqa: E402

GATE = ROOT / "scripts" / "identifier-pages-gate.py"
HOST = "https://probityai.github.io/agent-evidence-vectors"
#: Nesting a vector may legitimately carry. 3000 levels parses but outruns a recursive walk of the
#: parsed value; 20000 is past what the interpreter parses at all. The public repository holds a
#: depth-bomb card of the second kind, which crashed the gate with an unhandled RecursionError.
DEEP_DEPTHS = ((3000, "only-in-a-3000-deep-payload"), (20000, "only-in-a-20000-deep-payload"))
#: The UTC day every whole-gate run is judged on, fixed once for the run, so a real pending line is
#: valid on it exactly when the census passes and a run that crosses midnight judges one day.
RUN_DAY = datetime.datetime.now(datetime.UTC).date()


def gate(root: Path, *extra: str, today: datetime.date = RUN_DAY) -> tuple[int, str]:
    """The gate on ``root``, judged on ``today``: the one place a whole-gate run gets its date."""
    proc = subprocess.run(
        [
            sys.executable,
            str(root / "scripts" / "identifier-pages-gate.py"),
            "--today",
            today.isoformat(),
            *extra,
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    return proc.returncode, proc.stdout + proc.stderr


def _link_or_copy(src: str, dst: str) -> str:
    """Hard-link a file into the copy so the tree costs no disk; copy when linking is refused."""
    try:
        os.link(src, dst)
    except OSError:
        shutil.copy2(src, dst)
    return dst


def rewrite(path: Path, text: str) -> None:
    """Replace a file in the copy without writing through a hard link to the real tree."""
    path.unlink()
    path.write_text(text, encoding="utf-8")


def stage(work: Path) -> Path:
    copy = work / "repo"
    # The copy gets a git repository of its own. Copying .git would copy a
    # linked worktree's pointer file, and `git add` in the copy would then write
    # into the index of the checkout under test. Files are hard-linked, not
    # copied: a runner holds the whole tree three times over otherwise.
    shutil.copytree(
        ROOT,
        copy,
        ignore=shutil.ignore_patterns(".git", ".venv", "node_modules", "_site", "probity-public"),
        copy_function=_link_or_copy,
    )
    subprocess.run(["git", "init", "-q", str(copy)], check=True, capture_output=True)
    return copy


def commit_all(repo: Path) -> None:
    subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True, capture_output=True)


@functools.cache
def gate_module() -> Any:
    """The gate, loaded once in this process, so a check can call its parser and judges directly."""
    spec = importlib.util.spec_from_file_location("identifier_pages_gate", GATE)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def helper_keeps_types() -> str | None:
    """The helper's result has the type of its argument, which both type checkers read here.

    A string stays a string and an untyped record member stays untyped, so a caller can look the
    answer up in a table keyed by string. A signature that said ``object`` made the gate refuse
    the restart-records reader, which holds its predicate type as an untyped JSON value.
    """
    spelled = f"{HOST}/predicate/v1/observed-effect"
    member: Any = json.loads(json.dumps(spelled))
    assert_type(canonical_identifier(spelled), str)
    assert_type(canonical_identifier(member), Any)
    assert_type(canonical_identifier(None), None)
    table: dict[str, int] = {spelled: 1}
    if table.get(canonical_identifier(member)) != 1 or canonical_identifier(None) is not None:
        return "the helper did not return an identifier unchanged, or a non-string as it was"
    return None


def transient_answers_are_asked_again() -> str | None:
    """One busy answer does not fail the live check; an answer that stays wrong still does.

    Each transient status is a case of its own, so dropping one from the set fails here, and the
    waits are compared with the written schedule, so a retry that stops waiting fails too.
    """
    module = gate_module()
    stalled = "the request did not complete (timed out)"
    cases: tuple[tuple[list[int | str], int | str, list[float]], ...] = (
        ([503, 200], 200, [2.0]),
        ([500, 200], 200, [2.0]),
        ([502, 200], 200, [2.0]),
        ([504, 200], 200, [2.0]),
        ([stalled, 429, 200], 200, [2.0, 5.0]),
        ([500, 502, 504, 200], 200, [2.0, 5.0, 10.0]),
        ([503, 503, 503, 503, 200], 503, [2.0, 5.0, 10.0]),
        ([stalled] * 5, stalled, [2.0, 5.0, 10.0]),
        ([502, 404, 200], 404, [2.0]),
        ([404, 200], 404, []),
        ([200, 503], 200, []),
    )
    for answers, want, delays in cases:
        got, used, waited = replay(module.settled_status, answers)
        if (got, used, waited) != (want, len(delays) + 1, delays):
            return f"answers {answers} gave {got!r} after {used} request(s) and waits {waited}"
    return None


def replay(settled: Any, answers: list[int | str]) -> tuple[int | str, int, list[float]]:
    """The settled answer for a host that gives ``answers`` in turn, the requests and the waits."""
    left = list(answers)
    waited: list[float] = []
    got: int | str = settled(HOST, lambda _url: left.pop(0), waited.append)
    return got, len(answers) - len(left), waited


def in_process_checks() -> list[str]:
    """The checks that read the gate and its helper directly, without a copy of the tree."""
    checks = (
        (transient_answers_are_asked_again,
         "PASS control: a transient answer is asked again and a lasting one still fails"),
        (helper_keeps_types, "PASS the helper keeps the type of what it is given"),
    )
    failures = []
    for check, passed in checks:
        failure = check()
        if failure:
            failures.append(failure)
        else:
            print(passed)
    return failures


#: Built from parts: a whole identifier in this file would be one the tracked tree names, and the
#: gate would refuse the tree for naming it.
NEW_URI = f"{HOST.rsplit('/', 1)[0]}/agent-evidence/predicate/v1/listed-before-its-pull-request"
LISTING = Path("spec") / "identifiers-served-elsewhere.txt"


def pending_line(uri: str, day: datetime.date) -> str:
    return f"{uri}  # pending until {day.isoformat()}: a sibling pull request"


def listed_before_naming(
    line: str,
    *,
    named: bool,
    today: datetime.date = RUN_DAY,
    base: tuple[str, ...] = (),
) -> tuple[int, str]:
    """The gate's verdict on a copy of the tree where the listing holds ``base`` and ``line`` and a
    file names the identifier only when ``named``: the order in which two pull requests that need
    each other land, either first."""
    with tempfile.TemporaryDirectory(dir=ROOT.parent) as tmp:
        repo = stage(Path(tmp))
        listing = repo / LISTING
        held = listing.read_text(encoding="utf-8").rstrip("\n")
        rewrite(listing, "".join(f"{kept}\n" for kept in (held, *base, line)))
        if named:
            (repo / "docs" / "planted-sibling-text.md").write_text(
                f"The sibling names {NEW_URI}.\n", encoding="utf-8"
            )
        commit_all(repo)
        also = os.environ.get("IDENTIFIER_GATE_ALSO")
        sibling = ("--also", str(ROOT / also)) if also else ()
        return gate(repo, *sibling, today=today)


def order_cases() -> tuple[tuple[str, str, datetime.date, bool, int, str], ...]:
    """What, listing line, judged on, named, wanted exit, wanted text: every line is dated from
    RUN_DAY, so no case depends on the calendar."""
    day = datetime.timedelta
    ahead = pending_line(NEW_URI, RUN_DAY + day(days=30))
    due = pending_line(NEW_URI, RUN_DAY)
    past = pending_line(NEW_URI, RUN_DAY - day(days=1))
    ok = "OK: every identifier resolves"
    return (
        ("a listing before the sibling pull request, with no pending date, is stale",
         NEW_URI, RUN_DAY, False, 1, "is listed but no tracked file names it"),
        ("a pending listing before the sibling pull request passes until its date",
         ahead, RUN_DAY, False, 0, ok),
        ("a pending listing passes on the day it names", due, RUN_DAY, False, 0, ok),
        ("a pending listing past its date is refused",
         past, RUN_DAY, False, 1, f"was listed as pending until {RUN_DAY - day(days=1)}"),
        ("a listing the sibling pull request has since named passes, pending or not",
         past, RUN_DAY, True, 0, ok),
        ("the sibling pull request first, then the listing, passes",
         NEW_URI, RUN_DAY, True, 0, ok),
        ("the gate judges on the --today it is given",
         ahead, datetime.date.max, False, 1,
         f"was listed as pending until {RUN_DAY + day(days=30)}"),
    )


def run_order_cases(label: str, base: tuple[str, ...]) -> list[str]:
    failures = []
    for what, line, today, named, want_code, want_text in order_cases():
        code, out = listed_before_naming(line, today=today, named=named, base=base)
        if code != want_code or want_text not in out:
            failures.append(
                f"{label}: {what}: exit {code}, wanted {want_code} and {want_text!r}:\n{out}"
            )
        else:
            print(f"PASS {label}: {what}")
    return failures


def order_independence_checks() -> list[str]:
    """A listing may land before the sibling pull request that names it, for a stated time."""
    return run_order_cases("control", ())


def staged_checks_hold_with_real_pending_lines_check() -> list[str]:
    """R4-C: the same cases on a base whose real listing also holds two unnamed pending lines, one
    due today and one at the horizon, give the verdicts they give without them."""
    horizon = datetime.timedelta(days=gate_module().PENDING_HORIZON_DAYS)
    base = (pending_line(FOURTH_URI, RUN_DAY), pending_line(FIFTH_URI, RUN_DAY + horizon))
    failures = run_order_cases("control with real pending lines", base)
    # The base lines must have reached the staged listing: past the horizon both are refused.
    code, out = listed_before_naming(
        pending_line(NEW_URI, RUN_DAY), named=True, today=datetime.date.max, base=base
    )
    wanted = (
        f"{FOURTH_URI} was listed as pending until {RUN_DAY}",
        f"{FIFTH_URI} was listed as pending until {RUN_DAY + horizon}",
    )
    missing = [text for text in wanted if text not in out]
    if code != 1 or missing:
        failures.append(
            f"control with real pending lines: the base lines did not reach the staged "
            f"listing: exit {code}, missing {missing}:\n{out}"
        )
    else:
        print("PASS control with real pending lines: both base lines reached the staged listing")
    return failures


# ---- the listing parser and judges, called in process ----
#
# Every identifier below is built from parts at run time, for the reason NEW_URI is: one written
# whole in this file would be named by a tracked file, and the census would read it as named.

#: A second and third identifier no tracked file names, for listings that need more than one.
OTHER_URI = NEW_URI.rsplit("/", 1)[0] + "/listed-only-for-a-parse-check"
THIRD_URI = NEW_URI.rsplit("/", 1)[0] + "/listed-as-a-negative-vector"
#: Two more, for the unnamed pending lines a real listing may come to hold.
FOURTH_URI = NEW_URI.rsplit("/", 1)[0] + "/listed-pending-on-the-last-valid-day"
FIFTH_URI = NEW_URI.rsplit("/", 1)[0] + "/listed-pending-at-the-horizon"
#: NEW_URI under the other recognised host.
ORG_URI = NEW_URI.replace("probityai.github.io", "probityai.org", 1)
#: The fixed date the in-process cases are judged on.
DAY = datetime.date(2026, 12, 1)
MARKER = "  # pending until 2026-12-31: a sibling pull request"
IGNORED = ("ignored",)


def accepted(until: str = "", sibling: str = "") -> tuple[str, ...]:
    """The outcome of a line that is one entry, with this marker date and sibling, or none."""
    return ("entry", until, sibling)


def refused(text: str) -> tuple[str, ...]:
    return ("refused", text)  # a line refused with ``text`` in the refusal


def parse_text(data: str | bytes) -> tuple[list[Any], list[str], bool]:
    """The one parser's reading of a listing holding exactly ``data``."""
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "listing.txt"
        path.write_bytes(data.encode("utf-8") if isinstance(data, str) else data)
        result: tuple[list[Any], list[str], bool] = gate_module().parse_listing(path)
        return result


def judge_text(
    served: str,
    unresolved: str = "",
    *,
    named: tuple[str, ...] = (),
    today: datetime.date = DAY,
) -> list[str]:
    """Every refusal judge_listings gives two listings holding ``served`` and ``unresolved``, with
    the paths shortened to their file names so two runs compare."""
    module = gate_module()
    with tempfile.TemporaryDirectory() as tmp:
        read = []
        for name, text in (("served.txt", served), ("unresolved.txt", unresolved)):
            path = Path(tmp) / name
            path.write_bytes(text.encode("utf-8"))
            read.append(module.parse_listing(path))
        (s_entries, s_problems, s_bad), (u_entries, u_problems, u_bad) = read
        listings = module.Listings(s_entries, u_entries, s_problems + u_problems, s_bad or u_bad)
        failures: list[str] = module.judge_listings(listings, set(named), today)
        return [failure.replace(f"{tmp}/", "") for failure in failures]


def line_outcome(line: str, want: tuple[str, ...]) -> str | None:
    """Why the parser's reading of one listing line differs from ``want``, else None."""
    entries, problems, _ = parse_text(line + "\n")
    if want == IGNORED:
        return None if not entries and not problems else f"read {entries} {problems}"
    if want[0] == "entry":
        got = [(str(e.until or ""), e.sibling or "", e.refused) for e in entries]
        if problems or got != [(want[1], want[2], False)]:
            return f"read {entries} {problems}"
        return None
    if not problems or want[1] not in problems[0] or any(not e.refused for e in entries):
        return f"wanted a refusal holding {want[1]!r}, read {entries} {problems}"
    stale = [f for f in judge_text(line + "\n") if "no tracked file names it" in f]
    return f"a refused line was also read as stale: {stale}" if stale else None


def table(cases: tuple[tuple[str, str, tuple[str, ...]], ...]) -> list[str]:
    """Each (what, line, outcome) row through line_outcome: one PASS line per row."""
    return checks(tuple((what, functools.partial(line_outcome, line, want))
                        for what, line, want in cases))


def checks(cases: tuple[tuple[str, Callable[[], str | None]], ...]) -> list[str]:
    """Each (what, case) row: a case returns why it failed, else None. One PASS line per row."""
    failures = []
    for what, case in cases:
        problem = case()
        if problem:
            failures.append(f"{what}: {problem}")
        else:
            print(f"PASS control: {what}")
    return failures


def pending_line_grammar_checks() -> list[str]:
    """U1, U2: a line is blank, comment-only, or one identifier with an optional comment, and a
    comment is a marker only in its one form."""
    return table((
        ("a blank line is ignored", "", IGNORED),
        ("a line of spaces and tabs is ignored", " \t ", IGNORED),
        ("a comment-only line that mentions pending until is ignored whole",
         "# a line reads <uri>  # pending until 2026-12-31: <the sibling>", IGNORED),
        ("an indented comment-only line is ignored", "   # pending until someday", IGNORED),
        ("a plain identifier is an entry with no marker", NEW_URI, accepted()),
        ("an identifier with a free comment is an entry with no marker",
         f"{NEW_URI}  # served by the organisation site", accepted()),
        ("a full marker gives its date and its sibling",
         f"{NEW_URI}{MARKER}", accepted("2026-12-31", "a sibling pull request")),
        ("a negated marker is refused",
         f"{NEW_URI}  # not pending until 2026-12-31: x", refused("malformed pending marker")),
        ("a marker with an empty sibling is refused",
         f"{NEW_URI}  # pending until 2026-12-31:", refused("malformed pending marker")),
        ("a marker with text after the date and no colon is refused",
         f"{NEW_URI}  # pending until 2026-12-31 a sibling", refused("malformed pending marker")),
        ("text after the identifier that is not a comment is refused",
         f"{NEW_URI} {OTHER_URI}", refused("is not a listing line")),
        ("spaces before the identifier are allowed", f"  {NEW_URI}", accepted()),
        ("spaces and tabs after the identifier are allowed", f"{NEW_URI} \t", accepted()),
    ))


def pending_marker_spellings_checks() -> list[str]:
    """U2, U6: a marker in another case or other digits, or an identifier in another spelling, is
    refused by name and never read as stale."""
    rows: tuple[tuple[str, str, tuple[str, ...]], ...] = (
        ("a marker in title case is refused",
         f"{NEW_URI}  # Pending Until 2026-12-31: x", refused("malformed pending marker")),
        ("a marker in upper case is refused",
         f"{NEW_URI}  # PENDING UNTIL 2026-12-31: x", refused("malformed pending marker")),
        ("a date in Arabic-Indic digits is refused",
         f"{NEW_URI}  # pending until ٢٠٢٦-١٢-٣١: x",
         refused("malformed pending marker")),
        ("a date with a U+2010 hyphen is refused",
         f"{NEW_URI}  # pending until 2026‐12‐31: x", refused("malformed pending marker")),
        ("a marker in fullwidth letters is refused",
         f"{NEW_URI}  # ｐｅｎｄｉｎｇ until 2026-12-31: x",
         refused("malformed pending marker")),
        ("an identifier under the other recognised host is refused with its canonical spelling",
         ORG_URI, refused(f"write {NEW_URI}")),
        ("an identifier with a trailing slash is refused with its canonical spelling",
         f"{NEW_URI}/", refused(f"write {NEW_URI}")),
        ("an identifier with a trailing dot is refused with its canonical spelling",
         f"{NEW_URI}.", refused(f"write {NEW_URI}")),
        ("an identifier with a trailing dash is refused with its canonical spelling",
         f"{NEW_URI}-", refused(f"write {NEW_URI}")),
        ("an identifier with a trailing underscore is refused with its canonical spelling",
         f"{NEW_URI}_", refused(f"write {NEW_URI}")),
        ("a byte order mark before the identifier is refused",
         f"﻿{NEW_URI}", refused("is not an identifier under a recognised host")),
    )
    failures = table(rows)
    named = judge_text(f"{NEW_URI}  # Pending until 2026-12-31: x\n", named=(NEW_URI,))
    if not any("malformed pending marker" in f for f in named):
        failures.append(f"a malformed marker on a named entry was not refused: {named}")
    else:
        print("PASS control: a malformed marker is refused on a named entry too")
    return failures


def pending_marker_whitespace_checks() -> list[str]:
    """U1, U2: spaces and tabs separate where the grammar says, and nothing else does."""
    when, who = "2026-12-31", "x"
    failures = table((
        ("a tab between the identifier and # is accepted",
         f"{NEW_URI}\t# pending until 2026-12-31: x", accepted(when, who)),
        ("no space before # is accepted",
         f"{NEW_URI}# pending until 2026-12-31: x", accepted(when, who)),
        ("a tab after the colon is accepted",
         f"{NEW_URI}  # pending until 2026-12-31:\tx", accepted(when, who)),
        ("two spaces between the words are refused",
         f"{NEW_URI}  # pending  until 2026-12-31: x", refused("malformed pending marker")),
        ("a tab between the words is refused",
         f"{NEW_URI}  # pending\tuntil 2026-12-31: x", refused("malformed pending marker")),
        ("a no-break space in the marker is refused",
         f"{NEW_URI}  # pending until 2026-12-31: x", refused("malformed pending marker")),
        ("no space after the colon is refused",
         f"{NEW_URI}  # pending until 2026-12-31:x", refused("malformed pending marker")),
        ("a colon followed only by spaces is refused",
         f"{NEW_URI}  # pending until 2026-12-31:   ", refused("malformed pending marker")),
        ("a form feed after the identifier is refused", f"{NEW_URI}\x0c", refused(NEW_URI)),
        ("a line separator after the identifier is refused", f"{NEW_URI} ", refused(NEW_URI)),
        ("a carriage return inside a line is refused",
         f"{NEW_URI}\r{OTHER_URI}", refused(NEW_URI)),
    ))
    entries, problems, _ = parse_text(f"{NEW_URI}{MARKER}\r\n{OTHER_URI}\r\n".encode())
    got = [(e.uri, str(e.until), e.sibling) for e in entries]
    want = [(NEW_URI, "2026-12-31", "a sibling pull request"), (OTHER_URI, "None", None)]
    if problems or got != want:
        failures.append(f"CRLF line ends: read {got} {problems}")
    else:
        print("PASS control: CRLF line ends read as LF, with no CR left in the sibling")
    return failures


def normalized(failures: list[str]) -> list[str]:
    """The refusals with line numbers removed, so the same refusal on swapped lines compares."""
    return sorted(re.sub(r"\.txt:\d+", ".txt:N", f) for f in failures)


def duplicate_case(served: str, unresolved: str, want: str, lines: tuple[str, ...]) -> str | None:
    """One duplicate refusal naming every line, the same with the lines swapped, named or not."""
    swapped_served = "".join(reversed(served.splitlines(keepends=True)))
    swaps = [(served, unresolved), (swapped_served, unresolved)]
    if unresolved:
        swaps = [(served, unresolved), (unresolved, served)]
    verdicts = []
    for s, u in swaps:
        got = judge_text(s, u, named=(NEW_URI,))
        if len(got) != 1 or want not in got[0] or any(line not in got[0] for line in lines):
            return f"wanted one refusal holding {want!r} and {lines}, got {got}"
        verdicts.append(normalized(judge_text(s, u)))
    if any(v != verdicts[0] for v in verdicts):
        return f"the verdict changed with the line order: {verdicts}"
    return None


def duplicate_listing_lines_checks() -> list[str]:
    """U7: an identifier on two entry lines is refused once, naming both, in either order."""
    plain, early, late = NEW_URI, f"{NEW_URI}{MARKER}", f"{NEW_URI}  # pending until 2026-12-20: y"
    twice = "is listed 2 times"
    both = ("served.txt:1", "served.txt:2")
    return checks((
        ("a plain line then a pending line of one identifier is refused once, naming both",
         lambda: duplicate_case(f"{plain}\n{early}\n", "", twice, both)),
        ("a pending line then a plain line of one identifier is refused once, naming both",
         lambda: duplicate_case(f"{early}\n{plain}\n", "", twice, both)),
        ("two pending lines with two dates are refused once, naming both",
         lambda: duplicate_case(f"{early}\n{late}\n", "", twice, both)),
        ("three lines of one identifier are refused once, naming all three",
         lambda: duplicate_case(
             f"{plain}\n{early}\n{late}\n", "", "is listed 3 times", (*both, "served.txt:3"))),
        ("one identifier in both listings is refused once, naming both lines",
         lambda: duplicate_case(
             f"{plain}\n", f"{plain}\n", "listed as both served and unresolved",
             ("served.txt:1", "unresolved.txt:1"))),
    ))


def stale_on(line: str, today: datetime.date | None, clock: Any = None) -> list[str]:
    """stale_listings on a listing of ``line`` that no tracked file names."""
    entries, problems, _ = parse_text(line + "\n")
    module = gate_module()
    clocked = (today,) if clock is None else (None, clock)
    result: list[str] = problems or module.stale_listings(entries, set(), *clocked)
    return result


def at(
    year: int, month: int, day: int, hour: int = 0, minute: int = 0, second: int = 0,
    *, hours: int = 0,
) -> Callable[[], datetime.datetime]:
    """A fixed clock at the given local time, ``hours`` east of UTC."""
    zone = datetime.timezone(datetime.timedelta(hours=hours))
    moment = datetime.datetime(year, month, day, hour, minute, second, tzinfo=zone)
    return lambda: moment


def verdict(got: list[str], refuse: str | None) -> str | None:
    """Why ``got`` is not the wanted verdict: no refusal, or one holding ``refuse``."""
    if refuse is None:
        return f"refused: {got}" if got else None
    return None if any(refuse in f for f in got) else f"wanted a refusal holding {refuse!r}: {got}"


def pending_date_limits_checks() -> list[str]:
    """U3: a date is a calendar date, refused by name otherwise; a pending entry passes on its
    date and is refused the day after, by the UTC date when no date is given."""
    calendar = "is not a calendar date"
    rows = table((
        ("30 February is refused by name", f"{NEW_URI}  # pending until 2026-02-30: x",
         refused(calendar)),
        ("month 13 day 45 is refused by name", f"{NEW_URI}  # pending until 2026-13-45: x",
         refused(calendar)),
        ("month 0 is refused by name", f"{NEW_URI}  # pending until 2026-00-10: x",
         refused(calendar)),
        ("year 0 is refused by name", f"{NEW_URI}  # pending until 0000-01-01: x",
         refused(calendar)),
        ("the leap day of a leap year is a date", f"{NEW_URI}  # pending until 2028-02-29: x",
         accepted("2028-02-29", "x")),
    ))
    line, past = f"{NEW_URI}{MARKER}", "was listed as pending until 2026-12-31"
    utc_rows = (
        ("the day before its date it passes",
         lambda: verdict(stale_on(line, datetime.date(2026, 12, 30)), None)),
        ("on its date it passes",
         lambda: verdict(stale_on(line, datetime.date(2026, 12, 31)), None)),
        ("the day after its date it is refused",
         lambda: verdict(stale_on(line, datetime.date(2027, 1, 1)), past)),
        ("one second before UTC midnight it passes",
         lambda: verdict(stale_on(line, None, at(2026, 12, 31, 23, 59, 59)), None)),
        ("at UTC midnight after its date it is refused",
         lambda: verdict(stale_on(line, None, at(2027, 1, 1)), past)),
        ("at 19:30 on its date five hours west of UTC (00:30 UTC the next day) it is refused",
         lambda: verdict(stale_on(line, None, at(2026, 12, 31, 19, 30, hours=-5)), past)),
        ("at 04:30 the next day five hours east of UTC (23:30 UTC on its date) it passes",
         lambda: verdict(stale_on(line, None, at(2027, 1, 1, 4, 30, hours=5)), None)),
        ("a non-calendar date on a named entry is refused",
         lambda: verdict(
             judge_text(f"{NEW_URI}  # pending until 2026-02-30: x\n", named=(NEW_URI,)),
             calendar,
         )),
        ("the whole gate names a non-calendar date and prints no traceback", whole_gate_bad_date),
    )
    return rows + checks(utc_rows)


def whole_gate_bad_date() -> str | None:
    code, out = listed_before_naming(f"{NEW_URI}  # pending until 2026-02-30: x", named=False)
    if code != 1 or "is not a calendar date" not in out or "Traceback" in out:
        return f"exit {code}:\n{out}"
    return None


def pending_horizon_checks() -> list[str]:
    """U4: a pending date at most PENDING_HORIZON_DAYS ahead, named or not."""
    module = gate_module()
    days = module.PENDING_HORIZON_DAYS
    last = DAY + datetime.timedelta(days=days)
    over = last + datetime.timedelta(days=1)
    far = "more than 60 days after"

    def pending_until(when: datetime.date | str) -> str:
        return f"{NEW_URI}  # pending until {when}: x\n"

    return checks((
        ("the horizon is 60 days",
         lambda: None if days == 60 else f"PENDING_HORIZON_DAYS is {days}"),
        ("a date 60 days ahead passes", lambda: verdict(judge_text(pending_until(last)), None)),
        ("a date 61 days ahead is refused", lambda: verdict(judge_text(pending_until(over)), far)),
        ("9999-12-31 is refused", lambda: verdict(judge_text(pending_until("9999-12-31")), far)),
        ("a named entry with a far date is refused",
         lambda: verdict(judge_text(pending_until("9999-12-31"), named=(NEW_URI,)), far)),
        ("the horizon only loosens as today advances: 61 days ahead passes a day later",
         lambda: verdict(
             judge_text(pending_until(over), today=DAY + datetime.timedelta(days=1)), None)),
    ))


def gate_on_listing(repo: Path, *also: Path) -> tuple[int, str]:
    """The gate on a staged tree, with the public checkout when the run has one, and ``also``."""
    public = os.environ.get("IDENTIFIER_GATE_ALSO")
    sibling = ("--also", str(ROOT / public)) if public else ()
    extra = [arg for path in also for arg in ("--also", str(path))]
    return gate(repo, *sibling, *extra)


def pending_named_only_in_also_checkout_check() -> list[str]:
    """U5: a pending entry that only another checkout names passes after its date, because naming
    counts every root; without that checkout it is refused after its date."""
    failures = []
    with tempfile.TemporaryDirectory(dir=ROOT.parent) as tmp:
        repo = stage(Path(tmp))
        listing = repo / LISTING
        text = listing.read_text(encoding="utf-8").rstrip("\n")
        yesterday = RUN_DAY - datetime.timedelta(days=1)
        rewrite(listing, f"{text}\n{pending_line(NEW_URI, yesterday)}\n")
        commit_all(repo)
        other = Path(tmp) / "sibling-checkout"
        other.mkdir()
        subprocess.run(["git", "init", "-q", str(other)], check=True, capture_output=True)
        (other / "names-it.md").write_text(f"The sibling names {NEW_URI}.\n", encoding="utf-8")
        commit_all(other)
        cases = (
            ("a pending entry only an --also checkout names passes after its date",
             (other,), 0, "OK: every identifier resolves"),
            ("the same entry without that checkout is refused after its date",
             (), 1, f"was listed as pending until {yesterday}"),
        )
        for what, also, want_code, want_text in cases:
            code, out = gate_on_listing(repo, *also)
            if code != want_code or want_text not in out:
                failures.append(
                    f"{what}: exit {code}, wanted {want_code} and {want_text!r}:\n{out}"
                )
            else:
                print(f"PASS control: {what}")
    return failures


def missing_or_undecodable_listing_is_named_check() -> list[str]:
    """U8: a missing or undecodable listing is refused by name with exit 1 and no traceback, by
    the hermetic gate and by the live check."""
    failures = []
    name = "spec/identifiers-unresolved.txt"
    cases: tuple[tuple[str, bytes | None, str], ...] = (
        ("a missing listing is named, exit 1, no traceback", None, "the listing is missing"),
        ("an undecodable listing is named, exit 1, no traceback",
         b"\xff\xfe not UTF-8\n", "the listing is not UTF-8"),
    )
    for what, data, want in cases:
        with tempfile.TemporaryDirectory(dir=ROOT.parent) as tmp:
            repo = stage(Path(tmp))
            (repo / name).unlink()
            if data is not None:
                (repo / name).write_bytes(data)
            commit_all(repo)
            code, out = gate(repo)
        if code != 1 or f"{name}: {want}" not in out or "Traceback" in out:
            failures.append(f"{what}: exit {code}:\n{out}")
        else:
            print(f"PASS control: {what}")
    failures.extend(checks((
        ("the live check names a missing listing and fetches nothing", live_on_missing_listing),
    )))
    return failures


@contextmanager
def listings_at(served: str, unresolved: str) -> Iterator[Any]:
    """The gate module reading two listings holding ``served`` and ``unresolved``."""
    module = gate_module()
    saved = module.SERVED_ELSEWHERE, module.UNRESOLVED
    with tempfile.TemporaryDirectory() as tmp:
        module.SERVED_ELSEWHERE = Path(tmp) / "served.txt"
        module.UNRESOLVED = Path(tmp) / "unresolved.txt"
        module.SERVED_ELSEWHERE.write_text(served, encoding="utf-8")
        module.UNRESOLVED.write_text(unresolved, encoding="utf-8")
        try:
            yield module
        finally:
            module.SERVED_ELSEWHERE, module.UNRESOLVED = saved


def live_on_missing_listing() -> str | None:
    fetched: list[str] = []

    def answer(url: str) -> int:
        fetched.append(url)
        return 200

    with listings_at(f"{NEW_URI}\n", "") as module:
        module.UNRESOLVED.unlink()
        got = module.live([], fetch=answer, sleep=lambda _s: None, built=set)
    if fetched or not any("the listing is missing" in f for f in got):
        return f"fetched {fetched}, refused {got}"
    return None


def readers_agree(served: str, unresolved: str) -> tuple[set[str], set[str], list[str], list[str]]:
    """(the listing identifiers live() fetches, the entries hermetic() judges, live()'s refusals,
    hermetic()'s refusals) on one pair of listings, with live()'s fetch replaced by a recorder."""
    fetched: list[str] = []
    judged: list[Any] = []
    with listings_at(served, unresolved) as module:
        original = module.judge_listings

        def spy(listings: Any, named: set[str], today: Any = None, clock: Any = None) -> Any:
            judged.append(listings)
            return original(listings, named, today, clock or module.utc_now)

        def answer(url: str) -> int:
            fetched.append(url)
            return 404 if url == THIRD_URI else 200

        module.judge_listings = spy
        try:
            sealed = module.hermetic([], DAY)
            live_failures = module.live([], fetch=answer, sleep=lambda _s: None, built=set)
        finally:
            module.judge_listings = original
    entries = {e.uri for listing in judged for e in listing.served + listing.unresolved}
    return set(fetched), entries, live_failures, sealed


def hermetic_and_live_read_one_listing_parse_check() -> list[str]:
    """U9: the identifiers live() fetches from the listings are the entries hermetic() judges,
    pending or not, and a line one reader refuses the other refuses too."""
    served = (
        "# a header that mentions pending until 2026-12-31: x\n"
        f"{NEW_URI}\n{OTHER_URI}{MARKER}\n"
    )
    fourth = NEW_URI.replace("pull-request", "marker")
    malformed = f"{served}{fourth}  # Pending until 2026-12-31: x\n"

    def same_set() -> str | None:
        fetched, judged, live_failures, _ = readers_agree(served, f"{THIRD_URI}\n")
        want = {NEW_URI, OTHER_URI, THIRD_URI}
        if not (fetched == judged == want) or live_failures:
            return f"live fetched {fetched}, hermetic judged {judged}, live refused {live_failures}"
        return None

    def same_refusal() -> str | None:
        _, _, live_failures, sealed = readers_agree(malformed, f"{THIRD_URI}\n")
        live_bad = [f for f in live_failures if "malformed pending marker" in f]
        sealed_bad = [f for f in sealed if "malformed pending marker" in f]
        if live_bad and live_bad == sealed_bad:
            return None
        return f"live {live_bad}, hermetic {sealed_bad}"

    return checks((
        ("live() fetches exactly the listing entries hermetic() judges, pending or not", same_set),
        ("a malformed line is refused by live() and hermetic() alike", same_refusal),
    ))


def invisible_sibling_reference_checks() -> list[str]:
    """R2-A: a sibling reference is printable ASCII; an invisible or control-only one is empty."""
    mark, bad = f"{NEW_URI}  # pending until 2026-12-31: ", refused("malformed pending marker")
    return table((
        ("a sibling of one no-break space is refused", f"{mark} ", bad),
        ("a sibling of one zero-width space is refused", f"{mark}​", bad),
        ("a sibling of one line separator is refused", f"{mark} ", bad),
        ("a sibling holding a line separator is refused", f"{mark}x y", bad),
        ("a sibling that starts with a no-break space is refused", f"{mark} x", bad),
        ("a sibling of one control character is refused", f"{mark}\x01", bad),
        ("a sibling of one accented letter is refused", f"{mark}é", bad),
        ("a carriage return left by two before the line feed is refused", f"{mark}x\r\r", bad),
        ("trailing spaces are not part of the sibling",
         f"{mark}x y  ", accepted("2026-12-31", "x y")),
        ("a sibling of printable ASCII is read whole",
         f"{mark}#12 a~", accepted("2026-12-31", "#12 a~")),
    ))


def live_fetches_only_admitted_https_entries_check() -> list[str]:
    """R2-B: live() fetches an entry the parser admitted, and only an https URL under a recognised
    host; anything else is named, never fetched and never a traceback."""
    http_uri, file_uri = NEW_URI.replace("https", "http", 1), "file:///etc/hostname"
    userinfo = NEW_URI.replace("probityai.github.io", "probityai.github.io@evil.test", 1)
    bad_lines = (f"{OTHER_URI}  # Pending until 2026-12-31: x", ORG_URI, http_uri, file_uri)
    stray = {http_uri, file_uri, "https://example.org/predicate/v1/x", userinfo}

    def case(
        listing: str, built: set[str], names: tuple[str, ...], forge: bool = False
    ) -> str | None:
        """What live() fetched and refused for ``listing`` (or a parser result forged to hold
        ``file_uri`` as an admitted entry): every name is refused, only admitted URLs fetched."""
        asked: list[str] = []

        def record(url: str) -> int:
            asked.append(url)
            return 200

        with listings_at(listing, f"{THIRD_URI}\n") as module:
            real = module.read_listings
            if forge:
                entry = module.Entry(file_uri, Path("served.txt"), 1, None, None, False)
                module.read_listings = lambda: module.Listings([entry], [], [], False)
            try:
                got = module.live([], fetch=record, sleep=lambda _s: None, built=lambda: built)
            finally:
                module.read_listings = real
        want = [] if forge else sorted({NEW_URI, THIRD_URI})
        if sorted(asked) != want or not all(any(n in f for f in got) for n in names):
            return f"fetched {sorted(asked)}, refused {got}"
        return None

    lines = tuple(f"served.txt:{n}" for n in range(2, 2 + len(bad_lines)))
    return checks((
        ("a refused listing line is named and never fetched",
         lambda: case("\n".join((NEW_URI, *bad_lines)) + "\n", set(), lines)),
        ("a built page off https or off the recognised hosts is named, not fetched",
         lambda: case(f"{NEW_URI}\n", stray, tuple(stray))),
        ("an admitted listing entry off https is named, not fetched",
         lambda: case("", set(), (file_uri,), forge=True)),
    ))


@contextmanager
def runner_zone(name: str) -> Iterator[None]:
    """The process clock zone set to ``name`` and put back: a later check starts gate processes."""
    saved = os.environ.get("TZ")
    os.environ["TZ"] = name
    time.tzset()
    try:
        yield
    finally:
        if saved is None:
            del os.environ["TZ"]
        else:
            os.environ["TZ"] = saved
        time.tzset()


def default_clock_is_utc_in_any_zone_check() -> list[str]:
    """R2-C: the default clock is UTC whatever the runner's zone: an aware UTC time, and the
    pending date held to the UTC date."""
    module = gate_module()
    failures = []
    for judge in (module.stale_listings, module.judge_listings):
        if inspect.signature(judge).parameters["clock"].default is not module.utc_now:
            failures.append(f"{judge.__name__} does not default to the UTC clock")
    past, utc = "was listed as pending until", datetime.UTC

    def due(day: datetime.date) -> str:
        return f"{NEW_URI}  # pending until {day}: x"

    for zone in ("KIR-14", "SST+11", "UTC0"):  # POSIX forms: 14 h east, 11 h west, UTC
        with runner_zone(zone):
            now = module.utc_now()  # bound before the loop; the first pass sets it again
            problems: list[str | None] = []
            for _ in range(2):  # a second pass when the UTC date turned over during the first
                today = datetime.datetime.now(utc).date()
                now = module.utc_now()
                problems = [
                    verdict(stale_on(due(today), None), None),
                    verdict(stale_on(due(today - datetime.timedelta(days=1)), None), past),
                ]
                if today == datetime.datetime.now(utc).date():
                    break
        lag = abs(now - datetime.datetime.now(utc))
        if now.tzinfo != utc or lag > datetime.timedelta(minutes=1):
            problems.append(f"utc_now gave {now!r}")
        failures += [f"in zone {zone}: {p}" for p in problems if p]
        if not any(problems):
            print(f"PASS control: the default clock is UTC with the runner zone set to {zone}")
    return failures


def horizon_never_overflows_check() -> list[str]:
    """R2-D: today plus the horizon is capped at date.max, so a --today near it judges."""
    top, back = datetime.date.max, datetime.timedelta

    def until(day: datetime.date) -> str:
        return f"{NEW_URI}  # pending until {day}: x\n"

    return checks((
        ("a --today of the last date judges a stale entry",
         lambda: verdict(judge_text(f"{NEW_URI}\n", today=top), "no tracked file names it")),
        ("a pending date of the last date passes on the last date",
         lambda: verdict(judge_text(until(top), today=top), None)),
        ("the cap does not wrap: the last date passes at the horizon",
         lambda: verdict(judge_text(until(top), today=top - back(60)), None)),
        ("the cap does not wrap: the last date is refused past the horizon",
         lambda: verdict(judge_text(until(top), today=top - back(61)), "more than 60 days after")),
        ("the whole gate with --today 9999-12-31 judges with no traceback", whole_gate_at_date_max),
    ))


def whole_gate_at_date_max() -> str | None:
    also = os.environ.get("IDENTIFIER_GATE_ALSO")
    extra = ("--also", str(ROOT / also)) if also else ()
    code, out = gate(ROOT, *extra, today=datetime.date.max)
    return None if code in (0, 1) and "Traceback" not in out else f"exit {code}:\n{out}"


def committed_tree_passes_check() -> list[str]:
    """The census: the committed tree, with the public checkout when the run has one, passes."""
    failures = []
    also = os.environ.get("IDENTIFIER_GATE_ALSO")
    extra = ("--also", str(ROOT / also)) if also else ()
    code, out = gate(ROOT, *extra)
    if code != 0:
        failures.append(f"the committed tree fails the gate:\n{out}")
    else:
        print("PASS the committed tree resolves every identifier it names")
    return failures


def main() -> int:
    failures = committed_tree_passes_check()

    with tempfile.TemporaryDirectory(dir=ROOT.parent) as tmp:
        repo = stage(Path(tmp))
        registry = repo / "spec" / "predicates" / "REGISTRY.md"
        text = registry.read_text(encoding="utf-8")
        start = text.index("### `predicate/v1/self-reported-record`")
        end = text.index("## Registered here")
        rewrite(registry, text[:start] + text[end:])
        commit_all(repo)
        code, out = gate(repo)
        if code != 1 or "predicate/v1/self-reported-record is named in" not in out:
            failures.append(
                f"an unregistered, referenced URI was not refused (exit {code}):\n{out}"
            )
        else:
            print("PASS control: a referenced URI missing from the registry is refused")

    with tempfile.TemporaryDirectory(dir=ROOT.parent) as tmp:
        repo = stage(Path(tmp))
        planted = f'{{"predicateType":"{HOST}/predicate/v9/only-in-a-payload"}}'
        envelope = {"payload": base64.b64encode(planted.encode()).decode(), "signatures": []}
        (repo / "docs" / "planted-envelope.json").write_text(json.dumps(envelope), encoding="utf-8")
        commit_all(repo)
        code, out = gate(repo)
        if code != 1 or "predicate/v9/only-in-a-payload" not in out:
            failures.append(f"a URI inside a base64 payload was not found (exit {code}):\n{out}")
        else:
            print("PASS control: a URI only inside a signed payload is found and refused")

    for depth, name in DEEP_DEPTHS:
        with tempfile.TemporaryDirectory(dir=ROOT.parent) as tmp:
            repo = stage(Path(tmp))
            planted = f'{{"predicateType":"{HOST}/predicate/v9/{name}"}}'
            inner = json.dumps({"payload": base64.b64encode(planted.encode()).decode()})
            deep = '{"a":' * depth + inner + "}" * depth
            (repo / "docs" / "planted-deep.json").write_text(deep, encoding="utf-8")
            commit_all(repo)
            code, out = gate(repo)
            if code != 1 or f"predicate/v9/{name}" not in out or "Traceback" in out:
                failures.append(
                    f"a URI in a payload {depth} levels deep was not found and refused "
                    f"cleanly (exit {code}):\n{out}"
                )
            else:
                print(f"PASS control: a payload {depth} levels deep is found and refused")

    with tempfile.TemporaryDirectory(dir=ROOT.parent) as tmp:
        repo = stage(Path(tmp))
        (repo / "docs" / "planted-schema.md").write_text(
            f"A record names {HOST}/schema/ghost-schema/v1 and no schema backs it.\n",
            encoding="utf-8",
        )
        commit_all(repo)
        code, out = gate(repo)
        if code != 1 or "schema/ghost-schema/v1" not in out:
            failures.append(
                f"a schema identifier with no schema was not refused (exit {code}):\n{out}"
            )
        else:
            print("PASS control: a schema identifier no schema backs is refused")

    with tempfile.TemporaryDirectory(dir=ROOT.parent) as tmp:
        repo = stage(Path(tmp))
        new_host = "https://probityai.org/agent-evidence-vectors"
        planted = (f"{new_host}/predicate/v9/only-under-the-new-host\n"
                   f"{new_host}/predicate/v1/observed-effect\n"
                   "http://probityai.org/agent-evidence-vectors/predicate/v9/not-a-recognised-spelling\n")
        (repo / "docs" / "planted-new-host.txt").write_text(planted, encoding="utf-8")
        commit_all(repo)
        code, out = gate(repo)
        if (code != 1 or "predicate/v9/only-under-the-new-host" not in out
                or "not-a-recognised-spelling" in out or "observed-effect is named" in out):
            failures.append(f"the new host was not read as ours (exit {code}):\n{out}")
        else:
            print("PASS control: a URI under the new host is checked like one under the old host")

    failures.extend(order_independence_checks())
    failures.extend(staged_checks_hold_with_real_pending_lines_check())
    failures.extend(pending_line_grammar_checks())
    failures.extend(pending_marker_spellings_checks())
    failures.extend(pending_marker_whitespace_checks())
    failures.extend(duplicate_listing_lines_checks())
    failures.extend(pending_date_limits_checks())
    failures.extend(pending_horizon_checks())
    failures.extend(pending_named_only_in_also_checkout_check())
    failures.extend(missing_or_undecodable_listing_is_named_check())
    failures.extend(hermetic_and_live_read_one_listing_parse_check())
    failures.extend(invisible_sibling_reference_checks())
    failures.extend(live_fetches_only_admitted_https_entries_check())
    failures.extend(default_clock_is_utc_in_any_zone_check())
    failures.extend(horizon_never_overflows_check())
    failures.extend(in_process_checks())

    for failure in failures:
        print(f"FAIL {failure}")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
