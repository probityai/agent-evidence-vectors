"""No corpus checker keeps a clock, and no typed epoch disagrees with the instant it names.

Issue 821: the SCITT/COSE generator and its checker both typed 1789041600 beside
the instant "2026-09-09T12:00:00Z" and called the two the same. The number is
2026-09-10T12:00:00Z. The checker judged exp and nbf against its own copy of the
number, so it agreed with the generator and a member declaring statement-expired
shipped with an exp 23 hours after its own verificationTime. One sibling had the
same shape: vectors-actor-marker-survival typed 1795359600 with the comment
2026-11-21T15:00:00Z, which is 2026-11-22T15:00:00Z (there every instant derives
from the number, so no member was wrong).

Two rules, each a scan of the repository and each tested on the inputs that
broke it:

1. A corpus checker (``corpora/*/check_vectors.py``) binds no module-level name
   to an integer that reads as a Unix time. A checker judges a time claim against
   the instant its member declares; a clock of its own can disagree with every
   member and agree with the generator.
2. An integer literal that reads as a Unix time and has an RFC 3339 instant or
   date in the comment on its own line names that instant. A comment that
   disagrees with its number is the one place a reader looks to check the
   arithmetic, and it lies.
"""

from __future__ import annotations

import ast
import io
import re
import tokenize
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
#: 2001-09-09T01:46:40Z through 2100-01-01: wide enough for every corpus clock,
#: narrow enough that counts and sizes do not read as instants.
LOW, HIGH = 1_000_000_000, 4_102_444_800
STAMP = re.compile(
    r"(?P<date>[0-9]{4}-[0-9]{2}-[0-9]{2})"
    r"(?:[Tt ](?P<time>[0-9]{2}:[0-9]{2}(?::[0-9]{2})?)"
    r"(?P<zone>[Zz]|[+-][0-9]{2}:?[0-9]{2})?)?"
)


def _is_epoch(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and LOW <= value < HIGH


def checker_clocks(source: str) -> list[tuple[int, str, int]]:
    """Every module-level `NAME = <epoch int>` (plain or annotated) in a checker."""
    found = []
    for node in ast.parse(source).body:
        targets: list[ast.expr] = []
        value: ast.expr | None = None
        if isinstance(node, ast.Assign):
            targets, value = node.targets, node.value
        elif isinstance(node, ast.AnnAssign):
            targets, value = [node.target], node.value
        if isinstance(value, ast.Constant) and _is_epoch(value.value):
            for target in targets:
                if isinstance(target, ast.Name):
                    found.append((node.lineno, target.id, int(value.value)))
    return found


def _named_instant(comment: str) -> tuple[str, datetime, bool] | None:
    """The instant a comment names, and whether it names a time of day.

    Whether a time was named is read from the time group the pattern captured,
    never from the separator: RFC 3339 Section 5.6 allows a lowercase `t`, and a
    test for an uppercase `T` in the matched text sent `2026-11-22t16:00:00Z`
    to the date-only comparison, so a literal off by hours on the right day
    passed. A numeric offset is applied rather than dropped, so a comment that
    names its instant in another zone is compared at the instant it names.
    """
    match = STAMP.search(comment)
    if match is None:
        return None
    clock = match.group("time")
    hms = clock or "00:00:00"
    if len(hms) == 5:
        hms += ":00"
    try:
        named = datetime.strptime(f"{match.group('date')}T{hms}", "%Y-%m-%dT%H:%M:%S")
    except ValueError:
        return None
    named = named.replace(tzinfo=UTC)
    zone = match.group("zone") or ""
    if zone[:1] in ("+", "-"):
        digits = zone[1:].replace(":", "")
        offset = timedelta(hours=int(digits[:2]), minutes=int(digits[2:]))
        named = named - offset if zone[0] == "+" else named + offset
    return match.group(0), named, clock is not None


def comment_mismatches(source: str) -> list[tuple[int, int, str, str]]:
    """Every epoch literal whose same-line comment names a different instant.

    A comment naming only a date is compared by date; one naming a time is
    compared to the second.
    """
    numbers: dict[int, list[int]] = {}
    comments: dict[int, str] = {}
    for token in tokenize.generate_tokens(io.StringIO(source).readline):
        if token.type == tokenize.NUMBER:
            text = token.string.replace("_", "")
            if text.isdigit() and _is_epoch(int(text)):
                numbers.setdefault(token.start[0], []).append(int(text))
        elif token.type == tokenize.COMMENT:
            comments[token.start[0]] = token.string
    bad = []
    for line, values in numbers.items():
        named = _named_instant(comments.get(line, ""))
        if named is None or len(values) != 1:
            continue
        text, instant, timed = named
        actual = datetime.fromtimestamp(values[0], UTC)
        same = actual == instant if timed else actual.date() == instant.date()
        if not same:
            bad.append((line, values[0], text, actual.strftime("%Y-%m-%dT%H:%M:%SZ")))
    return bad


def _python_sources() -> list[Path]:
    roots = ["corpora", "packaging", "scripts", "interop", "tools", "vectors"]
    return sorted(p for root in roots for p in (REPO / root).rglob("*.py") if p.is_file())


# The two shapes as they stood at v0.40.0, committed as the inputs the scan must catch.
SCITT_CHECKER_V0400 = '''
CWT_NBF = 5
ALG_ED25519 = -19
NOW_EPOCH = 1789041600
COSE_SIGN1_TAG = 18
'''
ACTOR_MARKER_V0400 = '''
U = "user:alice@example.com"
T0 = 1795359600  # 2026-11-21T15:00:00Z
EXP = T0 + 3600
'''


def test_the_v0400_scitt_checker_clock_is_caught() -> None:
    assert checker_clocks(SCITT_CHECKER_V0400) == [(4, "NOW_EPOCH", 1789041600)]


def test_the_v0400_actor_marker_comment_is_caught() -> None:
    assert comment_mismatches(ACTOR_MARKER_V0400) == [
        (3, 1795359600, "2026-11-21T15:00:00Z", "2026-11-22T15:00:00Z")
    ]


@pytest.mark.parametrize(
    "source",
    [
        "T0 = 1795359600  # 2026-11-22T15:00:00Z\n",
        "T0 = 1795305600  # 2026-11-22\n",
        "T0 = 1_795_359_600  # 2026-11-22T15:00Z\n",
        "N = 1795359600  # a count, no instant named\n",
        "N = 42  # 2026-11-21T15:00:00Z\n",
        "T0 = 1795359600  # 2026-11-22t15:00:00z\n",
        "T0 = 1795359600  # 2026-11-22T16:00:00+01:00\n",
        "T0 = 1795359600  # 2026-11-22T10:00:00-0500\n",
    ],
)
def test_an_agreeing_or_unnamed_literal_passes(source: str) -> None:
    assert comment_mismatches(source) == []


@pytest.mark.parametrize(
    "source",
    [
        "T0 = 1795305600  # 2026-11-21\n",
        "T0: int = 1789041600  # 2026-09-09T12:00:00Z\n",
        "f(1789041600)  # 2026-09-09 12:00:00\n",
        # A lowercase separator once sent a timed comment to the date-only
        # comparison, so a literal an hour or a minute off on the right day passed.
        "T0 = 1795359600  # 2026-11-22t16:00:00Z\n",
        "T0 = 1795359600  # 2026-11-22t15:01Z\n",
        # An offset was once dropped: 15:00+01:00 is 14:00Z, not the 15:00Z typed.
        "T0 = 1795359600  # 2026-11-22T15:00:00+01:00\n",
    ],
)
def test_a_disagreeing_literal_is_caught(source: str) -> None:
    assert len(comment_mismatches(source)) == 1


@pytest.mark.parametrize(
    "source",
    ["NOW: int = 1789041600\n", "A = B = 1790000000\n", "T = 1_789_041_600\n"],
)
def test_every_spelling_of_a_checker_clock_is_caught(source: str) -> None:
    assert checker_clocks(source) != []


def test_no_corpus_checker_keeps_a_clock() -> None:
    checkers = sorted((REPO / "corpora").glob("*/check_vectors.py"))
    assert len(checkers) > 10, "the scan found too few checkers to mean anything"
    held = {
        str(path.relative_to(REPO)): clocks
        for path in checkers
        if (clocks := checker_clocks(path.read_text(encoding="utf-8")))
    }
    assert held == {}


def test_no_typed_epoch_disagrees_with_the_instant_its_comment_names() -> None:
    sources = _python_sources()
    assert len(sources) > 100, "the scan found too few files to mean anything"
    wrong: dict[str, object] = {}
    for path in sources:
        # A file the scan cannot read is reported, never skipped: an unread file
        # passing as clean is the failure this test exists to remove.
        try:
            found: object = comment_mismatches(path.read_text(encoding="utf-8"))
        except (SyntaxError, tokenize.TokenError, UnicodeDecodeError) as exc:
            found = f"unreadable: {exc}"
        if found:
            wrong[str(path.relative_to(REPO))] = found
    assert wrong == {}
