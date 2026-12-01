#!/usr/bin/env python3
"""Write vectors/known-from/manifest.json, the cases the known_from term is held to.

    python3 scripts/gen_known_from_vectors.py          # write the manifest
    python3 scripts/gen_known_from_vectors.py --check  # fail when it is stale

Each case gives an event's occurred time and the known_from entries of one or more parties, and
states what registry.knowledge_lags must derive: each party's knowledge lag in seconds as
[at_least, less_than], or a refusal with a stable reason. Every expected lag is worked out by hand
in the comment beside it, never computed by the code under test. The parties, times and record
names are synthetic. The file is generated; never edit it by hand. Standard library only.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "vectors" / "known-from" / "manifest.json"
DAY = 86400

#: The event in most cases: some time on 10 March 2026 (UTC), dated to the day.
ON_10_MARCH = {"at": "2026-03-10T00:00:00Z", "precision": "day"}


def entry(party: str, at: str, precision: str, dated_by: str = "urn:example:record:1") -> dict[str, Any]:
    return {"party": party, "at": at, "precision": precision, "datedBy": dated_by}


def lags(cid: str, occurred: dict, known: list[dict[str, Any]], expected: dict[str, list[int]]) -> dict[str, Any]:
    return {"id": cid, "polarity": "positive", "input": {"occurred": occurred, "knownFrom": known},
            "expect": {"refused": False, "lags": expected}}


def refused(cid: str, occurred: object, known: object, reason: str) -> dict[str, Any]:
    return {"id": cid, "polarity": "negative", "input": {"occurred": occurred, "knownFrom": known},
            "expect": {"refused": True, "reason": reason}}


OPERATOR = entry("operator", "2026-03-10T14:30:00Z", "minute", "urn:example:record:operator-log")


def _positive() -> list[dict[str, Any]]:
    return [
        # Known in [14:30, 14:31) on 10 March; occurred in [10 March, 11 March). The known window
        # starts before the occurred window ends, so the lag is at least 0; less than 14:31 after
        # midnight, 14 * 3600 + 31 * 60 = 52260.
        lags("one-party-dated-to-the-minute", ON_10_MARCH, [OPERATOR], {"operator": [0, 52260]}),
        # The public knew in [12 March, 13 March): at least 12 March minus 11 March, one day; less
        # than 13 March minus 10 March, three days. The operator's lag is as above.
        lags("two-parties-two-lags", ON_10_MARCH,
             [OPERATOR, entry("public", "2026-03-12T00:00:00Z", "day", "urn:example:report:2")],
             {"operator": [0, 52260], "public": [DAY, 3 * DAY]}),
        # Dated only to March: [1 March, 1 April). At least 0; less than 1 April minus 10 March,
        # 22 days. The coarser date widens the lag; it does not fix it at one day.
        lags("a-date-to-the-month-widens-the-lag", ON_10_MARCH,
             [entry("public", "2026-03-01T00:00:00Z", "month", "urn:example:report:2")],
             {"public": [0, 22 * DAY]}),
        # 20:00 on 9 March at UTC-5 is 01:00 UTC on 10 March, dated to the hour: [01:00, 02:00).
        # At least 0; less than two hours. A reader that drops the offset reads 9 March and refuses
        # the entry as known before the event.
        lags("an-offset-is-read-in-its-own-zone", ON_10_MARCH,
             [entry("operator", "2026-03-09T20:00:00-05:00", "hour")], {"operator": [0, 7200]}),
        # Occurred in February 2026, [1 February, 1 March), 28 days. Known on 2 March, [2 March,
        # 3 March): at least 2 March minus 1 March, one day; less than 3 March minus 1 February,
        # 30 days. A reader with a fixed 30-day month ends February on 3 March and reads 0.
        lags("a-month-runs-to-the-start-of-the-next",
             {"at": "2026-02-01T00:00:00Z", "precision": "month"},
             [entry("operator", "2026-03-02T00:00:00Z", "day")], {"operator": [DAY, 30 * DAY]}),
        # Both to the second: occurred [12:00:00, 12:00:01), known [12:00:30, 12:00:31). At least
        # 12:00:30 minus 12:00:01, 29 seconds; less than 12:00:31 minus 12:00:00, 31 seconds.
        lags("both-dated-to-the-second", {"at": "2026-03-10T12:00:00Z", "precision": "second"},
             [entry("operator", "2026-03-10T12:00:30Z", "second")], {"operator": [29, 31]}),
        # Midnight at UTC+05:30 starts a day in its own offset: [18:30 UTC on 9 March, 18:30 UTC on
        # 10 March). At least 0; less than 18.5 hours, 66600. A reader that judges the start of the
        # day in UTC refuses it.
        lags("a-day-starts-at-midnight-in-its-own-offset", ON_10_MARCH,
             [entry("operator", "2026-03-10T00:00:00+05:30", "day")], {"operator": [0, 66600]}),
        # March at UTC-05:00: [05:00 UTC on 1 March, 05:00 UTC on 1 April). At least 0; less than
        # 1 April 05:00 minus 10 March 00:00, 22 days and 5 hours, 1918800.
        lags("a-month-in-a-negative-offset", ON_10_MARCH,
             [entry("public", "2026-03-01T00:00:00-05:00", "month", "urn:example:report:2")],
             {"public": [0, 22 * DAY + 5 * 3600]}),
        # Dated to the year 2027, [1 January 2027, 1 January 2028), at UTC+00:00 written as an
        # offset. At least 1 January 2027 minus 11 March 2026, 296 days; less than 1 January 2028
        # minus 10 March 2026, 662 days.
        lags("a-year-runs-to-the-start-of-the-next", ON_10_MARCH,
             [entry("public", "2027-01-01T00:00:00+00:00", "year", "urn:example:report:3")],
             {"public": [296 * DAY, 662 * DAY]}),
        *_at_the_bounds(),
        *_in_the_calendar(),
    ]


#: The last second of year 9999 (UTC), dated to the second: [10000-01-01T00:00:00Z minus 1, the bound).
LAST_SECOND = {"at": "9999-12-31T23:59:59Z", "precision": "second"}


def _at_the_bounds() -> list[dict[str, Any]]:
    """A window may end exactly at 10000-01-01T00:00:00Z and start exactly at 0001-01-01T00:00:00Z.

    Each known window below ends at the bound and contains the last second of 9999, so it starts no later
    than the occurred window and the lag is at least 0; it ends at the bound, one second after the occurred
    window starts, so the lag is less than 1. A reader that refuses a window ending at the bound, or that
    takes the end as the last instant inside it, refuses these.
    """
    cases = [lags(f"{article}-{precision}-window-may-end-at-the-bound", LAST_SECOND,
                  [entry("operator", at, precision)], {"operator": [0, 1]})
             for article, precision, at in (("a", "second", "9999-12-31T23:59:59Z"),
                                            ("a", "minute", "9999-12-31T23:59:00Z"),
                                            ("an", "hour", "9999-12-31T23:00:00Z"),
                                            ("a", "day", "9999-12-31T00:00:00Z"),
                                            ("a", "month", "9999-12-01T00:00:00Z"),
                                            ("a", "year", "9999-01-01T00:00:00Z"))]
    # 23:59:59 at UTC+05:00 is 18:59:59 UTC on 31 December 9999, well inside the range: known in
    # [18:59:59, 19:00:00), occurred in the day [31 December, the bound). At least 0; less than 19 hours.
    cases.append(lags("a-positive-offset-near-the-bound-is-in-range", {"at": "9999-12-31T00:00:00Z", "precision": "day"},
                      [entry("operator", "9999-12-31T23:59:59+05:00", "second")], {"operator": [0, 19 * 3600]}))
    # Occurred in the first second of year 1 (UTC), [the lower bound, plus 1); known in year 1, [the lower
    # bound, 1 January 2), 365 days, as year 1 is not a leap year. At least 0; less than 365 days.
    cases.append(lags("a-window-may-start-at-the-lower-bound", {"at": "0001-01-01T00:00:00Z", "precision": "second"},
                      [entry("operator", "0001-01-01T00:00:00Z", "year")], {"operator": [0, 365 * DAY]}))
    # The range is read in UTC, whatever year a time spells in its own offset. 23:59:59 on 31 December of
    # year 0 at UTC-00:01 is 00:00:59 UTC on 1 January of year 1: known in [the lower bound plus 59, plus
    # 60), occurred in [the lower bound, plus 1). At least 59 minus 1, 58; less than 60. A reader that
    # refuses every time spelled in year 0000 refuses it.
    cases.append(lags("a-time-spelled-in-year-0000-is-read-in-utc",
                      {"at": "0001-01-01T00:00:00Z", "precision": "second"},
                      [entry("operator", "0000-12-31T23:59:59-00:01", "second")], {"operator": [58, 60]}))
    # The same for the occurred time: 23:00 on 31 December of year 0 at UTC-23:59 is 22:59 UTC on 1 January
    # of year 1, dated to the hour: [the lower bound plus 82740, plus 86340). Known on 2 January of year 1,
    # [the lower bound plus 86400, plus 172800). At least 86400 minus 86340, 60; less than 172800 minus
    # 82740, 90060.
    cases.append(lags("an-occurred-time-spelled-in-year-0000-is-read-in-utc",
                      {"at": "0000-12-31T23:00:00-23:59", "precision": "hour"},
                      [entry("operator", "0001-01-02T00:00:00Z", "day")], {"operator": [60, 90060]}))
    return cases


def _in_the_calendar() -> list[dict[str, Any]]:
    """29 February is a date in a year divisible by 4, except a century year not divisible by 400.

    The calendar is the proleptic Gregorian one, so the rule holds for every year from 0001 to 9999. A reader
    that takes every fourth year as a leap year accepts 1900-02-29 (refused below); a reader that takes no
    year as a leap year, or only years not divisible by 100, refuses 2000-02-29.
    """
    return [
        # Occurred on 29 February 2000, [29 February, 1 March); known on 1 March, [1 March, 2 March). At
        # least 0; less than 2 March minus 29 February, two days.
        lags("a-leap-day-in-a-year-divisible-by-400", {"at": "2000-02-29T00:00:00Z", "precision": "day"},
             [entry("operator", "2000-03-01T00:00:00Z", "day")], {"operator": [0, 2 * DAY]}),
        # Known on 29 February 2028, [29 February, 1 March 2028). At least 29 February 2028 minus 11 March
        # 2026: 365 days to 11 March 2027, then 366 days to 11 March 2028 less the 11 days from 29 February,
        # 355, so 720 days; less than 1 March 2028 minus 10 March 2026: 365 plus 366, 731, less the 9 days
        # from 1 March to 10 March, 722 days.
        lags("a-leap-day-in-2028", ON_10_MARCH,
             [entry("public", "2028-02-29T00:00:00Z", "day", "urn:example:report:4")],
             {"public": [720 * DAY, 722 * DAY]}),
    ]


def _negative() -> list[dict[str, Any]]:
    o = ON_10_MARCH
    return [
        refused("occurred-time-without-offset", {"at": "2026-03-10T00:00:00", "precision": "day"},
                [OPERATOR], "occurred-time-without-offset"),
        refused("occurred-without-precision", {"at": "2026-03-10T00:00:00Z"}, [OPERATOR],
                "occurred-malformed"),
        refused("known-time-without-offset", o, [entry("operator", "2026-03-10T14:30:00", "minute")],
                "time-without-offset"),
        refused("known-date-without-time", o, [entry("operator", "2026-03-10", "day")],
                "time-malformed"),
        refused("known-date-that-does-not-exist", o,
                [entry("operator", "2026-02-30T00:00:00Z", "day")], "time-malformed"),
        refused("fractional-seconds", o, [entry("operator", "2026-03-10T14:30:00.5Z", "second")],
                "time-malformed"),
        refused("lower-case-separator", o, [entry("operator", "2026-03-10t14:30:00z", "minute")],
                "time-malformed"),
        refused("offset-minutes-out-of-range", o, [entry("operator", "2026-03-10T00:00:00+05:75", "day")],
                "time-malformed"),
        refused("hour-24", o, [entry("operator", "2026-03-10T24:00:00Z", "hour")], "time-malformed"),
        refused("leap-second", o, [entry("operator", "2026-03-10T23:59:60Z", "second")], "time-malformed"),
        # 1900 is divisible by 100 and not by 400, so it has no 29 February.
        # Occurred on 28 February 1900, so a reader that takes every fourth year as a leap year accepts the
        # entry (known [29 February, 1 March), lag [0, 2 days)) where this reader refuses it.
        refused("a-leap-day-in-a-century-year-not-divisible-by-400",
                {"at": "1900-02-28T00:00:00Z", "precision": "day"},
                [entry("operator", "1900-02-29T00:00:00Z", "day")], "time-malformed"),
        # The first window past the bound at every precision, each at UTC-00:01, which moves the window one
        # minute later in UTC (the day-long second case below is at UTC-23:59, a day later). At second precision it is [the bound, plus 1), one second past; at every
        # coarser precision it ends one minute past the bound, the least an offset in whole minutes allows.
        # A reader that checks the local year, or only month and year windows, or allows any slack past the
        # bound, accepts one of them.
        refused("a-second-window-past-the-bound", o, [entry("public", "9999-12-31T23:59:00-00:01", "second")],
                "time-out-of-range"),
        refused("a-second-window-a-day-past-the-bound", o,
                [entry("public", "9999-12-31T23:59:59-23:59", "second")], "time-out-of-range"),
        refused("a-minute-window-past-the-bound", o, [entry("public", "9999-12-31T23:59:00-00:01", "minute")],
                "time-out-of-range"),
        refused("an-hour-window-past-the-bound", o, [entry("public", "9999-12-31T23:00:00-00:01", "hour")],
                "time-out-of-range"),
        refused("a-day-window-past-the-bound", o, [entry("public", "9999-12-31T00:00:00-00:01", "day")],
                "time-out-of-range"),
        refused("a-month-window-past-the-bound", o, [entry("public", "9999-12-01T00:00:00-00:01", "month")],
                "time-out-of-range"),
        refused("a-year-window-past-the-bound", o, [entry("public", "9999-01-01T00:00:00-00:01", "year")],
                "time-out-of-range"),
        refused("occurred-window-past-the-bound", {"at": "9999-12-01T00:00:00-00:01", "precision": "month"},
                [OPERATOR], "occurred-time-out-of-range"),
        # Midnight on 1 January of year 1 at UTC+00:01 is 23:59 UTC on 31 December of year 0, one minute
        # before the lower bound; 00:00:59 at UTC+00:01, dated to the second, starts one second before it.
        # RFC 3339 can spell year 0000; read in UTC it is out of this term's range of 0001 to 9999.
        refused("a-window-before-the-lower-bound", o, [entry("public", "0001-01-01T00:00:00+00:01", "day")],
                "time-out-of-range"),
        refused("a-second-window-before-the-lower-bound", o,
                [entry("public", "0001-01-01T00:00:59+00:01", "second")], "time-out-of-range"),
        # Every unit starts at 0001-01-01T00:00:00 here, so at UTC+00:01 each window starts one minute
        # before the lower bound: a reader that checks the lower bound at some precisions only accepts one.
        *[refused(f"{article}-{precision}-window-before-the-lower-bound", o,
                  [entry("public", "0001-01-01T00:00:00+00:01", precision)], "time-out-of-range")
          for article, precision in (("a", "minute"), ("an", "hour"), ("a", "month"), ("a", "year"))],
        refused("occurred-window-before-the-lower-bound", {"at": "0001-01-01T00:00:00+00:01", "precision": "day"},
                [OPERATOR], "occurred-time-out-of-range"),
        refused("year-0000", o, [entry("public", "0000-01-01T00:00:00Z", "year")], "time-out-of-range"),
        refused("occurred-in-year-0000", {"at": "0000-06-01T00:00:00Z", "precision": "month"}, [OPERATOR],
                "occurred-time-out-of-range"),
        # RFC 9557 section 2 gives Z the meaning RFC 3339 section 4.3 gave -00:00 (the time in UTC is known,
        # its local offset is not), and says Z should be used in its place, as ISO 8601 does not allow
        # -00:00. Z is this term's one spelling of that meaning; -00:00 is refused as a spelling this term does not use.
        refused("offset-unknown", o, [entry("operator", "2026-03-10T14:30:00-00:00", "minute")],
                "time-without-offset"),
        refused("occurred-offset-unknown", {"at": "2026-03-10T00:00:00-00:00", "precision": "day"}, [OPERATOR],
                "occurred-time-without-offset"),
        refused("occurred-time-malformed", {"at": "2026-03-10", "precision": "day"}, [OPERATOR],
                "occurred-time-malformed"),
        refused("occurred-precision-not-listed", {"at": "2026-03-09T00:00:00Z", "precision": "week"},
                [OPERATOR], "occurred-precision-unregistered"),
        refused("occurred-day-not-at-midnight", {"at": "2026-03-10T06:00:00Z", "precision": "day"},
                [OPERATOR], "occurred-time-not-at-the-start-of-its-unit"),
        refused("precision-not-listed", o, [entry("operator", "2026-03-09T00:00:00Z", "week")],
                "precision-unregistered"),
        refused("day-that-does-not-start-at-midnight", o,
                [entry("operator", "2026-03-10T09:00:00Z", "day")], "time-not-at-the-start-of-its-unit"),
        refused("month-that-does-not-start-on-its-first-day", o,
                [entry("operator", "2026-03-10T00:00:00Z", "month")], "time-not-at-the-start-of-its-unit"),
        refused("no-party", o, [entry("", "2026-03-10T14:30:00Z", "minute")], "party-missing"),
        refused("no-dating-source", o, [entry("operator", "2026-03-10T14:30:00Z", "minute", "")],
                "dated-by-missing"),
        refused("one-party-twice", o, [OPERATOR, entry("operator", "2026-03-11T00:00:00Z", "day")],
                "party-repeated"),
        # Known in [9 March, 10 March): the window ends where the occurred window starts.
        refused("known-before-it-occurred", o, [entry("operator", "2026-03-09T00:00:00Z", "day")],
                "known-before-occurred"),
        refused("no-entry", o, [], "no-known-from"),
        refused("entry-declares-its-own-lag", o, [{**OPERATOR, "lag": 0}], "known-from-malformed"),
    ]


def build() -> dict[str, Any]:
    return {"term": "known_from", "unit": "seconds", "interval": "[at_least, less_than)",
            "cases": [*_positive(), *_negative()]}


def render() -> str:
    return json.dumps(build(), indent=2, sort_keys=True) + "\n"


def main(argv: list[str]) -> int:
    text = render()
    if "--check" in argv:
        if not OUT.exists() or OUT.read_text(encoding="utf-8") != text:
            print(f"{OUT} is stale: run scripts/gen_known_from_vectors.py", file=sys.stderr)
            return 1
        return 0
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(text, encoding="utf-8")
    print(f"wrote {OUT}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
