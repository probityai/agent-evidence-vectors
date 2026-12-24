# SEKI heartbeat, day 2026-12-22: the gateway's coverage log, and one call the door never decided

The day of 2026-12-02 (`../2026-12-02-ots/`) could not answer one question: did the door ever see the call that has no
record? Nothing in that set says which calls the records cover. Since 2026-12-21 the gateway keeps a log that says so
(`workers/hs-gateway/src/seki_log.js`). This directory holds the first covered day that has calls in it, and two cases
made from it in the shape `event_absence/v1` reads
([probityai/agent-evidence-vectors#995](https://github.com/probityai/agent-evidence-vectors/issues/995)).

The first covered day of all is 2026-12-21. It is declared and closed, and it has no line: no request reached the guarded
path that day. The heartbeat that belongs to it ran late, at 02:43 UTC on 2026-12-22.

## The two cases

| Case | The call | What the gateway answered | The door | `event_absence/v1`, event type `door_decision` |
| --- | --- | --- | --- | --- |
| `compare-not-asked` | compare, 21:20:58 UTC, line 22 | HTTP 400 `content_mismatch`, line 23 | no line | supported |
| `report-admitted` | report, 21:20:15 UTC, line 13 | HTTP 200, 20 tickets, line 15 | admit, line 14 | contradicted |

The first call is the heartbeat's own daily test: it sends a body that differs from the content it declares, and the gateway
refuses it before it asks the door. No HTTP 402 happened on this day. When one happens by itself, it can be added in the
same way; we do not lower a balance to make one.

## Files

- `lines.json`: the body of `GET /seki/log/lines?store=hs-seki-demo&day=2026-12-22`, as served. Each line is canonical JSON,
  names the line before it by its SHA-256, and carries its own.
- `head.json`: the body of `GET /seki/log/head` for the same store and day, read after the day closed.
- `compare-not-asked/`, `report-admitted/`: `observation.json`, `capability.json` and `case.json`, written by
  `workers/hs-gateway/tools/absence_records.mjs` from the two files above. Running it again gives the same bytes.
- `SHA256SUMS`: the list of all of them.

`../check_absence_pair.py` checks the set in CI with the released agent-evidence-verify, pinned by hash.

## How to read an event

An event's `id` is the `record_sha256` of its line, so every event can be found in `lines.json`. Its time is cut to the
second, because `event_absence/v1` reads whole seconds; the line has the milliseconds. `door_decision` is there only when
the gateway received a decision from the door. A door that was asked and gave none is `door_error`, a type of its own, and
there is none on this day.

## What it does not show

The agent, the gateway and the door are run by the same company, The HORIZONs Co., Ltd. The log is that company's own
account of itself, so under `event_absence/v2` its vantage is `self_reported`. The digests show that the statement was not
changed afterwards. They do not show that it was true when it was written. The first line of the day lists the other limits
under `does_not_establish`.
