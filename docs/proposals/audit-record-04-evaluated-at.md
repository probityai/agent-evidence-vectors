# Proposed text for draft-gilda-audit-agent-audit-record-05: decision.evaluatedAt and the freshness boundary

Change text for the next revision (05) of Section 5.4 and Appendix B. Revision 04 is the latest
published revision and the baseline for every comparison below. Each paragraph names the members
of `vectors-agent-audit-record` that test it. The predicate URI does not change: `evaluatedAt` is an
optional member, and a record without it is measured at `decision.reportedAt` as under revision
04. No published member changes verdict: every member that tests this text is labelled proposed,
and revision 04's own members keep the verdicts revision 04 prints.

## 1. Why the member exists

Revision 04 measures every input's age at `decision.reportedAt`. A decision point that reports a
decision later than it takes it, because it batches or queues its records before sending them,
writes a correct record that a verifier reads as wrong: an input that was fresh when the decision
was taken is stale by the time the record says it was reported, so a record under `evaluated` is
refused as `evaluation-inconsistent`. Nothing in the signed bytes says when the decision was taken,
so the verifier has no way to tell a late report from a stale input. `decision.evaluatedAt` carries
that instant, and every age is measured at it.

The member was proposed on the WIMSE list on 9 November 2026, in the thread on a principal-standing
name for the Section 5.4 closed set, and Marc Miro supported it there. He also asked for the bound
in the other direction: a decision is not reported before it is evaluated. That bound is `FR25`,
`FR26` and `FR30`, and Section 3 says why no skew tolerance applies to it.

## 2. The boundary moves to at-or-past

Revision 04 says an age equal to `maxAge` is fresh. Section 3 of `draft-jackson-wimse-evaluation-05`
forbids using an input "at or past its horizon". No record satisfied both texts at the boundary, so
`PS1b` was published as an indeterminate member with two readings. Revision 05 adopts the
evaluation draft's boundary: an input is fresh while its age is less than `maxAge`, and an input
exactly `maxAge` old is stale. The same thread agreed it on 9 November 2026.

`FR2` and `PS1b` test revision 04 and keep its readings. The proposed boundary is tested on two
members of its own: `FR28`, the record of `FR2` under another `recordId`, and `PS1c`, the record
of `PS1b` under another `recordId`.

## 3. The text

Replace the age and boundary sentences of Section 5.4 with:

> `decision` MAY carry `evaluatedAt`, the time at which the decision point evaluated its inputs
> and took the decision, an RFC 3339 date-time like `decision.reportedAt`. A decision point that
> reports a decision later than it takes it, as when records are batched or queued before they
> are sent, SHOULD carry it. The reference time for every entry is `decision.evaluatedAt` when
> the record carries it, and `decision.reportedAt` otherwise. An input's age is the reference time
> minus `lastResult`. An input is fresh while its age is less than `maxAge`. It is stale when its
> age is equal to `maxAge` or greater, so an input exactly `maxAge` old is already stale (vector
> `FR28`) and one a second younger is fresh (vector `FR23`). A late-reporting decision point is
> judged at the instant it decided: an input fresh at `decision.evaluatedAt` stays fresh however
> long the report took (vectors `FR21` and `FR22`), and the boundary falls at
> `decision.evaluatedAt` and not at `decision.reportedAt` (vectors `FR23` and `FR24`). A
> `lastResult` later than the reference time by more than the skew tolerance of 300 seconds is
> malformed, because a decision cannot rest on a value produced after it was taken (vectors `FR9`
> and `FR27`).
>
> `decision.evaluatedAt` and `decision.reportedAt` are both the decision point's times. A producer
> that is not the decision point copies them unchanged, and does not write the time at which it
> received the decision in place of either. A `decision.evaluatedAt` later than
> `decision.reportedAt` is malformed, because a decision is not reported before it is evaluated
> (vectors `FR25`, `FR26` and `FR30`); one equal to it is not (vector `FR29`). The skew tolerance
> does not apply to this comparison, because it allows for the clocks of two different parties
> (Section 3) and these are the times of one. A decision point made of several hosts
> orders its own two times before it reports them.

And in the paragraph that derives the unavailable inputs, replace "A held value older than the
maximum age the decision point applies to its input" with "A held value whose age is equal to or
greater than the maximum age the decision point applies to its input". Under the boundary above, a
value exactly `maxAge` old is one the decision point could not obtain, and "older than" would leave
that case out (`FR24`, `FR28`, `PS1c`).

### Whose clock writes each time

An earlier version of this text applied the 300-second skew tolerance between `evaluatedAt` and
`reportedAt`, and `FR26` was valid under it. A reader then allowed 300 seconds twice, once from
`reportedAt` to `evaluatedAt` and once from `evaluatedAt` to `lastResult`, and accepted a source's
value produced 600 seconds after the decision was reported. giskard09 measured this with both
readers on issue #412.

Revision 04 already answers whose times these are. Its Section 3 allows the tolerance "between
times written by two different parties", and its Section 5.4 calls `decision.reportedAt` "the time
the decision point reported its decision". `lastResult` is the source's time and keeps the
tolerance. `evaluatedAt` and `reportedAt` are the decision point's own, and get none. So no
`lastResult` is accepted more than 300 seconds after `reportedAt`, with or without `evaluatedAt`.

## 4. Verifying a record

> A verifier takes the reference time before it reads any entry. When `decision.evaluatedAt` is
> present and later than `decision.reportedAt`, the record is malformed (`FR25`, `FR26`, `FR30`).
> Each entry's skew and age are then measured to the reference time (`FR9`,
> `FR27`, `FR21` to `FR24`), and the unavailable inputs are derived from the entries as before.

The reference reader refuses both late times with `evaluation-result-after-decision`, the code
`FR9` already carries, and a record whose recorded status disagrees with the derived set with
`evaluation-inconsistent`. An `evaluatedAt` that is not an RFC 3339 date-time is
`timestamp-malformed`. The Python reader (`packaging/agent_evidence_vectors/auditrecord.py`,
`reference_time`) and the Go reader (`corpusreaders/auditrecord.go`, `arReferenceTime`) apply the
same rule. Both compare instants to the microsecond, so an `evaluatedAt` later by less than one
microsecond reads as equal.

## 5. Members the two texts read differently

| member | tests | under revision 04 | under this text |
| --- | --- | --- | --- |
| `FR2` | revision 04 | valid: an age equal to `maxAge` is fresh | its counterpart is `FR28` |
| `FR28` | this text | its counterpart is `FR2` | malformed, `evaluation-inconsistent`: the input is stale under `evaluated` |
| `PS1b` | revision 04 | indeterminate, `valid` or `malformed`; the reference reader takes `malformed` | its counterpart is `PS1c` |
| `PS1c` | this text | its counterpart is `PS1b` | valid: the input is stale, and `not-evaluated` naming it matches the derived set |

A verifier judges each member under the text its manifest entry names. When revision 05 is
published, its Appendix B prints `FR28` and `PS1c`, and `FR2` and `PS1b` stay as revision 04's.

`FR26` is a proposed member whose verdict this text changes, from valid to malformed, for the
reason Section 3 gives. Its bytes and identifier are unchanged. A reader of the earlier proposal
that accepts it applies a tolerance between two times of one party.

## 6. Members that are new

| member | parent | verdict | what it isolates |
| --- | --- | --- | --- |
| `FR21` | root | valid | `evaluatedAt` 1800 seconds before `reportedAt`, `standing-source` fresh at `evaluatedAt` and stale at `reportedAt`, under `evaluated` |
| `FR22` | `FR21` | malformed | `not-evaluated` naming that input: only the set derived at `reportedAt` matches it |
| `FR23` | root | valid | `standing-source` one second younger than `maxAge` at `evaluatedAt` |
| `FR24` | `FR23` | malformed | `standing-source` exactly `maxAge` old at `evaluatedAt`, under `evaluated` |
| `FR25` | `FR1` | malformed | `evaluatedAt` 301 seconds after `reportedAt`, every entry fresh at either time |
| `FR26` | `FR1` | malformed | `evaluatedAt` 300 seconds after `reportedAt`: a reader that applies the skew tolerance here accepts it |
| `FR27` | `FR21` | malformed | `policy-source`'s `lastResult` 301 seconds after `evaluatedAt` and before `reportedAt` |
| `FR28` | `FR2` | malformed | `standing-source` exactly `maxAge` old at `reportedAt`, no `evaluatedAt`, under `evaluated` |
| `FR29` | root | valid | `evaluatedAt` equal to `reportedAt` |
| `FR30` | `FR1` | malformed | `evaluatedAt` one second after `reportedAt`: a reader that applies a smaller tolerance, of one second or more, accepts it |
| `PS1c` | `PS1` | valid | `principal-standing-source` exactly `maxAge` old and not answering, `not-evaluated` naming it |

`FR25` is built on `FR1` and not on `FR21`. On `FR21`, an `evaluatedAt` 301 seconds after
`reportedAt` also makes `standing-source` stale under `evaluated`, so the record is refused by the
derived set whether or not a verifier holds the bound, and the member would test nothing. On `FR1`
every entry is fresh at either time, so only the bound refuses it. `FR26` and `FR30` are built on
`FR1` for the same reason.

`FR27` is a Section 5.4 member with no Appendix B row of its own: a verifier that measures a
`lastResult`'s skew to `reportedAt` instead of the reference time accepts it, and no row isolates
that reading.

## 7. What the corpus checker holds

`corpora/vectors-agent-audit-record/check_vectors.py` weakens the freshness rule one reading at a
time and requires each reading to fail exactly the members named here and no others:

| weakened reading | members that fail it |
| --- | --- |
| age measured to `issuedAt` rather than the reference time | `FR2`, `FR9`, `FR21`, `FR22`, `FR23`, `FR25`, `FR26`, `FR30` |
| this text read with revision 04's boundary: an age equal to `maxAge` fresh | `FR24`, `FR28`, `PS1c` |
| revision 04 read with this text's boundary: an age equal to `maxAge` stale | `FR2` |
| `evaluatedAt` ignored, every age measured to `reportedAt` | `FR21`, `FR22`, `FR23` |
| an `evaluatedAt` after `reportedAt` accepted however late | `FR25`, `FR26`, `FR30` |
| the skew tolerance applied between `evaluatedAt` and `reportedAt` | `FR26`, `FR30` |
| an `evaluatedAt` equal to `reportedAt` refused | `FR29` |
| a `lastResult`'s skew measured to `reportedAt` rather than the reference time | `FR27` |
| a `lastResult` after the reference time accepted however late | `FR9`, `FR27` |

Three readings the checker held before this text now fail its members as well: a reader that
accepts the `v2` URI with the `v1` input set also fails `PS1c`, a reader that does not match
`unavailableInput` against the entries also fails `FR22`, and a reader that does not check
`evaluated` against the entries also fails `FR24` and `FR28`.

## 8. What the member does not establish

That the decision was in fact taken at `evaluatedAt`. The record asserts the time, and nothing in
the record shows the decision was taken then. The text bounds it from above, at `reportedAt`, and
not from below, so a record that dates its decision early makes an input
held past `maxAge` read as fresh. A verifier that holds an independent observation of when the
decision was taken, such as a transparency log entry or the decision point's own retained log, can
check the asserted time against it; the record alone cannot.

## 9. Appendix B rows

Replace the row of `FR2` with that of `FR28`, and add rows `FR21` to `FR26`, `FR29`, `FR30` and
`PS1c` as `MANIFEST.json` of `vectors-agent-audit-record` states them (`row`, `parentDraftId` and
`expected`). Cite `FR27` beside `FR9` in Section 5.4 and `PS1c` beside `FR28` in the boundary
sentence.
