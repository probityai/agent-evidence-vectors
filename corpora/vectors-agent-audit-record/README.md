# Agent audit record conformance vectors

The conformance corpus of the Internet-Draft
[`draft-gilda-audit-agent-audit-record-00`](https://datatracker.ietf.org/doc/draft-gilda-audit-agent-audit-record/00/),
Appendix B, published member for member and in the table's order. Every row of
that table is one member here, and each [`MANIFEST.json`](MANIFEST.json) entry
carries the row's identifier in `draftId` (`A1`, `F3b`, `R4`, ...) and its
`from` column in `parentDraftId`. After the last row come seven members for
sentences of Section 5.4 that Appendix B has no row for; each carries
`draftSection` and continues the identifier series beside it (`FR13b`, `FR16`,
`FR17a` to `FR17c`, `FR18`, `EV14`). The last members are rows of revision 01
of the draft: `TI6`, `V4`, `V5`, `FR14` and `FR15`, then `CS1` to `CS40`, which
bind consumption state with an operation key, then the rows written for
revision 02: `A21` (an `api-key` agent authentication), `SQ1` to `SQ5` (the
`sequence` member and record identity) and `R10` to `R16` (OpenTimestamps
anchors and the delegation root), then the rows written for revision 03:
`IS1` and `IS2`, a record issued before its interval was sealed, and `IS3` and `IS4`, two members for the same sentence of Section 5.1 that no Appendix B row isolates, on `issuedAt` written with a zone offset other than `Z`, and `PS1` and `PS2`, principal standing under the `v2` predicate type URI (below), then the rows written for revision 04: `CS41` to `CS49`, the payee and the settled terms of a paid call, and `PR1` to `PR27`, the authenticated principal, its identity provider and its issuer key pin ([proposed text](../../docs/proposals/audit-record-04-principal.md)), and `DS1` to `DS10`, whose data a call touched and for what purpose ([proposed text](../../docs/proposals/audit-record-04-data-subject.md)), and `PS3` to `PS5`, principal standing established from a published commitment (below), with `PS6` beside them for a sentence of Section 5.4 of -04 that Appendix B has no row for, and `A22` and `A23`, accept members for a sentence of Section 4.3 (an offset other than Z) and of Section 4.2 (subject names that differ) of -04 that Appendix B has no row for. Each carries `draftRevision` and the
identifier the draft prints. After them come `X1` to `X18`, each an existing member with one field changed that reaches a refusal code no earlier member produced: the JSON profile (`X1`, `X2`), `issuedAt` without an offset (`X3`), the statement and predicate types (`X4`, `X5`), consumption shape and the operation key (`X6`, `X7`), the first subject (`X8`), an envelope and a statement that cannot be read (`X9`, `X10`), a retention entry that is malformed or names another envelope or an unexpected or unreadable delegation root (`X11` to `X14`), a retained member whose record (`X15`, [proposed text](../../docs/proposals/audit-record-05-unreadable-record.md)) or entry (`X16`) cannot be read, and a set that cannot be read or whose records are malformed (`X17`, `X18`). The next cases test other ways to reach two of those refusals. In `X19`, the set has `"records": null` where Section 4.9 requires an array. In `X20` and `X21`, the numbers `1.0` and `1e2` have integer values. Section 4.1.1 rules out both spellings. Then comes `T3b`, which is `T3` for a parser that keeps the first occurrence of a repeated name (below). `CS57` is a settlement of 0 that names a transaction (below). The last are `C4`, `CS56`, `R29` and `R30`, one member for each of four rules that no earlier member isolated ([below](#four-rules-no-earlier-member-isolated)). [`INDEX.md`](INDEX.md) lists every member beside its
file.

[![Checked with Probity](https://img.shields.io/badge/checked-with_Probity-blue?style=flat-square&logo=data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACAAAAAgCAMAAABEpIrGAAAAkFBMVEX8%2B%2Bzr5NPgyrfKyLnSq5Wzo4tWltqRkZI2kPU1kvk1j%2FMwkPgzjfI2jO80jO40jO3MdWOZc1SLblN1aFxxXFJzVDY2i%2B40i%2B00i%2Bw0i%2Bs0ius1iOZAapwugNYtdbUqaq0qV4tkRzJXOB47Oz43JRkjNEYiHBwlFxIfFxMcEg0XEQ0WEAwXDAUWCAEOCQcJAgCa503RAAAB3klEQVR42rWT2ZacIBCGceHYoN240SK2Crig4vL%2BbxfszJyZTmaSm6S4rI9a%2FwK3vxj41wDj5E9AwS%2Foxjn7DmARqgVHCBHyJcBxJeZtEG2Nv4hAGEPXYVumddvWAbFfgJJECDfDukxa63ldmw%2FiCTCEK%2BteFzNbQI%2BbQPwzwKJGjNO2LMacxNqK1wgcNfO2mqfbHMs8NEkeXT8AjurRTKfbMlqOa5vFyc8cZclu4PSvWptlPlOMeb4PsQu78MoYQWFIwKUet0nPZl%2FMki1H3x%2FKd1PVhhdkS2tDgM7m9bR3XX8EXtYde59SSVVXNx2NMwuIbbGl74HUu%2BcFXrArSpXqlVSpGz8sUG%2FjoCej1RHA6ZAgl1SmUvVUQjduEGDIdt0MxuwjCHYNAZSwT1IbhaZ%2BFt7BrUAXbguxnx3gZ9AJVJLal0hKaYv4OShGbu249Z4F4jhQ1PcpTUYLDBF5WxZB9dBB14O%2Bm6eu48QQpjBXIizf113iS9sF0LYxZMD1PODbVvtznu96sGOrWyFEiwQEwHNcC8gaF58UxfG1qiqMqzx2AACJ0i0qXyRXEIwjwnD1SBOYdKJ%2B7vxF1eRUaxGF9ePRVgiX3xxOccdhiK5v6v%2Fysgp2Z%2BR%2F3ebv9gP5RU8tSdZhDwAAAABJRU5ErkJggg%3D%3D)](https://github.com/probityai/probity)

## Which text each member tests

Every member is **published** or **proposed**. A published member carries
`draftRevision`, always a revision the IETF has published (the manifest lists
them under `publishedRevisions`, with the SHA-256 of each text): for a row, the
first revision whose Appendix B prints it; for a member carrying
`draftSection`, the revision whose section first states its rule, which keeps
that revision when a later Appendix B also prints the row (`X2`, `X3`, `X8`
to `X14` and `X16` are -03 members that -04 prints). A proposed member carries
`proposed`, naming the next revision its rule is proposed for and the proposed
text under [`docs/proposals/`](../../docs/proposals/), and no `draftRevision`,
because no published revision states the rule it tests. `textCounts` gives the
split: 248 published and 33 proposed at this commit. The reference readers (Python
and Go) judge a published member under the latest published text and a proposed
member under the proposed text, and the generator refuses a published member
whose declared verdict is not the one the latest published text prints: its
Appendix B row, or the sentence that names a member open.

**Correction to v0.39.0.** Release v0.39.0 declared `FR2` malformed and `PS1b`
valid, the readings of the freshness boundary proposed for revision 05
([proposed text](../../docs/proposals/audit-record-04-evaluated-at.md)), while
both kept their published labels. The published text says otherwise: Section
5.4 of -04 says "an age equal to maxAge is fresh (vector FR2)", its Appendix B
prints `FR2` as valid, and the same section says both `valid` and `malformed`
are conforming verdicts for `PS1b`. The member bytes never changed. This
release restores both to what v0.38.0 declared (`FR2` valid, `PS1b` open with
two readings), and the proposed boundary is tested on bytes of its own: `FR28`
(`FR2` as a record of its own, malformed under the proposed text) and `PS1c`
(`PS1b` as a record of its own, valid under the proposed text), both labelled
proposed. A verifier of the published text scored against v0.39.0 should score
`FR2` and `PS1b` against this release instead.

**`X15` is proposed, although -04 prints it.** Its record cannot be read, so it
gives no `issuedAt` to date. Appendix B of -04 prints the entry malformed, and no
section of -04 states a rule that makes it so. Through v0.41.0 the member was
published and declared the entry malformed. It now declares the dating check
`not-evaluated`, under text proposed for revision 05
([proposed text](../../docs/proposals/audit-record-05-unreadable-record.md)). Its
bytes, its identifier and its record verdict are unchanged. This is not the case of
`FR2` above, whose published result a sentence of -04 states and which keeps it.
Reported by robertolocatelli81-dev in
[#625](https://github.com/probityai/agent-evidence-vectors/issues/625).

[Revision 04](https://datatracker.ietf.org/doc/draft-gilda-audit-agent-audit-record/04/)
was published on 19 November 2026, and its Appendix B prints all 68 members
that were proposed for it: `CS18` to `CS54`, `PS3` to `PS5`, `PR1` to `PR11`,
`DS1` to `DS10`, and `X1`, `X4`, `X5`, `X6`, `X7`, `X17` and `X18`. They carry
`draftRevision` -04, and the pages under `docs/proposals/` that held their text
are the record of it before publication. A verifier conforms to -04 when it
reaches the manifest verdict on every member whose `draftRevision` is -04 or
earlier. The generator derives each label from the published texts vendored
under [`spec-vendored/`](spec-vendored/) and refuses a member that is published
and proposed at once, a label naming a section the revision does not carry, a
section entry that names no revision earlier than the Appendix B that prints
the row, and a proposed member whose text is missing.

## Which revision this tests

| Release | Draft revision the corpus tests | Members |
| --- | --- | --- |
| After v0.41.0 | `draft-gilda-audit-agent-audit-record-04` | all 248 members: every member the row below lists except `X15`, which is now proposed (above); with `PS6`, labelled -04 from Section 5.4, `IS3` and `IS4`, labelled -03 from Section 5.1, `A22` and `A23`, labelled -04 from Sections 4.3 and 4.2, `X19`, `X20` and `X21`, labelled -04 from Sections 4.9 and 4.1.1, `T3b`, labelled -00 from Section 4.1.2, `CS57`, labelled -04 from Section 5.9, and `C4`, `CS56`, `R29` and `R30`, each labelled with the revision whose section first stated its rule |
| v0.38.0 to v0.41.0 | `draft-gilda-audit-agent-audit-record-04` | 235 members: every member the row below lists, with the 68 rows -04 first prints labelled -04 |
| After v0.28.0, before v0.38.0 | `draft-gilda-audit-agent-audit-record-03`, and rows of `-04` | every member the v0.28.0 row lists, rows `IS1`, `IS2`, `PS1` and `PS2` of -03 and the open member `PS1b` beside them, and rows `CS41` to `CS54` written for -04 |
| v0.28.0 | `draft-gilda-audit-agent-audit-record-02` | the 99 Appendix B rows of -00, 7 Section 5.4 members, 22 rows of -01 and 13 rows of -02 |
| v0.27.0 | `draft-gilda-audit-agent-audit-record-00`, and 22 rows of `-01` | the 99 Appendix B rows, 7 Section 5.4 members and 22 rows of -01 |
| v0.26.0 to v0.26.2 | `draft-gilda-audit-agent-audit-record-00`, and five rows of `-01` | the 99 Appendix B rows, 7 Section 5.4 members and 5 rows of -01 |
| v0.17.0 to v0.25.0 | `draft-gilda-wimse-agent-audit-record-02` | 68 at v0.18.1, 71 at v0.25.0 |

Draft -02 freezes the predicate URI: the URI that every signed payload in this corpus carries does not change after -02, and a change to it would be a breaking release under RELEASING.md.

A record under revision 02 carries no `evaluation.inputs`, which Section 5.4 of
-00 requires under both statuses, so every member of v0.25.0 and earlier is
malformed under -00 (`EV13`). A run of an earlier release checks the previous
revision and is not a conformance claim for -00. To test -00, pin v0.26.0 or
later. Every member keeps its Appendix B identifier; the file identifiers are
digests of member bytes and moved where a member gained its inputs.
[`ID-MAP.json`](ID-MAP.json) maps each `draftId` to its file identifier at
v0.18.1, v0.25.0, v0.26.0, v0.27.0 and v0.28.0 and says what changed.

Read each member at the path given by `file` in `MANIFEST.json`.
The directory tells the verifier how to read even an incomplete member.

- `statements/` holds individual DSSE envelopes. The payload should be an
  in-toto Statement carrying an agent audit record.
- `sets/` holds groups of records. Check the set as well as its records.
  `X17` is still a set member even though it lacks the `records` field.
- `retained/` holds retained records (Section 4.7). Check for both
  `envelope` and `retention` before stage 1. Verify the inner `envelope`
  and check the retention entry separately.

`X15` has both fields. The reference reader reaches the unreadable payload
and reports `not-parseable`. `X16` lacks `retention`. The reader reports
`retained-unreadable` and returns `malformed` for both `verdict` and
`dating.entry`. Passing the outer object to the envelope verifier loses
that distinction. Keep `expected` out of the verifier and use it only to
score the result.

## Running it

```sh
# The reference reader, from the published package. Prints one line per
# failing member and exits 0 when every member behaves as the manifest says.
uvx agent-evidence-vectors==0.28.0 --corpus vectors-agent-audit-record

# From a checkout: rebuild every member (byte-identical on every machine),
# then judge the committed bytes, verify every signature with a second
# Ed25519 library, and sweep every rule for load-bearing effect.
uv run --extra generators python corpora/vectors-agent-audit-record/gen_vectors.py
uv run --extra generators python corpora/vectors-agent-audit-record/check_vectors.py
```

To score your own verifier, run it on each member file with the
observer public key from `keys.observer.publicKey`, configured to accept the
manifest's `predicateType`, or the member's own `predicateType` where the member
carries one (`PS1`, `PS1b` and `PS3` to `PS6` carry the `v2` URI), then score each verdict:

- an accept or reject member conforms when your verdict equals
  `expected.verdict`;
- the indeterminate member `PS1b` is open between two drafts (below): your
  verifier conforms on it with `valid` or `malformed`, and the reference reader
  takes `malformed`;
- the indeterminate member `N2` is a row the draft leaves open. It carries no
  `expected.verdict`, and your verifier conforms on it when its verdict is any
  one listed under `readings`: `valid` or `indeterminate`. The reference reader
  takes `valid`. `N1` had two readings under revision 02; -00 gives it one,
  `valid`, because the anchor in `correlation.externalAnchor` dates nothing by
  itself;
- for a member in `sets/`, also check the joint result against `expected.set`.
- for a member in `retained/`, check the record verdict against
  `expected.verdict` and the dating result against `expected.dating`.

`agent_evidence_vectors.auditrecord.conforming_verdicts(entry)` returns that set
for any manifest entry, so a scorer does not have to restate the rule:

```python
from agent_evidence_vectors.auditrecord import conforming_verdicts

conforms = my_verdict in conforming_verdicts(entry)
```

`expected.codes` are the reference reader's names for its first refusal. The
draft does not define codes. Compare them to see where implementations
stopped. Score the verdict and the results required by the contract below.

## The external-verifier contract

A named verifier runs over this corpus through the harness and the GitHub
Action:

```sh
uvx agent-evidence-vectors==<release> --corpus vectors-agent-audit-record \
  --verifier "<your verifier>" --report report.json
```

```yaml
- uses: probityai/agent-evidence-vectors@<release tag>
  with:
    corpus: vectors-agent-audit-record
    verifier: <your verifier>
```

The contract, identifier
`https://probityai.github.io/agent-evidence-vectors/contract/agent-audit-record/v1`:

- **Invocation.** `<verifier> <corpus-dir>/<member file> --json`, once per
  member. The file is under `statements/`, `sets/` or `retained/`. The verifier
  takes the observer key (`keys.observer.publicKey`), the accepted predicate
  type and the anchor trust (`anchorTrust`) from the `MANIFEST.json` above the
  member file, and reads nothing under `expected`.
- **Output.** The last nonempty stdout line is one JSON object. `verdict` is
  `valid` or `malformed`, and `codes` is an array of strings. Exit status 0
  means `valid` and 1 means `malformed`. Any other status, or a status that
  disagrees with `verdict`, counts as a disagreement.
- **Members that declare more.** A valid answer carries `derivedTier` where the
  entry declares one. A member declaring `withinLimit` needs `withinLimit`. A
  set member (`sets/`) needs `set`: `verdict`, `codes`, and `missing` and
  `withinLimit` where declared. A retained member (`retained/`) needs `dating`:
  `entry`, `codes`, `datedAt` and `receipt` (absent where the entry has none),
  and `delegationRoot.result`, plus `delegationRoot.algorithm` where declared.
  `delegationRoot.binding` and `delegationRoot.keyThumbprint` may be reported
  beside them.
- **Scoring.** The verdict must be one of `conforming_verdicts(entry)`. The tier,
  `withinLimit`, the `set` verdict, `missing` and `withinLimit`, and the
  `dating` entry, `datedAt`, `receipt` and `delegationRoot` must equal what the
  entry declares. Where the entry declares `delegationRoot.binding`, an answer
  that leaves it out is read as `not-established`, never as a pass, and a
  reported `keyThumbprint` must equal the declared one. No code array is scored: the record's `codes`, and the code
  arrays inside `set` and `dating` (compared as sets), are reported under
  `reasonParityNotes`, because the draft defines verdicts and results and not
  codes. Only published members are scored. On a proposed member (see "Which
  text each member tests") a difference is a note, the row reads
  `differs-from-proposed`, and `totals.proposedDiffer` counts it. Each member's
  `aggregation` block and the corpus-level claims (counts, digests, text
  labels) are checked by the harness whatever verifier runs.

The reference reader answers under the same contract, so it can stand in for
your verifier when you wire the job:

```sh
agent-evidence-vectors --corpus vectors-agent-audit-record \
  --verifier "python3 -m agent_evidence_vectors.auditrecord"
```

## Independent runs

The first reader from outside this repository is Mayur Agnihotri's
[agent-audit-record-reader](https://github.com/Mayur021/agent-audit-record-reader),
written from the draft, RFC 8785, RFC 7493 and DSSE and sharing no code with the
reference reader. It agreed on 47 of 47 members of v0.16.0, the revision 01
corpus. Our rerun of it, pinned by digest, is in
[`interop/wimse-agent-audit-record-reader-2026-10-01`](../../interop/wimse-agent-audit-record-reader-2026-10-01/README.md).
Lars Kersten Kroehl of MolTrust ran all 68 members of v0.18.1, the revision 02
corpus, with the reference reader and reproduced every declared verdict
([AUDIT list, 21 October 2026](https://mailarchive.ietf.org/arch/msg/audit/Wdv-fOIodjvF3z9OUFNfXLGP0ts)).
He also pointed out that the corpus still tested revision 02 while -00 had
replaced it; v0.26.0 is the regenerated corpus. No outside reader has run the
-00 corpus yet.

## Replaying the write chain

Section 5.3 requires the ordered writes to reproduce `afterRoot` from
`beforeRoot`. The replay is four comparisons: a running root starts at
`beforeRoot`; each write in `effect.writes`, in array order and whatever its
attribution or `inScope`, carries a `preStateDigest` equal to the running root,
and its `postStateDigest` becomes the running root; the root after the last
write equals `afterRoot`; and a record with no write carries equal roots. Each
comparison has its own reject member: `E4` breaks only the start, `E2` a link
between two writes, `E5` only the end, and `E6` is the empty case. Appendix B
has a row for `E2` only, so `E4`, `E5` and `E6` are Section 5.3 members.
[`scripts/write-chain-replay-test.py`](../../scripts/write-chain-replay-test.py)
drops each comparison from the reference reader in turn and requires the judge
to catch exactly that member.

## Could not evaluate, and the human act behind a permit

`A2` and `A10` are one record twice. Both report a deny beside no effect, so
both derive `agreement` of `agree`. `A2` says the decision point evaluated the
request; `A10` says it could not, because its standing source was unavailable,
and denied anyway. Under revision 01 there was no member to say which, so a
verifier that lost its input wrote a record identical to a correctly enforced
denial. Revision 02 carries `evaluation.status` and `evaluation.unavailableInput`
beside the decision and leaves `decision.reported` and the agreement table as
they were. `EV1` to `EV4` refuse the shapes that would blur the two, and `EV3`
is a revision 01 record: it has no `evaluation` member, and no member has a
default, so it is malformed. -00 closes the member: `EV11` refuses a status
outside the closed set and `EV12` a free-text `reason` beside it.

-00 adds `policy-source` to the inputs and says what `decision.policyDigest`
names when the policy itself was the input the decision point could not obtain:
the fallback it enforced. `A18` is a permit under the allow-all fallback, a
decision point failing open; `A20` a deny under the deny-all fallback, from a
decision point that does not hold the profile the request names; and `A19` is
`A3`, a deny that leaked, recorded during an outage of two inputs, which still
derives `disagree` because `evaluation` is not an input to `agreement`.

`A11` carries the optional `oversight` member: the kind of act a person took
behind the permit (`observation`, `check`, `decision` or `release`) and the
digest of the overseer's own signed record. `OV1` and `OV2` refuse an act outside
that set and a member the draft does not define.

## Rows that began as section members

Revision 02's accept rows carried one value of each closed set: `A10` named
`standing-source` and `A11` named `check`. A reader that knew only those two
values scored every row, and so did one that skipped several sentences of
Sections 5.4 and 5.5. An outside reader written from the section text found
this ([draft-ietf-wimse-aims#157](https://github.com/ietf-wg-wimse/draft-ietf-wimse-aims/pull/157#issuecomment-6084026969)),
and these members closed it. Each is a row of -00's Appendix B:

- `A12`, `A13` and `A14` name `key-source`, `consumption-state`, and all three
  inputs at once, each once and in neither the draft's order nor sorted order.
- `A15`, `A16` and `A17` carry the acts `observation`, `decision` and `release`;
  `A16` also leaves out `recordDigest`, which Section 5.5 makes optional.
- `EV5`, `EV6` and `EV7` refuse a not-evaluated `unavailableInput` that is
  empty, that names one input twice, and that is a string rather than an array.
- `EV8`, `EV9` and `EV10` refuse an evaluated record carrying `unavailableInput`
  as `null`, the empty array and the empty string: the "in any spelling" of
  Section 5.4, which `EV2` tests only in its canonical spelling.
- `OV3` refuses an oversight member with no `act`, which Section 5.5 requires.

`check_vectors.py` holds each of these to the sentence it tests: it weakens the
reference reader one sentence at a time and requires the corpus to fail on
exactly that sentence's members, so a member that stopped forcing its sentence
would be caught.

## Freshness: Section 5.4

Every evaluation carries
`inputs`, one entry per input the decision depended on, each with `input`,
`lastResult` and `maxAge`. An entry's age runs from `lastResult` to
`decision.reportedAt`, never to `issuedAt`; an age equal to `maxAge` is fresh;
`lastResult` of `none` is never established; and a `lastResult` more than the
300-second skew tolerance after `reportedAt` is malformed. The unavailable
inputs are derived from the entries: under `evaluated` they must be none, and
under `not-evaluated` `unavailableInput` must name exactly them. Every member
carries entries that agree with it, so a record shaped for revision 02, with no
`inputs`, is refused (`EV13`).

- `FR1` to `FR13` are Appendix B rows. `FR2` sits on the boundary
  and on the reference time at once: its age is exactly `maxAge` at
  `reportedAt` and nine seconds past it at `issuedAt`.
- `FR13b` and `EV14` isolate two sentences the rows reach only through a later
  check: a negative `maxAge` stales its entry, so `FR13` is refused by the
  derived set as well, and `FR13b` names that entry so only the sign refuses it;
  `EV14` is an all-fresh record marked `not-evaluated` with an empty
  `unavailableInput`, which matches the empty derived set and is refused only
  because `not-evaluated` names at least one input.
- `FR16` refuses a record with no `decision.reportedAt`, the time every age is
  measured to. `FR18` puts a `lastResult` exactly the skew tolerance after
  `reportedAt` and is accepted, so a verifier allowing no skew is caught.
- `FR17a` to `FR17c` are one forwarded value judged at two hops. The first hop
  reads standing at 10:00:00 under its own `maxAge` of 7200 and evaluates. The
  second copies the source's `lastResult` unchanged, applies its own `maxAge` of
  3600, finds the value 3842 seconds old, and must record `not-evaluated`
  (`FR17b`); recording `evaluated`, the first hop's verdict, is malformed
  (`FR17c`). A verifier sees only each record's own entries, so each hop's
  verdict follows from its own `maxAge` and `reportedAt`.

A verifier cannot tell from the bytes which entry was forwarded: `FR1`, `FR3`
and `FR4` fix that the age runs from the carried `lastResult`, which is all a
forwarded entry can be held to. `FR16` to `FR18`, `FR13b` and `EV14` are
proposed rows for a later revision of the draft. PR #248 first numbered them
`FR14`, `FR15a` to `FR15c` and `FR16`, before any release carried them; they
moved so that `FR14` and `FR15` name the rows revision 01 prints (below), and
[`ID-MAP.json`](ID-MAP.json) records each move.

## Rows of revision 01

Revision 01 of the draft changes two rules, and five members test the change.
Each carries `draftRevision` of `draft-gilda-audit-agent-audit-record-01` and
the identifier -01 prints in its Appendix B. Restoring the -00 coverage rules
fails `TI6`, `V4` and `V5`; restoring the -00 producer aggregation fails
`FR14`'s aggregation check. The record-only outcomes of `FR14` and `FR15` do
not distinguish the revisions: the former is valid and the latter malformed
under both. The -01 sentences each member tests are pinned
by SHA-256 in [`REVISION-01-PIN.json`](REVISION-01-PIN.json).

- Section 5.4: where a decision depended on several values of one input, the
  entry takes `lastResult` and `maxAge` from one value, the one whose
  `lastResult` plus `maxAge` is earliest. `FR14` is `A2` judging two delegation
  paths whose two values of `standing-source` are both fresh: 30 seconds old
  under 60, and 3600 under 7200. The entry carries the first value's pair, and
  the record is valid. `FR15` carries the pair -00 wrote, the oldest
  `lastResult` beside the smallest `maxAge` (age 3600 under 60), still recorded
  as `evaluated`, and is malformed. A verifier holding only the record cannot
  recover the two values, so `FR14`'s manifest entry lists them under
  `aggregation`, and the judge requires
  `agent_evidence_vectors.auditrecord.aggregate_values` over them to yield the
  entry the record carries. A producer tests its own aggregation the same way:
  feed it the listed values and compare. Reported by Mikhail Sergeev,
  [#249](https://github.com/probityai/agent-evidence-vectors/issues/249).
- Section 5.7: a gap inside `pathScope` beside `scopeComplete` of `true` is
  malformed at any tier (`V4` on `A1`, authoritative; `V5` on `A5`, voluntary),
  and the tier's coverage clause is `scopeComplete` of `true`. -00's clause,
  "complete, or every gap outside `pathScope`", passed `TI6`: authoritative
  with `scopeComplete` of `false` and gaps naming only paths outside the
  scope. `TI4` (`false` beside a gap inside the scope) is refused under both
  revisions, and `A1` (authoritative, `true`, no gaps) is the valid control.
  Reported by Mikhail Sergeev,
  [#250](https://github.com/probityai/agent-evidence-vectors/issues/250).

`check_vectors.py` proves both changes are load-bearing: restoring the -00
coverage clause fails exactly `TI6`, `V4` and `V5`, and restoring independent
minima in `aggregate_values` fails `FR14`'s aggregation check.

## Consumption state and the operation key: `CS1` to `CS54`

A cumulative limit, such as a delegated spending limit, makes a permit correct
only if what is already consumed, plus what is held for earlier permits that
have not settled, plus this call's amount, is within the limit. A
`consumption-state` entry of `evaluation.inputs` may therefore carry a
`consumption` member (`limitDigest`, `unit`, `limit`, `consumed`, `reserved`,
`requested`, `held` and `stateRevision`), and `decision.operationKey` is the
agent's identifier for one intended operation, taken from its signed request.
The key is required whenever a `consumption` member is present. The design and
its worked case (limit 50000 pence, 30000 consumed, one 12000 payment held) are
in [#213](https://github.com/probityai/agent-evidence-vectors/issues/213).

- Retry identity is the operation key, scoped by `limitDigest`. A call whose key
  is held is a retry: its `requestDigest` and amount must be the held entry's
  (`CS10` refuses one key reused for another request, `CS56` for another
  amount), and it is not counted twice (`CS4`). A call whose key is not held is a
  new operation and is counted even when its `requestDigest` equals a held entry's (`CS11`, `CS12`). A
  `requestDigest` is a content digest over action, arguments and resource, so
  two identical intended payments share one; only the key tells them apart.
- A verifier derives `withinLimit`, and the manifest carries it in
  `expected.withinLimit` the way it carries `agreement`. A permit beyond the
  limit is valid and findable (`CS2`, `CS12`), never rejected.
- `reserved` is the sum of the held amounts (`CS3`), held keys are distinct
  (`CS13`), amounts are non-negative integers (`CS5`), `consumption` sits only
  on a `consumption-state` entry (`CS6`), `stateRevision` is required (`CS9`)
  and so is the operation key (`CS14`). `limitDigest` may differ from
  `delegation.authorityDigest` when the limit sits in another document (`CS15`)
  and equals it when the authority states the limit (`CS16`).
- `CS7`, `CS8` and `CS17` are files in `sets/` of several records under one
  `limitDigest` (`CS18` to `CS22` and `CS25` are such files across a replacement or a boundary, below). Each record is judged on its own, then the records together
  under `expected.set`: a permit that read an older `stateRevision` and omits a
  held operation key spent one limit twice (`CS7`), and a held permit released
  with no record of that operation showing `none` is unexplained (`CS8`).
  `CS17` is the control: two operations with identical `requestDigest` and
  distinct keys, so a check keyed on the request digest passes where the
  operation key fails.

- A limit document can be replaced while a permit is held (`CS18` to `CS25`).
  `consumption.supersedes` is optional: the digest of the limit document that
  this record's `limitDigest` replaced. It must be a digest
  (`consumption-value-invalid`, `CS24`) and must differ from `limitDigest`
  (`consumption-supersedes-self`, `CS23`). A retry is still the operation key and
  never the limit: a call whose key is in `held` is a retry of that entry under
  the replacement too, its `requestDigest` and amount the held entry's, not
  counted twice, and `withinLimit` is derived as before, so a cut can make a
  retry's record `withinLimit` false, valid and findable (`CS18` raise, `CS19`
  cut). The set checks group records into ledgers, not single `limitDigest`
  values: two `limitDigest` values are one ledger when any record in the set
  names one as the other's `supersedes`, transitively, and `stateRevision` orders
  the whole ledger. A held permit therefore has to appear in `held` of every later
  record of the ledger until a record of its operation shows `none` or
  `occurred` (`CS20` omits it and is malformed with
  `consumption-set-release-unshown`, `CS22` adds the record that releases it and
  is valid), and a record that read an older `stateRevision` than a record
  holding an unsettled permit and omits it is stale across the replacement
  (`CS21`, `consumption-set-stale-revision`). Records whose `limitDigest` values
  no `supersedes` links are separate ledgers: a verifier cannot tell a limit
  document that replaced another from an unrelated one without the link, so the
  ledger checks do not judge across that boundary: a held permit under one limit
  document and a later record under another that no `supersedes` links, omitting
  the held call, is two valid records and a valid set (`CS25`).

- A held claim is not a ledger's: it is keyed by the principal
  (`delegation.subject`), the agent key (`agent.signers`) and the operation key,
  never by the limit document (`CS26` to `CS33`, from the enforcement answer on
  modelcontextprotocol/financial-services-interest-group#17). A call refused
  before its tool ran, or whose tool reported nothing sent, leaves no claim, so
  its retry is new under the limit then in force: a raise admits it (`CS26`), a
  cut refuses it (`CS27`), and a record of the operation showing `none` ends a
  claim that was held (`CS28`). Any other call keeps its claim across a
  replacement: an unknown outcome is carried over (`CS29`) and cannot be dropped
  (`CS30`, `consumption-set-release-unshown`). A permit whose operation key a
  record of the same scope holds, and which does not hold that key itself,
  presents a retry as a new operation and the set is malformed with
  `consumption-set-retry-as-new`, whether the new limit document names the old one
  in `supersedes` (`CS31`) or not (`CS32`); the original call, at a lower
  `stateRevision` of the same ledger, is not. The same operation key under another
  principal and agent key is another claim (`CS33`).

- `consumption.asset` names the exact asset when no ISO 4217 code does (`CS34` to
  `CS40`, from the same thread): an object of exactly `id`, a
  [CAIP-19](https://chainagnostic.org/CAIPs/caip-19) asset id that names the
  chain and the token contract, and `decimals`, the count of decimal places of
  the smallest subunit every amount is in, at most 255. A record carries `unit`
  or `asset`, never both (`consumption-unit-ambiguous`, `CS37`); a ticker that is
  not a CAIP-19 id (`CS35`) or decimals out of range (`CS36`) is
  `consumption-value-invalid`. `CS34` counts in USDC on Base, and every record
  carrying only an ISO 4217 `unit` (`CS1` and the rest) is unchanged. One ledger
  counts one denomination: USDC on Base and USDC on Solana under one limit
  (`CS38`) and one asset id at two decimals values (`CS39`) are malformed with
  `consumption-set-asset-mismatch`, and two assets under two unlinked limit
  documents are two ledgers (`CS40`).

- A paid tool call settled in a stablecoin carries its payee and its settled
  terms (`CS41` to `CS49`, from vendrell46's case on #307, written against the
  messages x402 sends over MCP). `consumption.payee`, and `payee` on each held
  entry, is the SHA-256 digest of the payee's CAIP-10 account id, the address
  written as its namespace profile produces it (EIP-55 case for `eip155`). A
  retry pays the held entry's payee (`CS41`); a payment signed again to another
  payee inside one call carries the same operation key and request digest, and
  is `consumption-key-reused` (`CS42`). `consumption.settled` carries exactly
  `amount`, `asset`, `payee`, `source` and `transaction`: the terms the call
  settled on, read from the chain through the transaction the server returned
  (`source` of `chain`), beside the approved terms that `requested`, `asset` and
  `payee` carry from the signed payment. An x402 `upto` permit that settles below
  its authorized maximum is valid (`CS43`); a settled amount above `requested` is
  `consumption-settled-exceeds` (`CS44`), another asset or payee is
  `consumption-settled-differs` (`CS45`, `CS46`), and terms read from the signed
  payload are `consumption-value-invalid` (`CS47`). `consumed` takes the settled
  amount, so the rest of the hold stays available: a later record of the ledger
  that no longer holds the call counts at least the consumed the settling record
  read plus the settled amount (`CS48`), and one that counts less is
  `consumption-set-settled-uncounted` (`CS49`). It may count more, since other
  calls can settle between the two records.

  An x402 EVM `upto` permit that settles 0 sends no transaction, so
  `settled.transaction` is the empty string when `amount` is 0 and only then:
  valid at `amount` 0 recorded with `source` `chain` (`CS50`),
  `consumption-value-invalid` at any other amount (`CS51`), and a transaction
  named at `amount` 0 is `consumption-value-invalid` too (`CS57`). Section 5.9
  says the string is empty there without saying that the record is otherwise
  malformed, as it does for `CS51`; the corpus reads it so. Through v0.41.0
  both reference readers accepted that last record; robertolocatelli81-dev found
  the gap ([#625](https://github.com/probityai/agent-evidence-vectors/issues/625),
  point 6). The permit's nonce is still unspent, so its
  facilitator can settle up to the maximum until the permit's `deadline`
  (vendrell46's zero-settlement case on #307). The record keeps the operation key
  in `held`, with its amount and a `deadline` written as the record writes
  instants; without one it is `consumption-value-invalid` (`CS52`). The hold ends
  only when a later record of the ledger is dated at or after that `deadline`
  (`CS54`) or a record of the operation shows `occurred`: a later record dated
  before it that no longer holds the key is `consumption-set-release-unshown`,
  even though the zero settlement's own record shows `none` (`CS53`). This is
  the EVM scheme only; SVM `upto` runs on payment channels.

`check_vectors.py` drops each sentence of the rule and each set check in turn and
requires the corpus to fail on exactly the members that test it; a retry keyed
on the request digest fails `CS10` and `CS12`, dropping the set checks fails
`CS7`, `CS8`, `CS17`, `CS20`, `CS21`, `CS30` to `CS32`, `CS38` and `CS39`,
reading the set checks per `limitDigest` fails `CS20`, `CS21` and `CS30`, keying
the claim by the limit document fails `CS32` alone, reading it without its scope
fails `CS33`, letting `none` not end a claim fails `CS28`, and matching an asset
by its id alone fails `CS39`, dropping each payee and settled check fails `CS42`,
`CS44`, `CS45` and `CS46`, `CS47` and `CS49` in turn, counting the held
amount rather than the settled one fails `CS48` and `CS54`, refusing an empty transaction at
an amount of 0 fails `CS50`, `CS53` and `CS54`, accepting one at any other amount
fails `CS51`, accepting a named transaction at 0 fails `CS57`, not
requiring the deadline fails `CS52`, dropping the hold's set
check fails `CS53` alone, ending the hold only after the deadline, not at it,
fails `CS54`, and allowing no skew tolerance on the issue or the expiry side of a
principal's token fails `PR13` or `PR12`. The Go rail in `corpora/` runs
the same sweep.

## Principal standing and the v2 URI: `PS1`, `PS2` and `PS1b`

Revision 03 adds `principal-standing-source` to the closed input set of Section
5.4: the source the standing of the principal the agent acts for is established
from, kept apart from `standing-source`, the source of issuer standing. A closed
set grows only under a new predicate type URI, so revision 03 publishes the
extended set under the URI that ends in `v2` (Section 8), and the set under the
`v1` URI is unchanged. Wes Jackson, editor of
[draft-jackson-wimse-evaluation-05](https://datatracker.ietf.org/doc/html/draft-jackson-wimse-evaluation-05),
contributed both rows in
[#412](https://github.com/probityai/agent-evidence-vectors/issues/412), and the
generator reproduces his bytes and file identifiers.

- `PS1` is `A10` under the `v2` URI: issuer standing is fresh, principal
  standing could not be established within its `maxAge`, and the record is
  `not-evaluated` naming `principal-standing-source`. Under -05 that is a
  transient refusal (Sections 3, 3.6 and 5). It carries `predicateType`, and is
  judged by a verifier configured for the `v2` URI: valid.
- `PS2` is the same record under the `v1` URI, judged by a verifier configured
  for that URI, where the value is outside the set: malformed
  (`value-outside-vocabulary`). A reader that extends the `v1` set along with the
  `v2` set passes `PS1` and fails `PS2`.
- `PS1b`, Girish Konda's boundary case, is `PS1` with principal standing exactly
  at its `maxAge` and the source not answering. -05 Section 3 forbids using an
  input "at or past its horizon", so the record it requires is this one,
  `not-evaluated`. Section 5.4 of -03 as filed says "an age equal to maxAge is
  fresh" (`FR2`), so the derived unavailable set is empty and the record fails
  the recompute of Section 4.6. No record satisfies both texts, so the member is
  indeterminate with two readings, `valid` and `malformed`, until the two drafts
  carry one boundary: either -03 adopts -05's (fresh when the age is less than
  `maxAge`, so `FR2` becomes malformed and `FR8` moves to "equal to"), or -05
  adopts -03's ("past its horizon" in place of "at or past"). The reference
  reader keeps -03's boundary and takes `malformed` (`evaluation-inconsistent`).
  The two drafts also measure at different instants: -05 judges the horizon at
  the evaluation instant and -03 measures age at `decision.reportedAt`; both
  members assume the decision point reports when it evaluates.

`check_vectors.py` holds both sides: a reader that applies the extended set
under the `v1` URI as well fails exactly `PS2`, and a reader that accepts the
`v2` URI with the `v1` set fails exactly `PS1` and `PS3` to `PS6` (below).

## Principal standing from a published commitment: `PS3` to `PS6`

Some deployments establish principal standing without a lookup by identifier:
the source publishes a signed standing commitment, the presenter proves standing
against it, and the relying party pins the publisher and a maximum age. The
`principal-standing-source` entry then carries the as-of time of the commitment
the decision point held as `lastResult`, and the pinned maximum age as `maxAge`.
The three members are rows written for revision 04, from
[#402](https://github.com/probityai/agent-evidence-vectors/issues/402); each is
built on `PS1` and judged under the `v2` URI.

- `PS3`: no commitment held. `lastResult` is `none`, so the input was never
  established, and the record is `not-evaluated` naming
  `principal-standing-source`: a transient refusal, not a deny. A commitment
  held past its maximum age is `PS1`, and one exactly at it is `PS1b`, which
  stays open between the two drafts (above).
- `PS4`: the commitment is current and the proof against it shows the standing
  withdrawn. Every entry is fresh, the record is `evaluated`, and the decision
  is `deny`.
- `PS5`: the commitment is current and the proof is missing or does not verify
  against it. The commitment does not establish standing, and the relying party
  cannot tell this from a withdrawal, so the record is `evaluated` with `deny`,
  as `PS4`, and its entry is the commitment's as-of time. It is never
  `not-evaluated`: the input the decision depended on was current, and a record
  naming it unavailable fails the recompute of Section 4.6. No member of the
  record says why a decision denied, so `PS5` differs from `PS4` in the case it
  states and in its own `recordId`, not in the shape a verifier checks.

`PS6` tests the paragraph of Section 5.4 of -04 that the three rows follow,
under which the relying party pins the publisher. Appendix B has no row for it,
so it carries `draftSection` 5.4. It comes from
[#402](https://github.com/probityai/agent-evidence-vectors/issues/402) and is
built on `PS5`.

- `PS6`: the presenter proves standing against a commitment from a publisher
  outside the relying party's pin. That commitment is never an input: the entry
  carries the as-of time of the pinned publisher's commitment the decision point
  held, and the record is `evaluated` with `deny`, as `PS5`. Holding no
  commitment from the pinned publisher is `PS3`. No entry member names a
  publisher, so `PS6` differs from `PS5` only in the case it states and in its
  own `recordId`. If a later revision adds an entry member that names the
  publisher, an entry naming a publisher outside the pin becomes the reject
  companion of `PS6`.

`check_vectors.py` holds `PS3` to the sentence that a `lastResult` of `none` is
never established, beside `A18`, `A20` and `FR4`.

## Retained records and the dating check: Section 4.7

A signature says who signed a record and nothing about when. The `R` cases in
`retained/` pair the record `A1` with the entry a retaining party keeps for it.
In `R13` to `R15` and `R25` to `R28`, `A1` carries `delegation.rootDigest`.
The envelope is valid in every `R` case. Each tests the dating check of
Section 4.7.1, which the manifest carries in `expected.dating` beside the
verdict and which never changes it:

- `datedAt` is the time of the earliest anchor, of either origin, that
  validates over `envelopeDigest`; it is absent when none validates (`R8`).
  No issuance time the record states dates it, so `R2` is dated by the
  sender's own anchor at 11:04:20, earlier than the retaining party's.
- `entry` is `well-formed`, `malformed`, or, under text proposed for revision 05,
  `not-evaluated` for a record that cannot be read (`X15`), and `codes` names the reference
  reader's first refusal: a received record with no anchor of origin
  `retainer` (`R4`), a `receivedAt` more than the 300-second skew tolerance
  before `issuedAt` (`R6`) or after the retaining party's earliest anchor
  (`R3`), a retaining party's first anchor later than `anchorWithin` plus the
  tolerance (`R7`), and `receivedAt` beside `received` of `false` (`R9`).
- `receipt` is present for a received record with a well-formed entry, and it
  is always `asserted-consistent`, never established: `R5` anchors the digest
  six seconds before the stated receipt, and nothing in the entry can tell.

Every anchor in these members is a `transparency-log` anchor that validates as
a hash commitment, the one kind a verifier can check offline with a hash
function alone. Its `proof` is the base64 of an RFC 9162 TransItem of type
`inclusion_proof_v2` (Section 4.12 of RFC 9162), the logged entry is the 32
bytes of `envelopeDigest`, so the leaf hash is `SHA-256(0x00 || envelopeDigest)`,
and the path recomputes by Section 2.1.3.2 of RFC 9162 to a tree head the
verifier already holds. The manifest publishes those heads under
`anchorTrust.treeHeads`, each with the log identifier, size, root and
timestamp; a head held this way, rather than by its signature, is what makes
the anchor a hash commitment under Section 4.7.2, and the head's timestamp is
the anchor's time. Each anchor is in a test log of its own, with one head, so a
verifier may hold the heads by log identifier and size: a log has one root for
each size. Through v0.41.0 every anchor named one log, and `treeHeads` pinned
several roots for it at sizes 3 and 4. Only the log identifier inside each proof
changed: the roots, the times and every expected result are the same. A file
identifier is a digest of the file, so it moved for `T3`, for `X14` and for each
`R` member whose log identifier changed; match members across releases by
`draftId`. `envelopeDigest` is the SHA-256 of the RFC 8785 bytes of the
envelope object as the file carries it.

`R10` to `R12` and `R16` carry `opentimestamps` anchors. The proof is a
DetachedTimestampFile over `envelopeDigest`, and it validates only against an
80-byte Bitcoin block header the verifier already holds; the manifest pins
those under `anchorTrust.blockHeaders` (`height`, `header`), and the anchor's
time is the header's time field. Because a block time can trail the moment it
commits to, a comparison of an OpenTimestamps time against `receivedAt` or
`anchorWithin` allows 7200 seconds (`R10` inside it, `R11` one second past
it). A pending attestation dates nothing, and an upgraded proof of the same
digest dates the record at its block (`R12`); two OpenTimestamps anchors order
by block height. `R16` runs the path through a Merkle tree the retaining party
built itself, which still validates because only the header is trusted.

`expected.dating.delegationRoot` is present on every retained member. A
`delegation-root` element of the retention entry carries the key set whose
digest the record's `delegation.rootDigest` names: equal digests establish the
root (`R13`), an omitted element leaves it `not-established` and never a pass
(`R14`), and an element whose digest differs is
`entry-delegation-root-mismatch` (`R15`). `R1` to `R12`, `R16`, `R29` and `R30` carry no
`rootDigest` and report `not-established`.

An established root says the verifier held the key the record names, and
nothing about whom that key belongs to. A key set (`application/jwk-set+json`)
whose keys carry no certificate gives the key and the curve its JWK names, and names
no party, so `delegationRoot` reports the key's RFC 7638 `keyThumbprint` beside
`algorithm` and the key's `binding` to a party as `not-established`, never as a
pass: `R13` for an Ed25519 key, and `R25` for a P-256 key with no `x5c`, built
from a fixed scalar in [`gen_vectors.py`](gen_vectors.py). `R25` tests text
proposed for the next revision
([proposed text](../../docs/proposals/audit-record-05-delegation-root-binding.md)).
A verifier that reports the binding established for a key set disagrees with
the corpus, and `check_vectors.py` refuses a scoring that lets it pass.

`delegationRoot.algorithm` is the key's JWK `crv` value exactly as the key carries
it: `Ed25519` or `Ed448` for an `OKP` key, `P-256`, `P-384` or `P-521` for an `EC`
key. It is never the key's `alg` member, a JOSE algorithm identifier such as
`ES256` or `EdDSA`, or a composed name such as `ECDSA-P-256`, so `R13` reports
`Ed25519` and `R25` reports `P-256`. A key set whose digest equals
`delegation.rootDigest` but which names no single one of those five curves makes
the entry malformed (`entry-delegation-root-unreadable`) and leaves the root
`not-established`: one X25519 key (`R26`), an Ed25519 key beside a P-256 key
(`R27`), and no key (`R28`). `R26` to `R28` test the same proposed text as `R25`.

## The sequence member and record identity: `SQ1` to `SQ5`

`sequence` (`boundary`, `seq`) numbers the records of one series from 1.
`SQ1` is the first record of a series; a member the draft does not define
(`SQ2`) or a `seq` of 0 (`SQ3`) is malformed. `SQ4` and `SQ5` are files in
`sets/`: a series holding 1 and 3 names 2 as issued and not received (`SQ4`,
`expected.set.missing`), and two records with the same `boundary` and `seq` but
different identities fail the set check (`SQ5`). A record's identity is the
SHA-256 of its decoded DSSE payload bytes; Ed25519 is deterministic, so equal
payloads under one key give equal envelopes, and a re-sent record is never
counted as a conflict.

`A21` is `A1` with `agent.authentication` of `api-key`: a bearer secret
presented with the request that is not an OAuth access token. It is valid, and
authentication sits outside the request digest.

## Four rules no earlier member isolated

A reader could weaken any one of these rules and still reach every declared
result. robertolocatelli81-dev found them with a mutation run on a reader of
their own ([#625](https://github.com/probityai/agent-evidence-vectors/issues/625),
point 4). The published text states all four, so each member is published.

- `C4` is `A1` with `committedAt` equal to `openedAt`. Section 5.7 says the
  commitment is strictly before the interval, so it is malformed. `C2` is one
  second past the same bound.
- `CS56` is `CS4` with `requested` 20000 where the held entry's `amount` is
  12000, the operation key and the request digest unchanged. Section 5.9 holds a
  retry to the held digest and the held amount, and `CS10` changes only the
  digest. A retry is not counted, so a reader that skips the amount lets 8000
  through in no total.
- `R29` carries one OpenTimestamps proof. It names block 880012 and commits to
  the Merkle root of block 880013, and the manifest holds both headers. The proof
  does not validate at the height it names (Section 4.7.2), so the record is not
  dated and the entry stays well-formed. A reader that skips the comparison dates
  it at 11:10:00, and one that looks the root up at any height at 11:20:00.
- `R30` carries two OpenTimestamps proofs that both validate. Block 880018 has
  the header time 11:50:00 and block 880019 the earlier 11:45:00, which Bitcoin
  allows. Section 4.7.2 orders two such anchors by height, so the record is dated
  at 11:50:00. A reader that orders them by time, or takes the first in the array,
  gives 11:45:00.

`check_vectors.py` weakens each rule in the reference reader and requires exactly
its own member to fail.

## What the members are built from

Every reject member is its `from` member with the one mutation its row names.
Where the mutation moves a value another member is a function of, the dependent
value moves with it (the rows that say "roots and chain moved to match"). The
keys are published test keys derived from fixed seeds in
[`gen_vectors.py`](gen_vectors.py): the observer key signs every envelope, and
the agent key signs nothing and is the key `agent.signers` names.

Readings the draft leaves to the corpus, stated so they can be checked:

- `T2` is signed over its declaration-order bytes. A verifier that checks the
  signature over the carried bytes accepts it; one that derives the RFC 8785
  bytes itself, as the draft requires, refuses it.
- `T3` and `T3b` repeat `agent.id`, and each carries `A1`'s signature. In `T3`
  the last occurrence is `A1`'s value and in `T3b` the first, so a parser that
  keeps that occurrence reads `A1` and finds a signature that verifies. Only the
  refusal of the repeated name (Section 4.1.2) refuses the member for that
  parser. Through v0.41.0 the signature of `T3` covered the bytes it carries, so
  a verifier with no such rule still refused it at the signature.
- `F5` reaches "beacon-anchored with externalAnchor removed" by changing
  `timeBasis` on `A1`, which carries `asserted` and no anchor. `N1` is `A1`
  with an anchor carried under `beacon-anchored`, so `A1` itself raises no
  anchor question.
- `priorCommitment.sig` is carried and not checked: the draft names the
  member and defines no preimage for it.
- The retention entry's `validationData` carries the observer's key set
  (`application/jwk-set+json`) for the envelope and nothing for the anchors,
  which are hash commitments and need no path. The draft says what the member
  carries and does not make it required, so no member omits it.

## What the rule sweep reports

`check_vectors.py` disables one rule of the reader at a time. Four Appendix B
rows are still refused when their own rule is off, by a later check: `S1` and
`I1r` (the subject-interval rule), `F1` (membership), `E3` (the empty-tree
constant, whose mutation also breaks the commitment digest), and `V2` (the glob
rule, whose scope also puts the write out of scope). The verdict holds in each
case. The sweep prints these as notes, and they are candidates for isolating
members in a later revision of the draft.

It then disables each rule of the dating check in turn, including anchor
validation and the choice of the earliest anchor, and requires each to move
some retained member off its declared dating result without moving its
verdict. The check that an entry's `envelopeDigest` names the envelope beside
it has no row and is the one dating rule the sweep exempts.
