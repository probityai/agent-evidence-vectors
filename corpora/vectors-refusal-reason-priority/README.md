# Refusal-reason-priority vectors

Cases for `refusal-reason-priority/v1`: one attestation response judged against the
refusal vocabulary of draft-li-rttp-iqa-addressing-03 (RTTP and IQA addressing).
Section 8.1 fixes five reason values and says the reason is the first value in the list
whose condition applies, so a refusal is auditable only when the emitted code is that
first one. The records were filed by the draft's author, ShaoBao Li (Lee) of Aicent
Stack, in issues 453 and 759 on this repository, from two families he publishes:
[aicent-grant-ref](https://github.com/Aicent-Stack/conformance/tree/main/candidates/aicent-grant-ref)
and
[aicent-lease-boundary](https://github.com/Aicent-Stack/conformance/tree/main/candidates/aicent-lease-boundary).

[![Checked with Probity](https://img.shields.io/badge/checked-with_Probity-blue?style=flat-square&logo=data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACAAAAAgCAMAAABEpIrGAAAAkFBMVEX8%2B%2Bzr5NPgyrfKyLnSq5Wzo4tWltqRkZI2kPU1kvk1j%2FMwkPgzjfI2jO80jO40jO3MdWOZc1SLblN1aFxxXFJzVDY2i%2B40i%2B00i%2Bw0i%2Bs0ius1iOZAapwugNYtdbUqaq0qV4tkRzJXOB47Oz43JRkjNEYiHBwlFxIfFxMcEg0XEQ0WEAwXDAUWCAEOCQcJAgCa503RAAAB3klEQVR42rWT2ZacIBCGceHYoN240SK2Crig4vL%2BbxfszJyZTmaSm6S4rI9a%2FwK3vxj41wDj5E9AwS%2Foxjn7DmARqgVHCBHyJcBxJeZtEG2Nv4hAGEPXYVumddvWAbFfgJJECDfDukxa63ldmw%2FiCTCEK%2BteFzNbQI%2BbQPwzwKJGjNO2LMacxNqK1wgcNfO2mqfbHMs8NEkeXT8AjurRTKfbMlqOa5vFyc8cZclu4PSvWptlPlOMeb4PsQu78MoYQWFIwKUet0nPZl%2FMki1H3x%2FKd1PVhhdkS2tDgM7m9bR3XX8EXtYde59SSVVXNx2NMwuIbbGl74HUu%2BcFXrArSpXqlVSpGz8sUG%2FjoCej1RHA6ZAgl1SmUvVUQjduEGDIdt0MxuwjCHYNAZSwT1IbhaZ%2BFt7BrUAXbguxnx3gZ9AJVJLal0hKaYv4OShGbu249Z4F4jhQ1PcpTUYLDBF5WxZB9dBB14O%2Bm6eu48QQpjBXIizf113iS9sF0LYxZMD1PODbVvtznu96sGOrWyFEiwQEwHNcC8gaF58UxfG1qiqMqzx2AACJ0i0qXyRXEIwjwnD1SBOYdKJ%2B7vxF1eRUaxGF9ePRVgiX3xxOccdhiK5v6v%2Fysgp2Z%2BR%2F3ebv9gP5RU8tSdZhDwAAAABJRU5ErkJggg%3D%3D)](https://github.com/probityai/probity)

For anyone who implements the vocabulary, or who writes a conformance check over refusal
reasons and wants one that scores the first applicable code, not any applicable one.

```sh
pip install agent-evidence-vectors
agent-evidence-vectors --corpus vectors-refusal-reason-priority
python3 corpora/vectors-refusal-reason-priority/check_vectors.py --verifier './verifier'
```

A verifier takes `record.json --json`, prints `{"decision": ..., "reason": ...}` and
exits 0 for `conformant`, 1 for `nonconformant` and 2 for `ambiguous`. In the GitHub
Action, set `corpus: vectors-refusal-reason-priority`.

## What the cases force

The reader applies eleven checks in order and names the first that fails:
`contract_id_missing`, `contract_id_unknown`, `reason_member_absent`,
`reason_outside_closed_set` (a granted value, a sixth value), `answer_outside_both_boundary_readings`,
`declaration_contradicts_use` (an answer at the lease instant that contradicts the boundary the
deployment declared), `refusal_without_condition` (no condition, no reason), `condition_ignored`
(a permit over stale or expired evidence, or over an unreachable organ the mode does not excuse),
`later_value_emitted` (the priority), `observation_backfilled` and
`evidence_renewed_by_diagnostic_read`. Pairs share their facts and differ in the code: a checker
that accepts any applicable value fails exactly the later-code member of each pair. Counts are in
`MANIFEST.json`.

A conformant answer reads `conformant` with reason `response_follows_source`. The one open member
reads `ambiguous` with reason `boundary_undeclared`: no boundary is declared at the lease instant.

A record may carry two facts the reader uses for an unreachable organ. `mode` is `live` or
`cached`, and `declaredPolicy` is `current` or `leaseFresh`, which applies in cached mode only. In
live mode, and in cached mode under a policy that demands a current observation, the organ's
silence is `authority_not_determined`. In cached mode under a lease-fresh policy the draft says the
call may be admitted, so a permit and that refusal are both conformant; a cached record with no
declared policy gets the default of section 8.1, an unreachable source is never read as assent. A
cache past its lease is `evidence_expired` in either mode, because that value comes first.

Each member's `rule` names the sentence group it rests on:

| Rule | Draft text | What its members test |
| --- | --- | --- |
| `R-ORDER` | section 8.1, the priority order | the emitted reason is the first value whose condition applies |
| `R-NOTDET` | section 8.1, `not_determined` | an unreachable source is refused under that value, never read as assent |
| `R-NULLOBS` | section 8.2 | `observation_as_of_ms` stays null for absent or stale evidence; a diagnostic read neither backfills it nor renews evidence |
| `R-CLOSED` | section 8.1, the closed set | a null reason is the only permit; no value outside the five; a reason is always present |
| `R-DECLARED` | sections 6.1 and 7.2 | the lease-instant boundary is a declared convention, a response that contradicts the declaration is nonconformant, and frame acceptance does not decide reliance |
| `R-MODE` | section 6.2 | the answer mode and the declared policy decide whether an unreachable organ is refused |
| `R-NOEXTEND` | sections 6.1 and 6.3 | an answer read past its lease is answered as expired, never replayed as fresh or extended by a grace period |
| `envelope` | this repository | the record names the contract it is written against |

## One question the draft leaves open

At the lease instant, section 6.1 makes the boundary a declared convention. A permit under a
declared inclusive boundary and `evidence_expired` under a declared exclusive one are both
conformant, and frame acceptance in section 7.2 does not decide reliance. With no declaration the
answer sits inside one licensed reading and cannot be settled, so that member is `ambiguous` and
lists both readings.

Revision 02 attached no consequence to an answer that contradicts the declaration, and this corpus
held the two such members open. Revision 03 adds the sentence: a response that contradicts the
declared boundary, whether a permit at an instant the declaration reads as expired or an expiry
verdict at an instant it reads as fresh, is nonconformant. Both members are now nonconformant, and
the author's expected value for the first stands.

## Expired answers carry a null observation

Section 8.2 makes `observation_as_of_ms` null whenever the observation the answer relied on is not
fresh, and an answer read past its lease relied on one that is no longer fresh. The family records
LB-E01 and LB-M05 keep their as-of instants after expiry, and Aicent-com agreed in issue 759 that
the member is null in both. The members here carry null, and each has a derived mirror that keeps
the instant and fails `observation_backfilled`.

## Source and credit

Each member carries `source` (the family case id), `rule`, and the sentence of the draft it rests
on. Expected values are taken from the author only where they anchor to a published sentence.
`MANIFEST.json` pins the retrieved text of revision 03 at sha256
`73470850daae844c51f281d6acf6d74419bb1b8c762270f1c411469c78cbc52c` under `spec` and keeps revision
02, sha256 `02491c5a59d1e7471be04e8e0d4933dfc22ce19f9b054ead0aa449d6b4485044`, under `specEarlier`:
the sentences the members quote read the same in both, except the contradiction sentence of
section 6.1, which only 03 has. It names the provenance as `Aicent Stack, issues 453 and 759`. The families' sealed pages stay citations:
[aicent-grant-ref](https://iqa.org/conformance/aicent-grant-ref/) and
[aicent-lease-boundary](https://iqa.org/conformance/aicent-lease-boundary/). Members derived here
beyond the author's records say `derived from` and use the same sentences.

## Registration

- URI: `https://probityai.github.io/agent-evidence-vectors/predicate/v1/refusal-reason-priority`,
  defined here. This repository mints the records and owns the record shape below.
- Envelope: a bare JSON record, not an in-toto Statement: `contractId` (the URI), `recordId`,
  `facts` (what the answer was given over) and `response` (the `grantRef` with its lease instants,
  plus `reason`). The verdict is derivable from the record alone.
- Field semantics: the closed refusal set and its priority order are normative in
  draft-li-rttp-iqa-addressing-03, sections 6.1, 6.2, 6.3, 7.2, 8.1 and 8.2, owned by its author,
  Aicent-com. A record may carry `mode` and `declaredPolicy` in `facts`; both are optional.
- `confirmed_at`: Aicent-com confirmed revision 02 (retrieved text sha256
  `02491c5a59d1e7471be04e8e0d4933dfc22ce19f9b054ead0aa449d6b4485044`) on 7 Nov 2026, in
  [#492](https://github.com/probityai/agent-evidence-vectors/issues/492#issuecomment-6710136659).
- Revision 03: the draft text is pinned beside 02 (see Source and credit). The set, the order and
  the field meanings are unchanged, so by the compatibility rule below this is a new confirmation
  record and not a new URI. Aicent-com confirmed on 1 Dec 2026, in
  [#759](https://github.com/probityai/agent-evidence-vectors/issues/759#issuecomment-7306117830),
  that the observation member is null in the expired-answer members.
- Example: `cases/conformant-expiry-over-revocation/record.json` (record sha256
  `8fdf1041bc8b0e8dd9c2b47f03649fc7a0f3b313fda633061af309492e5df54f`, source case GR-P03).
- Compatibility: v1 never changes. A value outside the closed set, or a change to the set or the
  order, is a new URI beside v1. A later draft revision that keeps the set, the order and the field
  meanings is recorded as a new confirmation here, never as an edit of this one.

## What it does not test

Value formats, identifier syntax, and whether an implementation finds the boundary instant from
the observation time and lease expiry; the facts are given. Every member is synthetic. Regenerate
with `python3 corpora/vectors-refusal-reason-priority/gen_vectors.py`.
