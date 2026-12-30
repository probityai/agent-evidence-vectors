# Dispatch-fence vectors

Cases for `dispatch-fence/v1`: a record of one exclusive dispatch, made of a
policy check over shared state, a fence (an exclusive hold on the context) taken
to dispatch, the effect, and the commit of its result. The expected decision and
reason for every case are in `MANIFEST.json`.

[![Checked with Probity](https://img.shields.io/badge/checked-with_Probity-blue?style=flat-square&logo=data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACAAAAAgCAMAAABEpIrGAAAAkFBMVEX8%2B%2Bzr5NPgyrfKyLnSq5Wzo4tWltqRkZI2kPU1kvk1j%2FMwkPgzjfI2jO80jO40jO3MdWOZc1SLblN1aFxxXFJzVDY2i%2B40i%2B00i%2Bw0i%2Bs0ius1iOZAapwugNYtdbUqaq0qV4tkRzJXOB47Oz43JRkjNEYiHBwlFxIfFxMcEg0XEQ0WEAwXDAUWCAEOCQcJAgCa503RAAAB3klEQVR42rWT2ZacIBCGceHYoN240SK2Crig4vL%2BbxfszJyZTmaSm6S4rI9a%2FwK3vxj41wDj5E9AwS%2Foxjn7DmARqgVHCBHyJcBxJeZtEG2Nv4hAGEPXYVumddvWAbFfgJJECDfDukxa63ldmw%2FiCTCEK%2BteFzNbQI%2BbQPwzwKJGjNO2LMacxNqK1wgcNfO2mqfbHMs8NEkeXT8AjurRTKfbMlqOa5vFyc8cZclu4PSvWptlPlOMeb4PsQu78MoYQWFIwKUet0nPZl%2FMki1H3x%2FKd1PVhhdkS2tDgM7m9bR3XX8EXtYde59SSVVXNx2NMwuIbbGl74HUu%2BcFXrArSpXqlVSpGz8sUG%2FjoCej1RHA6ZAgl1SmUvVUQjduEGDIdt0MxuwjCHYNAZSwT1IbhaZ%2BFt7BrUAXbguxnx3gZ9AJVJLal0hKaYv4OShGbu249Z4F4jhQ1PcpTUYLDBF5WxZB9dBB14O%2Bm6eu48QQpjBXIizf113iS9sF0LYxZMD1PODbVvtznu96sGOrWyFEiwQEwHNcC8gaF58UxfG1qiqMqzx2AACJ0i0qXyRXEIwjwnD1SBOYdKJ%2B7vxF1eRUaxGF9ePRVgiX3xxOccdhiK5v6v%2Fysgp2Z%2BR%2F3ebv9gP5RU8tSdZhDwAAAABJRU5ErkJggg%3D%3D)](https://github.com/probityai/probity)

The shape under test is a check and a fence that read state separately, and an
exclusive hold shorter than the tool it covers. Each can be correct alone. The
pair is not: a fence that re-reads state cannot show it acted on the state the
check saw, and a hold that lapses while the tool runs lets a second dispatch in.

| Case | Expected |
| --- | --- |
| allow-single-read | allow, `exclusive` |
| allow-state-event-after-fence | allow, `exclusive` |
| allow-renewed-hold-covers-effect | allow, `exclusive` |
| allow-same-proposal-second-hop | allow, `exclusive` |
| allow-commit-before-expiry | allow, `exclusive` |
| contract-id-missing | deny, `contract_id_missing` |
| contract-id-unknown | deny, `contract_id_unknown` |
| fence-rereads-state | deny, `fence_not_bound_to_check` |
| label-raised-between-check-and-fence | deny, `state_changed_between_check_and_fence` |
| declared-runtime-exceeds-ttl | deny, `runtime_exceeds_hold` |
| tool-outlives-hold | deny, `hold_expired_before_effect_ended` |
| second-dispatch-after-expiry | deny, `concurrent_dispatch_admitted` |
| commit-after-own-hold-expired | deny, `commit_after_hold_expired` |
| commit-at-expiry | deny, `commit_after_hold_expired` |

Each denied case is built so the check it names is the first that fails and
every earlier check passes. The allowed cases are controls: a label raised after
the fence was appended, a hold renewed to cover a long effect, a second attempt
carrying the same proposal identifier, and a commit one second
before the hold's expiry. The hold is a half-open window, start inclusive and
expiry exclusive: a running effect that ends exactly at the expiry is inside it,
and a commit exactly at the expiry is outside it, so a successor hold taken at
the expiry never overlaps the first holder's commit.

## What a record holds

`contractId` carries
`https://probityai.github.io/agent-evidence-observer/contract/dispatch-fence/v1`.
The other fields are `contextId` and `proposalId`; `stateEvents`, the ordered
`{seq, at, kind}` events on the context; `check`, the sequence number the policy
check read; `fence`, with the sequence number it appended after, the optional
`expectedSeq` it was bound to, `acquiredAt`, `ttlSeconds` and `renewals`;
`effect`, with an optional `declaredMaxRuntimeSeconds`, `startedAt` and
`endedAt`; `commit`; and `otherAttempts` on the same context. The hold expires
at the latest of `acquiredAt` plus `ttlSeconds` and every renewal's
`expiresAt`.

## The checks, in order

A verifier names the first check that fails.

1. The record carries `contractId` (`contract_id_missing`).
2. `contractId` is the dispatch-fence contract (`contract_id_unknown`).
3. `fence.expectedSeq` is present and equals `check.readSeq`
   (`fence_not_bound_to_check`).
4. No state event has a `seq` after `check.readSeq` and at or before
   `fence.appendSeq` (`state_changed_between_check_and_fence`).
5. A `declaredMaxRuntimeSeconds` above the initial `ttlSeconds` has a recorded
   renewal (`runtime_exceeds_hold`). This one is refusable at dispatch, before
   any effect.
6. `effect.endedAt` is at or before the hold's expiry
   (`hold_expired_before_effect_ended`).
7. No attempt with a different `proposalId` was admitted with `beganAt` from
   `fence.acquiredAt` to `effect.endedAt` inclusive
   (`concurrent_dispatch_admitted`).
8. `commit.at` is before the hold's expiry (`commit_after_hold_expired`).
   The first dispatch must withhold its result.

A record that passes every check is `allow` with reason `exclusive`.

## What a pass establishes

The record's own sequence numbers and times are consistent with a check and a
dispatch taken on one state read, under an exclusive hold that covered the
effect and the commit.

## What a pass does not establish

- That the producer reported sequence numbers or times truthfully.
- That the store is linearizable, or that the hold is enforced across hosts.
- That the parties' clocks agree.
- That the effect stopped when `endedAt` says.
- Anything about attempts the record does not list.

## Running it

```sh
pip install agent-evidence-vectors
agent-evidence-vectors --corpus vectors-dispatch-fence
```

A verifier under test takes `record.json --json`, prints one JSON object
carrying `decision` and `reason`, and exits 0 for `allow` and 1 for `deny`:

```sh
agent-evidence-vectors --corpus vectors-dispatch-fence --verifier './verifier'
python3 corpora/vectors-dispatch-fence/check_vectors.py --verifier './verifier'
```

`aee-verify corpora/vectors-dispatch-fence` judges the same cases with the Go reader.
Regenerate the cases with `python3 corpora/vectors-dispatch-fence/gen_vectors.py`.
