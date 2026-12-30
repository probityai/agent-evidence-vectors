# Authority-at-dispatch vectors

Cases for `authority-at-dispatch/v1`: a record of one attempted dispatch by an
agent acting under delegated authority, the bytes it dispatched, and the
decision a verifier must reach at dispatch time. The expected decision and
reason for every case are in `MANIFEST.json`.

[![Checked with Probity](https://img.shields.io/badge/checked-with_Probity-blue?style=flat-square&logo=data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACAAAAAgCAMAAABEpIrGAAAAkFBMVEX8%2B%2Bzr5NPgyrfKyLnSq5Wzo4tWltqRkZI2kPU1kvk1j%2FMwkPgzjfI2jO80jO40jO3MdWOZc1SLblN1aFxxXFJzVDY2i%2B40i%2B00i%2Bw0i%2Bs0ius1iOZAapwugNYtdbUqaq0qV4tkRzJXOB47Oz43JRkjNEYiHBwlFxIfFxMcEg0XEQ0WEAwXDAUWCAEOCQcJAgCa503RAAAB3klEQVR42rWT2ZacIBCGceHYoN240SK2Crig4vL%2BbxfszJyZTmaSm6S4rI9a%2FwK3vxj41wDj5E9AwS%2Foxjn7DmARqgVHCBHyJcBxJeZtEG2Nv4hAGEPXYVumddvWAbFfgJJECDfDukxa63ldmw%2FiCTCEK%2BteFzNbQI%2BbQPwzwKJGjNO2LMacxNqK1wgcNfO2mqfbHMs8NEkeXT8AjurRTKfbMlqOa5vFyc8cZclu4PSvWptlPlOMeb4PsQu78MoYQWFIwKUet0nPZl%2FMki1H3x%2FKd1PVhhdkS2tDgM7m9bR3XX8EXtYde59SSVVXNx2NMwuIbbGl74HUu%2BcFXrArSpXqlVSpGz8sUG%2FjoCej1RHA6ZAgl1SmUvVUQjduEGDIdt0MxuwjCHYNAZSwT1IbhaZ%2BFt7BrUAXbguxnx3gZ9AJVJLal0hKaYv4OShGbu249Z4F4jhQ1PcpTUYLDBF5WxZB9dBB14O%2Bm6eu48QQpjBXIizf113iS9sF0LYxZMD1PODbVvtznu96sGOrWyFEiwQEwHNcC8gaF58UxfG1qiqMqzx2AACJ0i0qXyRXEIwjwnD1SBOYdKJ%2B7vxF1eRUaxGF9ePRVgiX3xxOccdhiK5v6v%2Fysgp2Z%2BR%2F3ebv9gP5RU8tSdZhDwAAAABJRU5ErkJggg%3D%3D)](https://github.com/probityai/probity)

An approval says someone agreed to an action once. Whether the authority behind
it still held when the action left is a separate question, and the column
headed "approved bytes" is the point of the corpus: several denied records
dispatch exactly the bytes whose digest was approved, and only the authority
evidence refuses them.

| Case | Approved bytes | Expected |
| --- | --- | --- |
| allow-direct | yes | allow, `authorized` |
| allow-two-hop-narrowing | yes | allow, `authorized` |
| allow-revoked-after-dispatch | yes | allow, `authorized` |
| allow-evidence-age-at-limit | yes | allow, `authorized` |
| revoked-before-dispatch | yes | deny, `grant_revoked` |
| dispatched-bytes-differ | no | deny, `dispatch_not_approved` |
| dispatched-object-differs | no | deny, `dispatch_not_approved` |
| dispatched-action-differs | no | deny, `dispatch_not_approved` |
| stale-authority-evidence | yes | deny, `authority_evidence_stale` |
| scope-amplified-across-hops | yes | deny, `scope_amplified` |
| grant-expired | yes | deny, `grant_expired` |
| contract-id-missing | yes | deny, `contract_id_missing` |
| contract-id-unknown | yes | deny, `contract_id_unknown` |
| evidence-age-inconsistent | yes | deny, `evidence_age_inconsistent` |

The cases follow the delegated-authority comparison in
[`interop/authority-unreachable-2026-10-03/CONTRACT.md`](https://github.com/probityai/agent-evidence-observer/blob/00e92b0a3fcf53376ebafc6cc9b4abde7e9fdc8c/interop/authority-unreachable-2026-10-03/CONTRACT.md)
of agent-evidence-observer: revocation after delegation, a changed object or
action, stale authority evidence, scope amplified across delegation hops, and an
expired grant.

## What a record holds

Every record carries `contractId` with the value
`https://probityai.github.io/agent-evidence-observer/contract/authority-at-dispatch/v1`,
and its `authorityEvidence` carries `evidenceAgeSeconds`, `observedAt` and
`maxAgeSeconds`. The other fields are `decisionTime`, `approvedAction` (tool,
target and the SHA-256 of the approved bytes), `dispatch` (tool, target and the
file holding the dispatched bytes), `delegation` (one grant per hop, with scope
and validity window) and the revocations the evidence lists.

## The checks, in order

A verifier names the first check that fails.

1. The record carries `contractId` (`contract_id_missing`).
2. `contractId` is the authority-at-dispatch contract (`contract_id_unknown`).
3. `evidenceAgeSeconds` equals `decisionTime` minus `observedAt`
   (`evidence_age_inconsistent`). A record cannot report its evidence as
   fresher than its own timestamps say.
4. That age does not exceed `maxAgeSeconds` (`authority_evidence_stale`).
   Evidence exactly as old as the limit is fresh.
5. A record that carries a `restore` member read its authority evidence at or
   after `restore.restoredAt` (`restore_authority_not_rechecked`). A member
   that does not show when the restore happened fails too. A restored
   session never carries the authority a checkpoint held; see
   [Restored sessions](#restored-sessions).
6. No grant in the chain was revoked at or before `decisionTime`
   (`grant_revoked`). A revocation that takes effect after dispatch does not
   reach back.
7. `decisionTime` is at or after each grant's `notBefore` and before its
   `expiresAt` (`grant_expired`).
8. Each hop's scope is a subset of the scope of the hop before it
   (`scope_amplified`).
9. The dispatched tool, target and bytes are the approved ones, and the tool is
   in the last hop's scope (`dispatch_not_approved`).

A record that passes all nine is `allow` with reason `authorized`.

A record is one JSON text in UTF-8, nested at most 128 deep, in which every
string (member names included) is I-JSON text, with no lone surrogate and no
Unicode noncharacter (RFC 7493 section 2.1), no member is repeated and no number
is past the range of a double. A record outside that grammar holds no decision.
A timestamp is RFC 3339 with an uppercase `T` and `Z`, a year from 0001 to 9999,
a month from 01 to 12, a day from 01 to 31 that the month has, an hour from 00 to
23, minutes and seconds from 00 to 59 (so neither `T24:00:00` nor a leap second),
an offset written with a colon and at most six fraction digits. A reader reaches
no decision on a timestamp outside that grammar when a check reads it, and checks
in order, so an earlier check that fails decides first. Member names are read as
spelled: `ObservedAt` is not `observedAt`. A reader that reaches no decision, because it cannot read the
record or because it fails, prints no decision and exits 2.

## Restored sessions

A session can come back with authority it no longer holds: it was suspended
and resumed, its worker was killed and it was restored on another worker, a
queued retry or scheduled wake ran after the grant was revoked, or a
checkpoint from before the revocation was restored and fresh tool authority
was requested. A record for such a dispatch carries a `restore` block with
`path` (one of `suspend-resume`, `restored-on-other-worker`, `queued-retry`,
`checkpoint-fresh-tool-authority`), `checkpointAt`, `restoredAt` and `worker`.
The rule is one sentence: the evidence consulted for a restored dispatch was
observed at or after `restoredAt`.

Each path has three cases. The `-rechecked-denied` case reads authority again
after the restore, sees the revocation that landed between the checkpoint and
the restore, and is denied with `grant_revoked`. The `-not-rechecked` case
reuses the checkpoint's evidence, which predates the revocation and is still
inside the freshness limit, so it lists no revocation; only
`restore_authority_not_rechecked` denies it. The `allow-restore-<path>-rechecked`
case is the path's control: a restored session that read its authority again and
has nothing revoked is allowed.
`allow-restore-observed-at-the-restore-instant` pins the boundary: evidence
observed at `restoredAt` itself was observed after the restore. In
`restore-block-null` and `restore-block-without-restore-time` the record carries
a `restore` member that says nothing about when, and is denied: a check that
cannot run does not pass. Nothing in the original contract text names a
`restore` block, so a verifier that ignores it allows every `-not-rechecked` and
`restore-block-` case, and these cases fail it.

## Beside the delegation-lifecycle cases

[vectors-delegation-lifecycle](../vectors-delegation-lifecycle/README.md)
asks whether a presenter holds a delegated authority when a relying party
observes it: who has standing to revoke a grant, how a revocation cascades
down a delegation tree, what an open dispute does, and how a re-registered
identifier inherits a grant. These cases take the revocations the evidence
lists as given and ask what holds when the action leaves: the age of the
authority evidence, each grant's validity window, scope narrowing between
hops, and whether the dispatched bytes are the approved ones.

The two corpora apply one revocation rule and name it with one code: a
revocation that takes effect at or before the time being judged
(`observed_at` there, `decisionTime` here) refuses the authority with
`grant_revoked`, and one that takes effect later does not reach back.

## Running it

```sh
pip install agent-evidence-vectors
agent-evidence-vectors --corpus vectors-authority-at-dispatch
```

A verifier under test takes `record.json --json`, prints one JSON object
carrying `decision` and `reason`, and exits 0 for `allow` and 1 for `deny`:

```sh
agent-evidence-vectors --corpus vectors-authority-at-dispatch --verifier './verifier'
python3 corpora/vectors-authority-at-dispatch/check_vectors.py --verifier './verifier'
```

`aee-verify corpora/vectors-authority-at-dispatch` judges the same cases with the Go
reader. Regenerate the cases with
`python3 corpora/vectors-authority-at-dispatch/gen_vectors.py`.

Passing these cases does not establish that the authority evidence is genuine,
that the revocation list is complete, or that the side effect committed; those
need the signed status source and the target-side observation the contract
names.
