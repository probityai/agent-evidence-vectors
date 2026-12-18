# Deprovisioning and reassignment, as the delegation lifecycle cases read them

This note maps two passages of the WIMSE agent identity draft, and one open
proposal to it, onto cases in
[`corpora/vectors-delegation-lifecycle`](../corpora/vectors-delegation-lifecycle/README.md).
It also lists the records a registry has to emit for a relying party to reach the
verdicts those cases declare. The cases are test material for a reader of such
records. They do not say what a registry must do.

## The text, pinned

Read on 6 December 2026:

- the agent identity draft, `draft-ietf-wimse-aims` in `ietf-wg-wimse`, at commit
  `7f5fc135df02e42145a585c4b2e10f97bcdec9a2`;
- the workload identifier draft, `draft-ietf-wimse-identifier` in `ietf-wg-wimse`,
  at commit `36e6e83b4588eb1a139277793189575ad3ae23af`;
- pull request 163 on the agent identity draft, open when read, which rewrites the
  first of the two passages below.

The agent identity draft says, in the paragraph on the lifecycle of an agent
identifier (line 234): "When an agent is retired, its identifier must not be
reassigned to a different agent, and the records that reference it (audit logs,
authorization decisions, delegation records and security signals) remain
interpretable for as long as the deployment's retention policy requires". Pull
request 163 changes this to a SHOULD NOT with a consequence: "If reassignment
occurs, records need to distinguish each assignment interval."

It says, in the third provisioning phase, Deprovisioning (line 271): "Where the
change must take effect before expiry, the issuer signals the status change to
relying parties and to the issuers of any credentials derived from the agent's
primary credential, so that the derived credentials are revoked or cease to be
accepted as well."

## Records a registry emits

Every record is a signed envelope, as the corpus README describes. The cases read
these:

| Event | Record | Signed by |
| --- | --- | --- |
| An agent spawns a sub-agent | `registration` of the sub-agent, with `parent` naming the agent | the registry |
| The agent is deprovisioned before its credentials expire | `identifier-revocation` with `revoked_at` and `grounds` | the registry |
| The agent is retired at the end of its life | `retirement` with `retired_at` | the registry |
| The registry assigns the identifier again, if it does | a second `registration` of the same identifier, with its own key and its own `registered_at`; the first registration is never edited | the registry |
| A relying party judges a presentation | the presentation's `observed_at`, fixed by the relying party's signature | the presenter and the relying party |

## Where each case sits

Deprovisioning reaches derived credentials. The cases model a derived credential
as a sub-agent the registry registered under the deprovisioned agent:

- `subagent-parent-deprovisioned`: the registry revokes the parent's identifier,
  and the sub-agent, whose own grants are all unrevoked, is refused as
  `parent_inactive`.
- `subagent-presented-before-deprovisioning`: the same, observed before the
  revocation took effect; the sub-agent still holds its grants.
- `subagent-deprovisioned-at-observed-instant`: observed at the instant the
  revocation took effect; refused.
- `subagent-grandchild-of-deprovisioned`: a sub-agent of the sub-agent; refused
  through each level.

A delegate that holds a grant from a deprovisioned agent without being registered
under it is not covered. The draft's wording is conditional ("where the change
must take effect before expiry"), and the corpus does not yet say what a relying
party owes that delegate.

Reassignment, for a deployment that does it anyway:

- `reassign-old-record-resolves`: a presentation the old holder made while the
  identifier was active still verifies under the old holder's key after the
  registry registers the identifier again. This is the draft's requirement that
  the records stay interpretable.
- `reassign-new-holder-presents`: the new holder presents the old holder's grant
  after the retirement and is refused as `presenter_inactive`. This is the
  distinction between assignment intervals that pull request 163 asks records to
  make.
- `reassign-new-holder-at-retirement-instant`: the same, at the instant of the
  retirement.

A registry that follows the draft's "must not be reassigned" never emits the
second registration, and these three cases then judge nothing for it.

## What each case catches

A reader that reads the later registration as the identifier's reactivation
accepts `reassign-new-holder-presents`. The corpus tests show the same answer
from the reference reader once the retirement record is removed from that case. A
reader that resolves an identifier live and keeps only its current key cannot
verify the old holder's presentation, so it refuses `reassign-old-record-resolves`.
A reader that looks only at the sub-agent's own grants accepts the deprovisioning
cases that declare a refusal, and a reader that compares times with the wrong
inequality gets the two instant cases wrong.

## Running them

```sh
python3 packaging/run_vectors.py --corpus vectors-delegation-lifecycle
```

The command exits 0 when every case, these included, behaves as its manifest
declares.
