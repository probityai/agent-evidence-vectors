# Delegation lifecycle cases

Cases for `delegation-lifecycle/v1`. Each case asks one question a relying party
asks about an AI agent: does this presenter hold this delegated authority at the
time the relying party observed the presentation? A case is a set of signed
records (identifier registrations, grants, revocations, disputes, resolutions,
identifier links, retirements), one signed presentation, and the policy that
judges them. The cases come in these sets:

[![Checked with Probity](https://img.shields.io/badge/checked-with_Probity-blue?style=flat-square&logo=data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACAAAAAgCAMAAABEpIrGAAAAkFBMVEX8%2B%2Bzr5NPgyrfKyLnSq5Wzo4tWltqRkZI2kPU1kvk1j%2FMwkPgzjfI2jO80jO40jO3MdWOZc1SLblN1aFxxXFJzVDY2i%2B40i%2B00i%2Bw0i%2Bs0ius1iOZAapwugNYtdbUqaq0qV4tkRzJXOB47Oz43JRkjNEYiHBwlFxIfFxMcEg0XEQ0WEAwXDAUWCAEOCQcJAgCa503RAAAB3klEQVR42rWT2ZacIBCGceHYoN240SK2Crig4vL%2BbxfszJyZTmaSm6S4rI9a%2FwK3vxj41wDj5E9AwS%2Foxjn7DmARqgVHCBHyJcBxJeZtEG2Nv4hAGEPXYVumddvWAbFfgJJECDfDukxa63ldmw%2FiCTCEK%2BteFzNbQI%2BbQPwzwKJGjNO2LMacxNqK1wgcNfO2mqfbHMs8NEkeXT8AjurRTKfbMlqOa5vFyc8cZclu4PSvWptlPlOMeb4PsQu78MoYQWFIwKUet0nPZl%2FMki1H3x%2FKd1PVhhdkS2tDgM7m9bR3XX8EXtYde59SSVVXNx2NMwuIbbGl74HUu%2BcFXrArSpXqlVSpGz8sUG%2FjoCej1RHA6ZAgl1SmUvVUQjduEGDIdt0MxuwjCHYNAZSwT1IbhaZ%2BFt7BrUAXbguxnx3gZ9AJVJLal0hKaYv4OShGbu249Z4F4jhQ1PcpTUYLDBF5WxZB9dBB14O%2Bm6eu48QQpjBXIizf113iS9sF0LYxZMD1PODbVvtznu96sGOrWyFEiwQEwHNcC8gaF58UxfG1qiqMqzx2AACJ0i0qXyRXEIwjwnD1SBOYdKJ%2B7vxF1eRUaxGF9ePRVgiX3xxOccdhiK5v6v%2Fysgp2Z%2BR%2F3ebv9gP5RU8tSdZhDwAAAABJRU5ErkJggg%3D%3D)](https://github.com/probityai/probity)

- `tree-`: revocation across a delegation tree, including a revocation that is
  disputed, as in the case "revocation issued in error, or disputed" proposed to
  the AAIF Identity and Trust working group;
- `rereg-`: re-registration, where an old identifier is linked to a new one;
- `recovery-`: recovery after the old key is lost or compromised, the question
  asked on AAIF Identity and Trust issue 18 about use case B (redeployment
  under a new identifier), and the re-registration that asks for no
  continuity at all, which use case B names as its failure;
- `subagent-`: sub-agents whose identifiers are bound to the parent's lifespan,
  the second open question of use case B, and what happens to them when the
  parent retires, is deprovisioned, is recovered or is succeeded;
- `reassign-`: an identifier the registry retired and then registered again, to a
  new key, and what the old holder's records and the new holder's presentation
  read as. [The note on deprovisioning and reassignment](../../docs/wimse-aims-deprovisioning.md)
  maps these cases to the WIMSE agent identity draft's text on retired
  identifiers and on deprovisioning.

Judge the corpus with the Python reader in this repository, which needs
nothing beyond the standard library, from the repository root:

```sh
python3 packaging/run_vectors.py --corpus vectors-delegation-lifecycle
```

A released wheel runs it as `uvx agent-evidence-vectors --corpus
vectors-delegation-lifecycle` once a release includes the reader.

or with the Go verifier, from the repository root:

```sh
GOWORK=off go build -o aee-verify ./cmd/aee-verify
./aee-verify corpora/vectors-delegation-lifecycle
```

Both derive the outcome of every case from its records and exit 0 only
when each one matches the outcome `MANIFEST.json` declares. [INDEX.md](INDEX.md)
lists every case with its situation, its expected outcome and the rule it applies.

## Records

Every record is a DSSE v1 envelope, signed with Ed25519, whose payload type is
`application/vnd.agent-evidence.delegation-lifecycle.v1+json` and whose payload
is a JSON object with a `type`. Times are RFC 3339.

| `type` | Fields | Signed by |
| --- | --- | --- |
| `registration` | `identifier`, `keyid`, `public_key`, `registered_at`, optional `responsible`, `software` and `parent` (the parent agent of a sub-agent) | the registry |
| `retirement` | `identifier`, `retired_at` | the registry |
| `identifier-revocation` | `identifier`, `revoked_at`, `grounds` | the registry |
| `grant` | `grant_id`, `parent` (null for a top-level grant), `issuer`, `delegate`, `issued_at` | the issuer |
| `revocation` | `revocation_id`, `grant_id`, `initiator`, `grounds`, `effective_at`, `issued_at` | the initiator |
| `dispute` | `dispute_id`, `revocation_id`, `filed_by`, `grounds`, `filed_at` | the filer |
| `resolution` | `dispute_id`, `revocation_id`, `decided_by`, `outcome` (`restored` or `confirmed`), `decided_at`, optional `replacement_grant` | the decider |
| `link` | `link_id`, `old`, `new`, `linked_at` | the old identifier, the new identifier and the registry |
| `recovery` | `recovery_id`, `old`, `new`, `responsible`, `recovered_at` | the registry and the Responsible entity |
| `succession` | `succession_id`, `old`, `new`, `responsible`, `recorded_at` | the registry |
| `new-agent-assertion` | `assertion_id`, `identifier`, `succession_id`, `responsible`, `grounds`, `asserted_at` | the Responsible entity |
| `responsible-succession` | `record_id`, `old_responsible`, `new_responsible`, `succeeded_at` | the registry and the predecessor Responsible entity |
| `presentation` | `presenter`, `chain` (grant ids, top first), `observed_at` | the presenter and the relying party |

A signature counts when its `keyid` names a key the registry bound to the signer
and it verifies over the DSSE pre-authentication encoding. `case.json` pins the
payload type, the registry's key, the relying party's key and the trusted roots,
and lists the record files and the presentation.

## The rules, in the order the verifier applies them

The verifier names the first check that fails.

| Check | Refusal | Source |
| --- | --- | --- |
| every record is a DSSE envelope over a JSON object of a known type, with its fields | no verdict, `malformed_record` | |
| the presentation carries the presenter's and the relying party's signatures | `signature_invalid:presentation` | the relying party's signature fixes `observed_at` |
| each grant on the chain verifies under its issuer's key | `signature_invalid:grant` | |
| each grant names the one before it as `parent`, its issuer is that grant's delegate, and the top grant comes from a trusted root | `chain_broken` | UCAN delegation chains |
| the registry had not retired or revoked the presenter at `observed_at`; a later registration of the same identifier to a new key does not reactivate it | `presenter_inactive` | |
| the registry had not retired or revoked the presenter's `parent`, or any parent above it, at `observed_at`; a recovery or succession of that parent does not carry its sub-agents | `parent_inactive` | proposed |
| the presenter is the last delegate, or reaches it through links | `presenter_not_delegate` | |
| every link on that path is signed by the old identifier, the new identifier and the registry | `signature_invalid:link` | |
| every link on that path is one to one | `link_conflict` | proposed |
| the registry had not retired or revoked the old identifier at `linked_at` | `link_old_inactive` | |
| no grant on the chain carries a revocation, signed by a principal with standing, with `effective_at` at or before `observed_at` | `grant_revoked` | UCAN revocation; the time rule of case GT-R8 in [interop/govops-trace-profile](../interop/govops-trace-profile/INDEX.md) |
| that revocation states its grounds | `revocation_incomplete` | proposed |
| no dispute of that revocation by an affected principal is still open | `grant_revoked_dispute_open` | proposed |
| that revocation was issued at or before `observed_at`; one issued later, with an earlier `effective_at`, still refuses as containment, with reason `grant_revoked_retroactively`, and is not proof the grant was revoked when presented | `grant_revoked_retroactively` | proposed |
| every recovery record that names the presenter as `new` is signed by the registry and the Responsible entity | `signature_invalid:recovery` | proposed |
| the registry registered both identifiers of that recovery to its Responsible entity, or the old one to a predecessor that handed over to it, with one `software` digest; succession records are checked the same way | `recovery_mismatch` | proposed |
| no retired or revoked agent with the presenter's Responsible entity and `software` is left unjoined to the presenter by a succession or recovery record | `succession_unrecorded` | proposed |

A case that passes every check is accepted with `authority_valid`, with
`authority_valid_via_link` when the presenter holds the grant through a link, or
with `authority_valid_with_history` when a recovered predecessor, or a predecessor
of the presenter's parent, left an adverse record, or with `authority_valid_with_history_contested` when the Responsible
entity also asserted that the presenter is a new agent.

Standing, cascade and irreversibility follow the
[UCAN revocation specification](https://github.com/ucan-wg/revocation): the issuer
of a grant, or any issuer above it in the presented chain, may revoke it; a
revoked grant breaks every chain that passes through it and no other; and a
revocation is never undone. A grant issued in error is replaced by a new grant.

A record whose signature does not verify counts as absent. A forged revocation
therefore stops nothing, while a forged grant or link carries no authority and is
named in the refusal when the decision depends on it.

## Disputed revocation

The working-group case asks that a revocation leave a record (initiator, grounds,
scope, effective time), that an affected principal, including one cut off by the
cascade, have a defined way to contest it, and that a design state whether it
favours containment or recoverability. These cases state the choice: containment.

- A dispute does not suspend a revocation. While no resolution signed by a
  principal with standing closes it, the refusal is `grant_revoked_dispute_open`,
  so the relying party sees that the revocation is contested.
- A resolution counts only when its signer has standing to revoke the grant. A
  disputing principal cannot resolve its own dispute.
- A resolution in the principal's favour does not revive the revoked grant. The
  restoration is a replacement grant, and every principal cut off by the cascade
  needs its own grant re-issued under the replacement, because its old grant
  still names the revoked parent.
- When several revocations with standing name one grant, the earliest
  `effective_at` applies.
- A revocation applies from its stated `effective_at` even when it was issued
  later, as an X.509 invalidity date does (RFC 5280, section 5.3.2).
- A revocation from a principal with standing that states no grounds still stops
  the authority, and the refusal names the missing field.

## Re-registration

A grant made to an old identifier is held by its successor when a link names
both and carries three signatures: the old identifier's key, which shows the old
holder agreed; the new identifier's key; and the registry's, which makes
`linked_at` trustworthy. Links are followed one hop at a time, and every hop is
checked on its own. A link carries a grant as it stands, so a revocation of the
grant reaches the successor too. An old identifier stays usable until the
registry retires it.

Two rules here are proposals with no precedent we know of, and the cases mark
them as such: a link is one to one, so two old identifiers linked to one new one
(a merge of two principals' authority, which needs a new grant) and one old
identifier linked to two new ones (an ambiguous successor) are both refused with
`link_conflict`.

## Recovery

A link needs the old key's signature. When that key is lost or compromised at
redeployment, no link can be made. Use case B in AAIF Identity and Trust pull
request 20 links the old and the new identifier by the Responsible entity and the
software attestation instead. These cases state that path as a separate record,
the recovery record, and keep it apart from authority:

- A recovery record is signed by the registry and by the Responsible entity the
  registry bound to both identifiers, and the two registrations carry one
  software attestation digest. The registry alone cannot move an agent's history.
- A recovery record carries history and no grant. The successor holds a grant
  only when an issuer grants it again, so a recovery never revives authority,
  including authority the registry removed by revoking the old identifier for
  compromise.
- History follows the agent forward. An identifier revocation of the old
  identifier, a revocation of a grant made to it, and its disputes resolve from
  the successor, and the acceptance names them with
  `authority_valid_with_history`.
- A presenter named by a recovery record that fails is refused, because its
  history cannot be resolved.

Every rule in this section is a proposal with no precedent we know of.

## Succession without a claim

Recovery starts when the Responsible entity asks for continuity. Use case B's
failure is the opposite: the operator re-registers the same software without
asking, and the history drops. These cases put the duty on the registry, which
is the one party that sees both registrations:

- When the registry registers an identifier whose Responsible entity and
  software attestation digest match an agent it had retired or revoked, it
  signs a succession record on its own. The Responsible entity's signature is
  not needed, because the record carries history and never a grant.
- A presenter whose registration matches a retired or revoked agent, with no
  succession or recovery record joining them, is refused with
  `succession_unrecorded`: the namespace dropped its history at registration.
- A Responsible entity may assert that a matched agent is new. The assertion is
  recorded with its grounds and can be disputed by its `assertion_id`, but it
  does not cut the succession: the predecessor's adverse records still resolve,
  and the acceptance is `authority_valid_with_history_contested`.
- A recovery may be signed by a successor Responsible entity when a
  responsible-succession record, signed by the registry and the predecessor,
  hands the predecessor's agents to it before the recovery. Without that record
  the recovery does not match.

## Sub-agents

Use case B asks how succession interacts with sub-agents, whose identifiers are
bound to the parent's lifespan. These cases give one answer, with the binding in
the registration:

- The registry registers a sub-agent with a `parent`. Its lifespan ends when the
  registry retires or revokes that parent, or any parent above it, and a
  presenter whose parent has ended is refused with `parent_inactive`, even when
  every grant it presents is unrevoked.
- A sub-agent is bound to one parent identifier. A recovery or succession record
  that joins the parent to a successor carries history, and neither the
  parent's grants nor its sub-agents, so a sub-agent of the old parent ends with
  it.
- The successor spawns a new sub-agent and grants to it anew. When the new
  sub-agent runs the same software for the same Responsible entity, the
  registry records a succession from the old one, as for any agent: a sub-agent
  that ended with its parent counts as retired, and without that record the new
  one is refused with `succession_unrecorded`.
- A succession record carries no grant, so the new sub-agent cannot present the
  grants made to its predecessor.
- Deprovisioning a parent is the registry's identifier revocation of it, with
  grounds. The sub-agents registered under it end at that instant, through every
  level, and a sub-agent presented before the revocation took effect still holds
  its grants. None of the sub-agent's own grants is revoked, so the refusal is
  `parent_inactive`, never `grant_revoked`.
- History follows forward on both lines. The old sub-agent's adverse records
  resolve from the new one, and the history the successor parent carries from
  its predecessor appears on its sub-agents' acceptances as
  `authority_valid_with_history`.

Every rule in this section is a proposal with no precedent we know of. Each
accepted case has a refused twin.

History continuity and authority stay separate throughout: every succession,
recovery and hand-over carries records forward, and only a new grant from an
issuer carries authority.

## Reassignment

A registry may register an identifier again after it retired it, to a new holder
with a key of its own. These cases state what each party's records read as, and
they say nothing about whether a registry should do it:

- A presentation the relying party observed while the identifier was active is
  judged under the key its holder held then. A later registration of the same
  identifier does not change it.
- A retirement ends the identifier for good. Registering it again does not
  reactivate it, so the new holder presents nothing under the grants made to the
  old holder, at the instant of the retirement or after it. The refusal is
  `presenter_inactive`.

The first rule follows the WIMSE agent identity draft's requirement that the
records referencing a retired identifier stay interpretable; the second is a
proposal with no precedent we know of. The reader binds every key the registry
registered to an identifier and does not read the time of a registration, so
these cases do not test a key presented before its own registration, or a new
holder's key presented inside the old holder's interval.

## What these cases do not test

Scope narrowing between hops, grant expiry, and whether a grant's issuer was
still active when it signed are out of scope here. Scope and expiry are
covered by [vectors-authority-at-dispatch](../vectors-authority-at-dispatch/README.md),
the authority-at-dispatch cases of AAIF Identity and Trust issue 13, which
judge one dispatch against its delegation chain and share this corpus's
revocation time rule and its `grant_revoked` refusal. Whether an issuer was
still active when it signed is tested in neither corpus. Whether a sub-agent
follows its parent through a link, which the old parent's key signs, is not
tested here: the sub-agent cases cover deprovisioning, recovery and succession
only. Nor is a grant whose issuer the registry revoked, with the grant itself
unrevoked, held by a delegate that is not registered as the issuer's sub-agent.

## Keys

Every record is signed with test keys whose seeds are the SHA-256 of public
labels in `gen_vectors.py`. Anyone can re-derive them. They are test keys only.

## Tools

- `gen_vectors.py` writes every case, `MANIFEST.json` and `INDEX.md`
  deterministically, with each expected outcome written by hand.
- `corpusreaders/delegationlifecycle.go` is the verifier `aee-verify` runs. Its tests
  swap each refused case with its accepted twin and require the derived outcome
  to move, and switch off each rule in turn and require some case to change.
- `packaging/agent_evidence_vectors/delegationlifecycle.py` is the Python reader
  the packaged harness runs, a port of the Go verifier that prints the same
  lines. Both judge the corpus alone and refuse a named verifier, because the
  suite has no external-verifier contract.
- `mutate.py` edits a copy of a case: it drops a record, flips a signature byte,
  or moves a time and signs the record again with the key that signed it.
  `tests/test_python_reader.py` uses it for the negative controls and
  `scripts/delegation-lifecycle-rails-test.py` judges every mutant on both
  readers and requires identical output.
- `tests/test_corpus.py` regenerates the corpus byte for byte and recomputes its
  digest from the files.
