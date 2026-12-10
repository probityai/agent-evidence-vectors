# vectors-x402-identity-wg-use-cases

Cases for `x402-identity-wg-use-cases/v1`: three use cases from the x402 identity working group, each read as the records a relying party keeps and a third party recomputes later. They are issue 8 (the record that answers for a payment after settlement), issue 13 (a business order disputed two weeks later) and issue 25 (what a liability holder can demonstrate after the fact) of x402-foundation/wg-identity.

For: x402 facilitators, resource servers, relying parties and verifiers that keep identity, authority and status evidence beside a payment, and the working group's own conformance work.

[![Checked with Probity](https://img.shields.io/badge/checked-with_Probity-blue?style=flat-square&logo=data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACAAAAAgCAMAAABEpIrGAAAAkFBMVEX8%2B%2Bzr5NPgyrfKyLnSq5Wzo4tWltqRkZI2kPU1kvk1j%2FMwkPgzjfI2jO80jO40jO3MdWOZc1SLblN1aFxxXFJzVDY2i%2B40i%2B00i%2Bw0i%2Bs0ius1iOZAapwugNYtdbUqaq0qV4tkRzJXOB47Oz43JRkjNEYiHBwlFxIfFxMcEg0XEQ0WEAwXDAUWCAEOCQcJAgCa503RAAAB3klEQVR42rWT2ZacIBCGceHYoN240SK2Crig4vL%2BbxfszJyZTmaSm6S4rI9a%2FwK3vxj41wDj5E9AwS%2Foxjn7DmARqgVHCBHyJcBxJeZtEG2Nv4hAGEPXYVumddvWAbFfgJJECDfDukxa63ldmw%2FiCTCEK%2BteFzNbQI%2BbQPwzwKJGjNO2LMacxNqK1wgcNfO2mqfbHMs8NEkeXT8AjurRTKfbMlqOa5vFyc8cZclu4PSvWptlPlOMeb4PsQu78MoYQWFIwKUet0nPZl%2FMki1H3x%2FKd1PVhhdkS2tDgM7m9bR3XX8EXtYde59SSVVXNx2NMwuIbbGl74HUu%2BcFXrArSpXqlVSpGz8sUG%2FjoCej1RHA6ZAgl1SmUvVUQjduEGDIdt0MxuwjCHYNAZSwT1IbhaZ%2BFt7BrUAXbguxnx3gZ9AJVJLal0hKaYv4OShGbu249Z4F4jhQ1PcpTUYLDBF5WxZB9dBB14O%2Bm6eu48QQpjBXIizf113iS9sF0LYxZMD1PODbVvtznu96sGOrWyFEiwQEwHNcC8gaF58UxfG1qiqMqzx2AACJ0i0qXyRXEIwjwnD1SBOYdKJ%2B7vxF1eRUaxGF9ePRVgiX3xxOccdhiK5v6v%2Fysgp2Z%2BR%2F3ebv9gP5RU8tSdZhDwAAAABJRU5ErkJggg%3D%3D)](https://github.com/probityai/probity)

`gen_vectors.py` writes every case, `MANIFEST.json` and `INDEX.md`. The manifest links the three issues and pins the bytes of each capture it read.

## Run it

```bash
pip install agent-evidence-vectors
python corpora/vectors-x402-identity-wg-use-cases/check_vectors.py
```

It prints `answered N of N cases`. Add `--verifier "/path/to/verifier"` to judge them with your own.

## Verifier contract

`<verifier> <case-dir>/case.json --json` prints one JSON object with `decision` and `reason`, and exits 0 for `accepted`, 1 for `rejected` and 2 for `indeterminate`. The reason is the first rule that fires, in the order of `agent_evidence_vectors.x402identityusecases`. A rule that needs evidence the record does not carry yields `indeterminate`; a rule that finds the evidence contradicting the use case yields `rejected`.

## Three kinds of record

| Kind | Issue | What the record holds | Rules, in order |
| --- | --- | --- | --- |
| `accountability-pair` | 8 | the decision made before settlement and the record written after it, each with a digest over its own bytes | `record_digest_mismatch`, `attestation_not_shared`, `status_read_after_transaction`, `decision_field_missing` |
| `authority-at-transaction` | 13 | an order, the chain from business to person to agent, the status evidence kept for it, the keys that signed the chain and the person's employment | `status_read_after_transaction`, the `authority-at-dispatch/v1` checks, `authorizer_left_before_transaction`, `chain_root_not_business`, `key_not_valid_at_signing`, `employment_record_absent`, `key_history_absent`, `chain_link_validity_missing` |
| `demonstration` | 25 | the claims an action relied on, who asserted and who corroborated each, a completeness claim over a range, and the accountable party | `status_read_after_transaction`, `completeness_committed_by_party`, `binding_basis_unmarked`, `claim_time_missing`, `identity_claim_issuer_signed_only`, `completeness_commitment_absent`, `legal_identity_unresolved` |

In every kind the rejected rules come before the indeterminate ones, so deleting a field never turns a contradiction into an absence.

## How the bytes are read

The Python reader and the Go reader (`corpusreaders/x402identityusecases.go`) read a member the same way, and `tests/perturbations.json` holds the records, with their verdicts, that both are tested on.

- **A member is a verdict, never an error.** A `case.json`, or an order's `authority.json`, that is absent, is not UTF-8, does not parse strictly (a repeated member, a number outside the I-JSON range, a lone surrogate, nesting deeper than 64) or is not an object is `rejected` with `record_unreadable`. So is an `authority.json` the two authority-at-dispatch readers could read differently: a member name that is not ASCII or that equals one they read but for case, a member of the wrong type, an empty delegation or one with an element that is not an object, a time with a fractional part, a decision time and evidence observation time more than 9223372036 seconds apart (the range of a Go duration), or a payload file outside the member. `record_unreadable` is outside the rule list: no member carries it.
- **One time grammar.** A time is `YYYY-MM-DDTHH:MM:SS`, an optional fraction, and `Z` or a `+hh:mm` or `-hh:mm` offset, upper-case only, with the calendar checked. Times compare as instants, so `09:00:00-05:00` equals `14:00:00Z`. Any other spelling is unreadable and is never read as "not after": an unreadable decision, check or link time is absent (indeterminate), and one readable link never vouches for another whose time cannot be read; an unreadable departure, signing or key-window time refuses (rejected), and only a missing `endedAt` means still employed; an unreadable claim or transaction time is `claim_time_missing`. A grant signed after the order is a status read after it. A status read at the transaction instant is not after it; an employment that ended at that instant had ended; a key is valid from `validFrom` up to, not including, `validUntil`.
- **Party identifiers** are read after surrounding white space (the Unicode White_Space set) is removed, only when every remaining character is printable ASCII, and compare with ASCII letters lower-cased. A blank, non-string or unreadable identifier names no party: a claim with no readable issuer is issuer-only, and a completeness claim with an unreadable committer or parties entry is uncommitted. A legal identity name is free text, unresolved when only White_Space and Default_Ignorable code points remain. The chain prefixes `business:`, `person:` and `agent:` compare exactly, and every hop after the first is granted by the previous hop's grantee to an agent.
- **`completeness.claimed`** is not claimed only when `completeness` is an object whose `claimed` is JSON `false`; a record that says nothing has not said so.

A case of the second kind carries two more files: `authority.json`, a record of the `authority-at-dispatch/v1` corpus, and `dispatched.bin`, the bytes the agent dispatched. Revocation, expiry, freshness of the evidence, a later hop that claims more than it was given and a changed order are decided by that reader, which this one calls rather than repeats. What it adds is the time the evidence was read.

## Status is read at the time of the transaction

Issues 13 and 25 both turn on the time at which authority was read: the first asks that a revocation after the order still show the person was authorized when it was placed, the second that the identity and mandate claims be what they were at the time. Issue 8 asks the same of the decision record, which must carry the revocation state as checked at decision time. The refused case they share is status read at dispute time instead of transaction time. A grant revoked ten days after an order does not refuse the order, so the accepted case keeps its revocation, its key change and the employee's departure, each after the order. A revocation list read at the time of the dispute is refused even when it shows nothing against the order, because it was not read when the order was placed (`status_read_after_transaction`). One rule serves all three kinds: a revocation list checked after the action time, a link first verified after the order, and a claim observed after the transaction.

## What the cases settle

- **Independence is not a signature.** A claim corroborated only by the party that issued it is `indeterminate` (`identity_claim_issuer_signed_only`): it is evidence of what that party says. A signature is never checked here; a corroborator is named or absent.
- **Completeness comes from a party other than the ones whose omissions it would reveal.** A record that claims completeness over a range and names a party to those transactions as the committer is `rejected`; a claim with no committer is `indeterminate`. A record that claims order only, and says so, is accepted, because it claims no more than a party can show.
- **A legal identity is verified or declared, and the record says which.** An accountable party that is only a key resolves to nothing (`legal_identity_unresolved`); a named identity with no marked basis is `rejected` (`binding_basis_unmarked`).
- **Missing is not clean.** A decision with no revocation state, a link with no verification time, a key or a chain hop with no signing history, an order with no employment record of the chain's person, a claim with no time of observation (or no claims at all) and a completeness claim with no committer or no list of parties are `indeterminate`, never accepted.

## Cases

`INDEX.md` lists every case with its twin and the one change that separates them. The sentence is the part of the issue the case follows, quoted from the capture the manifest pins; `From` says whether it is in the issue's own text or in a comment of its thread.

| Case | Issue | Verdict | From | Sentence |
| --- | --- | --- | --- | --- |
| `pair-one-attestation` | 8 | accepted, `pair_joins` | issue | The pre-settlement authorisation decision and the post-settlement settlement record must share one attestation identity (the same jti and verifying key) |
| `pair-jti-differs` | 8 | rejected, `attestation_not_shared` | issue | The pre-settlement authorisation decision and the post-settlement settlement record must share one attestation identity (the same jti and verifying key) |
| `pair-verifying-key-differs` | 8 | rejected, `attestation_not_shared` | issue | The pre-settlement authorisation decision and the post-settlement settlement record must share one attestation identity (the same jti and verifying key) |
| `pair-record-edited` | 8 | rejected, `record_digest_mismatch` | issue | Both records must be independently verifiable (recomputable from their own bytes with a standard verifier) |
| `pair-revocation-checked-after-action` | 8 | rejected, `status_read_after_transaction` | issue | The authorisation record must carry the attestation it relied on, the revocation state as checked at decision time (list version plus timestamp) |
| `pair-revocation-state-absent` | 8 | indeterminate, `decision_field_missing` | issue | The authorisation record must carry the attestation it relied on, the revocation state as checked at decision time (list version plus timestamp) |
| `order-authority-holds-at-transaction` | 13 | accepted, `authority_held_at_transaction` | issue | The merchant needs to prove that the agent had valid authority when the order was placed. |
| `order-grant-revoked-before-transaction` | 13 | rejected, `grant_revoked` | issue | The merchant needs to prove that the agent had valid authority when the order was placed. |
| `order-status-read-at-dispute` | 13 | rejected, `status_read_after_transaction` | thread comment | the evidence is kept when the order is placed |
| `order-link-verified-at-dispute` | 13 | rejected, `status_read_after_transaction` | issue | Each component and link in the chain should show when it was verified and how long it was valid |
| `order-authorizer-left-before` | 13 | rejected, `authorizer_left_before_transaction` | issue | The evidence should still be verifiable after the transactions, even if keys change or the employee leaves the company |
| `order-chain-names-no-business` | 13 | rejected, `chain_root_not_business` | issue | The attestation should identify the business separately from the employee and the agent |
| `order-grant-expired-before-transaction` | 13 | rejected, `grant_expired` | issue | Each component and link in the chain should show when it was verified and how long it was valid |
| `order-status-evidence-stale` | 13 | rejected, `authority_evidence_stale` | thread comment | the evidence is kept when the order is placed |
| `order-agent-scope-exceeds-person` | 13 | rejected, `scope_amplified` | issue | The attestation should show the chain of authority: business to authorized person to agent |
| `order-bytes-differ-from-approval` | 13 | rejected, `dispatch_not_approved` | issue | The merchant needs to prove that the agent had valid authority when the order was placed. |
| `order-signing-key-expired-before-signing` | 13 | rejected, `key_not_valid_at_signing` | issue | The evidence should still be verifiable after the transactions, even if keys change or the employee leaves the company |
| `order-employment-record-absent` | 13 | indeterminate, `employment_record_absent` | issue | The evidence should still be verifiable after the transactions, even if keys change or the employee leaves the company |
| `order-key-history-absent` | 13 | indeterminate, `key_history_absent` | issue | The evidence should still be verifiable after the transactions, even if keys change or the employee leaves the company |
| `order-link-verification-absent` | 13 | indeterminate, `chain_link_validity_missing` | issue | Each component and link in the chain should show when it was verified and how long it was valid |
| `demonstration-independent-and-complete` | 25 | accepted, `demonstration_holds` | issue | which requires the sequence to be committed by something other than the party whose omissions it would reveal |
| `demonstration-order-only-stated` | 25 | accepted, `demonstration_holds` | thread comment | a sequence kept or attested only by parties to the transactions it covers evidences their order, not that no record was omitted |
| `demonstration-completeness-by-counterparty` | 25 | rejected, `completeness_committed_by_party` | thread comment | a sequence kept or attested only by parties to the transactions it covers evidences their order, not that no record was omitted |
| `demonstration-binding-unmarked` | 25 | rejected, `binding_basis_unmarked` | thread comment | the record should mark which hop is verified and which is declared |
| `demonstration-state-read-after-transaction` | 25 | rejected, `status_read_after_transaction` | issue | the identity and mandate claims the action relied on were what they were *at the time* |
| `demonstration-claim-time-absent` | 25 | indeterminate, `claim_time_missing` | issue | the identity and mandate claims the action relied on were what they were *at the time* |
| `demonstration-issuer-signed-only` | 25 | indeterminate, `identity_claim_issuer_signed_only` | issue | Where a record's identity or authority fields rest only on the issuer's signature, an evaluator MUST NOT treat them as an independent finding |
| `demonstration-completeness-uncommitted` | 25 | indeterminate, `completeness_commitment_absent` | issue | which requires the sequence to be committed by something other than the party whose omissions it would reveal |
| `demonstration-legal-identity-key-only` | 25 | indeterminate, `legal_identity_unresolved` | issue | The record must make rotation cost a legal identity, not a keypair |

## The checker is held to its rules

`mutation_check.py` switches each rule off alone; the corpus must catch every such mutant, and no accepted case may depend on a rule being absent. The tests also run a verifier that refuses everything and require the corpus to fail it on every accepted case.

## Pin it in your CI

```yaml
- run: pip install agent-evidence-vectors==X.Y.Z
- run: python -m agent_evidence_vectors.x402identityusecases --verifier "your-verifier"
```

Pin the exact version; conformant means passing that version's cases.

## What it does not test

The fixtures are synthetic: signatures are not verified, a revocation list and a key history are modelled fields, and a digest is the SHA-256 of a record's own canonical bytes. The corpus does not say who fills the role of the party that commits a sequence, which of the working group's mechanisms meets a requirement, or whether a declared legal identity is true. It judges only whether a record carries what the issue asks it to carry, and says which hop was declared.
