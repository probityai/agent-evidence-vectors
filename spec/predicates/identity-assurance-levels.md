# Agent identity assurance levels (identity-assurance-levels/v1)

Contract identifier:
`https://probityai.github.io/agent-evidence-vectors/predicate/v1/identity-assurance-levels`

An agent identity claim is worth what its weakest unproven link is worth. This page names
seven levels, 0 to 6, and gives each one a single deciding test. A verifier prints the highest
level a record set proves and the first test above it that fails. The levels are built from
published standards text only (RFC 8693, RFC 9449, RFC 7800, RFC 7638, RFC 8705) and from the
corpora in this repository, so a verifier from any vendor can print the same number from the
same files.

Identity level N and record grade I, W+, W or S are different scales; see [the record grades page](../../corpora/vectors-assertion-grade/README.md). <!-- crosslink -->

A level says how far an agent's identity is proven. Customer-held identity and authority
roots change the inputs to a level and never change what a record is marked with elsewhere.

## The levels

| Level | Name | Sentence | Deciding test |
|---|---|---|---|
| 0 | Self-declared | The set names a subject, and nothing else about that name is checked. | T0: the set names a subject. |
| 1 | Issuer-signed marker | An issuer the verifier trusts signed a statement binding the agent to a principal or a key. | T1: a verified binding finding exists for that subject. |
| 2 | Marker survives | The marker is still in the message after every derivation, token exchange and hop. | T2: a marker-survival finding accepts for that subject. |
| 3 | Holder-bound | The credential confirms a key, and the presenter proved it holds that key on each use. | T3: a holder-bound finding accepts for that subject. |
| 4 | Narrowing chain | Every delegation from a root to the agent can only narrow what the root could do. | T4: an entitlement finding accepts for that subject. |
| 5 | No unmarked credential | No credential reachable by the agent lacks the marker. | T5: a reachability finding shows the agent contained. |
| 6 | Out-of-reach record | The record of what the agent did was written where the agent cannot reach it. | T6: an evidence-floor finding accepts at E2 or above. |

A level is claimed only with every lower level. A set that proves level 4 but skips level 3
is assigned level 2, the level below the gap.

## Level identifiers

Each level has a stable identifier: the contract identifier above with the fragment shown.
A verifier that names a level to another party writes the identifier, never only the number,
so the level means the same thing in every record that carries it. The fragments never change
meaning and never move.

<a id="level-0"></a>- `https://probityai.github.io/agent-evidence-vectors/predicate/v1/identity-assurance-levels#level-0`: level 0, self-declared
<a id="level-1"></a>- `https://probityai.github.io/agent-evidence-vectors/predicate/v1/identity-assurance-levels#level-1`: level 1, issuer-signed marker
<a id="level-2"></a>- `https://probityai.github.io/agent-evidence-vectors/predicate/v1/identity-assurance-levels#level-2`: level 2, marker survives
<a id="level-3"></a>- `https://probityai.github.io/agent-evidence-vectors/predicate/v1/identity-assurance-levels#level-3`: level 3, holder-bound
<a id="level-4"></a>- `https://probityai.github.io/agent-evidence-vectors/predicate/v1/identity-assurance-levels#level-4`: level 4, narrowing chain
<a id="level-5"></a>- `https://probityai.github.io/agent-evidence-vectors/predicate/v1/identity-assurance-levels#level-5`: level 5, no unmarked credential
<a id="level-6"></a>- `https://probityai.github.io/agent-evidence-vectors/predicate/v1/identity-assurance-levels#level-6`: level 6, out-of-reach record

## The tests

Each test reads findings. A finding is what a reader of another suite concluded about one
piece of evidence: the suite, the decision, the reason, the subject, and the SHA-256 of the
evidence. This contract re-judges no evidence. A test passes when a finding of one of its
suites is an `accept` with a reason it names, about exactly the set's subject (string
comparison, no case folding or normalisation). A refusal is never outvoted: if any finding of
the test's suites about the subject is a `reject`, the test fails.

| Test | Suites that can prove it | Reasons that prove it |
|---|---|---|
| T0 | none | the set has a non-empty subject |
| T1 | `agent-principal-binding/v1`, `agent-did-identity-binding/v1` | `agent_bound`, `subject_bound` |
| T2 | `actor-marker-survival/v1` | `marker_survives` |
| T3 | `holder-bound-credential/v1` | `holder_bound` |
| T4 | `delegator-right/v1` | `entitled` |
| T5 | `credential-reachability/v1` | `contained_verified` |
| T6 | `evidence-grade-floor/v1` | `grade_derived`, with `rung` E2, E3 or E4 |

Suite decisions differ in spelling. A finding carries the suite's decision folded to `accept`
or `reject`: the words `verified`, `allow`, `supported`, `accepted` and `accept` fold to
`accept`, and every other word (`rejected`, `deny`, `contradicted`, `not_established`,
`no_verdict`, `reject`) folds to `reject`. A finding whose suite answered `supported` with
the reason `exposed_verified` is an `accept` that no test names, so it proves nothing.

The subject of a finding is what the suite's own reader found the evidence to be about. This
contract takes the subject as given and compares it as an exact string; extracting it from
the evidence is the work of the suite that read the evidence.

## The answer

For one record set the reference reader prints `accept` with the reason
`level=<n> next=<test>:<why>`, or `next=none` at level 6. `<why>` is `no_finding`,
`subject_mismatch`, `finding_refused:<reason>`, `reason_not_proving:<reason>`,
`rung_below_floor:<rung>` or `rung_missing`. A set the reader cannot read is `reject` with
`contract_id_missing`, `contract_id_unknown`, `record_malformed`, `finding_malformed` or
`finding_conflict`. Two findings that disagree about one piece of evidence conflict, and so
do two that put one digest under different suites or about different subjects: one record is
one suite's record about one agent, so a single digest cannot prove several levels.

### Answer codes

Every `accept` answer the corpus pins, with the evidence that produces it. The shape and the
causes are those of the reference reader (`packaging/agent_evidence_vectors/assurancelevels.py`);
the sets are built in `corpora/vectors-identity-assurance/gen_vectors.py`. The refusal reasons a
finding carries (`signature_invalid`, `marker_stripped` and the others) are the reasons of the
suite that read the evidence, defined in that suite's corpus README, not codes this contract
defines.

| Answer | Meaning |
|---|---|
| `level=0 next=T1:no_finding` | The set names a subject and holds no finding of either T1 suite (`agent-principal-binding/v1`, `agent-did-identity-binding/v1`), so level 0. |
| `level=0 next=T1:finding_refused:signature_invalid` | The binding finding is a `reject` with `signature_invalid` (a binding signed by another key), so T1 fails. |
| `level=1 next=T2:no_finding` | T1 holds and no marker-survival finding exists. |
| `level=1 next=T2:finding_refused:marker_stripped` | A marker-survival finding is a `reject` with `marker_stripped` (the marker was dropped at a hop), so T2 fails. |
| `level=2 next=T3:no_finding` | T2 holds and no holder-bound finding exists. |
| `level=2 next=T3:finding_refused:credential_not_holder_bound` | A holder-bound finding is a `reject` with `credential_not_holder_bound` (a bearer credential confirms no key). |
| `level=2 next=T3:finding_refused:proof_key_not_bound` | A holder-bound `reject` with `proof_key_not_bound` (the proof was signed by another key) outvotes an accepting finding for the same test. |
| `level=2 next=T3:subject_mismatch` | The holder-bound finding is about another subject, so it does not lift this one. |
| `level=3 next=T4:no_finding` | T3 holds and no entitlement finding exists. |
| `level=3 next=T4:finding_refused:delegate_exceeds_delegator` | An entitlement finding is a `reject` with `delegate_exceeds_delegator` (a delegate holds more than its delegator). |
| `level=4 next=T5:no_finding` | T4 holds and no reachability finding exists. |
| `level=4 next=T5:finding_refused:signed_by_agent_key` | A reachability finding is a `reject` with `signed_by_agent_key` (the probe was signed with a key the agent holds). |
| `level=4 next=T5:reason_not_proving:exposed_verified` | The reachability finding is an `accept` with `exposed_verified`: a verified exposure, which no test names as proof. |
| `level=5 next=T6:no_finding` | T5 holds and no evidence-floor finding exists. |
| `level=5 next=T6:finding_refused:e1_no_external_observer` | An evidence-floor finding is a `reject` with `e1_no_external_observer` (a record that stamped itself). |
| `level=5 next=T6:rung_below_floor:E1` | The evidence-floor finding accepts at rung E1, below the E2 floor. |
| `level=5 next=T6:rung_missing` | The evidence-floor finding accepts and carries no rung. |
| `level=6 next=none` | Every test holds; no test remains. |

## Mapping the marks that exist today

| Existing mark | Where | Level inputs it feeds |
|---|---|---|
| `strict` principals | probity-records `check_principals` | T1 and T2 (every hop names its principal) |
| `basic` principals | probity-records `check_principals` | T1 only |
| `autonomous` (strict-equivalent) | the autonomous profile | T1 and T2 |
| `act-chain` | `act_grade` | T4 input: an RFC 8693 actor chain is present |
| `act-absent` | `act_grade` | no T4 input |
| `sender-constrained` | `possession_grade` | T3 input: a holder-bound finding is expected |
| `bearer` | `possession_grade` | T3 fails: no key is confirmed |
| reachability verdict `contained` | credential-reachability | T5 |
| reachability verdict `exposed` or `incomplete` | credential-reachability | T5 fails |

## The corpus per level

The corpus `vectors-identity-assurance` holds one record set per level, a set that skips
each level, and sets for every refusal code. Each set reuses the evidence of the corpora
above by digest and adds only what is missing. The one missing piece, holder-bound
presentation, is the corpus `vectors-holder-bound-credential`.

## Naming rule

This page says "level" for identity and never uses the other scale's word, except on the one
cross-link line at the top. The other scale's page uses its own word and never "level",
except on its own cross-link line. `scripts/lint-assurance-vocabulary.py` refuses a violation
in either direction. Code spans and the names of existing suites are exempt.
