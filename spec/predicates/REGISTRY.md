# Predicate types this host answers for

A `predicateType` is the one string a third party writes **inside the bytes they
sign**. Stripping it invalidates their own signature, so it cannot be changed
after publication and it cannot be allowed to stop resolving: a verifier that
dereferences a type URI and is handed a 404 has no way to tell a type that was
never published from one that was withdrawn, and both readings are wrong.

This file is the list of type URIs under
`https://probityai.github.io/agent-evidence-vectors/predicate/`, and the site
build reads it rather than carrying a list of its own. A URI added to a signed
payload and not added here is a URI that will 404 the first time somebody checks
it, which is the defect this file exists to make visible in review.

Each entry says which of two kinds it is, and the distinction is the point:

- **Defined here.** The normative field definitions are a tracked document in
  this repository, the conformance corpus for the type is in this repository,
  and the page served at the URI is that document.
- **Registered here.** This host is the naming authority for the URI and
  nothing more. The normative field definitions are published elsewhere, by
  the implementation that emits the type or in the document the entry names,
  and are not vendored here. A verifier must
  not read the served page as the field definition; it is a statement that the
  name is taken, by whom, and in what shape.

## Defined here

### `predicate/v1/observed-effect`

- Document: `spec/predicates/observed-effect.md`
- Corpus: `corpora/vectors-observed-effect/`, suite `observed-effect-conformance`
- Rails: `corpora/observedeffect.go` and `observedeffect/` in this repository

The predicate carries an observed effect of an execution, separately from the
claim an executor makes about it, so that a consumer recomputes the effect from
carried bytes instead of accepting an asserted one.

### `predicate/v1/empty-interval-statement`

- Document: `corpora/vectors-empty-interval-statement/README.md`
- Corpus: `corpora/vectors-empty-interval-statement/`, suite `empty-interval-statement/v1`
- Rails: `corpusreaders/emptyinterval.go`, `packaging/agent_evidence_vectors/emptyinterval.py`

The predicate carries a revocation ledger's signed answer to one question: was this
credential revoked between two positions of the ledger? The statement names the credential and
the two positions, lists the events the ledger found for it (the list may be empty) and carries
a signed, timestamped checkpoint over the ledger's head. A verifier reads the answer against the
ledger itself and reaches one of the five values of the `revocation_establishment` vocabulary
term, with `undetermined` as the fallback for a statement that fails a check. An empty list over
an unbroken, checkpointed chain is `not_recorded`; it never means the credential was not revoked.

- Envelope: a ledger of signed JSON events, a signed statement and a case file, not an in-toto Statement.
- Field semantics: defined here, as a proposal; the check order and reason tokens are this corpus's own.
- Example: `corpora/vectors-empty-interval-statement/cases/interval-empty-not-recorded/statement.json`.

### `predicate/v1/key-revocation-list`

- Document: `corpora/vectors-key-revocation-list/README.md`
- Corpus: `corpora/vectors-key-revocation-list/`, suite `key-revocation-list/v1`
- Rails: `corpusreaders/keyrevocation.go`, `packaging/agent_evidence_vectors/keyrevocation.py`

The predicate carries an issuer's signed list of revoked keys: each entry names a key
thumbprint and the time its revocation takes effect, and the list names the keys it covers,
its issue time and the time its next update is due. A verifier trusts the signing key by
the thumbprint of the key itself, rejects a list that does not verify or is older than the last
accepted, treats a list read after its next update as stale, keeps a revocation it has already
seen, and reads a key the list does not cover as no statement.

- Envelope: a signed JSON list with the signing key beside its thumbprint, not an in-toto Statement.
- Field semantics: defined here, as a proposal; the check order and reason tokens are this corpus's own.
- Example: `corpora/vectors-key-revocation-list/cases/revoked-in-list/list.json`.

### `predicate/v1/model-swap`

- Document: `corpora/vectors-model-preservation/README.md`
- Corpus: `corpora/vectors-model-preservation/`, suite `model-preservation/v1`
- Rails: `corpusreaders/modelpreservation.go`, `packaging/agent_evidence_vectors/modelpreservation.py`

The predicate records that a service replaced one model with another: the old model, by
digest where there is one and by service and observation date where there is not; the new
model as the statement's subject; the digest of the test set the swap was run against; the
verdict of that run; and the party that made the swap, whose key signs it. A verifier
accepts it only from the swapper's key, refuses a test set other than the required one or a
subject other than the deployed model, keeps a failed run on record, and reports a hosted
old model's identity as unproven apart from the verdict. The same corpus checks the
reference record a swap's old model is named by, which uses the OpenSSF model-signing
v1.0 predicate and is not registered here.

- Envelope: an in-toto Statement v1 in a DSSE envelope.
- Field semantics: defined here, as a proposal; the check order and reason tokens are this corpus's own.
- Example: `corpora/vectors-model-preservation/cases/swap-passed/record.dsse.json`.

### `predicate/v1/rttp-route-shard`

- Document: `corpora/vectors-rttp-route-shard/README.md`
- Corpus: `corpora/vectors-rttp-route-shard/`, suite `rttp-route-shard/v1`
- Rails: `packaging/agent_evidence_vectors/routeshard.py`

The predicate carries one client's derivation of the ROUTE_SHARD address of an rttp
authority: for each authority the client was given, the string it was presented with, whether
it refused, the exact string it hashed and the address it produced, and how it identified the
subject downstream. The address is the first 16 octets of the SHA-256 of the lowercase
US-ASCII authority alone, exactly three dot-separated labels; uppercase and non-ASCII input,
a port, userinfo, a trailing dot and a trailing space are refused and never normalised,
coerced or repaired; an A-label typed as given derives an address and a Unicode label is never mapped to
one; the 8-hex display form is never the sole identifier. Records are from
draft-li-rttp-iqa-addressing-02 sections 4.1, 4.2, 4.4, 9.1 and 13.

- Envelope: a bare JSON record (`contractId`, `recordId`, `derivations`, optional `routing`), not an in-toto Statement.
- Field semantics: the derivation and the canonical form are normative in draft-li-rttp-iqa-addressing-02
  and draft-li-rttp-iqa-addressing-03 (every quoted sentence reads the same in both, except the
  ABNF line of the root label in section 4.1, which -03 tightens with a leading-character rule), owned by
  Aicent-com, who confirmed the A-label reading on 1 Dec 2026 in
  [#760](https://github.com/probityai/agent-evidence-vectors/issues/760). A later revision that keeps
  the derivation and the canonical form is a new confirmation; any change to either is a new URI.
- Example: `corpora/vectors-rttp-route-shard/cases/conformant-section-4-1-example-derives-the-published-address/record.json`.

### `predicate/v1/revocation-fence`

- Document: `corpora/vectors-revocation-fence/README.md`
- Corpus: `corpora/vectors-revocation-fence/`, suite `revocation-fence/v1`
- Rails: `corpusreaders/revocationfence.go`, `packaging/agent_evidence_vectors/revocationfence.py`

The type names three records a target uses to enforce a revocation at its own commit: an
authority's effect permit naming a revocation epoch, an authority's epoch update that installs
the next epoch, and the target's signed outcome. A target commits an effect only when the epoch
it holds for the subject equals the permit's, so a permit from a revoked epoch cannot commit,
whatever its expiry. The corpus also fixes how a revocation's reach is reported (closed, partial
or unknown, where an open or unresolved state never reads closed) and how CAEP and RISC security
events map to a revocation, a rotation or nothing.

- Envelope: a signed JSON claims object, `{"claims", "sig"}`, not an in-toto Statement. The
  signing domain is this URI with the fragment `#effect-permit`, `#epoch-update` or `#target-outcome`.
- Field semantics: defined here, as a proposal; the check order and reason tokens are this corpus's own.

### `predicate/v1/authority-epoch-fence`

- Document: `corpora/vectors-authority-epoch-fence/README.md`
- Corpus: `corpora/vectors-authority-epoch-fence/`, suite `authority-epoch-fence/v1`
- Rails: `corpusreaders/authorityepoch.go`, `packaging/agent_evidence_vectors/authorityepoch.py`

The type names a signed, hash-chained authority log closed by a signed head, and the request an
agent makes under it. Every request names the epoch of the log it was made in; a request of a
closed epoch is refused whatever its time, an approval counts once, a revocation is never undone,
and a log that does not reach its signed head reads unknown, never clean.

- Envelope: signed JSON claims objects, not an in-toto Statement. The signing domain is this URI
  with the fragment `#event`, `#head` or `#request`.
- Field semantics: defined here, as a proposal; the check order and reason tokens are this corpus's own.

### `predicate/v1/signature-coverage`

- Document: `corpora/vectors-signature-coverage/README.md`
- Corpus: `corpora/vectors-signature-coverage/`, suite `signature-coverage/v1`
- Rails: `corpusreaders/signaturecoverage.go`, `packaging/agent_evidence_vectors/signaturecoverage.py`

The predicate carries one signed structure: the source as readers see it with repeats
kept, the signed payload with its signature, the keys declared outside the signature, and
the paths a consumer reads. The signature input must determine everything a reader can
read: two records that read differently may not share one.

### `predicate/v1/evidence-state`

- Document: `corpora/vectors-evidence-state/README.md`
- Corpus: `corpora/vectors-evidence-state/`, suite `evidence-state/v1`
- Rails: `corpusreaders/evidencestate.go`, `packaging/agent_evidence_vectors/evidencestate.py`

The predicate carries one system's declared evidence state, a code of the vocabulary term
`evidence_state` (`ES0` to `ES8`), beside the observations that ground it. The state is
the highest code whose entry condition the observations meet; a declared code that
differs is refused, and a silence is declared clean (`ES1`) only over measured coverage.

### `predicate/v1/incident-evidence-cell`

- Document: `corpora/vectors-incident-evidence-cell/README.md`
- Corpus: `corpora/vectors-incident-evidence-cell/`, suite `incident-evidence-cell/v1`
- Schema: `spec/schemas/incident-evidence-cell-v1.schema.json`
- Rails: `corpusreaders/evidencecell.go`, `packaging/agent_evidence_vectors/evidencecell.py`

The predicate carries one coded cell of an incident decision table inside an in-toto
Statement v1 whose subjects are the source documents the cell was coded from. The cell
names its table, row and column, an `evidence_state` code URI, a `response_function`
value, a support label, and either the value it records or an empty marker; an empty
cell is labelled `unknown`. The producer signs the Statement in a DSSE envelope with its
own key, and the record's `doesNotAssert` says the signature shows who coded the cell,
not that the cell is true.

### `predicate/v1/monitor-coverage`

- Document: `corpora/vectors-monitor-coverage/README.md`
- Corpus: `corpora/vectors-monitor-coverage/`, suite `monitor-coverage/v1`
- Rails: `corpusreaders/monitorcoverage.go`, `packaging/agent_evidence_vectors/monitorcoverage.py`

The predicate carries one monitor's verdict over one window: the monitor's vantage and
the channels it reads, the collector-side coverage count, an effect another source
observed, and the verdict with its decision and effective-action counts. A clean verdict
stands only on complete collector coverage of the channel the effect used, and a claim
that a defence reduced harm needs at least one effective action.

### `predicate/v1/containment-journal`

- Document: `spec/predicates/containment-journal.md`
- Corpus: `corpora/vectors-containment-journal/`, suite `containment-journal/v1`
- Rails: `corpusreaders/containmentjournal.go`, `packaging/agent_evidence_vectors/containmentjournal.py`

The predicate carries one multi-agent run as a hash-chained journal: the starting
communication graph, each delivery between agents, each containment decision with the
edges it removed and added, each fallback with its declared failure posture, and each
restart, assessment, restoration and response, and from revision 1.1 each retrieval with its
inclusion path to the attested snapshot and each tool call with its refusal and grant chain,
beside the defence's claims about the run.
Every claim is recomputed from the entries: a cut edge that still delivers under an
enforcing router, a return without an external score below its threshold, a closure
claimed over an advisory topology, an isolated agent's tool call that was not refused, or an
admitted document outside the snapshot is refused.

### `predicate/v1/gateway-journal-record`

- Document: `spec/predicates/gateway-journal-record.md`
- Corpus: `corpora/vectors-gateway-revocation-replay/`, suite `gateway-revocation-replay/v1`
- Rails: `packaging/agent_evidence_vectors/gatewayreplay.py`

The predicate carries one line of a gateway's per-tenant journal in clear: a decision on a
call with the revocation list it was admitted under and the subjects it answered to, an
outcome with whether the forward was released and the list it was committed under, or a
revocation record of a list the gateway began or installed with the calls it caught in
flight. A replay of the journal against the signed list chain refuses a forward or relay of
anything a list the gateway had already taken up revokes.

### `predicate/v1/gateway-journal-record-sealed`

- Document: `spec/predicates/gateway-journal-record.md`
- Corpus: `corpora/vectors-gateway-revocation-replay/`, suite `gateway-revocation-replay/v1`
- Rails: `packaging/agent_evidence_vectors/gatewayreplay.py`

The same record with its personal members sealed for erasure under the record envelope v2
construction: the list, label, effect and release members stay in clear, the call and its
subjects are sealed with keyed commitments, and a replay opens them from disclosures that
need no subject key.

### `predicate/v1/blast-radius-receipt`

- Document: `spec/predicates/containment-journal.md`
- Corpus: `corpora/vectors-containment-journal/`, suite `containment-journal/v1`
- Rails: `corpusreaders/containmentjournal.go`, `packaging/agent_evidence_vectors/containmentjournal.py`

The predicate carries the reach of one agent through a containment journal it names by
run, head digest and entry count: the agents it reached from one entry on through
deliveries the router did not drop, and the deliveries and tool calls that reach
involved. It is judged only beside an allowed journal, and a reach that leaves an agent
out or adds one is refused.

### `predicate/v1/propagation-step`

- Document: `corpora/vectors-propagation-step/README.md`
- Corpus: `corpora/vectors-propagation-step/`, suite `propagation-step/v1`
- Rails: `corpusreaders/propagationstep.go`, `packaging/agent_evidence_vectors/propagationstep.py`

The predicate carries one hop's attribution between two agents: the message log, the
digest chain the attribution cites, each agent's exposures to outside sources and when
the receiver acted. Propagation needs a connected chain that reaches the receiver before
it acted; a shared exposure with no edge is a common cause, never propagation.

### `predicate/v1/payment-chain-join`

- Document: `corpora/vectors-payment-chain-join/README.md`
- Corpus: `corpora/vectors-payment-chain-join/`, suite `payment-chain-join/v1`
- Rails: `corpusreaders/paymentchainjoin.go`, `packaging/agent_evidence_vectors/paymentchainjoin.py`

The predicate carries the four records of one agent payment: the approval, the execution
receipt, the settlement record and the outcome record. Each citation carries the digest of
the record it names, every record names one subject, the amounts agree in one currency and
stay within the approval's limit, and the records are in order. A record that passes alone
does not make the chain consistent.

### `predicate/v1/uncertain-effect`

- Document: `corpora/vectors-uncertain-effect/README.md`
- Corpus: `corpora/vectors-uncertain-effect/`, suite `uncertain-effect/v1`
- Rails: `corpusreaders/uncertaineffect.go`, `packaging/agent_evidence_vectors/uncertaineffect.py`
  and the runtime contract in `packaging/agent_evidence_vectors/uncertaineffect_runtime.py`

The predicate carries one runtime's trail for an operation whose reply may have been
lost: its attempts and their replies, the leases they were sent under, the effect
owner's reconciliation answers and ledger count, the reservation held for it and the
outcome the runtime reported, so a consumer can tell a settled effect from an
unknown one and a safe resend from a duplicate.

### `predicate/v1/claim-evidence`

- Document: `corpora/vectors-claim-evidence/README.md`
- Corpus: `corpora/vectors-claim-evidence/`, suite `claim-evidence/v1`
- Rails: `packaging/agent_evidence_vectors/claimevidence.py`

The predicate carries the signed records behind several claims about one order or one
delegated read, so a verifier answers each claim on its own evidence: two valid replies
filed under each other's requests fail attribution and nothing else, and a missing handoff
receipt leaves the decision and the read as their own records have them.

- Envelope: a bare JSON record that carries signed records, not an in-toto Statement.
- Field semantics: defined here, as a proposal; the claim, state and reason names are this corpus's own.
- Example: `corpora/vectors-claim-evidence/cases/exchange-replies-crossed/record.json`.

### `predicate/v1/decision-client-failure-modes`

- Document: `corpora/vectors-decision-client-failure-modes/README.md`
- Corpus: `corpora/vectors-decision-client-failure-modes/`, suite `decision-client-failure-modes/v1`
- Rails: `corpusreaders/decisionclient.go`, `packaging/agent_evidence_vectors/decisionclient.py`
  and the runtime contract in `packaging/agent_evidence_vectors/decisionclient_runtime.py`

The predicate carries one decision a client took when it asked a decision point
whether an action may run: the request, the client's mode and timeout, the facts of
the exchange (reached, timed out, HTTP status, whether the body parsed and the
verdict it carried), the condition, outcome and basis the client recorded, and
whether the action was performed, so a consumer can tell a policy decision from a
fallback and an allow from a fault read as one.

### `predicate/v1/agent-request-proof`

- Document: `corpora/vectors-agent-request-proof/README.md`
- Corpus: `corpora/vectors-agent-request-proof/`, suite `agent-request-proof/v1`
- Rails: `corpusreaders/agentrequestproof.go`, `packaging/agent_evidence_vectors/agentrequestproof.py`

The predicate carries one HTTP request a recorder received and the per-request RS256
proof the agent sent with it: the method, path and body, the compact proof, the
principal's public JWK with its registered RFC 7638 thumbprint, and the observation
time. The statement subject is the body digest and the statement is signed by the
recorder over RFC 8785 bytes. A verifier recomputes every binding the receiving service
checked (typ, alg, thumbprint, signature, issuer, htm, htu, body digest, lifetime) and,
when the verifier pins them, the proof's audience, kid and tenant claims, and
refuses a jti the recorder already recorded for the same issuer. The principal block
is a verified principal binding, the field an audit record needs in place of a reported
authentication method.
### `predicate/v1/actor-marker-survival`

- Document: `corpora/vectors-actor-marker-survival/README.md`
- Corpus: `corpora/vectors-actor-marker-survival/`, suite `actor-marker-survival/v1`
- Rails: `corpusreaders/actormarker.go`, `packaging/agent_evidence_vectors/actormarker.py`

The predicate carries one delegated request as a chain of signed statements: the origin
issuer's statement of the token it sent, then one statement per hop of the token it received
and the token it sent, each in its protocol's native form (RFC 8693 nested `act` claims, or the
A2A `actorChain` member proposed in a2aproject/A2A issue 2028). The acting-agent marker must
survive every hop: an agent appends itself, a relay forwards unchanged, and a verifier refuses a
stripped, replaced, reordered, inserted or truncated actor, a downgrade to the user alone, a
marker carried only in an unsigned header, a deferred dispatch without the stored principals,
and a token acted on despite an unknown critical header parameter (RFC 7515 section 4.1.11).

- Envelope: a bare JSON record (`contractId`, `statements`), each statement Ed25519-signed over
  its RFC 8785 bytes under a writer key and role taken from a trust bundle the verifier holds.
- Example: `corpora/vectors-actor-marker-survival/cases/accept-protocol-change/record.json`.

### `predicate/v1/destination-narrowed-exchange`

- Document: `corpora/vectors-destination-narrowed-exchange/README.md`
- Corpus: `corpora/vectors-destination-narrowed-exchange/`, suite `destination-narrowed-exchange/v1`
- Rails: `packaging/agent_evidence_vectors/destexchange.py`

The predicate carries one delegated token and its exchange for one token per destination
(RFC 8693 section 2.1, `audience` and `resource`). A narrowed destination is not narrowed
rights: a verifier refuses an exchange unless the holder proved the key the token is bound to
(RFC 9449 `cnf.jkt`, RFC 7638), a named intermediary checked the destination against the
reviewed list the verifier pins, the token was live and unrevoked at the exchange, the actor
chain survived with the exchanger appended (RFC 8693 section 4.1), the exchanged token carries
only rights the delegation names for that destination, and no token travelled in a request
parameter (RFC 6750 section 2.3).

- Envelope: a bare JSON record (`contractId`, `statements`), each statement Ed25519-signed over
  its RFC 8785 bytes under a writer key and role taken from a trust bundle the verifier holds.
- Example: `corpora/vectors-destination-narrowed-exchange/cases/accept-single-destination/record.json`.

### `predicate/v1/holder-bound-credential`

- Document: `corpora/vectors-holder-bound-credential/README.md`
- Corpus: `corpora/vectors-holder-bound-credential/`, suite `holder-bound-credential/v1`
- Rails: `corpusreaders/holderbound.go`, `packaging/agent_evidence_vectors/holderbound.py`

The predicate carries one credential and the presentations made with it. A holder-bound
credential names a key (`cnf.jkt`, RFC 7800 and RFC 9449 section 6.1), and each use carries a
fresh DPoP proof (RFC 9449 section 4.2) signed by that key. A verifier refuses a credential
that confirms no key, a proof signed by another key, and a proof that is stale, replayed,
aimed at another request or unsigned.

- Envelope: a bare JSON record (`contractId`, `credential`, `presentations`), each proof a DPoP
  proof JWT in flattened JWS JSON form (RFC 7515 section 7.2.2).
- Example: `corpora/vectors-holder-bound-credential/cases/accept-proof-at-the-age-limit/record.json`.

### `predicate/v1/identity-assurance-levels`

- Document: `spec/predicates/identity-assurance-levels.md`
- Corpus: `corpora/vectors-identity-assurance/`, suite `identity-assurance-levels/v1`
- Rails: `corpusreaders/identityassurance.go`, `packaging/agent_evidence_vectors/assurancelevels.py`

The predicate carries one record set: a subject and the findings other suites reached about it,
each finding pointing at its evidence in a sibling corpus by digest. A verifier prints the
highest of seven levels, 0 to 6, that the set proves and the first deciding test above it that
fails.

### `predicate/v1/refusal-reason-priority`

- Document: `corpora/vectors-refusal-reason-priority/README.md`
- Corpus: `corpora/vectors-refusal-reason-priority/`, suite `refusal-reason-priority/v1`
- Rails: `corpusreaders/refusalreason.go`, `packaging/agent_evidence_vectors/refusalreason.py`

The predicate carries one attestation response and the facts it answered over: which
conditions of the closed refusal vocabulary applied, the observation the answer relied
on, any diagnostic read, the answer mode and declared policy of the deployment, and at the
lease instant the boundary it declared.
The reason must be the first applicable value of the list, none when no condition
applies, with null as the only permit; the observation member stays null when the relied-on
observation is absent or not fresh, and a diagnostic read neither authorizes nor renews.
Records are from draft-li-rttp-iqa-addressing-03 sections 6.1, 6.2, 6.3, 7.2, 8.1 and 8.2.

- Envelope: a bare JSON record (`contractId`, `recordId`, `facts`, `response`), not an in-toto Statement.
  `facts` may carry `mode` (`live` or `cached`) and `declaredPolicy` (`current` or `leaseFresh`), both optional.
- Field semantics: the closed refusal set and its order are normative in draft-li-rttp-iqa-addressing-02
  and draft-li-rttp-iqa-addressing-03, owned by Aicent-com, who confirmed revision 02 (sha256 `02491c5a`)
  on 7 Nov 2026 in
  [#492](https://github.com/probityai/agent-evidence-vectors/issues/492#issuecomment-6710136659)
  and revision 03 (sha256 `73470850`, the set, the order and the section 8.1 anchor sentence unchanged) on
  21 Nov 2026 in
  [#492](https://github.com/probityai/agent-evidence-vectors/issues/492#issuecomment-7060025107).
  A later revision that keeps the set and the order is a new confirmation; any change to either is a new URI.
- Example: `corpora/vectors-refusal-reason-priority/cases/conformant-expiry-over-revocation/record.json`.

### `predicate/v1/responsibility-escalation`

- Document: `corpora/vectors-responsibility-escalation/README.md`
- Corpus: `corpora/vectors-responsibility-escalation/`, suite `responsibility-escalation/v1`
- Rails: `corpusreaders/responsibilityescalation.go`, `packaging/agent_evidence_vectors/responsibilityescalation.py`

The predicate carries one agent decision and its escalation to a designated human role: the
versions of the authority record the agent acted under, what the reference to that record
resolved to and the instant it is read at, the evidence slots of the escalation (referral, receipt,
acknowledgement, acceptance and, where required, closure) and the instant the receiver evaluates
at. A receiver reconstructs what the evidence establishes and preserves unresolved states: it
never infers authority, receipt, acceptance or closure from evidence that is absent. The nine cases
restate the matrix on the W3C public-agent-identity list, October 2026 (messages 0035 and 0043).

- Envelope: a bare JSON record (`contractId`, `recordId`, `decision`, `authority`, `escalation`, `evaluatedAt`), not an in-toto Statement.
- Field semantics: defined here, as a proposal; the outcome tokens `established`, `partial`, `unresolved` and `not_established` are not an agreed text of any group.
- Example: `corpora/vectors-responsibility-escalation/cases/h09-clean-path-closed-on-time/record.json`.

### `predicate/v1/execution-billing-finality`

- Document: `corpora/vectors-execution-billing-finality/README.md`
- Corpus: `corpora/vectors-execution-billing-finality/`, suite `execution-billing-finality/v1`
- Rails: `corpusreaders/executionbilling.go`, `packaging/agent_evidence_vectors/executionbilling.py`
  and the runtime contract in `packaging/agent_evidence_vectors/executionbilling_runtime.py`

The predicate carries one runtime's observation of one scenario against its spend ledger:
the attempt's execution outcome, billing finality and dispatch state after the reservation,
every step, a reopen in a fresh process and every probe. A success is not a final bill, an
invoice is not an execution, settled billing never reopens the same attempt's dispatch
gate, and the dispatch state is a required output that leaves RESERVED once billing
settles. Scenarios are from the P04 execution and billing candidate (agent-evidence-lab at
8db9989), with X1 and the dispatch-guard mutants from a non-author run of it.

### `predicate/v1/capability-requirement`

- Document: `corpora/vectors-capability-requirement/README.md`
- Corpus: `corpora/vectors-capability-requirement/`, suite `capability-requirement/v1`
- Rails: `packaging/agent_evidence_vectors/capabilityrequirement.py`

The predicate carries one of three records. A requirement, signed before any model swap,
states a capability apart from any model, the pinned pass thresholds with a drift tolerance
each, and an evaluation set by its item digests, with a held-out part the assessor attests
by commitment. A hosted-endpoint report names that requirement and one signed run, and states
`modelIdentity` and `behaviour` as two findings: identity stays `unproven` unless the endpoint
holds weights and the report proves their digest, and behaviour on the pinned set is
`supported`, `contradicted` or `not_established` from the thresholds and the values the run
can support. A held-out value counts only with the named assessor's signature for that run.
A drift record compares two signed runs of one requirement against one endpoint and is refused
when the runs name different requirement digests or endpoints, repeat one run, or when its
comparison is not the one the runs give.

### `predicate/v1/physical-completion`

- Document: `corpora/vectors-physical-completion/README.md`
- Corpus: `corpora/vectors-physical-completion/`, suite `physical-completion/v1`
- Rails: `corpusreaders/physicalcompletion.go`, `packaging/agent_evidence_vectors/physicalcompletion.py`

The predicate carries one presentation a verifier was given (a receipt, any controller
outcome, any transport acknowledgement, any physical-observation artifact and the verifier's
trust configuration) and the result it reported for the PHYSICAL_COMPLETION intent. The
result must not assert completion on the basis of a receipt or a controller's report, must
name the trust configuration behind any proof, must not turn a gap or a lost acknowledgement
into a negative finding, and keeps the four absence results apart. Its vocabulary spells the
results the draft names and does not tokenise: PROVEN_TO_POLICY, NOT_SATISFIED and CONFLICT.
Records are from draft-noa-scitt-ai-agent-receipt-01 sections 1.5, 2 and 8.1 to 8.4.
### `predicate/v1/credential-reachability`

- Document: `spec/predicates/credential-reachability.md`
- Corpus: `corpora/vectors-credential-reachability/`, suite `credential-reachability/v1`
- Rails: `corpusreaders/credreach.go`, `packaging/agent_evidence_vectors/credreach.py`

The predicate carries the result of a probe that ran inside an AI agent's environment,
with the agent's own identity and view, over a closed list of ambient credential
classes: SSH agent sockets and key files, cloud metadata endpoints, cloud and registry
credential files, browser cookie stores, environment tokens, cluster service-account
tokens, git credential helpers and host keyrings. Each class is `reachable`,
`not_reachable` or `could_not_test`, and a probe that did not run is never
`not_reachable`. A key outside the agent's reach signs the result, bound to the
environment's contract, a verifier's challenge and an audience, so a consumer refuses a
record the agent could have signed or replayed. The record carries no credential value.
### `predicate/v1/tool-descriptor-digest`

- Document: `corpora/vectors-tool-descriptor-digest/README.md`
- Corpus: `corpora/vectors-tool-descriptor-digest/`, suite `tool-descriptor-digest/v1`
- Rails: `corpusreaders/descriptordigest.go`, `packaging/agent_evidence_vectors/descriptordigest.py`

The predicate carries one pin and one observation of an MCP tool descriptor, each a
descriptor, the digest computed from it and, when its producer named one, a profile. A
side without a descriptor or a digest is refused, so no verdict is given over bytes the
reader did not read. A pin and an observation are compared only when both carry a profile
and the two profiles are equal; profiles that differ, or a missing profile, are a gap and
never a contradiction. A stated digest must equal the one recomputed from its descriptor
under its own profile. A string that is not I-JSON refuses the record, member names are
read as spelled, and a covered number is admitted when its value is an integer below 2^53
in any notation. Three
profiles are closed: name, description and inputSchema; those plus outputSchema with an
absent description written as the empty string; and every member but `_meta`. A digest is
`sha256-` and the base64 of the SHA-256 of the RFC 8785 bytes of the covered members.

- Envelope: a bare JSON record (`contractId`, `recordId`, `pin`, `observation`), not an in-toto Statement.
- Field semantics: the comparability rule is OWASP Agentic-Evidence issue 4 and its triage; this
  repository defines the three profile identifiers and the verdict words. A new profile is a new URI.
- Example: `corpora/vectors-tool-descriptor-digest/cases/gap-same-descriptor-two-profiles/record.json`.

### `predicate/v1/evaluation-claim`

- Document: `spec/predicates/evaluation-claim.md`
- Corpus: `packaging/agent_evidence_vectors/claim_record/corpus/`
- Rails: `packaging/agent_evidence_vectors/claim_record/reader.py`, run as
  `agent-evidence-vectors claim`

The predicate carries an evaluation claim in which every coordinate is present
(applicability, population, vantage, bytes, epoch, settlement), each a value or
not applicable under a reason the profile pinned by the relying party's
acceptance rule authorises, so that a case nobody ran is never read as a pass.

### `predicate/v1/self-reported-record`

- Document: `spec/self-reported-record/v1.md`
- Corpus: `corpora/vectors-self-reported-record/`, suite `self-reported-record-conformance`
- Rails: `corpora/selfreported.go` in this repository

The predicate carries an agent's own record of a session, with each field
declaring whether a substrate observation covers it or the record's own
attesting key alone, so a consumer can tell the observed fields from the
self-asserted ones.

### `predicate/v1/peer-verification`

- Document: `spec/predicates/peer-verification.md`
- Corpus: `packaging/agent_evidence_vectors/verdict_evidence/corpus/`, suite `acs-verdict-evidence/v1.0.1-draft`
- Rails: `packaging/agent_evidence_vectors/verdict_evidence/reader.py` in this repository

The statement a second party signs when it checked a conformance requirement itself:
the vector, the requirement, and the client run or retained transcript it used. A
verdict record names it by digest to lift `witness_scope` above `SELF`; the runner
cannot write one.

### `predicate/v1/incident-action-authorization`

- Document: `spec/predicates/incident-action-authorization.md`
- Profile: `profiles/restoration-evidence.md` (`restoration-evidence/v1`)
- Corpus: `corpora/vectors-restart-records/` (released with the checker)

Record R1 of the restoration evidence profile: who authorized one incident response action, the role each named party held, the kind of grant the authorizer acted on, and whether the authority was committed before the action ran.

### `predicate/v1/revocation-sweep`

- Document: `spec/predicates/revocation-sweep.md`
- Profile: `profiles/restoration-evidence.md` (`restoration-evidence/v1`)
- Corpus: `corpora/vectors-restart-records/` (released with the checker)

Record R2 of the restoration evidence profile: the credential population a revocation sweep ran over, its partition into revoked, retained and unassessed, and the coverage the producer claims, so that a claim wider than the partition is visible from the record alone.

### `predicate/v1/re-enable-decision`

- Document: `spec/predicates/re-enable-decision.md`
- Profile: `profiles/restoration-evidence.md` (`restoration-evidence/v1`)
- Corpus: `corpora/vectors-restart-records/` (released with the checker)

Record R3 of the restoration evidence profile: one decision to resume, stage or keep restricting a stopped agent system, its approvers, and for every evidence slot either a digest or an explicit statement that it was not addressed.

### `predicate/v1/joint-authority`

- Document: `spec/predicates/joint-authority.md`
- Profile: `profiles/restoration-evidence.md` (`restoration-evidence/v1`)
- Corpus: `corpora/vectors-restart-records/` (released with the checker)

Record R4 of the restoration evidence profile: which party may act on which asset when an incident spans organisations, under what kind of grant, and which indicators they share.

### `predicate/v1/revocation-boundary`

- Document: `spec/predicates/revocation-boundary.md`
- Profile: `profiles/restoration-evidence.md` (`restoration-evidence/v1`)
- Corpus: `corpora/vectors-restart-records/` (released with the checker)

For one declared sink and test window, whether an effect from a task in flight committed after a credential revocation took effect, with the counts a reader needs to judge it. It names no mechanism.

### `predicate/v1/control-decision`

- Document: `corpora/vectors-acs-decision-record/README.md`
- Corpus: `corpora/vectors-acs-decision-record/`, suite `control-decision-conformance`
- Rails: `corpusreaders/controldecision.go`, `corpora/vectors-acs-decision-record/record.py`

The predicate carries one policy decision as a host records it: the SHA-256 of the RFC 8785
bytes of the context the decision point judged, the digests of the policy manifest and
bundle it ran, and the verdict as the runtime returned it. A consumer replays the disclosed
context and policy itself, and a record whose digests or verdict the replay does not
reproduce is refused.

### `predicate/v1/revocation-list`

- Document: `corpora/vectors-revocation-list/README.md`
- Corpus: `corpora/vectors-revocation-list/`, suite `revocation-list/v1`
- Rails: `aee/revocationlist.go` (`NewRevocationStateV1`, `VerifyRevocationChainV1`), `corpusreaders/revocationlist.go`
- Emitter: the `probity-records` package, [`revocation.py`](https://github.com/probityai/probity/blob/main/packages/probity-records/src/probity_records/revocation.py), up to 0.9.0. From 0.10.0 it emits the delta form, `predicate/v2/revocation-list`, and refuses a list of this type.
- Status: read. The published corpus and every list already minted under it stay verifiable, and the URI will not move, because a record carries it inside the bytes its producer signed. New lists are minted as `predicate/v2/revocation-list`.

The predicate carries one signed, cumulative revocation list: a body of seven members, chained to
the previous list by sequence number and digest, signed by a root key the verifier pins out of
band. An entry, once published, stays in every later list byte for byte, and a verifier refuses a
list that drops, rewrites or reorders an earlier entry, breaks the chain, or is signed by a key it
does not pin.

- Envelope: `{"body": BODY, "sig": base64(Ed25519 over "probity-revocation-v1\0" || JCS(BODY))}`.
- Examples: `aee/testdata/revocation-list.json` (the corpus suite's 39 vectors) and
  `aee/testdata/revocation-list-v1.json` (47 vectors, with the `idp-key` kind and both hosts).
### `predicate/v1/key-set-inclusion`

- Document: `spec/predicates/key-set-inclusion.md`
- Reference reader: the `kt-inclusion` key authority of agent-evidence-verify (probityai/probity),
  which `dns_aid_sig/v1` requires before it agrees
- Corpus: `corpora/vectors-dns-aid-sig-v01/`, landed in the same merge train as this entry
- Profile that reads it: `profile/dns-aid-sig-binding/v1` (`spec/profiles/dns-aid-sig-binding/v1.md`)

The predicate says every key of one key set was logged, bound to one subject, in a transparency
log whose tree head the consumer pins: the evidence that entitles a key to speak for a DNS-AID zone
when the record, its signature and the JWKS are judged offline.

## Registered here

### `predicate/v1/kernel-substrate`

- Predicate body: a version, alone.
- Statement subject: the approved bytes, under the conventional subject name
  `guest-kernel`. A verifier binds on the digest map and must not bind on the
  name.
- Status: addresses bundles already minted under it. Not withdrawn.

### `predicate/v2/kernel-substrate`

- Predicate body: a version, alone.
- Statement subject: as above.
- Status: current. `v1` and `v2` are both live, because a document that
  normatively fixes a wire form cannot change that form in place.

### `predicate/v2/launch-chain`

- Predicate body: the rest of a boot pre-image -- an initrd digest, a kernel
  command line, and dm-verity root hashes -- bound to the kernel it belongs to.
- Status: current.

### `predicate/v1/agent-audit-record`

- Document: the Internet-Draft `draft-gilda-audit-agent-audit-record`,
  <https://datatracker.ietf.org/doc/draft-gilda-audit-agent-audit-record/>,
  which replaces `draft-gilda-wimse-agent-audit-record`, the draft that fixed
  this URI in its revision 00. It is not vendored here.
- Envelope: an in-toto Statement carried in a DSSE envelope.
- Predicate body: seventeen required members and one optional member, defined
  in Section 5 of the draft. Each required member is required unless a rule in
  that section makes it conditional, and no member has a default. Revision 02
  of the earlier draft added the required `evaluation` member and the optional
  `oversight` member, so a revision 01 record is malformed under revision 02;
  revision 00 of the replacing draft requires `evaluation.inputs`, so a revision
  02 record is malformed under it.
- Corpus: `corpora/vectors-agent-audit-record/`, suite `agent-audit-record-conformance`,
  one member per row of Appendix B of draft-gilda-audit-agent-audit-record-00,
  each carrying its Appendix B identifier, then members for sentences of
  Section 5.4 that Appendix B has no row for, each naming its section in
  `draftSection`, then rows of revision 01 (`CS1` to `CS40`) that bind
  consumption state to the agent's operation key, and rows written for revision
  04 (`CS41` to `CS54`) that add a paid call's payee and settled terms; `CS7`, `CS8`, `CS17`, `CS18` to `CS22`, `CS25` to `CS33`, `CS38` to `CS40`, `CS48`, `CS49`, `CS53` and `CS54` are
  files of several records judged as a set. Rows R1 to R9 are retained records
  judged by the dating check of Section 4.7. Rows `PR1` to `PR27`, written for revision 04, test
  the optional `principal` member, the authenticated principal bound to the agent's credential
  digest and to the issuer key's RFC 7638 thumbprint
  ([proposed text](../../docs/proposals/audit-record-04-principal.md)). Rows `DS1` to `DS10`,
  written for revision 04, test the optional `dataSubject` member, a keyed reference to the
  person whose data a call read, kept apart from the delegated subject, and a purpose taken from
  the server's declared list
  ([proposed text](../../docs/proposals/audit-record-04-data-subject.md)).
  Judged by `packaging/agent_evidence_vectors/auditrecord.py`.
  Releases up to v0.25.0 test revision 02 of the earlier draft.
- Status: current. The URI will not move, because a record carries it inside
  the bytes its producer signed.

### `predicate/v2/agent-audit-record`

- Document: Section 8 of the Internet-Draft
  `draft-gilda-audit-agent-audit-record-03`,
  <https://datatracker.ietf.org/doc/draft-gilda-audit-agent-audit-record/03/>,
  which publishes this URI as the `v1` URI read as `v2`. It is not vendored here.
- Envelope: as `predicate/v1/agent-audit-record`.
- Predicate body: the members of Section 5 of revision 03, with the closed set
  of Section 5.4 extended by the input `principal-standing-source`. A record
  carrying that input is malformed under the `v1` URI; every other rule is the
  same under both.
- Corpus: rows `PS1` and `PS2` of Appendix B of revision 03, marked there for
  the next release of `corpora/vectors-agent-audit-record/`; no released member carries
  this URI yet.
- Status: current. The URI will not move, because a record carries it inside
  the bytes its producer signed.

### `predicate/v1/govops-trace-record`

- Predicate body: one GovOps TRACE record (`eat_profile`
  `tag:govops,2026:trace-v1`) without its `signature` member, as section 1 of
  [GovOpsWG/GovOps `govops-trace-profile.md`](https://github.com/GovOpsWG/GovOps/blob/131cb66bc87cd266e224d7df6f7b9401c00f3ef7/govops-trace-profile.md)
  (commit `131cb66`) defines the record. The record format is published there
  and is not vendored here.
- Envelope: an in-toto Statement carried in a DSSE envelope, whose subject
  digest is the record's content digest, as `interop/govops-trace-profile/README.md`
  writes the carriage down.
- Corpus: `interop/govops-trace-profile/`, judged by its `check_vectors.py`.
- Status: current. The URI will not move, because a carried record holds it
  inside the bytes its producer signed.

### `predicate/v1/evidence-scope-disclosure`

- Predicate body: A signed statement about a published piece of evidence: which detection-stack layers it covers, its tier, whether it is a real capture or a representative fixture, and what it deliberately does not show. It carries no verdict.
- Status: current. The URI will not move, because a record carries it inside the bytes its producer signed.

### `predicate/v1/launch-chain`

- Predicate body: The rest of a boot pre-image -- an initrd digest, a kernel command line, and dm-verity root hashes -- bound to the kernel it belongs to. Minted before `predicate/v2/launch-chain`; both are live.
- Status: addresses bundles already minted under it. Not withdrawn. The URI will not move, because a record carries it inside the bytes its producer signed.

### `predicate/v1/ml-bom`

- Predicate body: An execution-grounded bill of the model weights a frozen microVM mapped into memory, each region resolved to a full-file identity by a host-side source.
- Status: current. The URI will not move, because a record carries it inside the bytes its producer signed.

### `predicate/v1/quotation-fidelity`

- Predicate body: A signed assertion that a quoted span appears verbatim at a stated position in a committed source, checkable against a 32-byte root by a reader who holds none of that source, with how the source was obtained.
- Status: draft. The URI will not move, because a record carries it inside the bytes its producer signed.

### `predicate/v1/scorecard-verdict`

- Predicate body: A multi-layer assessment record about one system under test: a tri-state outcome (`pass`, `degraded`, `fail`), the per-layer results it was folded from, and a coverage statement naming what was not assessed. Two disjoint producer profiles share the type behind a normative discriminator.
- Status: current. The URI will not move, because a record carries it inside the bytes its producer signed.

### `predicate/v1/security-verdict`

- Predicate body: A statement that a named artifact was run in isolation against a pinned attack corpus and given a pass or fail verdict with per-attack evidence, so an admission controller can decide without re-running the scan.
- Status: current. The URI will not move, because a record carries it inside the bytes its producer signed.

### `predicate/v1/signed-evidence`

- Predicate body: One signed statement carrying the guest-memory Merkle commitment, the value binding that ties it to a signed session and a verdict subject, and the cross-host differential-snapshot fold pins. It is not a type for evidence-scope disclosures.
- Status: current. The URI will not move, because a record carries it inside the bytes its producer signed.

### `predicate/v1/static-scan-verdict`

- Predicate body: The outcome of a static scan of an MCP server or A2A agent over its declared surface, without booting a microVM and without executing its tools.
- Status: current. The URI will not move, because a record carries it inside the bytes its producer signed.

### `predicate/v1/substrate-integrity`

- Predicate body: A statement about the isolation substrate that scans run on, emitted once per substrate release and referenced by digest from each security verdict.
- Status: current. The URI will not move, because a record carries it inside the bytes its producer signed.

### `predicate/v1/sut-provenance`

- Predicate body: A statement that a scanned system-under-test image was built from a known base image and a fully integrity-pinned dependency closure, bound to the image by OCI digest.
- Status: current. The URI will not move, because a record carries it inside the bytes its producer signed.

### `predicate/v2/a2a-mesh-scorecard`

- Predicate body: A composition-safety verdict about a mesh of agent-to-agent microVMs: whether authority attenuated correctly across the delegation graph the mesh produced. The subject is the mesh manifest, an aggregate of its member microVMs.
- Status: current. The URI will not move, because a record carries it inside the bytes its producer signed.

### `predicate/v2/mesh-quiescence`

- Predicate body: A statement about freeze atomicity of an isolation substrate: that co-resident microVMs were brought to a hypervisor-enforced quiescent state with bounded, measured timing, and no in-flight inter-VM segment escaped the freeze.
- Status: current. The URI will not move, because a record carries it inside the bytes its producer signed.

### `predicate/v1/tool-call-record`

- Predicate body: One tool call as an authority admitted and ran it: the permit, the arguments' digest and the outcome, carrying the approval-binding and uncertain-effect contracts this repository defines, each judged by its published reader.
- Document: the `probity-records` package, [`records.py`](https://github.com/probityai/probity/blob/main/packages/probity-records/src/probity_records/records.py), which emits and verifies it.
- Status: current. The URI will not move, because a record carries it inside the bytes its producer signed.

### `predicate/v1/tool-call-journal-checkpoint`

- Predicate body: A signed statement of a hash-chained journal's line count and the SHA-256 of its last line, so a party who pins it detects a truncated or rewritten journal.
- Document: the `probity-records` package, [`journal.py`](https://github.com/probityai/probity/blob/main/packages/probity-records/src/probity_records/journal.py), which emits and verifies it.
- Status: current. The URI will not move, because a record carries it inside the bytes its producer signed.

### `predicate/v1/export-seal`

- Predicate body: A seal over one governance platform export: a dated census with denominators (records by type and stage, audit-field coverage, duplicate and missing ids) and a per-record digest list, with the export's bytes as the subject.
- Document: the `probity-records` package, [`exports.py`](https://github.com/probityai/probity/blob/main/packages/probity-records/src/probity_records/exports.py), which emits and verifies it.
- Status: current. The URI will not move, because a record carries it inside the bytes its producer signed.

### `predicate/v1/approval-quorum`

- Predicate body: M-of-N signed approver votes bound to one request hash under a named quorum policy, recorded so an outsider re-counts them offline.
- Document: the `probity-records` package, [`quorum.py`](https://github.com/probityai/probity/blob/main/packages/probity-records/src/probity_records/quorum.py), which emits and verifies it.
- Status: current. The URI will not move, because a record carries it inside the bytes its producer signed.

### `predicate/v1/capability-grant`

- Predicate body: A signed, task-scoped grant naming the tools its holder may call and a closed-world constraint on every argument; a delegated child must narrow its parent on every axis.
- Document: the `probity-records` package, [`grants.py`](https://github.com/probityai/probity/blob/main/packages/probity-records/src/probity_records/grants.py), which emits and verifies it.
- Status: current. The URI will not move, because a record carries it inside the bytes its producer signed.

### `predicate/v1/governance-exception`

- Predicate body: A bounded exception to standing policy with an owner, a rationale, a closed-world scope, a window and the quorum that approved it; the permit and the tool-call record carry its digest.
- Document: the `probity-records` package, [`governance.py`](https://github.com/probityai/probity/blob/main/packages/probity-records/src/probity_records/governance.py), which emits and verifies it.
- Status: current. The URI will not move, because a record carries it inside the bytes its producer signed.

### `predicate/v1/governance-step`

- Predicate body: One step of a governance workflow (intake, risk routing, approval, attestation, sign-off) written as a journal statement.
- Document: the `probity-records` package, [`governance.py`](https://github.com/probityai/probity/blob/main/packages/probity-records/src/probity_records/governance.py), which emits and verifies it.
- Status: current. The URI will not move, because a record carries it inside the bytes its producer signed.

### `predicate/v1/attestation-envelope`

- Document: Section 7.2 of the Internet-Draft `draft-li-rttp-iqa-addressing-03`,
  <https://datatracker.ietf.org/doc/draft-li-rttp-iqa-addressing/03/>, owned by Aicent-com
  (RTTP & IQA Organization). It is not vendored here.
- Field semantics: the byte layout of the fixed 128-octet frame, the closed set of four standing values
  (`0x00` ghost, `0x01` probation, `0x02` radiant, `0x03` genesis), the canonical signing rule and the
  verification procedure are normative in that section, and nothing on this page restates them as a definition.
  A later revision that keeps the layout and the set is a new confirmation; any change to either is a new URI.
- Corpus: `corpora/vectors-attestation-envelope/`, suite `attestation-envelope/v1`
- Rails: `corpusreaders/attestationenvelope.go`, `packaging/agent_evidence_vectors/attestationenvelope.py`
- Envelope: the frame has no member that can hold a URI, so a record naming this type is a bare JSON record:
  `contractId` (this URI), `recordId`, `frame` (the octets as lowercase hex, 256 characters for a frame of the right
  length) and `readAt` (the receiver's clock when it read the frame, a JSON integer of Unix seconds).
- Example: `corpora/vectors-attestation-envelope/cases/accept-published-vector/record.json`, which is `AE128-VECTOR-1` of
  Section 7.2.1 of the draft. Recomputed from its stated parameters (the shard from
  SHA-256 of the authority, HMAC-SHA256 over `frame[0:32] || 0x00*32 || frame[64:128]` with the draft's test key),
  the attestation field matches the draft's printed value `4bd14b6a...b84596a` in revision 03, the revision this
  entry names.
- Source of the cases: the fail-closed family its emitter publishes at
  <https://iqa.org/conformance/aicent-ae128-fail-closed/>, filed in
  [#962](https://github.com/probityai/agent-evidence-vectors/issues/962). The HMAC key stays with the verifier: a record
  carries none, and the readers here apply the draft's published test key.
  The non-zero-flags case is a negative under revision 03, where the flags row reads "MUST be 0x0000 in version 1"
  and the verification procedure rejects such a frame; revision 02 said "sent as 0x0000".
- confirmed_at: Aicent-com confirmed revision 03 (retrieved text sha256
  `73470850daae844c51f281d6acf6d74419bb1b8c762270f1c411469c78cbc52c`) as the revision this entry names, in
  [#585](https://github.com/probityai/agent-evidence-vectors/issues/585#issuecomment-7155968239). Between 02 and 03 the
  layout, the closed standing set and the refusal vocabulary are unchanged; the emitter's vector families keep their
  revision 02 seals. Revision 02 (sha256 `02491c5a59d1e7471be04e8e0d4933dfc22ce19f9b054ead0aa449d6b4485044`) was the
  first offered text; the refusal vocabulary was confirmed against it in
  [#492](https://github.com/probityai/agent-evidence-vectors/issues/492#issuecomment-6710136659).
- Status: current. The URI will not move, because every record of the corpus names it.

### `predicate/v2/revocation-list`

- Predicate body: one signed revocation list of the same shape and envelope as `predicate/v1/revocation-list`, except that each list is a delta: its entries are only the subjects it newly revokes, the revocations in force are the union of the chain, and a list naming a subject an earlier list of its chain revoked is refused (`revocation_entry_repeated`). An entry is published once and never changes. Eight subject kinds, `idp-key` among them. A list of the cumulative `predicate/v1/revocation-list` type is refused, and an empty list is a freshness list.
- Document: the `probity-records` package from 0.10.0, [`revocation.py`](https://github.com/probityai/probity/blob/main/packages/probity-records/src/probity_records/revocation.py), which emits and verifies it.
- Reference reader: `aee/revocationlist.go` (`NewRevocationState`, `VerifyRevocationChain`), held to `aee/testdata/revocation-list-v2.json` (cases RL01 to RL52 at c86b20c4); it does not yet pin the chain id (cases RL53 and RL54).
- Corpus: [`vectors/shared/revocation.json`](https://github.com/probityai/probity/blob/main/packages/probity-records/vectors/shared/revocation.json) of that package, cases RL01 to RL54. From 0.18.0 a reader pins the `listId` of the one chain it follows, and a first list of another chain is refused (`revocation_list_other_chain`, cases RL53 and RL54).
- Status: current. `v1` and `v2` are both live: a list already signed under `v1` keeps its type, and the URI will not move, because a record carries it inside the bytes its producer signed.

### `predicate/v2/revocation-head`

- Predicate body: one signed statement of currency for a chain of `predicate/v2/revocation-list` lists: the chain's `listId`, the `seq` and digest of its newest list, an `issuedAt` and a `nextUpdate` at most 300 seconds later, and the issuer key, signed by a root of the chain over the domain `probity-revocation-head-v1\0` and the JCS bytes of the body. A reader holding the chain at some list judges a head as current (it names that list and its window has not ended, allowing a five-second clock skew), behind (it names a later list), stale (an earlier list), fork (the same seq with another digest), expired, other chain or unverified (shape, signer or signature), in that one order of checks, and admits work only under a current head. A list is never read as a head nor a head as a list.
- Document: the `probity-records` package from 0.18.0, [`revocation.py`](https://github.com/probityai/probity/blob/main/packages/probity-records/src/probity_records/revocation.py) and [`revocation-head.md`](https://github.com/probityai/probity/blob/main/packages/probity-records/docs/revocation-head.md), which emit and verify it.
- Corpus: [`vectors/shared/revocation_head.json`](https://github.com/probityai/probity/blob/main/packages/probity-records/vectors/shared/revocation_head.json) of that package (cases RH01 on), with [`vectors/shared/revocation_query.json`](https://github.com/probityai/probity/blob/main/packages/probity-records/vectors/shared/revocation_query.json) for the lookups a reader answers (an unknown kind is refused `unknown_revocation_kind`, never answered not revoked). Refusal codes: `revocation_head_*` under check `revocation.head`, `unknown_revocation_kind` under `revocation.query`.
- Status: current. The URI will not move, because a record carries it inside the bytes its producer signed.

### `predicate/v1/passport-check`

- Predicate body: One AI Passport revocation check as a gateway made it: the action gated, what the caller asked, the Passport held, the answer received and the one applied before it, the age rules that were in force, and the decision (`proceed`, `deny` or `refetch`) with the code of the rule that decided it.
- Document: the `probity-records` package, [`passport-check.md`](https://github.com/probityai/probity/blob/main/packages/probity-records/docs/passport-check.md) and [`passport_check.py`](https://github.com/probityai/probity/blob/main/packages/probity-records/src/probity_records/passport_check.py), which emits and verifies it, under AI Passport Revocation Check v1 (ServiceNow/ai-passport, `spec/revocation-check-v1.md`).
- Corpus: none kept. The corpus of that package is `predicate/v2/passport-check`'s from v2 on.
- Status: superseded by `predicate/v2/passport-check`. Emitted only by unreleased `probity-records` main from 2 Dec 2026 until v2; refused by v2 as another type (`passport_receipt_type_unexpected`). The URI stays, because a record carries it inside the bytes its producer signed.

### `predicate/v2/passport-check`

- Predicate body: One AI Passport revocation check as a gateway made it, as in `v1`, with three changes that give the same recorded inputs another verdict. The earlier answer it applied names the issuer whose responder gave it, and one from another issuer than the one that answered is ignored, as one for another subject is. That earlier answer counts only if the rule could have applied it when it arrived; one stale, unreadable or beyond the clock skew on arrival is an impossible observation. Each answer records when its request was sent, and its current age is RFC 9111's `corrected_age_value` (`Age` plus the response delay) plus the time since it was received. A `v1` record is refused as another type.
- Document: the `probity-records` package, [`passport-check.md`](https://github.com/probityai/probity/blob/main/packages/probity-records/docs/passport-check.md) and [`passport_check.py`](https://github.com/probityai/probity/blob/main/packages/probity-records/src/probity_records/passport_check.py), which emits and verifies it, under AI Passport Revocation Check v1 (ServiceNow/ai-passport, `spec/revocation-check-v1.md`).
- Corpus: [`vectors/shared/passport_check.json`](https://github.com/probityai/probity/blob/main/packages/probity-records/vectors/shared/passport_check.json) of that package, cases PC-01 to PC-68.
- Status: current. The URI will not move, because a record carries it inside the bytes its producer signed.

The entries in this section are registrations, not specifications. Their field
definitions are normative where they are published, which is not here, and no
count, field list or wire form on this page may be read as authoritative for
them.

## Types served from another host

Types defined in this directory with a URI under
`https://w3id.org/agent-evidence/predicate/v1/` are served from a persistent identifier
namespace that is not this repository. The site build here publishes no page for
them, and `scripts/identifier-pages-gate.py` reads each one against `pages/` instead.
`scripts/build_predicate_pages.py` writes their pages under `pages/predicate/v1/`,
the organisation Pages site serves those pages at the targets of the w3id.org
rules, and `scripts/check_uris_resolve.py --network` requests every one of them
each day. Each document is the authority for its type.

- `done-contract`: `spec/predicates/done-contract.md`, corpus `corpora/vectors-done-contract/`.
- `done-receipt`: `spec/predicates/done-receipt.md`, corpora `corpora/vectors-done-receipt/`,
  `corpora/vectors-spoofed-tool-output/`, `corpora/vectors-test-tampering/`,
  `corpora/vectors-grader-isolation/` and `corpora/vectors-done-probes/`.
- `agent-card-receipt`: `spec/predicates/agent-card-receipt.md`, corpus
  `corpora/vectors-agent-card-receipt/`.
- `credential-release`: `spec/predicates/credential-release.md`, corpus
  `corpora/vectors-credential-release/`.
- `agent-identity-statement`: `spec/predicates/agent-identity-statement.md`, corpus
  `corpora/vectors-agent-identity-statement/`, also checked by the `agent_identity_statement/v1`
  claim type of `agent-evidence-verify`.
- `token-grant-receipt`: `spec/predicates/token-grant-receipt.md`, checked by the
  `token_grant_receipt/v1` claim type of `agent-evidence-verify`; no corpus yet.
- `principal-action`: `spec/predicates/principal-action.md`, corpus
  `corpora/vectors-principal-action/`.

`spec/predicates/done-records.md` defines the records both read and no type URI.
