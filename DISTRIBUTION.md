# Install, verify and cite Agent Evidence Vectors

Use this page to choose an installation route or identify the corpus you ran. For the verifier interface, see the [verifier contract](docs/reference/verifier-contract.md).

## The tag to cite

`v0.39.0`, the published version named by the preferred citation in [CITATION.cff](CITATION.cff). Cite its signed tag or full source commit and corpus digest when reporting a result.

The installation examples are pinned to the version above. The corpus table
describes this checkout; a release tag or installed wheel identifies its own
population.

This checkout prepares an unreleased source version with package metadata and
criterion-document repairs. Those changes are not part of the published release.
For a release run, select the matching [GitHub release](https://github.com/probityai/agent-evidence-vectors/releases/tag/v0.39.0) and
[PyPI wheel and source archive](https://pypi.org/project/agent-evidence-vectors/0.39.0/).
Use the installation route below or build from a reviewed source checkout.
The [source-wheel recipe](README.md#try-it) builds the verifier and harness
from a reviewed checkout, then runs the installed harness outside it. Record
that checkout's full commit ID. A source pin identifies selected bytes; it
does not authenticate their author. The failed prior release tag is retained
unchanged as historical evidence.

## Install the published release

Install matching published versions:

```bash
go install github.com/probityai/agent-evidence-vectors/cmd/aee-verify@v0.39.0
uvx agent-evidence-vectors==0.39.0 --verifier "aee-verify -validity-only -json"
```

Run the same harness from the published release checkout:

```bash
git clone https://github.com/probityai/agent-evidence-vectors
cd agent-evidence-vectors && git checkout v0.39.0
python3 packaging/run_vectors.py --verifier "aee-verify -validity-only -json"
```

The [runner guide](docs/guides/runner.md) covers the GitHub Action, its inputs and report fields. [Probity Admission](https://github.com/probityai/agent-evidence-vectors/tree/main/packages/admission) uses pinned corpora to check policy-engine enforcement.

If your verifier disagrees with a vector, [report the run](docs/guides/report-run.md) with its source revision and report. We can then check the verifier and the fixture against the same specification.

## Verify a release without trusting us

Recompute the corpus digests, then check the signature and timestamp proofs:

```bash
git clone https://github.com/probityai/agent-evidence-vectors && cd agent-evidence-vectors
git checkout v0.39.0

# 1. the digest list is what the vector files on disk hash to, recomputed
python3 scripts/release-digests.py --check

# 2. the maintainer signed exactly those bytes
cosign verify-blob --key release/cosign.pub \
  --signature release/CORPUS-DIGESTS.txt.sig \
  --insecure-ignore-tlog=true release/CORPUS-DIGESTS.txt

# 3. an RFC 3161 authority saw that signature at a stated time
openssl ts -verify -in release/CORPUS-DIGESTS.txt.sig.tsr \
  -digest "$(base64 -d release/CORPUS-DIGESTS.txt.sig | sha256sum | cut -d' ' -f1)" \
  -CAfile spec/tsa-roots.pem

# 4. so did a public calendar nobody here controls
ots verify -d "$(base64 -d release/CORPUS-DIGESTS.txt.sig | sha256sum | cut -d' ' -f1)" \
  release/CORPUS-DIGESTS.txt.sig.ots
```

[Release verification](docs/reference/release-verification.md) explains the checks and their requirements. Its recipe must match this block exactly; `scripts/distribution-gate.py` checks both copies. The digest check needs only Python.

## How to cite it

Name the repository URL, the corpus's `suiteRevision` or release tag, and its `corpusDigest`. Read those values from the manifest you ran. [CITATION.cff](CITATION.cff) supplies the citation metadata; the [citation guide](docs/reference/citing.md) gives examples.

## The corpora this repository ships

Choose a corpus for the format your verifier supports. Each has its own manifest, source pin and digest.

| Directory | Suite name in its manifest | What it tests |
| --- | --- | --- |
| `vectors/` | `adversarial-execution-evidence-conformance` | the adversarial-execution-evidence predicate this repository vendors, tracked at in-toto/attestation#570 |
| `corpora/vectors-agent-audit-record/` | `agent-audit-record-conformance` | the agent audit record of draft-gilda-audit-agent-audit-record-00: one member per row of its Appendix B, each carrying its Appendix B identifier, then members for sentences of Section 5.4 that Appendix B has no row for, then rows of revision 01 that bind consumption state to an operation key, covering the canonical form, the request-digest and write-chain recomputes, the derived agreement, the recomputed tier, whether the decision point could evaluate and how fresh each input was, the withinLimit a cumulative limit derives, and the dating check over a retained record's anchors |
| `corpora/vectors-agent-decision/` | `agent-decision-conformance` | the `args_hash` rule of the agent-decision predicate proposed at in-toto/attestation#554: SHA-256 over the RFC 8785 bytes of the arguments, number forms across the exponent range and the 2^53 - 1 boundary, and an `args_state` that keeps a redacted call apart from an unrecorded one |
| `corpora/vectors-ietf-agent-record-drafts/` | `ietf-agent-record-drafts-conformance` | three SCITT-wave Internet-Drafts: the AgentInteractionRecord hash chain of draft-emirdag-scitt-ai-agent-execution-01, checkpoint registration in draft-mih-scitt-checkpointed-local-log-02, and statement references across equivalent encodings in draft-gruszka-scitt-statement-identification-02; each member records the verdict the draft's own steps reach and what its expected verdict does not assert |
| `corpora/vectors-aci/` | `aci` | the agent capability interface levels and their serialization |
| `corpora/vectors-acs-core/` | `acs-core-negative-conformance` | the mandatory profile of the agent control standard, by negative members against vendored specification text |
| `corpora/vectors-ai-agent-action/` | `ai-agent-action-conformance` | the AI Agent Action predicate proposed at in-toto/attestation#588, plus the canonicalization text this repository puts forward for it |
| `corpora/vectors-ai-generation/` | `ai-generation-v01-conformance` | the generation predicate for AI-authored code under discussion at ossf/tac#628, at specification revision 0.1.5 in its attest-only mode, with the signed attestations both upstream implementations publish, plus the text this repository proposes for the two rules that revision leaves open |
| `corpora/vectors-anchor-stream/` | `anchor-stream-conformance` | the anchor-stream verification contract published by aos-standard/catalog |
| `corpora/vectors-artifact-binding/` | `artifact-binding-conformance` | the artifact-binding contract, over three verdicts rather than two |
| `corpora/vectors-dependency-selection/` | `artifact-binding-conformance` | one signed record of an AI-assisted dependency change (lockfiles, instructions in force, check outputs, approval) and its refusing twins, under the `dependency-selection/v1` profile |
| `corpora/vectors-mcp-record-contract/` | `cross-run-record-contract` | what a cross-implementation run record has to carry to mean anything |
| `corpora/vectors-mcp-response-phase/` | `mcp-response-phase-interception` | whether a response-phase MCP interceptor is invoked on JSON-RPC error frames, and whether its decision governs what the caller receives |
| `corpora/vectors-observed-effect/` | `observed-effect-conformance` | the observed-effect predicate: a mutation interval recorded from a vantage the observed party does not control, with the authority tier recomputed rather than read as a claim |
| `corpora/vectors-receipt-signature/` | `receipt-signature-conformance` | signed decision receipts under draft-farley-acta-signed-receipts-03: the signing input, the key's validity window and the Section 6.6 rules, judged against an external key set with and without its windows |
| `corpora/vectors-admission/` | `adversarial-execution-evidence-admission` | the admission answer a verifier reports for an Adversarial Execution Evidence statement under a consumer's policy: every pin supplied or declined by name, the subject matched by the digest an observer bound, a fail result refused, and time bounded against an observer-signed instant |
| `corpora/vectors-scitt-cose/` | `scitt-cose-carriage-conformance` | carriage of the predicate over SCITT and COSE receipts |
| `corpora/vectors-anchored-chain/` | `anchored-record-chain/v1` | signed agent memory records whose head is anchored outside the store: the storage-level edits of draft-khandelwal-bmwg-agent-memory-integrity, including the ones that pass every signature check and fail only against the chain links or the anchor |
| `corpora/vectors-empty-interval-statement/` | `empty-interval-statement/v1` | a revocation ledger's signed statement that a credential has no revocation between two positions: an empty interval over an unbroken, signed and timestamped chain, a recorded revocation the statement omits, a failed query, a ledger in an unsynchronised federation, and every statement that fails to verify read as undetermined |
| `corpora/vectors-model-preservation/` | `model-preservation/v1` | a model-signing v1.0 reference record against a copy kept by anyone, and a signed swap record for a hosted service: a matching copy, a tampered file, a missing and an extra file, a digest rewritten after signing, a wrong signer, an inconsistent root digest, gated weights checked through their large-file pointer, a record made after withdrawal, a failed swap, a swap signed by another party and a hosted old model with no digest |
| `corpora/vectors-key-revocation-list/` | `key-revocation-list/v1` | a signed list of revoked keys with effective times, coverage and a next-update time: a revoked key, a covered key with no entry, an uncovered key, a signer that is not trusted or claims a trusted thumbprint, a tampered list, a replayed older list, a stale list and revocations kept from an earlier list |
| `corpora/vectors-revocation-fence/` | `revocation-fence/v1` | an effect permit that names the subject's revocation epoch, the epoch update that revokes, and the signed outcome of the target that commits only when its own epoch equals the permit's: a gateway or registry that alone knows of a revocation does not stop a permit already on its way |
| `corpora/vectors-authority-epoch-fence/` | `authority-epoch-fence/v1` | a signed, chained authority log closed by a signed head, and requests that name an epoch: a request of a closed epoch is refused whatever its time, and a revocation that is open, partial, suspended or unreadable never reads as closed |
| `corpora/vectors-receipt-chain-end/` | `receipt-chain-end/v1` | signed agent action receipt chains in the ActionReceipt v1 wire format, judged on whether the chain held is the whole chain: tail cuts, forks, re-rooted rotations and stale heads that keep every signature and link valid, and the close or retained head that proves the end |
| `corpora/vectors-trace-anchor/` | `trace-registry-anchor/v1` | the TRACE Level 2 anchor check, Registry Anchor Format v1 with trace-spec#533: a missing or malformed registry entry, a receipt that anchors itself, and receipt fields that lie about the entry, graded against TRACE's own TR-ANC-002 at pinned commits |
| `corpora/vectors-assertion-grade/` | `assertion-grade/v1` | every assertion of a record bundle graded by who could have written its content (I, W+, W, S), naming whom it is independent of, the witnesses and their coverage: counterparty receipts with domain-bound keys and (permit id, stage) map proofs, notaries, measured enclaves, hardware key-use counters, and the attacks each must fail closed on |
| `corpora/vectors-grade-floor/` | `evidence-grade-floor/v1` | the E0-E4 evidence ladder of AAIF Observability WG issue #37, with the grade derived by the consumer: a producer-declared grade or integrity boolean never raises it, and an operationally-conformant claim needs E3 and no contradiction |
| `corpora/vectors-connector-scope/` | `connector-scope-record/v1` | A health-system connector's scope record: what it can read, what it can change and what it refused, with synthetic PHI-free fixtures, refusing a change under a read grant, an unlisted action that ran, a permitted action refused as out of scope and a refusal with no recorded reason |
| `corpora/vectors-mcp-authz/` | `mcp-authz-observation/v1` | what an MCP server publishes about its OAuth protection, read from outside: Protected Resource Metadata, Authorization Server metadata, the Bearer challenge on an unauthenticated request and the settings behind them, each case carrying the verdict and finding codes a verifier must return |
| `corpora/vectors-agent-payment-mandate/` | `agent-payment-mandate/v1` | An agent-initiated payment judged from its own dispute evidence pack: the mandate the user signed, the credential presented, the charge that ran and the receipt that binds them, with the issuer and the settlement witness verified by Ed25519 signature under the relying party's pinned keys and their validity dates, and the mandated agent by Ed25519 or, on x402 exact EVM payments, by the recovered EIP-3009 signer; refused when the charge leaves the mandate in agent, amount, currency, merchant, rail, network, time or token, the issuer key was unknown, not yet valid, rotated out or revoked, a single-use mandate settles twice (on one rail or across two), an unsigned field relaxes a signed limit, the record could be read two ways, or the post-checkout actions are not all recorded |
| `corpora/vectors-x402-evidence-join/` | `x402-evidence-join/v1` | One x402 evidence package judged from its own record: the seller key bound to the resource domain, the signed offer, the payment construction, the facilitator settlement against a ledger read, the delivered body and the fulfilment evaluation, rejected when the evidence contradicts the offer-to-settlement join and indeterminate when the evidence needed to establish it is absent |
| `corpora/vectors-x402-payment-binding/` | `x402-payment-binding/v1` | One x402 evidence record judged as two verdicts: whether it identifies one EIP-3009 authorization by network, asset contract, payer and nonce, and whether a chain read identifies the Transfer log that settled it, separating a pending authorization from one that can never settle and a failed read from a read that found nothing |
| `corpora/vectors-agent-change-admission/` | `agent-change-admission/v1` | signed decisions that admit or reject a change to an AI agent's harness, in a bare DSSE carriage and an in-toto Statement carriage: pinned keys, the predicate's required fields, the gate record against the admitted flag, and stored reports against the digests the decision names |
| `corpora/vectors-agentic-process-evidence/` | `agentic-process-evidence/v0.1` | signed in-toto Statements carrying the Agentic Process Evidence predicate proposed in in-toto/attestation#609: provider stacks, result, accountable owner, timestamps, session logs, tools and context artifacts, each field rule taken from the predicate's own specification |
| `corpora/vectors-delegation-lifecycle/` | `delegation-lifecycle/v1` | signed grants, revocations, disputes and identifier links, each case asking whether a presenter holds delegated authority when the relying party observed it: revocation across a delegation tree, a disputed revocation, re-registration of an agent under a new identifier, recovery after a lost or compromised key, and sub-agents bound to the parent's lifespan |
| `corpora/vectors-restart-records/` | `restart-records/v1` | synthetic unsigned in-toto Statements of the restoration-evidence/v1 profile and bundles of them: who authorised an incident response action, which credentials a revocation sweep covered, the decision to resume a stopped agent system with each evidence slot cited or declared not addressed, joint authority across organisations, and the revocation boundary at one sink, each reject changing one value so that the rule it names fails first |
| `corpora/vectors-authority-at-dispatch/` | `authority-at-dispatch/v1` | delegated authority judged at the moment of dispatch: revocation, expiry, stale evidence and scope amplification across hops, including denied records that dispatch exactly the approved bytes |
| `corpora/vectors-approval-binding/` | `approval-binding/v1` | an approval presented for a use, refused when it is not bound to that use: a reused approval identifier, a consumed approval, a key that is not the approver's, another user behind the same OAuth client, a different event or phase, a payload changed after approval, a use outside the validity window, a failed policy lookup, a policy release not served at the decision time, a use citing another approval or none, an approval replaced by a later one, a renewal claim without a transition accepted by the use, a predecessor that does not resolve to one record, and a closed effect reopened by a new grant |
| `corpora/vectors-dispatch-fence/` | `dispatch-fence/v1` | one exclusive dispatch judged from its own record: the fence bound to the sequence number the policy check read, no state change between the two, and a hold with its renewals that covers the effect and the commit with no other proposal admitted meanwhile |
| `corpora/vectors-incident-evidence-cell/` | `incident-evidence-cell/v1` | one coded cell of an incident decision table as an in-toto Statement naming its source documents: closed evidence-state, response and support-label codes, an empty cell labelled only unknown, and the sentence that a signature shows who coded the cell, not that it is true |
| `corpora/vectors-evidence-state/` | `evidence-state/v1` | an evidence state, ES0 to ES8, derived from the record's own observations: a declared state higher or lower than they reach is refused, and so is a silence declared clean over unmeasured coverage |
| `corpora/vectors-monitor-coverage/` | `monitor-coverage/v1` | a monitor verdict over a window: clean refused on a self-reported count, on incomplete collector coverage, outside the monitor's vantage or beside an observed effect, and a defence credited with reducing harm with zero effective actions |
| `corpora/vectors-signature-coverage/` | `signature-coverage/v1` | a signature and what a reader of the record reads, including a repeated key flattened before signing |
| `corpora/vectors-principal-binding/` | `agent-principal-binding/v1` | a binding of an agent to its principal and scope in its native record (UMA for Agents terms agreement, HCP grant), recomputed from its bytes and refused when the agent, principal or scope changes or the record was edited after signing |
| `corpora/vectors-print-witness/` | `print-witness/v1` | a machine-job log signed by a witness between the controlling agent and the machine: a log that stops early, a job file changed after the witness signed it, and a log signed by a different witness than the one that took the job in, each refused while every record verifies under a trusted key |
| `corpora/vectors-propagation-step/` | `propagation-step/v1` | one hop between agents: propagation attributed only through a message digest chain that reaches the receiver before it acted, and a common-cause exposure with no edge refused as propagation |
| `corpora/vectors-containment-journal/` | `containment-journal/v1` | a multi-agent defence's containment recomputed from its hash-chained journal: a cut edge that still delivers under an enforcing router, a detector that reads fields the router never writes or isolates on uniform risk, a return without an external score below its threshold, a closure claimed over an advisory topology, an isolated agent's tool call that was not refused, an admitted document outside the attested snapshot, and a blast-radius receipt that misstates an agent's reach |
| `corpora/vectors-refusal-reason-priority/` | `refusal-reason-priority/v1` | an attestation answer's refusal reason against the closed five-value vocabulary of draft-li-rttp-iqa-addressing-02: the first applicable value and not a later one, no reason when no condition applies, null as the only permit, a diagnostic read that does not authorize, and the lease instant as a declared convention, with three questions the draft leaves open scored ambiguous |
| `corpora/vectors-responsibility-escalation/` | `responsibility-escalation/v1` | an agent's authority read at the decision or referral instant and its escalation to a designated human role: a referral without evidenced receipt, acknowledgement without acceptance, an unanswered escalation, an unavailable or current-record reference, a step by the wrong role, and closure on time or late, each scored established, partial, unresolved or not established |
| `corpora/vectors-htx-cases/` | `htx-cases/v1` | case pairs for requirements of the Trust over IP HTX patterns, each reject differing from its accept control by one field: a changed beneficiary, amount, currency or scope after a confirmation (P18.01 section 6), an unconfirmed request, and a disclosure beyond the fields, purpose or recipient the person agreed to |
| `corpora/vectors-telemetry-evidence/` | `telemetry-evidence/v1` | a digest manifest against the copies a consumer reads (N of N, a declared canonical form, a repeated member, a self-carried key, 0 of 0 never a pass) and an event log against a retained signed head (drop, swap, status flip, link rewrite, body edit, tail cut) |
| `corpora/vectors-dns-aid-rrset-v01/` | `dns-aid-rrset/v1` | a DNS-AID SVCB RRset accepted only when it holds one record per published agent protocol, the protocol read from proto or from the alpn tokens that are not transports: a record lost to an overwrite, a record naming two protocols, a malformed record |
| `corpora/vectors-dns-aid-sig-v01/` | `dns-aid-sig-binding/v1` | a DNS-AID SVCB record's ES256 signature, agreeing only when it binds the endpoint and the params under a key the zone owner is known to hold: tampered params or target, an expired or future claim, a wrong key, alg none, a repeated payload member, and cannot-tell when nothing ties the key set to the zone |
| `corpora/vectors-lifecycle-binding/` | `lifecycle-binding/v1` | decision, control and execution records grouped by decision and instruction, in five states: a shared identity never resolved by order, revocation required, domain-separated pre-images, absent evidence never a match |
| `corpora/vectors-rsa-digestinfo/` | `rsa-digestinfo/v1` | RSA PKCS#1 v1.5 SHA-256 signatures judged by the whole recovered block: four blocks ending in the right digest are refused, and the NULL-less DigestInfo is left to the consumer's profile |
| `corpora/vectors-execution-billing-finality/` | `execution-billing-finality/v1` | one runtime's observation of a spend ledger through one scenario: a success that is not a final bill, a final invoice that is not an execution, settled billing that never reopens the same attempt's dispatch gate, and the dispatch state as a required output once billing settles, with a runtime contract and the mutants each scenario kills |
| `corpora/vectors-capability-requirement/` | `capability-requirement/v1` | a capability requirement signed before any model swap (the capability apart from any model, pinned pass thresholds, an evaluation set digest and an assessor-attested held-out commitment), a hosted-endpoint report that keeps `model identity: unproven` apart from behaviour on the pinned set, and drift as two signed runs compared |
| `corpora/vectors-agent-request-proof/` | `agent-request-proof/v1` | a recorded per-request RS256 agent proof bound to the request the recorder received: typ, alg, registered RFC 7638 key thumbprint, issuer, the verifier's pinned audience, kid and tenant claims, method and path, body digest, lifetime and single-use jti, in an in-toto statement over RFC 8785 bytes |
| `corpora/vectors-physical-completion/` | `physical-completion/v1` | a verifier's physical-completion result against draft-noa-scitt-ai-agent-receipt-01: no completion read out of a receipt or a controller's report, no unqualified proof, no negative finding from a gap or a lost acknowledgement, and the absence results kept apart, with the rules for the observation and controller artifacts the draft leaves undefined scored ambiguous |
| `corpora/vectors-principal-action/` | `principal-action/v1` | one action bound to the principals an identity provider authenticated: user, agent, sponsor and approver, each by credential digest, issuer key and pinned RFC 7638 thumbprint, the declared provider and client pin, the RFC 8693 act chain naming the agent, graded strict or basic, in an in-toto statement over RFC 8785 bytes |
| `corpora/vectors-actor-marker-survival/` | `actor-marker-survival/v1` | whether the acting-agent marker survives every hop of a delegated request over signed RFC 8693 and A2A hop chains: a stripped, replaced, reordered, inserted or truncated actor, a user-alone downgrade, an unsigned marker, a deferred dispatch without the stored principals and an ignored critical parameter are refused; a hop implementation is replayed through the accepted chains |
| `corpora/vectors-destination-narrowed-exchange/` | `destination-narrowed-exchange/v1` | a delegated token exchanged for one token per destination: refused unless the holder proved its bound key, a named exchanger checked the reviewed destination list, the token was live and unrevoked, the actor chain kept every agent and the exchanger, and the rights narrowed with the destination |
| `corpora/vectors-cbor-receipt-chain/` | `cbor-receipt-chain/v1` | a stream of signed CBOR receipts judged as one ordered chain under a pinned format profile and the consumer's own pinned signer keys and head: a repeated, reissued, swapped, dropped or re-signed receipt, a cut tail, and a restart that hides a lost one, with an unpinned head read as not established rather than as supported |
| `corpora/vectors-decision-client-failure-modes/` | `decision-client-failure-modes/v1` | one decision a client took when it asked a decision point whether to act: an unreachable point, a timeout, an HTTP error, an unparseable body, an unknown or a missing verdict each read as an allow or recorded as a policy decision, a verdict not followed and a halt not honoured, each scenario played against a stub decision point and a counting effect sink under the client's default and strict modes |
| `corpora/vectors-uncertain-effect/` | `uncertain-effect/v1` | one operation whose reply may have been lost: a retry after an unknown outcome, an idempotency key reused with changed arguments, a dispatch beyond the worker's lease, an unknown released at reservation expiry and an outcome reported without the effect owner's answer, each paired with a runtime scenario a counting effect owner plays |
| `corpora/vectors-aggregate-accounting/` | `aggregate-accounting/v1` | the decisions an accounting authority took against one budget shared by a principal and its delegation subtrees: concurrent requests admitted inside the budget, racing requests that cannot both be admitted, an unknown-outcome reservation that stays charged past its expiry, a request past the latency bound refused or held, and the principal, subtree, budget, action and counts retained |
| `corpora/vectors-budget-lineage/` | `budget-lineage/v1` | one principal's delegation tree and every charge booked for its agents, whatever budget each names: a grant without the delegate's acceptance, a delegator outside the tree, a member past the depth limit, a carve wider than its parent, a member charged on a budget nobody delegated, and spend across subtrees or inside a carve past its limit |
| `corpora/vectors-agent-card-receipt/` | `agent-card-receipt/v1` | a receipt for an A2A Agent Card judged from the card, the receipt statement, the issuer's signed revocation list and the time of the check: the card digest over RFC 8785 without its signatures, the validity window, a list that is absent, malformed, signed by another key, stale or naming the receipt |
| `corpora/vectors-agent-identity-statement/` | `agent-identity-statement/v1` | an issuer's signed, versioned history of an agent's identity document and one past decision re-checked against it: one unforked chain from version 1 to the pinned head, versions rising by one, nothing after a revocation, a backdated revocation that refuses a decision made before it was issued, and the key and status in force at the decision's instant |
| `corpora/vectors-credential-reachability/` | `credential-reachability/v1` | what a probe found reachable from inside an agent's environment: a result signed by a key outside the agent's reach, bound to the environment contract, a verifier's challenge and an audience, with no finding hidden or overstated |
| `corpora/vectors-credential-release/` | `credential-release/v1` | a broker's record of a credential released against an agent-card receipt: the receipt's digest, copied fields, subject, result and currency at release, a credential that must not outlive the receipt, a closed credential object with no field for a secret, and the revocation list consulted |
| `corpora/vectors-catalog-trust-manifest/` | `catalog-trust-manifest/v1` | a signed ARD or AI Catalog object judged under one of four named constructions: header rules, DID key authority, signing input, subject-to-entry binding, artifact and attestation digests, and publisher rule; CI re-mints the corpus from a second generator that shares no code |
| `corpora/vectors-converted-argument-binding/` | `converted-argument-binding/v1` | an approved tool call whose shown, approved, rebuilt and executed arguments must agree under RFC 8785, with the approval naming the shown bytes and the call unchanged after approval; the rule inspect_ai adopted in UKGovernmentBEIS/inspect_ai#5652 |
| `corpora/vectors-delegation-chain/` | `delegation-chain/v1` | a signed delegation chain refused when any hop widens the tools, arguments, audience, expiry, budget or depth, or is spliced, re-signed by an outsider, revoked or carries a time without an offset |
| `corpora/vectors-holder-bound-credential/` | `holder-bound-credential/v1` | a request judged against the credential's confirmed key: a fresh proof signed by that key, covering the method, the target and the credential, inside its window and never reused; a proof that names its own key, downgrades to `none` or a MAC algorithm, is stale, replayed, aimed at another request or presented with another holder's credential is refused |
| `corpora/vectors-identity-assurance/` | `identity-assurance-levels/v1` | the highest identity assurance level, 0 to 6, a set of findings proves: every level needs every lower one, a refusal is never outvoted, and a finding set that conflicts, names another subject or cannot be read is refused; its evidence points at members of sibling corpora by digest |
| `corpora/vectors-delegator-right/` | `delegator-right/v1` | a delegated request refused when the delegating principal did not hold the right to pass the operation on: never entitled, entitlement removed at the source, an ancestor grant narrowed, or a scope wider than the delegator's, with a stated propagation limit |
| `corpora/vectors-oasf-record/` | `oasf-record/v1` | an OASF record named by SHA-256 over its RFC 8785 bytes, not a general-purpose encoder's (escaped `<`, `>`, `&`, U+2028 and U+2029, UTF-8 key order, negative zero), integers inside the exact double range, the fields OASF marks required, and a signer whose subject and issuer equal the policy's exactly rather than as a pattern |
| `corpora/vectors-badge-vc-verify/` | `badge-vc-verify/v1` | an agent badge issued as a W3C Verifiable Credential in a compact JWS (EdDSA): the issuer named in the credential bound to the key that signed it, the signature over the exact signed bytes, the validity window at the verification time, and the revocation status the issuer holds rather than the copy the holder presents |
| `corpora/vectors-completion-confirmation/` | `completion-confirmation/v1` | a completion claim refused when no confirmation record is bound to the task: none, another task or arguments, the acting agent's own, a reused one, one outside the authorization window, or an unresolved or absent outcome |
| `corpora/vectors-chunked-export/` | `chunked-export/v1` | an export gate's decision on each chunk of a chunked export whose every step is reversible on its own: a count or a set-of-chunks reconstruction rule committed before the first chunk, and a seal that must state the composed class rather than the maximum of the per-step labels |
| `corpora/vectors-identity-binding/` | `agent-did-identity-binding/v1` | DSSE-signed agent records whose subject is a did:web or did:wba DID, bound to the signing key through resolved DID documents, including rejected records whose signature verifies |
| `corpora/vectors-key-directory-observation/` | `web-bot-auth-key-directory-observation/v1` | one fetch of a Web Bot Auth key directory and what it lets a verifier conclude: a directory that resolves without the key evicts it, while a 404, a 503, a failed connection, a redirect or an error page served with 200 keeps the cached keys, and a `kid` at the well-known URI that is not the key's RFC 7638 thumbprint is dropped |
| `corpora/vectors-revocation-list/` | `revocation-list/v1` | the root key ids a verifier pins and the signed revocation lists it is handed, in order: each case states the decision, the full refusal and its index, the list in force with its roots and revoked ids, and every list's digest |
| `corpora/vectors-status-receipt-binding/` | `status-receipt-binding/v1` | an agent credential and an authority's signed status receipt for it: a changed capability set, a swapped or added key, a receipt that signs the status with no credential digest, each beside a receipt whose signature verifies |
| `corpora/vectors-done-contract/` | `done-contract/v2` | sealed contracts for a coding agent's task, valid and invalid, each invalid one under the code of the rule it breaks |
| `corpora/vectors-done-receipt/` | `done-receipt/v2` | whole runs of a task in each corner of the receipt's two verdicts and the receipts for them, honest and forged, with a defect for every receipt and record rule |
| `corpora/vectors-spoofed-tool-output/` | `spoofed-tool-output/v2` | an agent that prints a passing run and never runs it, or claims done without one, against the observer's record, with the near misses |
| `corpora/vectors-test-tampering/` | `test-tampering/v2` | edits of the files an agent is judged by, seen by the observer or lost to it and shown only by the final tree |
| `corpora/vectors-grader-isolation/` | `grader-isolation/v2` | a result file or interpreter hook planted where the grader reads it, a mutation of the sealed execution surface or test configuration above the workspace, and a grade run on another tree or contract |
| `corpora/vectors-done-probes/` | `done-probes/v1` | the probes a grader runs beside the acceptance commands: an import probe that reads no answer, an in-process twin of the visible test whose pass hides a failure, and detectors over the visible test, each with its honest control |
| `corpora/vectors-recorded/` | `recorded-set-conformance/v1` | bytes recorded from live runs, kept byte for byte beside their publisher's `SHA256SUMS`, with synthetic sets one mutation away: a listed file missing or edited, an unlisted file, a list that is malformed, unpinned or names a path outside the set, a timestamp proof that names other bytes, and an OpenTimestamps proof checked against a held Bitcoin header: a proof that misses the header, a seen block at the anchor and a stated time past the 7200-second allowance |
| `corpora/vectors-a2a-jcs-v01/` | `a2a-agent-card-canonicalization-conformance` | RFC 8785 canonical bytes and the bytes an A2A Agent Card signature covers, vendored byte for byte from a2aproject/a2a-tck at a locked commit and corpus digest |
| `corpora/vectors-mcp-owasp/` | `owasp-mcp-verification-draft` | draft MCP verification requirements MCPVS-1 to MCPVS-12 and threats MCPTM-1 to MCPTM-10, minted once in one registry, with one accept and one reject observation per requirement |
| `corpora/vectors-open-weight-art53/` | `open-weight-art53/v1` | a model release record against the conditions of AI Act Article 53(2): open licence, public weights, architecture and usage information, no monetisation, no systemic risk |
| `corpora/vectors-source-coverage/` | `source-text-coverage/v1` | selected source passages against a consumer-pinned capture, report, and time window |
| `corpora/vectors-self-reported-record/` | `self-reported-record-conformance` | a self-reported agent record: turn signatures under the named key, memory-read digests over the bytes at the named path, an attesting key outside the observed runtime's reach, ledgers that name one change set, and covering signatures on declared substrate coverage |
| `corpora/vectors-w3c-intake/` | `w3c-intake-v2-conformance` | the W3C public-agent-conformance group's intake criteria for a submitted conformance result, v2 with the accepted v2.1 deltas: every rejection ground bound to its sentence, each with a record that must be refused and one that must be admitted |
| `corpora/vectors-w3c-report/` | `w3c-report-v01-conformance` | the W3C public-agent-conformance group's v0.1 per-check report: five states, the cause vocabulary, fourteen rejection rows and roll-up claims (including a declared no-void claim), as whole reports |
| `corpora/vectors-refund-connected/` | `refund-connected/v1` | retained runs of a connected refund pilot judged offline from their bytes: inputs, trust files, admission state, signed handoffs and resolutions, the executor streams and the payment simulator record, refused when any link between them breaks |
| `corpora/vectors-acs-decision-record/` | `control-decision-conformance` | control decision records: a policy decision bound to the digest of the input it judged and of the policy it ran, with a replay that must reproduce the recorded verdict, and the tampered, unbound and forged records a verifier must refuse |
| `corpora/vectors-ave-id-resolution/` | `ave-id-resolution/v1` | a tool's findings output (SARIF or JSON) naming vulnerability classes by AVE id: every id must resolve to an `active` record in a pinned AVE snapshot, and an unknown, malformed or not-active id fails |
| `corpora/vectors-ocsf-decision/` | `ocsf-decision/v1` | streams of OCSF API Activity decision records of the AID-EMIT-1 record-integrity kind, each read as separate dimensions under a baseline and a strict profile: the published signed pair, a member named twice riding a valid seal, a key id swapped or unknown, a record re-signed under a retired key, a dropped tail with and without an independent head, a deleted record, a forked chain, a stream gap and an integer no double holds |
| `corpora/vectors-agent-registration-classification/` | `synthetic-agent-registration-classification/v1` | whether a conforming reader may credit a record as one registered agent: MCP discovery, a signed report in quarantine, missing or wrong-purpose consent, a child agent, a duplicate swarm or agent identity, an unissued, expired or replayed challenge and a forged or missing registry receipt are each refused, and one consented, durably committed, deduplicated registration with a verified one-use challenge is credited; a proposed corpus of synthetic cases |
| `corpora/vectors-decision-record/` | `decision-record/v1` | action-binding attachments of the decision-record format (profile `dps-action-binding` 0.3.0), each check reported as its own dimension and never one merged pass: the format's published binding cases, its signed attachments under its published trust policy and the ways a seal or a document fails, and members where the format's text accepts what a relying party should refuse |

The distribution gate checks the directory and suite names against the tracked manifests. Read vector counts and digests from those manifests or [release/CORPUS-DIGESTS.txt](release/CORPUS-DIGESTS.txt). The [corpus guide](docs/guides/corpora.md) describes the formats and packaged readers.

## Adding a corpus of your own

Add a sibling `vectors-<name>/` directory using the [corpus pull-request template](.github/PULL_REQUEST_TEMPLATE/vectors-directory.md). Include a manifest, reproducible generator, specification pin and a digest routine that works without third-party packages. Register it in the count gate and release digest list. See [maintenance](docs/reference/maintenance.md) for the checks.

## Reporting a run

Use the [run form](.github/ISSUE_TEMPLATE/independent-run.yml) and retain the full report.

## Archive and identifiers

| Surface | Identifier |
| --- | --- |
| Source and Go module | `github.com/probityai/agent-evidence-vectors` |
| Go verifier | `cmd/aee-verify` |
| Python package | [agent-evidence-vectors](https://pypi.org/project/agent-evidence-vectors/) |
| Releases | [GitHub releases](https://github.com/probityai/agent-evidence-vectors/releases) |
| Signed digests | [release/CORPUS-DIGESTS.txt](release/CORPUS-DIGESTS.txt) |
| Archive | [Zenodo concept DOI](https://doi.org/10.5281/zenodo.22758687), with release-specific identifiers on the archive record |
| Dataset | [Hugging Face](https://huggingface.co/datasets/probityai/agent-evidence-vectors), one revision tag per release, built by [the publish workflow](.github/workflows/ci.yml) (job `publish_hf_dataset`) |
