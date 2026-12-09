# agent_identity

The `agent_identity` section names the closed values agent identity records carry about the agent's own standing, and the rule a reader applies to re-check each one. Every value is derived or re-checked by the reader from members it already verifies; a value a record merely states is never taken as attested. Each term starts `proposed`, with no issuer.

## `lifecycle_event`

What happened to an agent identity's standing, derived from an agent identity statement history and from revocation list entries. The values are `suspended`, `reinstated` and `revoked`. A revocation list is monotone, so suspension and reinstatement exist only as history transitions, and `revoked` is final. A repeated revocation of one subject yields one event and no new list entry, and an invalid history is refused rather than read as no events.

## `signature_profile`

Which signatures a DSSE envelope must carry for a consumer to accept it: `ed25519`, or `ed25519+ml-dsa-65` (an Ed25519 and an ML-DSA-65 signature over the same pre-authentication encoding, under one pinned key pair). The profile comes from the consumer's policy, never from the envelope. Under the hybrid profile a missing signature leaves the result not established, an invalid one reports its check failed, an algorithm a reader cannot run reports `not_supported`, and a key pinned both in a pair and alone is refused.

## `authorization_mode`

Under whose authority an agent acted on one call, recomputed from the verified principals: `user_delegated`, `approval_gated` or `standing_grant`. A stated value that differs from the derived one is contradicted. Any other combination has no value and is not established; no value claims a person was present.

## `record_audience`

The parties a tool-call record was made for, a sorted list of distinct https origins or 64-character hex key ids in one spelling each. A verifier pins its own id; a record made for someone else is contradicted, a record without the member is refused at shape, and a record audience outside a grant's audience constraint is refused.

## `runtime_change_class`

How far a new instance's runtime differs from the agent's previous instance, derived from two host-issued certificates: `none`, `minor` (toolset or policy digest), `major` (model version) or `architecture` (provider or model family, or a move to or from undeclared). A `major` or `architecture` change resets standing. A stated class below the derived one is refused.

## `owner_check_kind`

The kind of owner check a provider ran: `domain`, `github` or `email`, each with one comparison rule. A check counts at an action only when `firstVerifiedAt <= at < expiresAt`; a last-read time is never a verification time. A `github` check binds on the instance host and the numeric account id, never the login. An absent, expired or later check leaves ownership not established, never contradicted. The conformance cases are the `vectors-owner-checks` corpus of agent-evidence-vectors.
