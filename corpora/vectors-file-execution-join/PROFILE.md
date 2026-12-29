# File execution join profile

This proposed test profile covers a single synthetic file write. It applies
[the producer's execution-join-ref v1.5 rules](https://github.com/giskard09/argentum-core/blob/8d0ffd4ff5b470a37ce4d1861835cd010da4dd3b/docs/spec/execution-join-ref-v1.md)
to the cases in [Vectors #350](https://github.com/probityai/agent-evidence-vectors/issues/350).
This repository proposes the profile and the synthetic records. The manifest
uses `file-execution-join/v1` as the contract identifier. Its `predicateType`
is null because the record stands alone, outside any in-toto statement.
The containing record, raw evidence fields and output labels below are local
test conventions. A verdict checks a supplied relationship. It proves neither
the occurrence of a real write nor the independence of the observer.

## A. Retained evidence

Each record holds the original and effective requests and their action
preimages, the original decision, an optional effective decision, an attempt
and its result. Each envelope reference is lower-case SHA-256 of the matching
canonical preimage. Keys are fixed ASCII strings, numbers are nonnegative safe
integers, and JSON text is UTF-8. Use RFC 8785 within that subset. Refuse
duplicate keys, floats, invalid shapes and unsupported profile or byte rules.

A request contains an absolute path, tool `write_file` and lower-case hex
payload. Its canonical bytes determine `input_hash`. Both actions retain
actor and scope. An attempt names the original action. A completed result
names this attempt and hashes the retained committed bytes. This profile
uses the default raw byte rule. A failed reference recomputation yields
`DIGEST_MISMATCH`. Malformed records and broken links cannot establish a
valid original join. Optional proofs, cross-record uniqueness, time-varying
authority, authorization of the policy itself and alternate byte rules are
outside this profile.

## B. Covering decision

Keep the original permit and any rewrite visible. Invariant 6 requires a
decision covering the effective action. This profile requires a permit
no later than dispatch, measured in milliseconds. The original permit suffices
only if the actions have the same reference. Otherwise require a separate
permit naming the new reference. Denial, deferral, a late or missing permit,
or one for another action yields `EFFECTIVE_CALL_REBINDING_FAILED`.
The committed bytes must match the dispatched payload.

## C. Observation

After a successful original join, an absent observation is exempt under
invariant 7. Return `unobserved`. A supplied observation carries its own
reference and preimage, raw bytes and target. Reject an invalid reference,
a different result or path, a missing observer, a non-later time or a hash
inconsistent with the retained observation. These local evidence checks
yield `invalid` for the observation while preserving the original join.
Compare bytes only on a comparable observation. Matching hashes give
`same`. Different hashes give `different` and `POST_COMMIT_DIVERGENCE`.
The latter rejects a claim of continued consistency and leaves the original
join authorized.

## D. Comparison

Report all four fields. The aggregate `decision` is `allow` only when the
original join passes and any supplied observation matches. Otherwise it is
`deny`. The `reason` is the first applicable native code, or a local
evidence error named in the manifest. The `join` is `authorized`,
`unauthorized` or `unverified`. The `later` finding is `unassessed`
when the join fails, otherwise one of the findings in C. A missing
observation can never establish a matching later state.
