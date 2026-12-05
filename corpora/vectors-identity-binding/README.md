# Agent DID identity-binding vectors

Cases for `agent-did-identity-binding/v1`: a DSSE-signed agent record whose
subject is a `did:web` or `did:wba` DID, the DID documents a resolver would
return for it, and the decision a verifier must reach. The expected decision and
reason for every case are in `MANIFEST.json`.

[![Checked with Probity](https://img.shields.io/badge/checked-with_Probity-blue?style=flat-square&logo=data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACAAAAAgCAMAAABEpIrGAAAAkFBMVEX8%2B%2Bzr5NPgyrfKyLnSq5Wzo4tWltqRkZI2kPU1kvk1j%2FMwkPgzjfI2jO80jO40jO3MdWOZc1SLblN1aFxxXFJzVDY2i%2B40i%2B00i%2Bw0i%2Bs0ius1iOZAapwugNYtdbUqaq0qV4tkRzJXOB47Oz43JRkjNEYiHBwlFxIfFxMcEg0XEQ0WEAwXDAUWCAEOCQcJAgCa503RAAAB3klEQVR42rWT2ZacIBCGceHYoN240SK2Crig4vL%2BbxfszJyZTmaSm6S4rI9a%2FwK3vxj41wDj5E9AwS%2Foxjn7DmARqgVHCBHyJcBxJeZtEG2Nv4hAGEPXYVumddvWAbFfgJJECDfDukxa63ldmw%2FiCTCEK%2BteFzNbQI%2BbQPwzwKJGjNO2LMacxNqK1wgcNfO2mqfbHMs8NEkeXT8AjurRTKfbMlqOa5vFyc8cZclu4PSvWptlPlOMeb4PsQu78MoYQWFIwKUet0nPZl%2FMki1H3x%2FKd1PVhhdkS2tDgM7m9bR3XX8EXtYde59SSVVXNx2NMwuIbbGl74HUu%2BcFXrArSpXqlVSpGz8sUG%2FjoCej1RHA6ZAgl1SmUvVUQjduEGDIdt0MxuwjCHYNAZSwT1IbhaZ%2BFt7BrUAXbguxnx3gZ9AJVJLal0hKaYv4OShGbu249Z4F4jhQ1PcpTUYLDBF5WxZB9dBB14O%2Bm6eu48QQpjBXIizf113iS9sF0LYxZMD1PODbVvtznu96sGOrWyFEiwQEwHNcC8gaF58UxfG1qiqMqzx2AACJ0i0qXyRXEIwjwnD1SBOYdKJ%2B7vxF1eRUaxGF9ePRVgiX3xxOccdhiK5v6v%2Fysgp2Z%2BR%2F3ebv9gP5RU8tSdZhDwAAAABJRU5ErkJggg%3D%3D)](https://github.com/probityai/probity)

A signature tells a verifier that some key signed the bytes. It does not tell
it that the key belongs to the DID the record is about. The column headed
"signature verifies" is the point of the corpus: several rejected records carry
a signature that verifies under the key the envelope names, and only the
binding between that key and the subject DID refuses them.

A verifier reaches one of three decisions. `verified` and `rejected` say the
inputs settle the binding one way or the other. `not_established` says they do
not: the DID document is not supplied, the verifier states no time at which it
can prove the record existed, or the DID history was last observed before that
time. A check that cannot run is never read as a refutation, and never hides one
either: a record that fails a check the inputs still allow is `rejected` even
when another check could not run.

| Case | Method | Signature verifies | Expected |
| --- | --- | --- | --- |
| web-verified | did:web | yes | verified, `subject_bound` |
| wba-verified | did:wba | yes | verified, `subject_bound` |
| web-signed-before-rotation | did:web | yes | verified, `subject_bound` (proven in April, before the June rotation) |
| key-not-in-authentication | did:web | yes | rejected, `key_not_authorized` |
| key-absent-from-document | did:web | no | rejected, `key_not_authorized` |
| did-unresolvable | did:wba | no | not_established, `did_unresolvable` |
| web-key-rotated-out | did:web | yes | rejected, `key_rotated_out` |
| wba-deactivated-before-signing | did:wba | yes | rejected, `key_rotated_out` |
| subject-swap | did:web | yes | rejected, `signer_not_subject` |
| did-malformed | did:wba | no | rejected, `did_malformed` |
| wba-fingerprint-mismatch | did:wba | yes | rejected, `binding_fingerprint_mismatch` |
| payload-altered | did:web | no | rejected, `signature_invalid` |
| web-backdated-after-rotation | did:web | yes | rejected, `key_rotated_out` |
| wba-deactivated-after-signing | did:wba | yes | rejected, `key_rotated_out` |
| web-signing-time-unproven | did:web | yes | not_established, `signing_time_unproven` |
| web-proven-at-signing | did:web | yes | verified, `subject_bound` (proven at the instant it says it was signed) |
| web-forward-dated | did:web | yes | rejected, `signed_after_proven` |
| web-history-observed-before-transfer | did:web | yes | not_established, `history_unobserved` |
| web-history-observed-unstated | did:web | yes | not_established, `history_unobserved` |
| web-history-observed-at-proof | did:web | yes | verified, `subject_bound` |
| unresolvable-signer-not-subject | did:web | no | rejected, `signer_not_subject` |
| unresolvable-signed-after-proven | did:wba | no | rejected, `signed_after_proven` |
| unobserved-key-rotated-out | did:web | yes | rejected, `key_rotated_out` |
| unproven-time-key-not-authorized | did:web | yes | rejected, `key_not_authorized` |
| unobserved-payload-altered | did:web | no | rejected, `signature_invalid` |
| web-key-removed-after-proof | did:web | yes | verified, `subject_bound` (a version after the proof is never read) |
| web-key-malformed-after-proof | did:web | yes | verified, `subject_bound` |
| web-key-replaced-after-proof | did:web | yes | verified, `subject_bound` |
| web-key-removed-before-signing | did:web | no | rejected, `signature_invalid` (an older key never stands in) |
| web-key-replaced-before-proof | did:web | no | rejected, `key_rotated_out` (the key changed before the proof) |
| web-key-history-newest-first | did:web | no | rejected, `key_rotated_out` (the history listed newest first) |
| web-key-removed-history-newest-first | did:web | no | rejected, `signature_invalid` |
| web-key-replaced-signed-with-new-backdated | did:web | yes | rejected, `key_rotated_out` (signed with the April key, dated March) |
| web-key-replaced-signed-with-new-after | did:web | yes | verified, `subject_bound` |
| web-key-replaced-at-proof | did:web | no | rejected, `key_rotated_out` (the key changed at the instant of the proof) |
| web-key-reencoded-before-proof | did:web | yes | verified, `subject_bound` (the same key written as a Multikey) |
| unproven-time-key-replaced-since | did:web | no | rejected, `signature_invalid` |
| unproven-time-signed-with-later-key | did:web | yes | not_established, `signing_time_unproven` |
| web-key-identity-point | did:web | no | rejected, `signature_invalid` (a small-order key) |
| web-key-noncanonical-identity | did:web | no | rejected, `signature_invalid` (y = 1 + p) |
| web-key-negative-zero-identity | did:web | no | rejected, `signature_invalid` (x = 0 with the sign bit) |
| web-key-order-8 | did:web | no | rejected, `signature_invalid` (a point of order 8) |
| wba-key-identity-point | did:wba | no | rejected, `binding_fingerprint_mismatch` (the `e1_` segment names the identity point) |

`signedAt` is the signer's word. Four cases hold a signature that a reader
judging the key only at `signedAt` accepts: a record that says it was signed in
March, before the June rotation or deactivation, but that the verifier can first
prove existed in July cannot be told apart from one its holder backdated after
losing the key. Four of the last five cases pair a check that cannot run with
a later refutation the inputs still carry; a reader that stops at the first
check it cannot decide answers `not_established` where the record is
`rejected`. The fifth, `unresolvable-signer-not-subject`, pins that a
refutation earlier in the order than the check that cannot run still decides.

## What a case holds

- `envelope.json`: a DSSE envelope with payload type
  `application/vnd.agent-evidence.agent-record+json`. The payload is the
  RFC 8785 form of `{"signedAt", "statement", "subject": {"id"}}`; the
  signature's `keyid` is a DID URL naming the signing key.
- `did-*.json`: one resolution fixture per DID, `{"did", "observedAt",
  "versions": [...]}`, each version a `didDocument` and its
  `didDocumentMetadata.updated`. The version in effect at `signedAt` is the
  latest one updated at or before it. `observedAt` is the last time the
  resolver read the DID's current document: the history is evidence only up
  to then. A did:web DID is only as stable as its domain, and a domain that
  passes to another registrant publishes no new version, so a record signed
  after that by the former holder's key is invisible in a history observed
  before it. A resolver that reads no document at all (the domain now serves none)
  records that as a deactivated version at the time it read.
- `case.json`: maps each DID to its fixture (a DID with no entry does not
  resolve), and states `provenAt`: the earliest time the verifier itself can
  prove the record existed, from a transparency-log inclusion or a timestamp
  it checked, or else its own clock when it decides.

The did:wba documents follow the did:wba method specification of the Agent
Network Protocol,
[`03-did-wba-method-design-specification.md`](https://github.com/agent-network-protocol/AgentNetworkProtocol/blob/c6a467b4e690137d237d8068f2c60b48955dbaf6/03-did-wba-method-design-specification.md)
at commit `c6a467b4e690137d237d8068f2c60b48955dbaf6`: the binding key is an
Ed25519 `Multikey` under `authentication` and `assertionMethod`, a path DID
ends in `e1_` followed by the RFC 7638 thumbprint of that key (Section 2.2.2),
and a DID superseded by a key change keeps its document with `deactivated` and
`successorDid` (Section 2.5). The did:web documents carry `JsonWebKey`
methods, so a verifier must read both key forms.

## The checks, in order

A verifier runs nine checks and gives each one of the five check statuses
`verified`, `failed`, `not_checked`, `unavailable` and `not_supported`. A check
that holds vacuously, such as the binding fingerprint of a did:web DID, is
`verified`. `MANIFEST.json` lists every check's status for every case under
`checks`; the packaged reference reader and the Go reader both reproduce it.

| # | Check | Failed | Unavailable |
| --- | --- | --- | --- |
| 1 | `did_syntax`: the subject DID and the signer DID are well formed did:web or did:wba strings; a did:wba path DID must end in its `e1_` segment | `did_malformed` | |
| 2 | `signer_is_subject`: the DID the signing key belongs to is the record's subject | `signer_not_subject` | |
| 3 | `resolution`: a resolution fixture exists for that DID | | `did_unresolvable` |
| 4 | `signing_time`: the case states `provenAt`, and `signedAt` is not later than it | `signed_after_proven` | `signing_time_unproven` |
| 5 | `history_observed`: the fixture states `observedAt`, and it is not earlier than `provenAt` | | `history_unobserved` |
| 6 | `binding_fingerprint`: for a did:wba path DID, the `e1_` segment is the thumbprint of an Ed25519 `Multikey` the document authorises for authentication | `binding_fingerprint_mismatch` | |
| 7 | `key_held`: every version in effect from signing through `provenAt` still authorises `keyid`, gives it the same key material as the version in effect at signing (compared as decoded bytes), and is not deactivated, where a version at or before signing authorised it | `key_rotated_out` | |
| 8 | `key_authorized`: the version in effect at signing lists `keyid` under `authentication` or `assertionMethod` | `key_not_authorized` | |
| 9 | `signature`: the DSSE signature verifies under the key `keyid` names in the newest version that names it and took effect no later than `provenAt` (any version without `provenAt`) | `signature_invalid` | |

Checks 5 to 9 read the DID document, so without a resolution fixture they are
`not_checked`. Check 5 is `not_checked` without `provenAt`, and check 7 is
`not_checked` without `provenAt` unless the history already refutes it. Every
other check runs on what the inputs allow. The decision follows from the
statuses, and the order is part of the contract:

1. Any check `failed`: `rejected`, with the failed reason of the first failed
   check.
2. Otherwise any check `unavailable`: `not_established`, with the unavailable
   reason of the first such check.
3. Otherwise `verified`, with reason `subject_bound`.

One reason never stands for two decisions.

## Rules every reader shares

Both readers apply four more rules, and `corpusreaders/testdata/reader-byte-probes.json`
holds both to the same rows:

- An instant is RFC 3339 with seconds and a zone, matching one pattern exactly
  (`instantPattern` in the table): offset hours 00 to 23 and minutes 00 to 59. A
  parser that reads `+00:60` as `+01:00` gives a decision where another gives none.
- An Ed25519 public key is accepted only when it is canonical (y below p, and no
  sign bit on x = 0) and is not one of the eight points of small order. A
  signature with R the identity and s = 0 verifies under every small-order key
  with no private key at all, and one widely used library accepts non-canonical
  keys another refuses. The rule is applied where the key is decoded, so a
  refused key is no key for the fingerprint, for `key_held` and for the
  signature alike.
- A resolution's versions are ordered by `updated` as instants; the order the
  fixture lists them in decides nothing, and two versions at one instant (one
  time written in two offsets is one instant) are input with no decision. A DID
  document that defines one verification-method id twice is likewise input with
  no decision.
- Every file is read only when it is a regular file, opened without blocking. A
  FIFO, a device or a directory at the resolution fixture's name is not there
  (`did_unresolvable`); at `case.json` or the envelope's name it is input with no
  decision.

## Running it

The package judges the corpus with its own reader:

```sh
pip install agent-evidence-vectors
agent-evidence-vectors --corpus vectors-identity-binding
```

A verifier under test takes `case.json --json`, prints one JSON object carrying
`decision` and `reason`, and exits 0 for `verified`, 1 for `rejected` and 2 for
`not_established`, the codes the vocabulary term
`evaluation_claim.verification_decision` gives accepted, rejected and
indeterminate. Input it cannot read (a time outside RFC 3339 with seconds and a
zone, a repeated member, a file named outside the case directory) also exits 2,
with no decision on stdout:

```sh
agent-evidence-vectors --corpus vectors-identity-binding --verifier './verifier'
python3 vectors-identity-binding/check_vectors.py --verifier './verifier'
```

`aee-verify vectors-identity-binding` judges the same cases with the Go reader.
Regenerate the cases with `python3 vectors-identity-binding/gen_vectors.py`.
The keys are Ed25519 seeds derived from published labels in the generator, so
anyone can rebuild every signature; they protect nothing.

The decision is over the inputs as given. The resolution fixtures and
`provenAt` are what the caller supplies, and their authenticity is the caller's
to establish: passing these cases does not establish that the verifier's
`provenAt` is itself true (that is the timestamp or log the verifier trusts),
or that a resolver fetched the document it returned from the host the DID
names. A suspension or rotation after `provenAt` is outside what this corpus
judges: the binding is judged over the span from signing to proof, not at the
moment a relying party acts on the record.
