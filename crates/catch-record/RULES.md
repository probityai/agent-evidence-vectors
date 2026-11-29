# Signed catch-record envelope: the rules

Rule set `catch-record-rules/1`. This file is normative for the `catch-record` crate and for every binding of it.
The vectors in `vectors/rule-vectors.json` exercise every rule; each binding runs all of them.

A catch-record is a DSSE envelope whose payload is the RFC 8785 canonical form of one JSON record, signed with
ed25519 under the payload type `application/vnd.probity.catch-record.v2+json`. A reader receives the envelope's text
and one pinned ed25519 public key. It applies the layers below in the order written and refuses at the first failure,
naming the rule. These rules decide whether the signed bytes are an authentic catch-record payload. Whether that
payload is a valid record of its kind (required members, unknown members, formats, vocabulary) is the record schema's
question and is not answered here.

No envelope a conforming producer writes is refused by any rule below. A producer writes one signature, printable-ASCII
member names, at most one level of nesting inside the record, and no `null`.

## Order

E2, E1, E4, E3, then the payload layers. Within the payload: the single parse (whichever of P1, P3, P4, P5 or P6 it
meets first in document order), then P2, then a pre-order walk for P4 (`null`) and N1, then P3 (canonical bytes).
The order follows data dependency: the type is read from the parsed text, a signature is checked only after its
base64 is decoded, and the payload is read only after the signature holds.

## E: the envelope

- **E2. One strict DSSE envelope.** The text is at most 1 MiB of strict UTF-8 holding exactly one JSON object, with
  only JSON whitespace (space, tab, line feed, carriage return) around it. No object repeats a member name, compared
  after JSON string decoding, so `"payloadType"` and `"payload\u0054ype"` are one name. No string holds a lone
  surrogate or a raw control character. Nesting is at most three levels. The object has exactly the members `payload`
  (a string), `payloadType` (a string) and `signatures`, and no other: an envelope-level `batchRoot` or any extension
  member is refused. `signatures` is an array of 1 to 1024 entries. Each entry is an object with a string `sig` and,
  optionally, a `keyid` that is a string or `null`, and no other member. Member names match exactly; nothing is folded.
- **E1. The type.** `payloadType`, after JSON string decoding, equals `application/vnd.probity.catch-record.v2+json`
  exactly.
- **E4. One base64 spelling.** `payload` and the `sig` of every entry are standard base64 (RFC 4648 section 4) in
  their canonical form: the standard alphabet, padded to a whole quad, no whitespace or line break, zero spare bits.
  A text that decodes to the same bytes through any other spelling is refused. A malformed entry refuses the envelope
  even when it is not `signatures[0]`.
- **E3. The signature.** Only `signatures[0]` counts. Its `sig` decodes to exactly 64 bytes, and it verifies under the
  pinned key, with strict ed25519 verification (RFC 8032 section 5.1.7, with S required to be below the group order L
  and a small-order key refused), over `PAE(payloadType, payload_bytes)` (the DSSE v1 pre-authentication encoding of
  the decoded type and the decoded payload). No other entry can make the envelope pass. `keyid` is never consulted.

## P: the payload bytes

- **P1.** The payload is UTF-8, and every string holds Unicode scalar values only, raw or escaped: an escaped lone
  surrogate (`\ud800`) and an invalid UTF-8 byte are refused.
- **P2.** The payload is one JSON object.
- **P3.** The payload bytes equal the RFC 8785 serialization of their own parse, byte for byte. This fixes every
  accepted lexical form: no whitespace, members in UTF-16 code-unit order, no repeated member, the RFC 8785 string
  escapes only (the short forms, lower-case `\u00xx` for U+0000 to U+001F except the short forms, everything else
  raw, U+007F and U+2028 included), integers in plain decimal, nothing after the object.
  The walk for N1 runs first, so every name P3 orders is ASCII, where UTF-16 code-unit order and code-point
  order agree.
- **P4.** Every value is a string, an integer, a boolean, an array or an object. `null` and any number with a fraction
  or exponent are refused at every depth. `1.0` and `1e2` are refused, though their values are integers.
- **P5.** Every integer has magnitude at most 2^53 - 1 (9007199254740991). 2^53 and -(2^53) are refused.
- **P6.** The payload object is depth 1. A member's value may be an array or an object (depth 2) whose elements or
  member values are strings, integers or booleans. Any array or object at depth 3 is refused, empty or not.

## N: member names

- **N1.** Every member name, at every depth, is printable ASCII (U+0020 to U+007E). U+017F, U+212A, U+00A0, any
  non-BMP character, a control character and U+007F in a name are refused. Non-ASCII characters in string values are
  allowed.
- **N2.** A reader reads a field by its exact member name and never folds case or Unicode onto a field name. The
  crate returns the authenticated bytes; the caller's decoder must keep this rule (Go's `encoding/json`, for one,
  folds case and does not).

## Replay and malleability

E4 and strict verification in E3 make one signed envelope have one accepted text for its signature and payload, so
signatures are not malleable. They do not make a signature unique per payload, and they do not stop a replay: a
consumer that needs single use keys it on a digest of the authenticated payload bytes with a domain separator and the
record's own identity, never on the signature bytes.

## Results a binding must keep

A success returns the exact signed payload bytes and the rule-set version `catch-record-rules/1`. A refusal returns the
rule identifier (`E1` to `N1`) and the version. An operational failure of a binding (a runtime that will not start, a
trap, an out-of-memory, an artifact whose digest does not match) is neither: it is an error the caller must treat as
"not verified" and must never read as an accept or as an empty result.
