# Proposed text for draft-gilda-audit-agent-audit-record-05: what a key set establishes about the delegation root

Change text for the next revision of Sections 4.7, 4.7.1 and 5.2. A delegation-root element records
the certification path or key set the chain verifier held at decision time. A certification path
names the party the root key was issued to and the signature algorithm of each certificate on it. A
key set whose keys carry no certificate gives the key and the curve its JWK names, and names no
party, so it records that the verifier held a key and nothing about what bound that key to a party.

Proposed text for Section 4.7, after the sentence on the delegation-root element:

> A delegation-root element that is a key set records the key the chain verifier held and the
> curve that key's JWK names. It names no party, and a verifier MUST NOT read it as binding the
> root key to one.

Proposed text for Section 4.7.1, in place of "and derives from the material the algorithm the
chain's root rested on (vector R13)":

> and reports the algorithm the chain's root rested on (vector R13). For an element whose
> mediaType is application/jwk-set+json, the material is a JWK Set [RFC7517], and the algorithm the
> verifier reports is the value of the "crv" member of its keys, exactly as the key carries it:
> "Ed25519" or "Ed448" for a key whose "kty" is "OKP" [RFC8037], and "P-256", "P-384" or "P-521"
> for a key whose "kty" is "EC" [RFC7518]. The verifier MUST NOT report in its place the key's
> "alg" member, a JOSE algorithm identifier such as "EdDSA" or "ES256", or a name composed from the
> key type and the curve such as "ECDSA-P-256" (vectors R13 and R25). Such material makes the entry
> malformed when it is not a JWK Set, when its "keys" array holds no key (vector R28), when it
> holds a key whose "kty" and "crv" are not one of the five pairs above (vector R26), or when its
> keys name more than one curve (vector R27), and the root is then not established.

Proposed text for Section 4.7.1, after the sentence that establishes the delegation root:

> Beside the root's result the verifier reports the root key's JWK thumbprint [RFC7638] where the
> key set holds one key, and the binding of that key to a party. For a key set the binding is not
> established, whether or not its digest equals delegation.rootDigest, and the verifier MUST NOT
> report it as a pass (vectors R13 and R25).

Proposed text for Section 5.2, in place of "from which a later reader derives the algorithm the
chain's root rested on, as it derives the algorithm of the record's own signing key":

> from which a later reader derives the algorithm the chain's root rested on as Section 4.7.1
> states it

In the corpus the reported algorithm is the member `algorithm` of `delegationRoot` in a retained
member's dating result: `expected.dating.delegationRoot.algorithm` in the manifest entry, and
`dating.delegationRoot.algorithm` in a verifier's answer, which the scoring compares wherever the
entry declares it. `R13` declares `Ed25519` and `R25` declares `P-256`, and both did so at v0.40.0;
this text states the rule those members already apply, and changes neither.

The members that test this text are `R25` to `R28`. `R25` is `R13` with the root a key set holding
one P-256 key and no certificate. The record is valid, the root is established with `algorithm`
`P-256`, the manifest carries the key's thumbprint, and the binding is `not-established`. `R13`
keeps its published verdict and result, with `algorithm` `Ed25519`, and now declares the same
binding. A verifier that reports the binding established for either member disagrees with the
corpus; a verifier that omits the binding is read as reporting it not established. A verifier that
reports `ECDSA-P-256`, `ES256` or `EdDSA` as the algorithm disagrees with the corpus on that member.

`R26`, `R27` and `R28` are `R13` with a root key set whose digest equals `delegation.rootDigest`
but which names no single curve of the five: one X25519 key, a curve for key agreement and not for
signatures (`R26`); one Ed25519 key beside one P-256 key (`R27`); and no key at all (`R28`). In each
the record is valid, the entry is malformed (`entry-delegation-root-unreadable`), and the root is
not established.

The case was raised on the WIMSE list on 23 October 2026 by Rafael Asor, as a third vector beside
`R13` (root carried) and `R14` (root omitted), and V.K. Uppalapati asked that the verdict be stated
in the element's definition rather than only in a vector, because an implementer who sees a
populated field will otherwise read it as a pass. The member that completes the set is a
delegation-root element holding a certification path that names the party, whose binding a
verifier establishes by validating the path; it is not yet in the corpus.

The name of the algorithm was raised by Konrad Gruszka on 4 December 2026. His verifier, written
from the earlier proposed text, reported `ECDSA-P-256` for `R25` at v0.40.0. That text said only
that a key set records the key's "algorithm family", which allows that answer as well as the
corpus's `P-256`, so the disagreement showed a gap in the text and not a fault in his verifier.
