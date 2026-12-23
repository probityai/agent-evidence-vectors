# Claim-evidence vectors

Cases for `claim-evidence/v1`: does a verifier judge each claim of a record on that claim's
own evidence? A valid signature says who wrote a record. It does not say which call the
record answers, and a missing record for one claim says nothing about the others. A verifier
that checks signatures alone accepts two replies filed under each other's requests, and one
that returns a single merged verdict throws away every claim that still holds.

[![Checked with Probity](https://img.shields.io/badge/checked-with_Probity-blue?style=flat-square&logo=data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACAAAAAgCAMAAABEpIrGAAAAkFBMVEX8%2B%2Bzr5NPgyrfKyLnSq5Wzo4tWltqRkZI2kPU1kvk1j%2FMwkPgzjfI2jO80jO40jO3MdWOZc1SLblN1aFxxXFJzVDY2i%2B40i%2B00i%2Bw0i%2Bs0ius1iOZAapwugNYtdbUqaq0qV4tkRzJXOB47Oz43JRkjNEYiHBwlFxIfFxMcEg0XEQ0WEAwXDAUWCAEOCQcJAgCa503RAAAB3klEQVR42rWT2ZacIBCGceHYoN240SK2Crig4vL%2BbxfszJyZTmaSm6S4rI9a%2FwK3vxj41wDj5E9AwS%2Foxjn7DmARqgVHCBHyJcBxJeZtEG2Nv4hAGEPXYVumddvWAbFfgJJECDfDukxa63ldmw%2FiCTCEK%2BteFzNbQI%2BbQPwzwKJGjNO2LMacxNqK1wgcNfO2mqfbHMs8NEkeXT8AjurRTKfbMlqOa5vFyc8cZclu4PSvWptlPlOMeb4PsQu78MoYQWFIwKUet0nPZl%2FMki1H3x%2FKd1PVhhdkS2tDgM7m9bR3XX8EXtYde59SSVVXNx2NMwuIbbGl74HUu%2BcFXrArSpXqlVSpGz8sUG%2FjoCej1RHA6ZAgl1SmUvVUQjduEGDIdt0MxuwjCHYNAZSwT1IbhaZ%2BFt7BrUAXbguxnx3gZ9AJVJLal0hKaYv4OShGbu249Z4F4jhQ1PcpTUYLDBF5WxZB9dBB14O%2Bm6eu48QQpjBXIizf113iS9sF0LYxZMD1PODbVvtznu96sGOrWyFEiwQEwHNcC8gaF58UxfG1qiqMqzx2AACJ0i0qXyRXEIwjwnD1SBOYdKJ%2B7vxF1eRUaxGF9ePRVgiX3xxOccdhiK5v6v%2Fysgp2Z%2BR%2F3ebv9gP5RU8tSdZhDwAAAABJRU5ErkJggg%3D%3D)](https://github.com/probityai/probity)

```sh
pip install agent-evidence-vectors
agent-evidence-vectors --corpus vectors-claim-evidence
python3 corpora/vectors-claim-evidence/check_vectors.py --verifier './verifier'
```

A verifier takes `record.json --json`, prints one JSON object with `decision`, `reason` and
`claims`, and exits 0 for `verified`, 1 for `refused` and 2 for `incomplete`. In the GitHub
Action, set `corpus: vectors-claim-evidence`. The expected answer of every case is in
`MANIFEST.json`.

## One order, several attempts

An `exchange` is one order whose first reply was lost, so the client looked it up and sent it
again. The effect owner issued one receipt. Its signed commit record names the request the
receipt was issued for, and each of its signed replies names the request it answers.

| Case | What is left | Answer |
| --- | --- | --- |
| `exchange-as-issued` | everything | `verified` |
| `exchange-replies-crossed` | everything, with the two signed replies swapped byte for byte | `refused`: both signatures verify, and `reply_attribution` fails because each reply names the other request |
| `exchange-replies-crossed-first-submit-removed` | the crossed case with only its first submission removed | `refused` for the same reason, and `original_attribution` is incomplete: no retained request has the digest the owner's commit names, which `decision` and `reason` alone do not show |
| `exchange-submissions-digest-only` | everything, with both submissions kept as attempt id and digest and no body | `incomplete`: `receipt` and `reply_signatures` are established, and neither attribution claim is, because each needs a request body |
| `exchange-repeated-submit-replies-crossed` | one submission sent three times, with the two signed replies swapped; the requests differ only in `attemptId` | `refused`: a verifier that matches a reply on operation and order accepts it |
| `exchange-receipt-and-lookup-only` | the receipt and the later lookup with its reply | `incomplete`: `receipt` is established and `original_attribution` is not, because nothing left names the attempt the receipt was issued for |

## One read, several participants

A `delegated-read` is one read handed along a roster the verifier trusts. The receiver of each
handoff signs a receipt for it, the gateway signs a decision that covers every participant, and
the backend signs a record that the last participant read the object.

| Case | What is left | Answer |
| --- | --- | --- |
| `read-complete` | everything | `verified` |
| `read-handoff-removed` | everything but one handoff receipt | `incomplete`: `handoff_history` is incomplete, and `decision` and `read` stay established |
| `read-record-removed` | everything but the backend's record | `incomplete`: `read` is `unknown`, with an intact history and an allow decision |

The other cases break one record each.

## The claims

| Kind | Claim | Established when |
| --- | --- | --- |
| `exchange` | `receipt` | the owner signed a receipt for this order |
| | `reply_signatures` | at least one reply was retained and every retained reply verifies under the owner's key |
| | `reply_attribution` | every reply names the digest of the request it is filed under, this order and this receipt |
| | `original_attribution` | the owner's commit record names this receipt and a retained request that submitted the order |
| `delegated-read` | `handoff_history` | every pair of neighbours in the roster has a receipt, signed by the receiver, that names this request |
| | `decision` | the gateway's signed decision names this request and every participant, in roster order |
| | `read` | the backend's signed record names this request and the last participant |

A claim whose evidence is missing is `incomplete`; for `read` the word is `unknown`, because
without the record nobody can say whether the read happened. A claim whose evidence fails its
signature or names something else is `refused`. A reply that fails its signature cannot say
which request it answers, so `reply_attribution` is then `incomplete`, unless another reply
verifies and names the wrong thing. When the receipt is not established, replies and the commit
record are held to the order and the request alone, and `original_attribution` is at best
`incomplete`, because no receipt is left to attribute.

One claim has one fault. A signature is checked before what it covers. In `handoff_history` a
receipt between participants who are not neighbours comes first, then an invalid signature, then
a receipt for another request, then a pair with no receipt; a pair may have several receipts, and
each of them must hold.

A request whose body was not kept is written as its `attemptId` and `requestDigest`. A reply
filed under it must still name that digest, or `reply_attribution` is refused. Nothing signed
says which attempt the digest belongs to or what it asked for, so a matching reply leaves
`reply_attribution` incomplete, and a commit that names the digest leaves
`original_attribution` incomplete.

`decision` is `refused` when any claim is refused, `incomplete` when none is refused and one
is not established, and `verified` otherwise. `reason` is `every_claim_established`, or the
first claim in the order above with the worst state followed by its fault: missing, invalid
(the signature) or mismatch (what it names). `decision` is a summary; `claims` is the answer.

| Reason | The fault |
| --- | --- |
| `receipt_missing` | the record holds no receipt |
| `receipt_invalid` | the receipt does not verify under the owner's key |
| `receipt_mismatch` | the receipt names another order |
| `reply_signatures_missing` | no reply was retained |
| `reply_signatures_invalid` | a retained reply does not verify under the owner's key |
| `reply_attribution_missing` | a reply is filed under a request kept only as its digest |
| `reply_attribution_mismatch` | a reply names a request other than the one it is filed under, another order or another receipt |
| `original_attribution_missing` | no commit record was retained, or the request it names was not, or only its digest was |
| `original_attribution_invalid` | the commit record does not verify under the owner's key |
| `original_attribution_mismatch` | the commit record names another order, another receipt or a request that is not a submission |
| `handoff_history_missing` | a pair of neighbours in the roster has no receipt |
| `handoff_history_invalid` | a handoff receipt does not verify under its receiver's key |
| `handoff_history_mismatch` | a handoff receipt is for participants who are not neighbours, or names another request |
| `decision_missing` | the record holds no gateway decision |
| `decision_invalid` | the decision does not verify under the gateway's key |
| `decision_mismatch` | the decision names another request or other participants |
| `read_missing` | the record holds no read record |
| `read_invalid` | the read record does not verify under the backend's key |
| `read_mismatch` | the read record names another request or another reader |

`reply_attribution` is also incomplete when no reply can be read, but that is never the reason:
`reply_signatures` comes first with a state that is as bad or worse.

Three checks come first, and a record that fails one has no claims: `contract_id_missing`,
`contract_id_unknown` and `record_malformed`. A well-formed record has exactly the members its
kind names, each request either whole or as its `attemptId` and `requestDigest`, one pinned key
for each signer, and names made of lowercase letters, digits, `-` and `/`, each starting with a
letter or digit. An `exchange` has at least one attempt, each with its own `attemptId`; a whole
request's `op` is `submit` or `lookup`. A `delegated-read` has a roster of two or more distinct
participants, none named `gateway` or `backend`; its request's `verb` is `get`, and its decision,
when there is one, has the outcome `allow`.

## Signatures and digests

A signed record is `{"claims": {...}, "sig": "..."}`. `sig` is the standard base64 of an Ed25519
signature over the signing domain, a zero byte and the RFC 8785 form of `claims`. The domain is
the contract's path without a scheme or host, `agent-evidence-vectors/predicate/v1/claim-evidence`,
with a fragment: `#receipt`, `#reply`, `#commit`, `#handoff`, `#decision` or `#read`. Leaving the
host out keeps every signature valid when identifiers move to the other recognised host.
Keys and signatures decode as RFC 8032 section 5.1 states, so a key that spells its point another
way verifies nothing.
`requestDigest` is the hex SHA-256 of the RFC 8785 form of the request, and `receiptDigest` is
the same digest of the whole signed receipt. The keys a verifier trusts are in the record's
`keys`; a real verifier pins them from elsewhere.

## Source and credit

Every record is synthetic and written for this corpus. The exchange follows a control by
AAkhtanin in
[radiolaria-experiments](https://github.com/AAkhtanin/radiolaria-experiments/blob/e31f1923977d269352350e1783693f88dae07f4b/experiments/order-recovery-kars/swap-attempts.mjs),
which swaps two intact signed replies of one order and finds every signature valid and no
request reference matching. The crossed exchange without its first submission is also
AAkhtanin's, from
[cncf/toc#2389](https://github.com/cncf/toc/pull/2389#issuecomment-7802934729). The case whose
submissions are kept as digests takes its shape from AAkhtanin's export of that experiment, which
keeps the request ID and hash of each `ACCEPT` call and no body
([`green.json`](https://github.com/AAkhtanin/radiolaria-experiments/blob/e31f1923977d269352350e1783693f88dae07f4b/experiments/order-recovery-kars/lab/evidence/green.json)).
The case in which only the attempt id tells two calls apart follows a control by Paraphern in
[rugsnare](https://github.com/Paraphern/rugsnare/blob/9b64e14857ceb304ed308bb25530c5111bfc9db4/repro/approval/shared-cases/attempt-evidence.mjs).
The delegated read follows a test manpreet712 described: remove one handoff receipt, then restore
it and remove the only record of the read. The claim, state and reason names are this
repository's proposal and no working group's agreed text.

## What it does not test

Whether a signer told the truth, whether the pinned keys belong to the parties named, or
whether a retained set holds every attempt that was made. For resends and duplicate effects
after a lost reply, see [vectors-uncertain-effect](../vectors-uncertain-effect/); for the
authority a chain of grants carries, see [vectors-delegation-chain](../vectors-delegation-chain/).

## Registration

- URI, defined here: `https://probityai.github.io/agent-evidence-vectors/predicate/v1/claim-evidence`.
- Envelope: a bare JSON record that carries signed records, not an in-toto Statement.
- Readers: `packaging/agent_evidence_vectors/claimevidence.py` and
  `corpusreaders/claimevidence.go`, which `aee-verify` runs. Both give the reason that
  `tests/edits.json` lists for each edit of a record, and both read a record's bytes under
  [the number grammar](../../corpusreaders/JSON-NUMBERS.md) and
  [the nesting rule](../../corpusreaders/JSON-NESTING.md) of this repository.
- Regeneration: `python3 corpora/vectors-claim-evidence/gen_vectors.py` rebuilds every file byte
  for byte. The keys come from published labels and protect nothing.
