# Claim-evidence vectors

Cases for `claim-evidence/v1`: does a verifier judge each claim of a record on that claim's
own evidence? A valid signature says who wrote a record. It does not say which call the
record answers, and a missing record for one claim says nothing about the others. A verifier
that checks signatures alone accepts two replies filed under each other's requests, and one
that returns a single merged verdict throws away every claim that still holds.

[![Checked with Probity](https://img.shields.io/badge/checked-with_Probity-blue?style=flat-square&logo=data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACAAAAAgCAMAAABEpIrGAAAAkFBMVEX8%2B%2Bzr5NPgyrfKyLnSq5Wzo4tWltqRkZI2kPU1kvk1j%2FMwkPgzjfI2jO80jO40jO3MdWOZc1SLblN1aFxxXFJzVDY2i%2B40i%2B00i%2Bw0i%2Bs0ius1iOZAapwugNYtdbUqaq0qV4tkRzJXOB47Oz43JRkjNEYiHBwlFxIfFxMcEg0XEQ0WEAwXDAUWCAEOCQcJAgCa503RAAAB3klEQVR42rWT2ZacIBCGceHYoN240SK2Crig4vL%2BbxfszJyZTmaSm6S4rI9a%2FwK3vxj41wDj5E9AwS%2Foxjn7DmARqgVHCBHyJcBxJeZtEG2Nv4hAGEPXYVumddvWAbFfgJJECDfDukxa63ldmw%2FiCTCEK%2BteFzNbQI%2BbQPwzwKJGjNO2LMacxNqK1wgcNfO2mqfbHMs8NEkeXT8AjurRTKfbMlqOa5vFyc8cZclu4PSvWptlPlOMeb4PsQu78MoYQWFIwKUet0nPZl%2FMki1H3x%2FKd1PVhhdkS2tDgM7m9bR3XX8EXtYde59SSVVXNx2NMwuIbbGl74HUu%2BcFXrArSpXqlVSpGz8sUG%2FjoCej1RHA6ZAgl1SmUvVUQjduEGDIdt0MxuwjCHYNAZSwT1IbhaZ%2BFt7BrUAXbguxnx3gZ9AJVJLal0hKaYv4OShGbu249Z4F4jhQ1PcpTUYLDBF5WxZB9dBB14O%2Bm6eu48QQpjBXIizf113iS9sF0LYxZMD1PODbVvtznu96sGOrWyFEiwQEwHNcC8gaF58UxfG1qiqMqzx2AACJ0i0qXyRXEIwjwnD1SBOYdKJ%2B7vxF1eRUaxGF9ePRVgiX3xxOccdhiK5v6v%2Fysgp2Z%2BR%2F3ebv9gP5RU8tSdZhDwAAAABJRU5ErkJggg%3D%3D)](https://github.com/probityai/probity)

Run the reference reader from the root of this checkout with Python 3.11 or later.

```sh
python3 corpora/vectors-claim-evidence/check_vectors.py
```

To use the packaged command, install this checkout in a fresh virtual environment.
The published 0.41.0 wheel lacks this corpus.

```sh
python3 -m pip install .
agent-evidence-vectors --corpus vectors-claim-evidence
```

To test your own reader, pass its command to `check_vectors.py` with `--verifier`.

A verifier takes `record.json --json`, prints one JSON object with `decision`, `reason` and
`claims`, and exits 0 for `verified`, 1 for `refused` and 2 for `incomplete`. Compare each answer with the
entry for that case in [the manifest](MANIFEST.json).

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
which request it answers, so `reply_attribution` is then `incomplete`.

A request whose body was not kept is written as its `attemptId` and `requestDigest`. A reply
filed under it must still name that digest, or `reply_attribution` is refused. Nothing signed
says which attempt the digest belongs to or what it asked for, so a matching reply leaves
`reply_attribution` incomplete, and a commit that names the digest leaves
`original_attribution` incomplete.

## How to read a result

The reader first checks the contract and record shape. It returns `contract_id_missing`,
`contract_id_unknown` or `record_malformed` in that order of precedence, with no claims.
A well-formed record has exactly the members its kind names, each request either whole or as
its `attemptId` and `requestDigest`, one pinned key for each signer, and names made of
lowercase letters, digits, `-` and `/`.

For a valid record, inspect each entry in `claims`. Any refused claim makes the decision
`refused`. Otherwise an incomplete or unknown claim makes it `incomplete`. When every claim
holds, the decision is `verified` and the reason is `every_claim_established`.
For ties, the first claim in the order above with the worst state supplies the reason.

The following examples show what the reader found in each affected record.

| Reason | Evidence in the example |
| --- | --- |
| `receipt_missing` | The order has no retained receipt. |
| `reply_signatures_missing` | The client kept no replies. |
| `reply_signatures_invalid` | A retained reply fails the signature check. |
| `reply_attribution_missing` | A matching request digest survives without the request body. |
| `reply_attribution_mismatch` | The signed reply names a different request. |
| `original_attribution_missing` | The receipt and lookup survive without the original submission. |
| `original_attribution_mismatch` | The owner's commit names a different receipt. |
| `handoff_history_missing` | A receipt is absent between two neighbours in the roster. |
| `handoff_history_invalid` | The sender signed the handoff that the receiver had to sign. |
| `handoff_history_mismatch` | A handoff names another request. |
| `decision_missing` | The gateway decision is absent. |
| `decision_mismatch` | The decision omits a participant in the roster. |
| `read_missing` | Without the backend record, whether the read happened is unknown. |
| `read_mismatch` | The backend names a different reader. |

## Signatures and digests

A signed record is `{"claims": {...}, "sig": "..."}`. `sig` is the standard base64 of an Ed25519
signature over the signing domain, a zero byte and the RFC 8785 form of `claims`. The domain is
the contract's path without a scheme or host, `agent-evidence-vectors/predicate/v1/claim-evidence`,
with a fragment: `#receipt`, `#reply`, `#commit`, `#handoff`, `#decision` or `#read`. Leaving the
host out keeps every signature valid when identifiers move to the other recognised host. `requestDigest` is the hex SHA-256 of the RFC 8785 form of the request, and
`receiptDigest` is the same digest of the whole signed receipt. The keys a verifier trusts are
in the record's `keys`; a real verifier pins them from elsewhere.

## Source and credit

Every record is synthetic and written for this corpus. The exchange follows a control by
AAkhtanin in
[radiolaria-experiments](https://github.com/AAkhtanin/radiolaria-experiments/blob/e31f1923977d269352350e1783693f88dae07f4b/experiments/order-recovery-kars/swap-attempts.mjs),
which swaps two intact signed replies of one order and finds every signature valid and no
request reference matching. The delegated read follows a test manpreet712 described: remove one
handoff receipt, then restore it and remove the only record of the read. The companion case with the first submission removed is AAkhtanin's, from
[cncf/toc#2389](https://github.com/cncf/toc/pull/2389#issuecomment-7802934729). The case whose submissions are kept as digests takes its shape from AAkhtanin's export of that
experiment, which keeps the request ID and hash of each `ACCEPT` call and no body
([`green.json`](https://github.com/AAkhtanin/radiolaria-experiments/blob/e31f1923977d269352350e1783693f88dae07f4b/experiments/order-recovery-kars/lab/evidence/green.json)). The case in which only the attempt id tells two calls apart follows a control by
Paraphern in
[rugsnare](https://github.com/Paraphern/rugsnare/blob/9b64e14857ceb304ed308bb25530c5111bfc9db4/repro/approval/shared-cases/attempt-evidence.mjs). The claim, state and
reason names are this repository's proposal and no working group's agreed text.

## What it does not test

Whether a signer told the truth, whether the pinned keys belong to the parties named, or
whether a retained set holds every attempt that was made.

## Registration

- URI, defined here: `https://probityai.github.io/agent-evidence-vectors/predicate/v1/claim-evidence`.
- Reader: `packaging/agent_evidence_vectors/claimevidence.py`. `aee-verify` knows the suite and
  refuses it by name. `tests/edits.json` lists edits and the reason each must give, for a
  second reader to agree with.
- Regeneration: `python3 corpora/vectors-claim-evidence/gen_vectors.py` rebuilds every file byte
  for byte. The keys come from published labels and protect nothing.
