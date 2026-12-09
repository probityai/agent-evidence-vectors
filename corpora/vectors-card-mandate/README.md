# Cardholder mandate at a card hold and its capture

An agent that pays with a card the cardholder did not hand it for this payment acts under a mandate: an amount limit with its currency, an expiry, and the merchants it may pay. The x402 card binding (`auth-capture` on a `card:` network, [x402-foundation/x402 `feat/auth-capture-card`](https://github.com/x402-foundation/x402/blob/f458d9e5194a747b7c27693721d7302ea303da65/specs/schemes/auth-capture/scheme_auth_capture_card.md)) carries the PSP token alone, so a facilitator cannot tell an authorization inside the mandate from one outside it. These cases judge the optional `payload.mandate` proposed for that binding, with `type`, `digest` and `evidence`, checked when the hold is placed.

Each case directory holds one `case.json`: what a facilitator has when it settles the authorization. That is its `/supported` entry with `extra.mandateTypes`, the issuer keys it pins, the payment requirements, the client payload, the references it can resolve, the instant of the authorize settle (`authorizeAt`) and, where the case is about one, the capture.

[![Checked with Probity](https://img.shields.io/badge/checked-with_Probity-blue?style=flat-square&logo=data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACAAAAAgCAMAAABEpIrGAAAAkFBMVEX8%2B%2Bzr5NPgyrfKyLnSq5Wzo4tWltqRkZI2kPU1kvk1j%2FMwkPgzjfI2jO80jO40jO3MdWOZc1SLblN1aFxxXFJzVDY2i%2B40i%2B00i%2Bw0i%2Bs0ius1iOZAapwugNYtdbUqaq0qV4tkRzJXOB47Oz43JRkjNEYiHBwlFxIfFxMcEg0XEQ0WEAwXDAUWCAEOCQcJAgCa503RAAAB3klEQVR42rWT2ZacIBCGceHYoN240SK2Crig4vL%2BbxfszJyZTmaSm6S4rI9a%2FwK3vxj41wDj5E9AwS%2Foxjn7DmARqgVHCBHyJcBxJeZtEG2Nv4hAGEPXYVumddvWAbFfgJJECDfDukxa63ldmw%2FiCTCEK%2BteFzNbQI%2BbQPwzwKJGjNO2LMacxNqK1wgcNfO2mqfbHMs8NEkeXT8AjurRTKfbMlqOa5vFyc8cZclu4PSvWptlPlOMeb4PsQu78MoYQWFIwKUet0nPZl%2FMki1H3x%2FKd1PVhhdkS2tDgM7m9bR3XX8EXtYde59SSVVXNx2NMwuIbbGl74HUu%2BcFXrArSpXqlVSpGz8sUG%2FjoCej1RHA6ZAgl1SmUvVUQjduEGDIdt0MxuwjCHYNAZSwT1IbhaZ%2BFt7BrUAXbguxnx3gZ9AJVJLal0hKaYv4OShGbu249Z4F4jhQ1PcpTUYLDBF5WxZB9dBB14O%2Bm6eu48QQpjBXIizf113iS9sF0LYxZMD1PODbVvtznu96sGOrWyFEiwQEwHNcC8gaF58UxfG1qiqMqzx2AACJ0i0qXyRXEIwjwnD1SBOYdKJ%2B7vxF1eRUaxGF9ePRVgiX3xxOccdhiK5v6v%2Fysgp2Z%2BR%2F3ebv9gP5RU8tSdZhDwAAAABJRU5ErkJggg%3D%3D)](https://github.com/probityai/probity)

## The checks, in order

A reader names the first check that fails.

| Order | Check | Code | Decision |
|---|---|---|---|
| 0 | every field a check needs is present in its type; amounts are decimal strings, instants RFC 3339 with a zone | `record_malformed` | `unreadable` |
| 1 | `type` is listed in the facilitator's `extra.mandateTypes` | `card_mandate_unsupported` | `refuse` |
| 2 | a reference in `evidence` resolves | `card_mandate_unavailable` | `retry` |
| 3 | `evidence` verifies: the issuer's Ed25519 signature over the RFC 8785 form of the record, under a pinned key, and the record yields a limit, an expiry and merchants | `card_mandate_invalid` | `refuse` |
| 4 | `base64url(SHA-256(JCS(record)))`, unpadded, equals `digest` | `card_mandate_digest_mismatch` | `refuse` |
| 5 | `payTo` at `extra.psp` is one of the record's merchants | `card_mandate_merchant_mismatch` | `refuse` |
| 6 | `asset` is the record's currency and `amount` is at most its limit | `card_mandate_exceeded` | `refuse` |
| 7 | the authorize settle is strictly before the record's expiry | `card_mandate_expired` | `refuse` |
| 8 | a capture is at most the authorized `amount` | `capture_exceeds_authorization` | `refuse` |

A case that passes every check is `accept` with reason `authorized`. Codes 1 to 7 are the ones the draft adds to the binding, in its order; the last row is the binding's own rule that a capture never exceeds the hold (section 4.5), named here because x402 has no code of its own for it. An open state never reads as accepted: a reference that does not resolve yet is `retry`, and input that cannot be read is `unreadable`.

A mandate is judged once, when the hold is placed. A capture is judged against the hold, so a mandate that expires after the authorization does not strand its capture; `accept-capture-after-mandate-expiry` and `capture-over-hold` are that pair.

## Boundaries

Every refusal departs from an accepted case by one edit, named in the manifest's `edit` and `twin` fields, at the boundary of its check: a hold one minor unit over the limit beside one exactly at it, a hold one nanosecond after the expiry and one at the expiry written in another zone beside one a nanosecond before it, a merchant one byte away and a digest one bit away. The expiry sits below the microsecond, so a reader that drops nanoseconds misjudges the boundary. Amounts are compared as integers of any size.

`order-digest-before-limit` fails two checks and expects the earlier one.

## Running it

```sh
python3 corpora/vectors-card-mandate/check_vectors.py                 # the reference reader
python3 corpora/vectors-card-mandate/check_vectors.py --verifier ./my-facilitator-check
aee-verify corpora/vectors-card-mandate                                # the Go reader
```

A named verifier is called as `<verifier> <case-dir>/case.json --json`. It prints one JSON object with `decision` and `reason` and exits 0 for `accept`, 1 for `refuse`, 75 for `retry` and 65 for `unreadable`.

The Go reader (`corpusreaders/cardmandate.go`) and the Python reader (`packaging/agent_evidence_vectors/cardmandate.py`) restate the same rules apart; `scripts/card-mandate-rails-test.py` holds them to the same answer on every case and on mutated copies.

## What the cases are not

The mandate type `urn:example:card-mandate:ed25519-jcs:v1` is a test format in the reserved `example` namespace: a signed JSON record is one way a type can yield a limit, an expiry and merchants, and the `type` slot is open to any format that does. Keys are test keys whose seeds are the SHA-256 of public labels (`gen_vectors.py`). The PSP, merchant account and token names are synthetic. Holder binding, a limit across several payments, and receipts on card networks are outside these cases.

Regenerate with `uv run --extra generators python corpora/vectors-card-mandate/gen_vectors.py`; never edit a case by hand.
