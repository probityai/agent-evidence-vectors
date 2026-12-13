# x402 offer and receipt onto the consumption terms

This additive candidate reads the records of the x402 offer and receipt extension
(an offer JWS on the 402, a receipt JWS on the paid answer, EdDSA over RFC 8785 bytes,
`kid` a `did:key`) and maps them to the consumption terms of section 5.9 of
draft-gilda-audit-agent-audit-record-04 (vectors CS43 to CS52). Nothing is fetched by the
reader: it takes the two tokens, the unsigned settlement response, a recorded observation of
the chain and a selection of public keys, and answers `mapped` or `refused`.

The producer's code is
[x402_offer_receipt.py](https://github.com/alexar76/aimarket-hub/blob/27555abf0a3c5b62286233fc737ebca2d87593bb/aimarket_hub/x402_offer_receipt.py);
the extension is
[extension-offer-and-receipt.md](https://github.com/x402-foundation/x402/blob/69652a69798f0b08f95bef33318896e36e210f7e/specs/extensions/extension-offer-and-receipt.md).
Both are pinned, with the digests of the bytes read, in `source-lock.json`. No producer
source is vendored; new code and tests are original work.

## The mapping

| consumption member | read from | by |
| --- | --- | --- |
| `requested` | signed offer `amount` | the authorized maximum |
| `asset` | signed offer `network` and `asset`, decimals from the chain | `eip155:<id>/erc20:<EIP-55 contract>` |
| `payee` | signed offer `payTo` | SHA-256 of `eip155:<id>:<EIP-55 address>` |
| `settled.amount`, `settled.asset`, `settled.payee` | the chain | the one ERC-20 Transfer of the transaction that moves from the payer |
| `settled.source` | the literal `chain` | the signed records show only what was approved |
| `settled.transaction` | the hash beside the receipt, unsigned | or the receipt's own `transaction` where the route signs it |
| payer | signed receipt `payer` | evidence only: no member of the record carries it |

Refusals, in the order of the axes the answer reports:

| code | rule | record vector |
| --- | --- | --- |
| `offer_*`, `receipt_*`, `kid_invalid`, `json_*` | the token is not a strict compact JWS: header exactly `alg` EdDSA and `kid`, canonical base64url, payload bytes equal to their RFC 8785 form, no duplicate member, no float, a valid signature | none |
| `offer_signer_unselected`, `offer_origin_unselected` (and `receipt_`) | the signing key is not one the caller selected for the resource's origin | none |
| `link_*` | offer and receipt name another resource, origin or network | none |
| `scheme_unsupported`, `network_unsupported`, `asset_native_unsupported`, `address_checksum_invalid`, `amount_invalid`, `amount_unrepresentable` | the offer is outside the accepted set: `exact` or `upto`, an `eip155` network, a token contract, a canonical decimal below 2^53 | none |
| `transaction_absent` | no hash named for a nonzero amount | CS51 |
| `transaction_differs`, `transaction_malformed`, `settlement_unsuccessful`, `payer_differs` | the unsigned response disagrees with the signed receipt, or the payer of the chain is not the receipt's | none |
| `chain_*`, `transfer_none`, `transfer_ambiguous`, `decimals_unread` | the observation is not for this transaction, network or block, did not succeed, or holds no single payer transfer | none |
| `amount_exceeds` | settled above `requested` | CS44 |
| `asset_differs`, `payee_differs` | settled in another asset, or to another account, than approved | CS45, CS46 |
| `paid_after_receipt`, `paid_after_offer_expiry` | the block is after the receipt's `issuedAt`, or after the offer's `validUntil` | none |
| `nonce_unmatched`, `nonce_invalid` | the nonce of the 402, when supplied, is in no `AuthorizationUsed` event of the payer | none |

A settlement of 0 has no transaction (CS50): a zero-priced offer, or an `upto` offer whose
response states `amount` `"0"`, maps to `settled.transaction` of the empty string. The record
then needs its own operation held with a deadline (CS52), which this reader does not write.

`tests/test_reader.py::test_the_member_shapes_are_the_ones_the_record_reader_accepts` grafts
the mapped members onto the corpus's CS43 consumption member and runs the packaged
record reader's own checks over it, and over the CS44 to CS46 and CS51 edits of it.

## Claims of the producer, checked

The maintainer's message of 30 Nov 2026 described one paid call. Each claim below was read
from a primary source before it was encoded.

| claim | checked against | result |
| --- | --- | --- |
| offer and receipt are EdDSA JWS over RFC 8785 bytes with a `did:key` `kid` | the producer's code; the recorded receipt and offers decode, verify and re-canonicalize | holds |
| the `kid` key is the `signer_public_key` of `/.well-known/agent-marketplace` | the did:key of that key against the receipt's `kid` (`test_the_selected_keys_are_the_ones_the_service_publishes`) | holds |
| the stock `/x402/*` routes sign with the gateway key `offerReceipt` of `/.well-known/x402` | the offer recorded from `/x402/weather-now` verifies under that key | holds |
| the 30 Nov payment moved 0.002 USDC on Base | Base RPC: one Transfer on the USDC contract, 2000 units, six decimals, status 1 | holds |
| the hash is in no signed record on the hub's route | the receipt payload of the work receipt carries no `transaction` | holds |
| on `/x402/*` the signed receipt also names the transaction | no receipt from those routes is in the capture | not checked |
| the AWR/2 work receipt's `settlement.receipt` is the x402 receipt unchanged | the string equals the receipt that verifies here | holds |

## What the real fixtures are, and are not

`fixtures/real` holds recordings made on 2026-12-12 by `capture.py`, plus the public work
receipt the maintainer linked. The files he offered (the 402, the paid answer with headers
and `PAYMENT-RESPONSE`) had not arrived, and the offer in his message is masked in the copy
this lane could read. So the first real case is a composite, and says so:

* the receipt JWS: signed on 30 Nov by the hub, read from the public work receipt;
* the settlement response: reconstructed from that receipt, the hash and the payer of his
  message. It is not the paid answer he sent;
* the chain: the transaction of 30 Nov, recorded on 12 Dec;
* the offer: not the one the 30 Nov payment answered. It is today's offer of the same route
  and the same terms (2000 units to the same payee), signed on 12 Dec.

Replace the composite with his capture when it arrives: the files go in `fixtures/real`, the
case in `run_aimarket.py`, and the lock is refreshed with `python lock_sources.py`.

## What the mapping cannot show

* The offer and the receipt meet only on `resourceUrl` and `network`; the receipt and the
  transaction only on the payer. The offer names no payer, the receipt no amount.
* A second payment of the same payer, payee and asset at an amount up to `requested`, made
  before the receipt was issued, passes every check a signed record supports. The recorded
  control `real-other-payment-same-payer-payee-asset` is refused only because that payment
  was made after the receipt. The one input that separates two such payments is the nonce of
  the 402, which the payer signs into the EIP-3009 authorization and the asset contract
  emits in `AuthorizationUsed`. It is unsigned in both records, so the `nonce` axis is
  `not_evaluated` unless the caller supplies it (`test_the_nonce_of_the_402_separates...`).
  A route that signed that nonce into the offer or the receipt would close this.
* The chain observation is the caller's recording; the reader does not prove the RPC honest.

## Run

```sh
python -m pip install -r ../a2a-s3-retain-2026-10-01/requirements.txt
python lock_sources.py --check
PYTHONPATH=. python run_aimarket.py --check
PYTHONPATH=. python -m pytest -q tests
```

Record a new observation with `capture.py` (an unpaid POST, or a chain read). `selection.json`
holds the two public keys the service publishes; a production consumer supplies its own key
authority, and no key URL is fetched.
