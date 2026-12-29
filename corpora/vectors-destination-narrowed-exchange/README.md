# Destination-narrowed token exchange

A user's issuer mints one short-lived delegated token for an agent. An intermediary exchanges
it for a token aimed at one destination's verifier (RFC 8693 section 2.1, `audience` and
`resource`). Narrowing the destination does not narrow the rights. This corpus refuses an
exchange unless all of these hold:

- the holder proved the key its token is bound to (RFC 9449 `cnf.jkt`, RFC 7638);
- the exchanger is an intermediary the token names, and it checked the destination against the
  reviewed list the verifier pins;
- the delegated token was live (RFC 7519 `exp`) and unrevoked at the exchange;
- the actor chain survived with the exchanger appended as the current actor (RFC 8693
  section 4.1);
- the exchanged token carries only rights the delegation names for that destination;
- no token travelled in a query or form parameter (RFC 6750 section 2.3).

[![Checked with Probity](https://img.shields.io/badge/checked-with_Probity-blue?style=flat-square&logo=data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACAAAAAgCAMAAABEpIrGAAAAkFBMVEX8%2B%2Bzr5NPgyrfKyLnSq5Wzo4tWltqRkZI2kPU1kvk1j%2FMwkPgzjfI2jO80jO40jO3MdWOZc1SLblN1aFxxXFJzVDY2i%2B40i%2B00i%2Bw0i%2Bs0ius1iOZAapwugNYtdbUqaq0qV4tkRzJXOB47Oz43JRkjNEYiHBwlFxIfFxMcEg0XEQ0WEAwXDAUWCAEOCQcJAgCa503RAAAB3klEQVR42rWT2ZacIBCGceHYoN240SK2Crig4vL%2BbxfszJyZTmaSm6S4rI9a%2FwK3vxj41wDj5E9AwS%2Foxjn7DmARqgVHCBHyJcBxJeZtEG2Nv4hAGEPXYVumddvWAbFfgJJECDfDukxa63ldmw%2FiCTCEK%2BteFzNbQI%2BbQPwzwKJGjNO2LMacxNqK1wgcNfO2mqfbHMs8NEkeXT8AjurRTKfbMlqOa5vFyc8cZclu4PSvWptlPlOMeb4PsQu78MoYQWFIwKUet0nPZl%2FMki1H3x%2FKd1PVhhdkS2tDgM7m9bR3XX8EXtYde59SSVVXNx2NMwuIbbGl74HUu%2BcFXrArSpXqlVSpGz8sUG%2FjoCej1RHA6ZAgl1SmUvVUQjduEGDIdt0MxuwjCHYNAZSwT1IbhaZ%2BFt7BrUAXbguxnx3gZ9AJVJLal0hKaYv4OShGbu249Z4F4jhQ1PcpTUYLDBF5WxZB9dBB14O%2Bm6eu48QQpjBXIizf113iS9sF0LYxZMD1PODbVvtznu96sGOrWyFEiwQEwHNcC8gaF58UxfG1qiqMqzx2AACJ0i0qXyRXEIwjwnD1SBOYdKJ%2B7vxF1eRUaxGF9ePRVgiX3xxOccdhiK5v6v%2Fysgp2Z%2BR%2F3ebv9gP5RU8tSdZhDwAAAABJRU5ErkJggg%3D%3D)](https://github.com/probityai/probity)

## Run it

```sh
python3 corpora/vectors-destination-narrowed-exchange/check_vectors.py
python3 corpora/vectors-destination-narrowed-exchange/check_vectors.py --verifier "<your verifier>"
```

A verifier is called as `<verifier> <case>/record.json --trust TRUST.json --json`, prints one
JSON object with `decision` and `reason`, and exits 0 for `accept` and 1 for `reject`.

## Record

A record is a list of statements, each Ed25519-signed (RFC 8032) over its RFC 8785 bytes, each
after the first carrying `prev`, the SHA-256 of the previous statement's signed bytes:

- `origin` (role `issuer`): the delegated token it sent and the user's full rights per
  destination;
- `revocation` (role `issuer`): the `jti` it revoked and when;
- `exchange` (role `exchanger`): the token it received, where it was carried, the holder proof,
  the destination check (destination and the SHA-256 of the reviewed list it read) and the
  token it sent;
- `presentation` (role `destination`): the token the verifier received.

Keys, roles, the reviewed list and the lifetime limit come from `TRUST.json`, which
`MANIFEST.json` pins by digest. The checks run in the order of `CHECKS` in the reader and the
first that fails is named. Every member is synthetic: keys come from public seeds in
`gen_vectors.py`.

## Reasons

A record that passes every check is `accept` with the reason `exchange_narrowed`. Every other
answer is `reject` with the reason of the first check that fails, in this order. The meanings
are those of the reference reader, `packaging/agent_evidence_vectors/destexchange.py`
(`CHECKS` and the methods of `_Chain`, `classify` and `rights`).

| Reason | The first check that fails |
| --- | --- |
| `contract_id_missing`, `contract_id_unknown` | the record names no contract, or another contract |
| `record_malformed` | the record does not have the shape above (no origin first, fewer than two statements, a bad member, statements out of time order) |
| `statement_writer_unknown` | a statement's writer is not in `TRUST.json` with the role its kind needs |
| `statement_signature_invalid` | a statement's signature does not verify under its writer's key |
| `hop_link_broken` | a statement's `prev` is not the SHA-256 of the previous statement's signed bytes |
| `exchange_unrecorded` | a presentation does not directly follow an exchange |
| `received_not_sent` | the token an exchange received is not the token the origin sent, or the token a presentation received is not the one the exchange sent |
| `token_presented_off_destination` | the presenting writer is not the verifier the exchange sent the token to, or not the token's `aud` |
| `token_in_request_parameter` | an exchange or presentation carried the token in a query or form parameter, not the Authorization header |
| `delegated_token_unmarked` | the delegated token carries no actor marker |
| `exchanger_not_intermediary` | an exchange was written by a party the delegated token's `aud` does not name |
| `delegated_token_revoked` | a revocation statement earlier in the record revoked the delegated token's `jti` at or before the time an exchange received it |
| `delegated_token_expired` | an exchange received the delegated token at or after its `exp` |
| `delegated_lifetime_over_limit` | the delegated token's `exp` minus `iat` exceeds `maxDelegatedLifetimeSeconds` of `TRUST.json` |
| `delegated_token_unbound` | the delegated token carries no `cnf.jkt`, so no key is confirmed |
| `holder_proof_missing` | an exchange received the token with no holder proof |
| `holder_proof_invalid` | the proof key's thumbprint is not `cnf.jkt`, its signature fails, its `ath` is not the hash of the token, its `aud` or `iat` do not match the exchange, or its key or signature does not decode |
| `destination_check_skipped` | the exchange applied no destination check, or read an allowlist other than the one `TRUST.json` pins |
| `destination_not_allowlisted` | the checked destination is not on the reviewed list |
| `destination_verifier_mismatch` | the exchanged token is aimed at a verifier other than the one the list gives for that destination |
| `subject_replaced` | the exchanged token's subject differs from the received token's |
| `actor_lost_at_exchange` | the exchanged token carries no actor chain |
| `agent_marker_dropped` | the received chain's last actor, the agent, is not in the exchanged token's chain |
| `previous_hop_dropped` | the exchanged chain is the owed chain with its earliest hops cut off |
| `exchanger_not_in_chain` | the exchanged chain equals the received chain: the exchanger was not appended as the current actor |
| `chain_altered_at_exchange` | the exchanged chain is any other change from the received chain plus the exchanger |
| `rights_beyond_destination` | the exchanged token carries a right not named `<destination>:<right>` |
| `rights_not_narrowed` | the exchanged token carries the user's full rights at the destination, more than the delegation names |
| `rights_widened` | the exchanged token carries rights the delegation does not name for the destination, other than the case `rights_not_narrowed` names |
| `exchanged_token_expired_at_use` | a presentation received the exchanged token at or after its `exp` |

## Regenerate

```sh
python3 corpora/vectors-destination-narrowed-exchange/gen_vectors.py
```

The output is byte-identical; never edit a case by hand.
