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

## Regenerate

```sh
python3 corpora/vectors-destination-narrowed-exchange/gen_vectors.py
```

The output is byte-identical; never edit a case by hand.
