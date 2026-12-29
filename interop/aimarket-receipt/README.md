# AI Market receipts

Use [invocation.py](invocation.py) for a native AI Market invocation receipt.
Use [reader.py](reader.py) to map an x402 offer, a receipt and a recorded chain
observation onto the consumption terms in section 5.9 of the audit record draft.
Both readers work offline.

## Run

From this directory with Python 3.13, run the same checks as the
[aimarket_receipt job](../../.github/workflows/ci.yml).

```sh
python -m pip install -r ../a2a-s3-retain-2026-10-01/requirements.txt
python lock_sources.py --check
PYTHONPATH=. python run_aimarket.py --check
PYTHONPATH=. python -m pytest -q tests
```

For just the invocation examples, run
`PYTHONPATH=. python -m pytest -q tests/test_invocation.py`.

## Native invocation

Pass the original receipt bytes and a separately selected Ed25519 public key
to `read_invocation`. The [examples](fixtures/protocol) are verbatim copies of
the upstream [test vectors](https://github.com/alexar76/aimarket-protocol/tree/4b3d6b10d882973819d804a315d356cbb36894d7/test-vectors)
under their [MIT license](fixtures/protocol/LICENSE-MIT). The [source lock](source-lock.json)
pins those files. Only the tests use the published
[test key](https://github.com/alexar76/aimarket-protocol/blob/4b3d6b10d882973819d804a315d356cbb36894d7/test-vectors/README.md#L26).

The v1 example reports success. The v2 example reports a rejection. Both
signatures verify. Neither result establishes that money moved.

This profile accepts the examples' signature shape with the version absent
for v1 or the integer `2` for v2. It preserves price and latency tokens, binds
the v2 fields under the protocol's compact encoding and names any non-null
extension fields it refuses on a v1 receipt. It makes no decision about freshness or signer
authority. Other signature formats and request binding fall outside this profile.

## x402 consumption

The [mapping and refusal rules](docs/x402.md) explain what each input proves.
The public example combines a November receipt, a recorded chain observation,
a December offer and a reconstructed settlement response. It tests the mapping
across records from different exchanges.

[selection.json](selection.json) records the published service keys. Callers
supply their own key authority. The reader fetches no keys. The separate
`capture.py` utility can record an unpaid challenge or read the chain.
