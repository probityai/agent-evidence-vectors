# @probityai/dsse for JavaScript

Raw-byte DSSE Ed25519 threshold verification through the
[public Rust implementation](https://github.com/probityai/agent-evidence-vectors/tree/main/crates/dsse).
Verification returns the payload bytes that the native verifier checked.

## Install

The npm package is `@probityai/dsse` version `0.1.0`, built from the public Rust verifier.
With Node 22.14 or later, install the published package in your project.

```sh
npm install --save-exact @probityai/dsse@0.1.0
```

Save the following [public reference case](https://github.com/probityai/agent-evidence-vectors/blob/main/crates/dsse/docs/NPM.md#a-public-reference-fixture) as `verify-example.mjs` and run `node verify-example.mjs`. Its synthetic empty payload verifies under a public test key. Choose your own trusted keys for real envelopes.

```js
import assert from "node:assert/strict";
import { verify } from "@probityai/dsse";

const key_id = "6a0b3c3b3cec7193b931661a269a55410ffdacc86b5c1d40fd3f107d4e9c6158";
const public_key = new Uint8Array(Buffer.from(
  "4d49b2502db1f70397cafa97052f21ba76f587535cf4e59d2e78de5a08d7aeae", "hex",
));
const envelope = new TextEncoder().encode(JSON.stringify({
  payloadType: "text/plain; charset=utf-8",
  payload: "",
  signatures: [{
    keyid: key_id,
    sig: "c6F2SRhnixYv7trNrArRVbFwZK555PTdvlt9hCD9L7SDmtpIamBZw+T5ogmr2grPHwIIUk4PlcLQaqPbKM2JDw==",
  }],
}));
const checked = verify(envelope, [{ public_key, key_id }], 1);
assert.equal(checked.payload_type, "text/plain; charset=utf-8");
assert.equal(checked.payload.byteLength, 0);
assert.deepEqual(checked.accepted_keys, [key_id]);
console.log("verified empty reference payload");
```

The public key is 32 raw Ed25519 bytes. The caller selects trusted keys; an
envelope's `keyid` is only a hint. Use `checked.payload` after verification,
rather than reading the envelope again.

`pae(payload_type, payload)` returns the native pre-authentication encoding; it
does not verify a signature. Native refusals throw `DsseError` with the original
`variant`, `fields` and message. Invalid JavaScript transport arguments throw
`TypeError` or `RangeError`.

The [full guide](https://github.com/probityai/agent-evidence-vectors/blob/main/crates/dsse/docs/NPM.md) has a
public test fixture, browser initialization, exact error shapes and transport
limits. This binding checks offline DSSE envelopes; it does not validate a
Sigstore bundle or establish authority, occurrence or a downstream effect.

Apache-2.0. See the [source documentation](https://github.com/probityai/agent-evidence-vectors/tree/main/crates/dsse#documentation).

## Verify the release

Each release carries npm provenance from the release workflow. In a project that installed it, `npm audit signatures` checks the registry signature and the provenance together.
