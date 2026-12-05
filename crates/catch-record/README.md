# catch-record

The one reader of a signed catch-record envelope. A catch-record is a DSSE envelope whose payload is the RFC 8785
canonical form of one JSON record, signed with ed25519 under `application/vnd.probity.catch-record.v2+json`.

Every reader of that envelope, in any language, calls this crate or a binding of it, so the rules are written once.
The rules are in [RULES.md](RULES.md) (rule set `catch-record-rules/1`); the boundary and negative vectors that every
binding runs are in [vectors/rule-vectors.json](vectors/rule-vectors.json), written by
[vectors/generate/gen_vectors.py](vectors/generate/gen_vectors.py) with an RFC 8785 implementation and an ed25519
signer that are not this crate.

```rust,no_run
let envelope: &[u8] = b"...";        // the envelope text exactly as read
let pinned = producer_public_key();  // the producer's ed25519 public key, pinned by the caller
match catch_record::verify_envelope(envelope, &pinned) {
    Ok(ok) => { let _signed_bytes = ok.payload(); /* then the record schema */ }
    Err(refusal) => eprintln!("refused: {refusal}"), // e.g. "E3 (catch-record-rules/1): ..."
}
```

A success means the bytes are authentic and well-formed under layers E, P and N. It does not validate the record
against its schema or vocabulary; read fields from the returned bytes by exact member name, then apply the schema.

Built on [jcs-admit](../jcs-admit) (one parse of the raw bytes, admission and RFC 8785) and [dsse](../dsse) (PAE and
strict ed25519). `dsse::verify` is not used: it accepts any signature entry and both base64 alphabets, and this rule
set accepts only `signatures[0]` and the standard alphabet.

Licensed under either of Apache License 2.0 or MIT, at your option.
