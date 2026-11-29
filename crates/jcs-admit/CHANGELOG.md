# Changelog

All notable changes to this crate are recorded here.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this crate
follows [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## 0.1.5

0.1.4 was never published to crates.io; 0.1.5 is the first release that carries its changes,
listed under 0.1.4 below.

### Added

- `admit_value_with` and `Value`: the admitted document's tree and its canonical bytes from one
  parse, for a verifier that must read member names, nesting and value kinds without a second
  JSON parser reading the same signed bytes.

## 0.1.4

### Added

- `Options::exact_numbers` and `Error::InexactNumber`: refuse a number token whose value is
  not the value of the double it reads as. `Options::ijson()` turns it on.

### Fixed

- `admit_ijson` admitted RFC 7493's own two examples of a number an I-JSON message does not
  carry: `3.141592653589793238462643383279` (written `3.141592653589793`) and `1e-400`
  (written `0`). It also admitted `9007199254740991.4` as `9007199254740991` and
  `333333333.33333329` as `333333333.3333333`. A signer canonicalizing those tokens signs
  another number than the one an exact reader acts on. They are now refused with
  `InexactNumber`; a spelling the double holds exactly (`1.10`, `0.1`, `-0.0`, `1e-7`) is
  admitted as before. RFC 8785 as written (`admit`) is unchanged, so its reference sample
  still canonicalizes. probityai/probity's `jcs_canonical/v1` refuses the same tokens.
- `admit_ijson` refused an integer token at or above 2^53 but admitted a fraction whose nearest
  double is at or above 2^53, such as `12345678901234567.5`, and emitted the unsafe integer
  `12345678901234568`, which it then refused as input and `is_canonical_with` reported as not
  canonical. It now refuses that token with `UnsafeInteger`. `9007199254740991.4`, which rounds
  into the safe range, is still admitted. RFC 8785 as written (`admit`) is unchanged.
- The `StringNotScalar` message read "JSON string is not a sequence of Unicode scalar values"
  for every string refusal, including a Unicode noncharacter and a raw control character,
  which are scalar values. It now reads "JSON string literal refused at byte N: <reason>", and
  the noncharacter reason says it is a scalar value the I-JSON profile refuses. The variant and
  its fields are unchanged.
- A noncharacter written raw inside a longer run of text was reported at the start of the run.
  The offset is now the noncharacter's own first byte, as it already was for an escape.
- Ill-formed UTF-8 inside a longer run of text had the same fault: `{"k":"ab\xff"}` was reported
  at byte 6, the start of the run, where the Go rail reports the bad byte. The offset is now the
  first byte of the ill-formed sequence (byte 8), and the `offset` field's documentation names
  the byte each refusal in the variant points at.
- Under `admit_ijson`, a noncharacter followed by ill-formed UTF-8 in the same run of text was
  reported as the later UTF-8 fault, because the run was checked for UTF-8 as a whole before it
  was searched for noncharacters. The first fault in reading order is now the one reported, as
  it already was across runs and on the Go rail. Both documents were refused before and are
  refused now; only the reason and offset changed.

### Changed

- The `repository` and `homepage` fields now point at
  https://github.com/probityai/agent-evidence-vectors, where the crate is developed, so the
  crates.io page links to the live repository. Earlier releases named a repository that is
  now archived.
- The `serde_json_canonicalizer` floor is now `0.4.1`, up from `0.3.2`. The new release makes
  the delegate's own serializer refuse a duplicate object key reaching its object assembly
  directly, instead of silently keeping the first one (its `pipe` and `Value` entry points are
  unaffected: `serde_json::Value` has already collapsed the duplicate to the last member before
  either reaches the delegate). This crate already refuses a duplicate object member on the raw
  bytes, in `parse.rs`, before any entry point is called, so nothing this crate admits or
  refuses changes. `tests/incumbent_differential.rs` is updated to match: the entry point that
  used to be a second, disagreeing acceptance is now a second refusal, and the test and its
  doc comment say so rather than silently going green on an overbroad old assertion.

## 0.1.3

### Changed

Package metadata only. The `repository` field now points at the monorepo,
https://github.com/probityai/agent-evidence, where the crate is developed. No code,
test vector, refusal or public API changed.

## 0.1.2

### Added

- Optional `serde` serialization of the existing error enum and a shared
  `Options::check_input_length` byte-cap check for allocation boundaries. The
  check does not parse or admit bytes. Native defaults and refusal fields are
  unchanged.
- A separate public WASM binding crate for raw-byte `admit` and `admit_ijson`,
  requiring Rust 1.81 or newer and retaining its own dependency lock. It does not
  raise the native core's Rust or dependency floors.
- An ESM npm package for Node and browsers, with one Rust-built WASM artifact,
  `Uint8Array` input and output, and `JcsError` preserving native variants and
  fields. Its first version is `0.1.0`, with its own `npm-v0.1.0` release tag and
  registry artifact identity.
- Packed Node, browser and TypeScript consumer checks against the native core
  and retained independent fixtures, plus an OIDC release workflow that publishes
  the qualified tarball with provenance.

## 0.1.1 - 2026-09-30

### Changed

- The `serde` requirement is now `1.0.100`, down from `1.0.229`. 0.1.0 asked for more than it
  uses, so a dependent on serde 1.0.228 had its lockfile moved to 1.0.229, and serde_derive
  1.0.229 brought syn 3 in beside syn 2. 1.0.100 is the lowest the dependency graph allows:
  `serde_json_canonicalizer` 0.3.2 needs `serde_json` 1.0.87, which needs serde 1.0.100.
- The `serde_json` dev-dependency is now `1.0.87`, so the suite can run at that floor.

### Added

- `tests/dependency_floor.rs`, which fails when a runtime floor changes.
- CI: the suite on stable with rustfmt, clippy and rustdoc as errors; on the MSRV; and on the
  MSRV with every dependency resolved to its lowest allowed version (`-Z minimal-versions`).

## 0.1.0 - 2026-09-19

First release. Admission control for JSON about to be signed, decided on the raw bytes before
any decode, with RFC 8785 canonicalization delegated to `serde_json_canonicalizer`.

### Added

Three entry points that canonicalize, and two that answer a verifier's question directly:

- `admit`, `admit_ijson` and `admit_with`: `&[u8]` in, canonical `Vec<u8>` out.
- `is_canonical` and `is_canonical_with`, because a verifier must hash the bytes it received
  rather than bytes it re-serialized.

Taking bytes is a design decision rather than a convenience. A surrogate written directly in
UTF-8 and an overlong form cannot be represented in a Rust string, so a `&str` entry point
cannot be handed them at all.

Then the supporting surface:

- `Options`, with seven `const` builder methods, so you can build a profile in a static.
- `Error`, `#[non_exhaustive]`, ten variants, each carrying a byte offset or the offending
  token.
- `DEFAULT_MAX_DEPTH` (128, the value in-toto's normative text carries),
  `MAX_SUPPORTED_DEPTH` (512) and `DEFAULT_MAX_BYTES` (20 MiB).

**What this refuses that a serializer over a parsed value cannot.** Structural faults, which a parse destroys on its way past them:

- A repeated object member, compared on the decoded name. By the time a `serde_json::Value`
  exists the repeat has collapsed to last-wins.
- Nesting past a depth cap, charged per open container.
- An input past a size cap. A depth cap bounds the stack; a size cap bounds the heap.

String faults, checked before any decode:

- Unpaired or mispaired surrogate escapes.
- Surrogates encoded directly in the bytes, and overlong forms.
- Unicode noncharacters, under the I-JSON profile only.

Number faults, decided on the digit string:

- An integer at or above 2^53 under the safe-integer profile. The check is notation-blind, so
  `1e21` is seen as the integer it denotes.
- A number with a fractional part, under the integers-only tightening.
- A number token with no finite double.
