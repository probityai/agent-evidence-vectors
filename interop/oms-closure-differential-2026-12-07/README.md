# OMS closure predicate draft: differential cases

The closure predicate draft in [ossf/model-signing-spec#21](https://github.com/ossf/model-signing-spec/pull/21) ships a reference checker, `test-vectors/closure/v0.1/check.py`. This folder holds cases that the draft's own check does not run, and the answer the draft's reference functions give for each. It is a record of one run against one commit, not a corpus of this repository.

Each case carries the answer the draft text requires (`spec_expected`) and the section it comes from (`cite`). I wrote every expected answer from the text before the run. The script then calls the draft's `manifest_digest`, `check_binding`, `check_fetch` and `statement_errors`, imported unchanged from `check.py`, and compares. A difference is a difference between the reference and the text.

The input is the branch `spec/closure-predicate` of [michikuehne/model-signing-spec](https://github.com/michikuehne/model-signing-spec) at commit `4130e3f849e109b6f057da1e7f0abd1b0a849e2c`. The run refuses to start on any other commit.

## Case groups

| Group | Draft section | What the case changes |
|---|---|---|
| B | 6.2, model binding | a model whose resource list lost, gained or doubled an entry, or carries a malformed digest |
| F | 6.3, fetch check | a closure that lost a dependency or one of its files, a name that differs in case, and the algorithms the registry allows |
| S | 3.2 to 3.4, statement rules | a statement that lost a required field, or names a file the OMS path rules (OMS 1.0, 6.1.2) forbid |

## Result at the pinned commit

`run-out/results.json` has one row per case with `spec_expected`, `reference` and `result`. The `result` values are:

- `agree`: the reference answers what the text requires. Every dropped or added model entry, and every dropped dependency or dependency file, is in this class.
- `NO VERDICT`: the reference raises instead of answering. A duplicate resource name makes `check_binding` raise, where Section 4 says to reject the list. A `blake3` resource makes `check_fetch` raise, because it hashes with `hashlib`, although the registry and the schema allow `blake3` and Section 6.3 has no result for a consumer without the algorithm. An odd-length digest passes the schema pattern and raises in `manifest_digest`, and the text is silent there.
- `DISAGREE`: the reference accepts a statement the text, read with 3.3.3 and 3.4, requires to be rejected. The cases are resource names that break OMS 6.1.2: `../../etc/passwd`, `/etc/passwd`, `./pkg//mod.py`, `pkg/` and a lone surrogate. `statement_errors` takes any non-empty string.
- `SPEC SILENT`: the text gives no answer. With `../../etc/passwd` declared, a fetch of that path returns `match`, because names are compared byte for byte.

Whether OMS 6.1.2 is meant to be enforced by the checker or left to the schema is the draft authors' decision. The `DISAGREE` rows state what the cases show under one reading of 3.3.3 and 3.4.

## Reproduce

```sh
bash interop/oms-closure-differential-2026-12-07/reproduce.sh
```

The script clones the draft branch, checks the commit, runs the draft's own `check.py` first, then runs `oms_closure_differential.py` and rewrites `run-out/`. Python dependencies come from `pyproject.toml` and `uv.lock` in this folder. `SHA256SUMS.tsv` lists the digest of every file here, so a rerun can be compared byte for byte; `run.log` carries the interpreter version and the order of the steps.

The run also checks two known answers before any case: BLAKE2b-512 of `abc` against the RFC 7693 value, and BLAKE3 of the empty input against the published test vector. They show the digest functions the cases rely on are the real ones.

## Scope

This checks the draft's reference functions against the draft's text. It does not run any signer or verifier implementation, and it is not a conformance suite for the predicate. No part of the draft or of the OMS specification is copied here.
