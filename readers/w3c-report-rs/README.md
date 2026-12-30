# Check a per-check report in Rust

This Rust reader lets implementers compare their reports with the v0.1 public agent conformance corpus. It can also validate one emitted report and compare its bytes with another emitter.

## Run the corpus

From a checkout of [Agent Evidence Vectors](https://github.com/probityai/agent-evidence-vectors) with Rust 1.88 or newer, run the following commands.

```sh
cargo test --locked --manifest-path readers/w3c-report-rs/Cargo.toml
cargo run --locked --manifest-path readers/w3c-report-rs/Cargo.toml -- corpora/vectors-w3c-report
```

The reader checks members against the corpus manifest and prints one line for each finding. In single-report mode, `--report` selects a file and `--against` adds a comparison file. The reader recomputes the check-set digest and leaf count.

This tool builds from source. Its manifest disables publishing to crates.io.

[CLI](https://github.com/probityai/agent-evidence-vectors/blob/main/readers/w3c-report-rs/src/main.rs) · [Corpus](https://github.com/probityai/agent-evidence-vectors/tree/main/corpora/vectors-w3c-report)
