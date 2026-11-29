#!/usr/bin/env bash
# Proof for the catch-record crate and the jcs-admit 0.1.5 addition: format, clippy with
# warnings as errors, docs, every test of both crates, and the vector file equal to its
# generator's output. Run from the repository root.
set -u
fail=0
total=0
step() {
  name=$1
  shift
  total=$((total + 1))
  echo "=== STEP $name"
  "$@"
  rc=$?
  echo "=== STEP $name rc=$rc"
  [ "$rc" -eq 0 ] || fail=$((fail + 1))
}
root=$(pwd)
# A rustup toolchain in the home directory, where the cluster and most hosts keep it.
case ":$PATH:" in *":$HOME/.cargo/bin:"*) ;; *) export PATH="$HOME/.cargo/bin:$PATH" ;; esac
cargo --version && rustc --version
export CARGO_TERM_COLOR=never GOWORK=off
cd "$root/crates/jcs-admit" || exit 2
step jcs-fmt cargo fmt --check
step jcs-clippy cargo clippy --locked --all-targets --all-features -- -D warnings
step jcs-doc env RUSTDOCFLAGS=-D\ warnings cargo doc --locked --no-deps --all-features
step jcs-test cargo test --locked --all-features
cd "$root/crates/catch-record" || exit 2
if [ ! -f Cargo.lock ]; then
  step cr-lockfile cargo generate-lockfile
fi
step cr-fmt cargo fmt --check
step cr-clippy cargo clippy --locked --all-targets --all-features -- -D warnings
step cr-doc env RUSTDOCFLAGS=-D\ warnings cargo doc --locked --no-deps --all-features
step cr-test cargo test --locked --all-features
cd "$root/crates/catch-record/vectors/generate" || exit 2
regen() {
  uv run --project "$root" --frozen --group dev python -I gen_vectors.py "$TMPDIR_CR/regenerated.json" &&
    diff -u ../rule-vectors.json "$TMPDIR_CR/regenerated.json"
}
TMPDIR_CR=$(mktemp -d)
step cr-vectors-regenerate regen
mkdir -p "$root/box-out"
cp "$root/crates/catch-record/Cargo.lock" "$root/box-out/"
echo "STEPS overall=$fail total=$total failed=$fail"
exit "$fail"
