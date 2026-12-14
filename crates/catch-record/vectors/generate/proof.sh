#!/usr/bin/env bash
# Proof for the catch-record crate and the jcs-admit 0.1.5 addition it reads through. CI
# (.github/workflows/crate-catch-record.yml) runs the catch-record group, and a cluster or a
# laptop runs both, so the proof and CI cannot drift apart. Run from the repository root:
#
#   bash crates/catch-record/vectors/generate/proof.sh              # both groups
#   bash crates/catch-record/vectors/generate/proof.sh catch-record # one group
#
# jcs-admit: format, clippy and rustdoc with warnings as errors, every test on stable and on
# its rust-version, and the mutation-sweep anchors.
# catch-record: the committed lock file, format, clippy, rustdoc, every test on stable and on
# its rust-version, the name scan over exactly the files a package would ship, and the vector
# file equal to its generator's output.
#
# The name scan refuses the digests in DSSE_FORBIDDEN_SHA256. Without them it scans against
# an empty list and says so on stderr; DSSE_REQUIRE_FORBIDDEN_LIST=1 (set by CI) makes an
# empty list a failure.
# The step functions are called through step(), which shellcheck cannot follow (SC2317).
# shellcheck disable=SC2317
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
[ -f "$root/crates/catch-record/RULES.md" ] || { echo "run from the repository root" >&2; exit 2; }
# A rustup toolchain in the home directory, where the cluster and most hosts keep it.
case ":$PATH:" in *":$HOME/.cargo/bin:"*) ;; *) export PATH="$HOME/.cargo/bin:$PATH" ;; esac
cargo --version && rustc --version
export CARGO_TERM_COLOR=never GOWORK=off
groups=${*:-jcs-admit catch-record}
for g in $groups; do
  case $g in jcs-admit | catch-record) ;; *) echo "unknown group: $g" >&2; exit 2 ;; esac
done

msrv_test() {
  msrv=$(sed -n 's/^rust-version = "\(.*\)"$/\1/p' Cargo.toml)
  [ -n "$msrv" ] || { echo "no rust-version in Cargo.toml" >&2; return 1; }
  rustup toolchain install "$msrv" --profile minimal && cargo +"$msrv" test --locked
}

# The files `cargo package` would ship, copied out and scanned decoded. The listing needs no
# registry, so it works while the path dependencies are unpublished.
package_scan() {
  out=$(mktemp -d) || return 1
  cargo package --list > "$out/list" || return 1
  while IFS= read -r f; do
    case $f in
      .cargo_vcs_info.json) continue ;;  # written by cargo at package time
      Cargo.toml.orig) src=Cargo.toml ;; # the manifest as written
      *) src=$f ;;
    esac
    mkdir -p "$out/pkg/$(dirname "$f")" && cp "$src" "$out/pkg/$f" || return 1
  done < "$out/list"
  test -f "$out/pkg/RULES.md" && test -f "$out/pkg/vectors/rule-vectors.json" || return 1
  if [ -e "$out/pkg/vectors/generate" ]; then
    echo "the generator ships in the package; Cargo.toml excludes it" >&2
    return 1
  fi
  DSSE_SCAN_ROOT="$out/pkg" cargo test --locked --all-features --test no_private_names no_shipped_file
}

regen() {
  out=$(mktemp -d) || return 1
  (cd "$root/crates/catch-record/vectors/generate" &&
    uv run --project "$root" --locked --extra dev python -I gen_vectors.py "$out/regenerated.json") &&
    diff -u "$root/crates/catch-record/vectors/rule-vectors.json" "$out/regenerated.json"
}

for g in $groups; do
  case $g in
    jcs-admit)
      cd "$root/crates/jcs-admit" || exit 2
      step jcs-fmt cargo fmt --check
      step jcs-clippy cargo clippy --locked --all-targets --all-features -- -D warnings
      step jcs-doc env RUSTDOCFLAGS=-D\ warnings cargo doc --locked --no-deps --all-features
      step jcs-test cargo test --locked --all-features
      step jcs-msrv msrv_test
      step jcs-anchors python3 tools/mutation_sweep.py --check-anchors
      ;;
    catch-record)
      cd "$root/crates/catch-record" || exit 2
      step cr-lockfile test -f Cargo.lock
      step cr-fmt cargo fmt --check
      step cr-clippy cargo clippy --locked --all-targets --all-features -- -D warnings
      step cr-doc env RUSTDOCFLAGS=-D\ warnings cargo doc --locked --no-deps --all-features
      step cr-test cargo test --locked --all-features
      step cr-msrv msrv_test
      step cr-package-scan package_scan
      step cr-vectors-regenerate regen
      ;;
  esac
done
echo "STEPS overall=$fail total=$total failed=$fail"
exit "$fail"
