#!/usr/bin/env bash
# Rebuild run-out/ from the pinned draft checkout. Needs git and uv.
#
#   bash interop/oms-closure-differential-2026-12-07/reproduce.sh
#
# Steps: clone the draft's branch, prove the checkout is the pinned commit, run the draft's own
# check.py once (the reference must pass its own cases before anything else is read from it),
# then run the cases in this folder against the same reference functions. The Python
# dependencies come from pyproject.toml and uv.lock in this folder.
set -euo pipefail
# uv would warn about, and ignore, an environment active in the caller's shell.
unset VIRTUAL_ENV

HERE="$(cd "$(dirname "$0")" && pwd)"
PIN=4130e3f849e109b6f057da1e7f0abd1b0a849e2c
SPEC="${SPEC_DIR:-$(mktemp -d)/model-signing-spec}"
OUT="$HERE/run-out"
mkdir -p "$OUT"
exec > >(tee "$OUT/run.log") 2>&1

echo "STEP clone"
git clone --quiet --branch spec/closure-predicate https://github.com/michikuehne/model-signing-spec.git "$SPEC"
echo "STEP pin"
test "$(git -C "$SPEC" rev-parse HEAD)" = "$PIN"
git -C "$SPEC" rev-parse HEAD > "$OUT/spec-head.txt"
echo "STEP sync"
uv sync --project "$HERE" --frozen
echo "STEP drafts-own-check"
uv run --project "$HERE" --frozen python3 "$SPEC/test-vectors/closure/v0.1/check.py"
echo "STEP differential"
uv run --project "$HERE" --frozen python3 "$HERE/oms_closure_differential.py" --spec-repo "$SPEC" --out "$OUT"
echo "STEPS done"
