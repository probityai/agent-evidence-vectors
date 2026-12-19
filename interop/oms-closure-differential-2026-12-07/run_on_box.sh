#!/usr/bin/env bash
# Differential run for the OMS closure predicate draft (ossf/model-signing-spec PR 21), on a box.
#
#   ~/.claude/scripts/box_run.sh mss21-1206 --fetch <out dir relative to the checkout> <local dir> -- \
#       bash interop/oms-closure-differential-2026-12-07/run_on_box.sh
#
# Steps: clone the draft's branch at the pinned commit, prove the checkout is that commit, run the
# draft's OWN check.py once (its 26 cases must pass, or the reference is not what it claims), then
# run the new cases against the same reference functions. Dependencies come from this directory's
# pyproject.toml and uv.lock.
set -u
HERE="$(cd "$(dirname "$0")" && pwd)"
PIN=4130e3f849e109b6f057da1e7f0abd1b0a849e2c
SPEC="${TMPDIR:-/tmp}/model-signing-spec"
OUT="$HERE/run-out"
mkdir -p "$OUT"
exec > >(tee "$OUT/run.log") 2>&1

# shellcheck disable=SC1091
. "$HERE/../../scripts/lib/steps.sh"

step clone git clone --quiet --branch spec/closure-predicate https://github.com/michikuehne/model-signing-spec.git "$SPEC"
step pin sh -c "test \"\$(git -C '$SPEC' rev-parse HEAD)\" = $PIN && git -C '$SPEC' rev-parse HEAD > '$OUT/spec-head.txt'"
step sync uv sync --project "$HERE" --frozen
step drafts-own-check uv run --project "$HERE" --frozen python3 "$SPEC/test-vectors/closure/v0.1/check.py"
step differential uv run --project "$HERE" --frozen python3 "$HERE/oms_closure_differential.py" --spec-repo "$SPEC" --out "$OUT"
steps_finish
