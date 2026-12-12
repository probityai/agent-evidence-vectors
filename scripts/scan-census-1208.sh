#!/bin/bash
# Rebuild the census behind scripts/scan-census-1208.tsv, or its before count, on a job node:
#   hpg_run.sh <name> --time 02:00:00 --commit HEAD -- bash scripts/scan-census-1208.sh tip
#   hpg_run.sh <name> --time 02:00:00 --commit HEAD -- bash scripts/scan-census-1208.sh before
#   hpg_run.sh <name> --time 02:00:00 --commit HEAD -- bash scripts/scan-census-1208.sh build
# `tip` runs the three scanners over every case at the checked-out commit and compares the result
# with the committed file. `before` runs only the root scanner as it was at the base revision (the
# retired scanners' verdicts are the committed file's: the same files at the same revision) and
# prints how many cases a retired scanner refused that the root passed then. The default branch is
# pinned to the commit the committed file was read at, which the reasons file names.
# shellcheck source=/dev/null
. "$HPG_STEPS"
export CENSUS_EXPLAIN=1
BASE=ab29c83a2
MAIN_SHA=$(sed -n 's/^# *\([0-9a-f]\{40\}\) (CENSUS_MAIN.*/\1/p' scripts/scan-census-reasons.toml)
echo "CENSUS_MAIN $MAIN_SHA"
case "${1:-}" in
build)
    # The census to commit: the root at this commit over every case, the retired verdicts taken
    # from the committed file where it holds the case, and all three scanners run where it does not.
    step census_build bash -c "python3 scripts/scan-census-1208.py --base $BASE --root tip --main $MAIN_SHA --retired-from scripts/scan-census-1208.tsv > \$TMPDIR/build.tsv"
    echo CENSUS_BUILD_BEGIN
    cat "$TMPDIR/build.tsv"
    echo CENSUS_BUILD_END
    echo "CENSUS_AFTER_COUNT $(awk -F'\t' 'NR > 1 && ($4 == "refuse" || $5 == "refuse") && $3 != "refuse"' "$TMPDIR/build.tsv" | wc -l)"
    ;;
tip)
    step census_tip bash -c "python3 scripts/scan-census-1208.py --base $BASE --root tip --main $MAIN_SHA > \$TMPDIR/tip.tsv"
    step census_tip_equals_committed diff "$TMPDIR/tip.tsv" scripts/scan-census-1208.tsv
    ;;
before)
    step census_before bash -c "python3 scripts/scan-census-1208.py --base $BASE --root base --main $MAIN_SHA --retired-from scripts/scan-census-1208.tsv > \$TMPDIR/before.tsv"
    echo CENSUS_BEFORE_BEGIN
    cat "$TMPDIR/before.tsv"
    echo CENSUS_BEFORE_END
    echo "CENSUS_BEFORE_COUNT $(awk -F'\t' 'NR > 1 && ($4 == "refuse" || $5 == "refuse") && $3 != "refuse"' "$TMPDIR/before.tsv" | wc -l)"
    ;;
*)
    echo "usage: scan-census-1208.sh build|tip|before" >&2
    exit 2
    ;;
esac
steps_finish
