#!/bin/bash
# Rebuild the census behind scripts/scan-census-1208.tsv and its before count, on a job node:
#   hpg_run.sh <name> --commit HEAD -- bash scripts/scan-census-1208.sh
# The two files are printed between CENSUS_TIP_BEGIN/END and CENSUS_BASE_BEGIN/END. The default
# branch is pinned to the commit it had when the job started, and the base is the last revision
# that still held the retired scanners.
. "$HPG_STEPS"
export CENSUS_EXPLAIN=1
MAIN_SHA=$(git rev-parse origin/main)
echo "CENSUS_MAIN $MAIN_SHA"
step census_tip bash -c "python3 scripts/scan-census-1208.py --base ab29c83a2 --root tip --main $MAIN_SHA > \$TMPDIR/tip.tsv"
echo CENSUS_TIP_BEGIN
cat "$TMPDIR/tip.tsv"
echo CENSUS_TIP_END
step census_base bash -c "python3 scripts/scan-census-1208.py --base ab29c83a2 --root base --main $MAIN_SHA > \$TMPDIR/base.tsv"
echo CENSUS_BASE_BEGIN
cat "$TMPDIR/base.tsv"
echo CENSUS_BASE_END
steps_finish
