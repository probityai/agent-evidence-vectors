#!/bin/bash
# Rebuild the census behind scripts/scan-census-1208.tsv, or its before count:
#   bash scripts/scan-census-1208.sh tip
#   bash scripts/scan-census-1208.sh before
#   bash scripts/scan-census-1208.sh build
# `tip` runs the root scanner over every case at the checked-out commit and compares the result
# with the committed file, which also supplies the retired scanners' verdicts. `before` ran the root
# scanner as it was at the base revision and is refused now: its cases hold the root test's stand-in
# words, which that scanner does not list. The count it printed is in the reasons file. The default branch is
# pinned to the commit the committed file was read at, which the reasons file names. A full run
# takes about two hours.
set -euo pipefail
export CENSUS_EXPLAIN=1
BASE=ab29c83a2
MAIN_SHA=$(sed -n 's/^# *\([0-9a-f]\{40\}\) (CENSUS_MAIN.*/\1/p' scripts/scan-census-reasons.toml)
echo "CENSUS_MAIN $MAIN_SHA"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
case "${1:-}" in
build)
    # The census to commit: the root at this commit over every case, the retired verdicts taken
    # from the committed file where it holds the case, and all three scanners run where it does not.
    python3 scripts/scan-census-1208.py --base "$BASE" --root tip --main "$MAIN_SHA" \
        --retired-from scripts/scan-census-1208.tsv > "$work/build.tsv"
    echo CENSUS_BUILD_BEGIN
    cat "$work/build.tsv"
    echo CENSUS_BUILD_END
    echo "CENSUS_AFTER_COUNT $(awk -F'\t' 'NR > 1 && ($4 == "refuse" || $5 == "refuse") && $3 != "refuse"' "$work/build.tsv" | wc -l)"
    ;;
tip)
    python3 scripts/scan-census-1208.py --base "$BASE" --root tip --main "$MAIN_SHA" \
        --retired-from scripts/scan-census-1208.tsv > "$work/tip.tsv"
    diff "$work/tip.tsv" scripts/scan-census-1208.tsv
    ;;
before)
    python3 scripts/scan-census-1208.py --base "$BASE" --root base --main "$MAIN_SHA" \
        --retired-from scripts/scan-census-1208.tsv > "$work/before.tsv"
    echo CENSUS_BEFORE_BEGIN
    cat "$work/before.tsv"
    echo CENSUS_BEFORE_END
    echo "CENSUS_BEFORE_COUNT $(awk -F'\t' 'NR > 1 && ($4 == "refuse" || $5 == "refuse") && $3 != "refuse"' "$work/before.tsv" | wc -l)"
    ;;
*)
    echo "usage: scan-census-1208.sh build|tip|before" >&2
    exit 2
    ;;
esac
