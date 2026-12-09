#!/usr/bin/env bash
# Lane-only helper (never committed): regenerate every derived file and the generated documents of a merged tree,
# then write what changed to regen-out/ so the lane can apply it. Runs as one HPG job.
set -u
OUT=regen-out
rm -rf "$OUT"; mkdir -p "$OUT"
snap() {
  find . \( -path ./.venv -o -path "./$OUT" -o -name __pycache__ -o -path ./.git -o -path ./.pytest_cache \) -prune -o -type f -print0 \
    | sort -z | xargs -0 sha256sum
}
snap > "$OUT/before.sha"
. "$HPG_STEPS"
UVR="uv run --locked --python 3.13 --extra generators --group crosscheck python"
step regenerate-derived $UVR scripts/regenerate-derived.py
step corpus-registry $UVR scripts/corpus-registry.py
step coverage-matrix $UVR scripts/coverage-matrix-gate.py
step forcing-honesty $UVR scripts/condition-forcing-gate.py
snap > "$OUT/after.sha"
# changed or added files, and removed files
awk '{print $2}' "$OUT/before.sha" | sort > "$OUT/before.names"
awk '{print $2}' "$OUT/after.sha" | sort > "$OUT/after.names"
comm -13 "$OUT/before.names" "$OUT/after.names" > "$OUT/added.txt"
comm -23 "$OUT/before.names" "$OUT/after.names" > "$OUT/removed.txt"
diff <(sort -k2 "$OUT/before.sha") <(sort -k2 "$OUT/after.sha") | awk '/^>/ {print $3}' | sort -u > "$OUT/changed-or-added.txt"
tar -cf "$OUT/changed.tar" -T "$OUT/changed-or-added.txt" 2> "$OUT/tar.err"
echo "REGEN_CHANGED $(wc -l < "$OUT/changed-or-added.txt") added=$(wc -l < "$OUT/added.txt") removed=$(wc -l < "$OUT/removed.txt")"
# fixed-point proof: every check form passes on the regenerated tree
step check-derived $UVR scripts/regenerate-derived.py --check
step check-registry $UVR scripts/corpus-registry.py --check
step check-matrix $UVR scripts/coverage-matrix-gate.py --check
step check-forcing $UVR scripts/condition-forcing-gate.py --check
steps_finish
