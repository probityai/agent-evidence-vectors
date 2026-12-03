#!/usr/bin/env bash
# w68 close proof (overlay, not committed).
. "$HPG_STEPS"
export GOTOOLCHAIN=local GOMODCACHE=/blue/bonniejdorr/shlokgilda/hpg-run/env/go/pkg/mod GOFLAGS=-modcacherw
W="$(mktemp -d)"
step build env GOWORK=off go build -o "$W/case-verdict" ./cmd/case-verdict
step gotable env GOWORK=off go test -count=1 -run 'TestReaderByteProfile|TestReadIn|TestJudgeRefusesAManifest|TestIdentityBinding|TestOwnerChecks' ./corpusreaders/
step gorecsig env GOWORK=off go test -count=1 -run 'Receipt' ./corpusreaders/
step pytable uv run --no-sync python -m pytest -q -p no:cacheprovider -o addopts= tests/test_reader_byte_profile.py
step idtests uv run --no-sync python -m pytest -q -p no:cacheprovider -o addopts= corpora/vectors-identity-binding/tests
step rails uv run --no-sync python scripts/identity-owner-rails-test.py
step ruff uv run --no-sync ruff check packaging corpora/vectors-identity-binding scripts/identity-owner-rails-test.py tests/test_reader_byte_profile.py
step gen uv run --no-sync python -c "import subprocess,sys; subprocess.run([sys.executable,'corpora/vectors-identity-binding/gen_vectors.py'],check=True); r=subprocess.run(['git','status','--porcelain','corpora/vectors-identity-binding'],capture_output=True,text=True); print(r.stdout); sys.exit(1 if r.stdout.strip() else 0)"
H="$(git rev-parse HEAD)"
git worktree add -q "$W/base" a177bd32e5a6 2>/dev/null || git -c advice.detachedHead=false clone -q --no-checkout . "$W/base"
git -C "$W/base" checkout -q a177bd32e5a6
printf 'member web-key-replaced-before-proof\n' > "$W/moves-a177"
step ba_a177 uv run --no-sync python scripts/test_w68close_before_after.py "$W/base" "$PWD" "$W/ba1" base "$W/moves-a177"
git worktree add -q "$W/r4" 89b564893eab 2>/dev/null || git -c advice.detachedHead=false clone -q --no-checkout . "$W/r4"
git -C "$W/r4" checkout -q 89b564893eab
printf '%s\n' 'member wba-key-integer-x' 'member web-key-integer-x-undecodable-before-proof' 'probe ib wba fingerprint key with integer x' 'probe ib key-1 integer x at signing, undecodable before proof' > "$W/moves-r4"
step ba_r4 uv run --no-sync python scripts/test_w68close_before_after.py "$W/r4" "$PWD" "$W/ba2" head "$W/moves-r4"
git worktree add -q "$W/mut" "$H" 2>/dev/null || git -c advice.detachedHead=false clone -q --no-checkout . "$W/mut"
git -C "$W/mut" checkout -q "$H"
step mutant uv run --no-sync python scripts/test_w68close_mutant.py "$W/mut"
steps_finish
