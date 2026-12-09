#!/usr/bin/env bash
# The cheap checks a batch run holds a pull request to, run before the pull request is opened.
#
# CI runs once per batch, so a plain pull request starts none of the heavy jobs. A batch lane
# once opened PR 720 without running `go test ./corpusreaders` or the CI mypy step, and three
# jobs went red inside the queue. scripts/pre-queue.py is the one list of those checks (the
# merge subject, ruff, mypy --strict, the count gate, the derived files, each package's
# docs-style gate, the crate locks and the corpusreaders Go tests). The pre_queue job of ci.yml
# runs it on every pull request and this script runs the same file here, so the two cannot drift.
#
#   bash scripts/precheck.sh        judge the checked-out commit as pull request number 9999
#   PR_TITLE='...' PR_NUMBER=842 bash scripts/precheck.sh
#
# Exit 0 when every check passed, 1 when any failed (pre-queue.py names each), 2 when it could
# not run.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
for tool in uv go; do
  command -v "$tool" >/dev/null || { echo "precheck: $tool is not installed" >&2; exit 2; }
done
export PR_TITLE="${PR_TITLE:-$(git log -1 --format=%s)}"
export PR_NUMBER="${PR_NUMBER:-9999}"
export PR_AUTHOR="${PR_AUTHOR:-}"
export GITHUB_BASE_REF="${GITHUB_BASE_REF:-main}"
exec uv run --locked --python 3.13 --extra dev --extra generators --group crosscheck \
  python scripts/pre-queue.py
