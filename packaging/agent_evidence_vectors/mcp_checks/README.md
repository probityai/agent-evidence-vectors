# MCP conformance checks.json: one run record from the raw result files

This directory holds a reader and a frozen corpus for the raw `checks.json` files that the MCP
conformance suite's runner writes with `-o <dir>`: one directory per scenario, one JSON array of
check occurrences in each. The files alone cannot say which scenarios were selected, so a
scenario that crashed, was skipped as not applicable, or was never run leaves no trace and the
denominator shrinks without notice. The reader joins the directories to a population the
consumer names and judges the whole run.

| File | Holds |
| --- | --- |
| `reader.py` | `aggregate(results, expected, expected_failures)`: the run record, with a verdict and reason codes. Stdlib-only and offline. |
| `run.py` | The `agent-evidence-vectors mcpchecks` command: `aggregate` and `run`. |
| `corpus/runs/` | Every case: the result tree, the population (`expected.json`) and, where used, `expected-failures.yaml`. |
| `corpus/captured/` | Runs of the suite at commit 49103de6, copied unchanged and pinned by SHA-256 in `corpus/captured.json`. |
| `corpus/cases.json`, `corpus/manifest.json` | The answers, and the digest of every other member. |

## What it reads

The layout and field types come from the suite's source at commit
`49103de6ed70804e940637bf3e9e29e4a3f54e64` (`src/runner/server.ts`, `src/runner/client.ts`,
`src/types.ts`) and were checked against runs of that commit kept under `corpus/captured/`. The
runner source files that write them are unchanged on the suite's `main` of 10 November 2026. A server result directory is
`server-<scenario>-<timestamp>`, an authorization-server one is `authorization-server-<scenario>-<timestamp>`
and a client one is `<scenario>-<timestamp>`; a scenario name may
contain a slash, which makes a nested directory, and a name may itself start with `server-`, so the
reader matches each population entry to its directory by exact pattern per side.

`expected.json` is the consumer's population: every scenario the run must contain, each with its
side, optional `required_check_ids`, and optionally `excluded` with a reason. `policy.required_statuses`
(default `SUCCESS`) is the statuses a required check may hold. `--expected-failures` takes the suite's
own baseline list (`server:` and `client:`, `- <scenario>` or `- <scenario>:<check-id>`).

## What it refuses

| Situation | Result |
| --- | --- |
| no directory for a scenario; a directory with no `checks.json` (a thrown scenario and a not-applicable skip leave the same); two directories for one scenario | incomplete |
| `checks.json` not JSON, with a duplicate member, or not an array; a check that is not an object, lacks a field, has a field of the wrong type or an unknown status | incomplete |
| an empty array; every check SKIPPED (no SUCCESS or FAILURE check) | incomplete |
| a required id absent (ids are compared as exact strings: another case or a trailing space is another id) | incomplete |
| a required id whose collapsed verdict is not in `required_statuses` (a FAILURE or WARNING on any occurrence, or only SKIPPED or INFO); a FAILURE or WARNING the baseline does not excuse | failing |
| a baseline entry for a scenario or check that now passes | stale |
| an excluded scenario that has a `checks.json` | incomplete |

A check id is not unique within a run: the suite re-emits an id when a flow repeats, and its own
baseline logic collapses repeats most-severe-first. So every occurrence is recorded, and a required
id is judged on that same collapse: one verdict per id, a FAILURE or WARNING on any occurrence
fails it, SUCCESS outranks SKIPPED, and an id seen only as INFO has no verdict of its own. A baseline never excuses a scenario with no
usable output: the suite's runner turns a thrown scenario into an in-memory failure that a baseline
entry can excuse, and this reader does not. The verdict is `accept` only for a non-empty population
that is complete, with no unexcused failure and no stale entry.

## Run it

```sh
python -m pip install agent-evidence-vectors==VERSION
conformance server --url "$URL" --suite active -o results
agent-evidence-vectors mcpchecks aggregate --results results --expected expected.json \
    --expected-failures baseline.yaml --output run-record
agent-evidence-vectors mcpchecks run --output mcpchecks-report
```

`aggregate` exits 0 on accept, 1 on reject and 2 when an input cannot be read. `run` replays every
corpus case without reading its expected answer, writes `report.json` and exits 1 if any case
differs. From a checkout, run `python -m agent_evidence_vectors.mcp_checks.run run` inside
`packaging/` with `--implementation-revision "$(git rev-parse HEAD)"`.

## How the cases are built

`scripts/mcp-checks-build.py` writes the corpus and CI checks that the committed files are what it
writes. Each negative starts from a positive twin, changes one thing and declares the paths it
changed; the answers are written out in that script, and no reader produces them. Git cannot hold an
empty directory, so a result directory the runner left empty carries one empty `.keep` file, which
the reader never reads. `scripts/mcp-checks-test.py` proves that every positive is accepted and every
negative rejected for exactly the reason it names, that a negative differs from its twin only in its
declared paths, and that a naive reader which sums the files that exist accepts the negatives that
the population join exists to refuse.

A reader that agrees with the corpus is a same-code reproduction when it shares this reader's logic.
The corpus separates a reader that joins the population from one that does not; it does not establish
that a run's results are true.
