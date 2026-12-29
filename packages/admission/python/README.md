# agent-evidence-admission

Checks that an artifact has the digest its document names: a TEA artifact, a CycloneDX SBOM or VEX, or an in-toto statement.

It is for manufacturers, integrators and admission controllers that receive a compliance document for a release and need to know the document covers the bytes they actually hold.

## Install

Start in a new directory with Python 3.10 or newer and [uv](https://github.com/astral-sh/uv).
Install the checker in its own environment:

```sh
uv venv admission-env
uv pip install --python admission-env/bin/python agent-evidence-admission==0.3.0
```

## Example

Create three known bytes and a synthetic in-toto statement that names their digest:

```sh
printf 'abc' > artifact.txt
cat > statement.json <<'JSON'
{
  "_type": "https://in-toto.io/Statement/v1",
  "subject": [{"name": "artifact.txt", "digest": {"sha256": "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"}}],
  "predicateType": "https://example.org/digest-demo/v1",
  "predicate": {}
}
JSON
admission-env/bin/agent-evidence-admission digest-check statement.json artifact.txt
```

It prints:

```text
PASS artifact.txt has sha256:ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad, named in statement.json
```

A match binds the document to bytes. It does not verify a signature or admit a workload.

Change one byte and repeat the check.

```sh
printf 'abd' > artifact.txt
admission-env/bin/agent-evidence-admission digest-check statement.json artifact.txt
```

Expect `FAIL digest-mismatch` and exit 1. An unreadable file exits 2. Use a fresh artifact copy for the next check.

## Coverage check

`agent-evidence-admission coverage-check bom.json --require library,service,machine-learning-model` reports, for each class a buyer requires, whether a CycloneDX BOM or an SPDX 3 document assessed it, marked it not assessed with a reason (`unknown` or `withheld`), points at a covering document, or says nothing. It exits 1 on a missing or doubly selected class and on a not-assessed entry with no reason and no covering reference. `--required` reads the list from a file, `--json` prints the report. The [vectors](https://github.com/probityai/agent-evidence-vectors/blob/main/packages/admission/python/vectors/coverage/manifest.json) are its positive and negative cases.

## Client MCP allowlists

`agent-evidence-admission generate admit-list.json --out generated` turns one list of admitted MCP
servers into the allowlist that Claude Code, Cursor and Windsurf each enforce, plus a static MCP
registry for the GitHub Copilot registry-only policy. Each server is written as its exact command
and arguments or its exact URL. The report names, for each server, what each client matches. No
client hashes the bytes it starts, so the admitted digest is listed as unbound. A server a client
cannot express exactly is refused for that client (exit 1), not widened. See
[the guide](https://github.com/probityai/agent-evidence-vectors/blob/main/packages/admission/docs/CLIENT-ALLOWLISTS.md)
and the [vectors](https://github.com/probityai/agent-evidence-vectors/blob/main/packages/admission/python/vectors/generate/manifest.json).

## Rule sets

`agent-evidence-admission admit <rule-set> <record>` checks a record before verification. A refusal identifies the rule and JSON Pointer. Exit 0 means admitted, 1 means refused and 2 means unreadable. List available policies with `agent-evidence-admission rule-sets`. See the [rule sets](https://github.com/probityai/agent-evidence-vectors/blob/main/packages/admission/docs/RULE-SETS.md) and [examples](https://github.com/probityai/agent-evidence-vectors/tree/main/packages/admission/python/vectors/rules).

## Conformance result records

`agent-evidence-admission resolve-verdicts answers.json` resolves the verdicts several policies gave one action to the strictest (`allow` < `constrain` < `require_approval` < `block` < `halt`) and exits 2 when there is nothing to resolve. The [vectors](https://github.com/probityai/agent-evidence-vectors/blob/main/packages/admission/python/vectors/precedence/manifest.json) are its conflict cases, and [the rule](https://github.com/probityai/agent-evidence-vectors/blob/main/packages/admission/docs/VERDICT-PRECEDENCE.md) is normative.

`agent-evidence-admission conformance run|replay|verify` runs a corpus against an implementation, signs the score as a DSSE-wrapped in-toto statement, files it in a public run registry, and checks records another party signed. `replay` turns the rows of the vectors' `docs/INDEPENDENT-RUNS.json` into records. See [the result format](https://github.com/probityai/agent-evidence-vectors/blob/main/packages/admission/docs/CONFORMANCE-RESULT.md).

## Status

Version 0.3.0. The Kubernetes admission policies (Rego, Kyverno, policy-controller) live in the same repository; see the [repository README](https://github.com/probityai/agent-evidence-vectors/tree/main/packages/admission#readme).

## Verify the release

Open the [release files on PyPI](https://pypi.org/project/agent-evidence-admission/0.3.0/#files) and select a file to inspect its digest and publication details. Read its provenance to identify the repository and workflow that built it.
