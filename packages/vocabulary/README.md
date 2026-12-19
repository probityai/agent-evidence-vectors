# agent-evidence-vocabulary

[![PyPI](https://img.shields.io/pypi/v/agent-evidence-vocabulary.svg)](https://pypi.org/project/agent-evidence-vocabulary/)
[![Downloads (PePy)](https://static.pepy.tech/badge/agent-evidence-vocabulary)](https://pepy.tech/projects/agent-evidence-vocabulary)

A closed, versioned vocabulary for claims about an agent's execution: what it attempted, what the
system beneath it observed or refused, how directly and from what vantage the claim was obtained,
and how much of a population the claim covers.

It's for anyone who writes a predicate, a verifier or an evidence format for agents and needs each
term to mean one thing across vendors, including teams who want to map their own fields onto it.

Install the Python package: `pip install agent-evidence-vocabulary==0.9.0`.

agent-evidence is the open record format. The `probityai` command checks and grades records against it: `pip install probityai==0.1.1`.

## Quick start

Pin the registry at a release and check its digest:

```bash
curl -fsSLO https://raw.githubusercontent.com/probityai/agent-evidence-vectors/agent-evidence-vocabulary-v0.9.0/packages/vocabulary/vocabulary.yaml
echo "58dd59e46e6f5e0925bb4c801a2f61c5e18e24e6c246059b16975b3e40c27365  vocabulary.yaml" | sha256sum -c
```

Then read a term:

```bash
pip install PyYAML==6.0.3
python3 -c 'import yaml; v = yaml.safe_load(open("vocabulary.yaml")); print(v["evidence_dimensions"]["observation_vantage"]["values"])'
```

It prints `['substrate', 'artifact']`. Every term carries a definition, its allowed values and a
lifecycle status.

To map your own system's fields onto the vocabulary, copy
[`crosswalk/TEMPLATE.yaml`](https://github.com/probityai/agent-evidence-vectors/blob/main/packages/vocabulary/crosswalk/TEMPLATE.yaml)
and run `python3 scripts/validate_crosswalks.py` before opening a pull request.

## Status

Release v0.9.0, tagged November 3, 2026. It adds the `incident_response` and `multi_agent_run` sections, twenty-two proposed terms in all, and the `notification` value of `response_function`. The registry file is CC0-1.0, and the rest of the
repository is Apache-2.0. Every term starts as proposed and is promoted only when an independent
system emits it; the rules are in
[GOVERNANCE.md](https://github.com/probityai/agent-evidence-vectors/blob/main/packages/vocabulary/GOVERNANCE.md).
The first crosswalk came from an independent implementation of the Adversarial Execution Evidence
predicate, in
[pull request 2](https://github.com/probityai-archive/agent-evidence-vocabulary/pull/2).

## Documentation

| page | read it for |
| --- | --- |
| [Start a project](https://github.com/new?template_name=evidence-starter&template_owner=probityai) | a template with the evidence packages pinned and the conformance Action in CI |
| <a name="why-this-exists"></a><a name="files"></a><a name="companion-project"></a>[About the vocabulary](https://github.com/probityai/agent-evidence-vectors/blob/main/packages/vocabulary/docs/ABOUT.md) | why it exists, what each file is for, and how the term set was chosen |
| [vocabulary.yaml](https://github.com/probityai/agent-evidence-vectors/blob/main/packages/vocabulary/vocabulary.yaml) | the registry itself |
| [OpenCRE links](https://github.com/probityai/agent-evidence-vectors/blob/main/packages/vocabulary/docs/OPENCRE.md) | which terms link to which OpenCRE requirement, how closely, and why the rest have no link |
| [Agent change admission predicate](https://github.com/probityai/agent-evidence-vectors/blob/main/packages/vocabulary/docs/predicates/agent-change-admission-v1.md) | the signed decision that admits or rejects a change to an agent's harness, and how to verify it |
| [Done verification terms](https://github.com/probityai/agent-evidence-vectors/blob/main/packages/vocabulary/docs/done-verification.md) | the eight terms for deciding that an agent's work is done from outside the agent, each with its check, and the crosswalks to Claude Code goals, Codex goals and in-toto 604 |
| [Incident response terms](https://github.com/probityai/agent-evidence-vectors/blob/main/packages/vocabulary/docs/incident-response.md) | the fifteen terms for telling a decision, an action, an effect and a restart apart after an incident, each with its check, and the crosswalks to NIST, AWS, OWASP and AIIR |
| [Incident assessment terms](https://github.com/probityai/agent-evidence-vectors/blob/main/packages/vocabulary/docs/incident-assessment.md) | the fifteen terms for recording what an incident classification rests on, answering the nine evidence questions of a draft framework for classifying AI control incidents, each with its check |
| [Principal identity terms](https://github.com/probityai/agent-evidence-vectors/blob/main/packages/vocabulary/docs/principal-identity.md) | the four terms for who stands behind a token's issuer, whether its key was pinned, which party published the key set, and whether the signer of a passport or attestation has a stake in what it vouches for, with the crosswalks to Workday Agent Passport and ServiceNow AI Passport |
| [Releasing](https://github.com/probityai/agent-evidence-vectors/blob/main/packages/vocabulary/docs/RELEASING.md) | how a version is cut, tagged and checked |
| [GOVERNANCE.md](https://github.com/probityai/agent-evidence-vectors/blob/main/packages/vocabulary/GOVERNANCE.md) and [CONTRIBUTING.md](https://github.com/probityai/agent-evidence-vectors/blob/main/packages/vocabulary/CONTRIBUTING.md) | the promotion rules, and how to file a crosswalk |
| [agent-evidence-vectors](https://github.com/probityai/agent-evidence-vectors) | the predicate specification and conformance vectors this vocabulary describes |

## Verify the release

Every file of a release carries a PEP 740 attestation naming the GitHub workflow that built it. Check one file:

```sh
pip install pypi-attestations
pypi-attestations verify pypi --repository https://github.com/probityai/agent-evidence-vectors pypi:<file name>
```
