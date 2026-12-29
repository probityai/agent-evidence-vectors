#!/usr/bin/env python3
"""Regenerability gate: every generated file in this repository is the file its
generator produces, checked by producing it.

What went wrong without it
--------------------------
The corpus publishes a determinism recipe. Both vector indexes say the set
regenerates byte-identically from the generator beside it, and the manifest's own
docstring says the same. Nothing ever checked it. Seven vector files and seven
manifest entries were once committed with no builder and no index row behind
them, and the tree stayed green for a day: the harness replayed all of them and
passed, because the harness reads the committed bytes and the manifest, and both
of those had been written by hand. The defect surfaced only when someone ran the
manifest generator, whose closure check refused. A published recipe that nobody
executes is a claim, and this repository has spent its history removing those.

Three separate things were wrong in that one commit and only the third was
visible to any existing check: five of the files carried a different constant set
from the generator they were filed beside, three of them carried a record whose
signature does not verify, and the manifest had been rewritten in a different
order from the one its generator emits. All three are the same defect --
committed bytes that no generator produces -- and this gate is the shape of check
that catches all three at once, because it does not inspect the bytes at all. It
regenerates them and compares.

How it works
------------
The tracked tree is copied into a temporary directory, the generators are run
there in dependency order, and every file they own is compared with the committed
one. Nothing in the repository is written. The copy is what makes the comparison
honest: running the generators in place would overwrite the very bytes the gate
is supposed to be comparing against, so a run would always agree with itself.

What "own" means is declared rather than inferred, in OWNED below, and a file
matching one of those patterns in the committed tree and missing from the
regenerated one fails just as loudly as one whose bytes differ. That direction is
the one that caught nothing before: a vector file with no builder is not a
mismatch, it is an absence, and an absence is what a checksum comparison over the
files that were produced will never see.

One generated artifact is deliberately NOT listed here.
``packaging/conformance-report.json`` is a run artifact rather than a source, and a
run never replaces it unless asked (``--replace-record``), so no run is its own
check. ``scripts/report-fresh-gate.py`` is its check: it runs the harness and
fails when the record differs from the report the harness writes today.

Usage:
    python3 scripts/regenerability-gate.py
    python3 scripts/regenerability-gate.py --root <tree>   (for its own tests)
Exit 0 when every generated file regenerates byte-identically; 1 otherwise.
"""

from __future__ import annotations

import argparse
import filecmp
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent

# The generators, in dependency order: the manifest is derived from the indexes,
# and the reject index is written by the reject generator, so the manifest runs
# last or it derives from an index one revision behind.
GENERATORS = (
    "vectors/accept/gen_valid_vectors.py",
    "vectors/reject/gen_invalid_vectors.py",
    "vectors/gen_manifest.py",
    # The AI Agent Action suite. It builds its own manifest in the same run, so
    # it has no ordering relationship with the three above and is listed last.
    # It arrived as a corpus that published a regeneration recipe -- its
    # generator's own docstring says "Regenerate byte-identically" -- while no
    # gate ran it, which is the precise claim-nobody-executes this file was
    # written about. It passed only because somebody ran it by hand.
    "corpora/vectors-ai-agent-action/gen_vectors.py",
    # The artifact-binding corpus. Its members are whole trial DIRECTORIES
    # rather than single statements, which is a larger surface to hand-place
    # and therefore a larger reason to derive it.
    "corpora/vectors-artifact-binding/gen_vectors.py",
    # The dependency-selection corpus: the same record format under a second
    # consumer-held profile, so the same reason applies.
    "corpora/vectors-dependency-selection/gen_vectors.py",
    # The SCITT/COSE carriage suite. Like the one above it builds its own
    # manifest and its own index in the same run, so it has no ordering
    # relationship with anything else and is listed last.
    "corpora/vectors-scitt-cose/gen_vectors.py",
    # The ACI suite. A member is a whole DEPLOYMENT serialised into one file, so
    # every identifier and the corpus digest are functions of bytes no person
    # can write into a table by hand.
    "corpora/vectors-aci/gen_vectors.py",
    # The W3C per-check report corpus. Every member is a whole report whose
    # check-set digest and identifier are functions of its bytes, and the
    # generator refuses a member the validator does not answer as claimed.
    "corpora/vectors-w3c-report/gen_vectors.py",
    # The Observed Effect suite. It builds its own manifest and its own index in
    # the same run, so it has no ordering relationship with anything above. It is
    # listed because it arrived publishing a regeneration recipe -- its
    # generator's docstring says "Regenerate byte-identically" -- with no gate
    # running it, which is the same state this file's header records for the
    # AI Agent Action suite.
    "corpora/vectors-observed-effect/gen_vectors.py",
    # The self-reported-record corpus. Every member carries Ed25519 signatures
    # over canonical sub-objects of itself, so a hand-placed member is a member
    # whose signatures nobody recomputed. It builds its own manifest and index
    # in the same run and has no ordering relationship with anything else.
    "corpora/vectors-self-reported-record/gen_vectors.py",
    # The agent-decision corpus. Every member is signed, and most carry a hash
    # over disclosed argument bytes, so a hand-placed member is one whose hash and
    # signature nobody recomputed. It builds its own manifest and index.
    "corpora/vectors-agent-decision/gen_vectors.py",
    # The control-decision corpus. Every member is signed over digests of its
    # disclosed context and policy, read from the recorded ACS run; it builds its
    # own manifest and index.
    "corpora/vectors-acs-decision-record/gen_vectors.py",
    # The AVE id resolution corpus. Members are tool outputs judged against
    # vendored AVE snapshots; the generator refuses one the checker does not
    # answer as declared, and builds its own manifest and index.
    "corpora/vectors-ave-id-resolution/gen_vectors.py",
    # The decision-record action-binding corpus. Members are the format's published
    # binding cases with their patches applied, its signed attachments, and strict
    # members signed with a published test key; it builds its own manifest and index.
    "corpora/vectors-decision-record/gen_vectors.py",
    # The W3C intake-criteria corpus. Every member is an intake record whose
    # digests are taken over fixture trees the generator writes beside it, and
    # the generator refuses a member the checker does not answer as claimed.
    "corpora/vectors-w3c-intake/gen_vectors.py",
    # The IETF agent-record drafts corpus. Its AIR records are ES256 under the
    # deterministic nonce of RFC 6979 and its checkpoints and statements are
    # Ed25519, so every case is byte-exact. It reads its vendored upstream vectors
    # and builds its own manifest and index.
    "corpora/vectors-ietf-agent-record-drafts/gen_vectors.py",
    # The conformance appendix for the W3C report format is rendered from that
    # corpus's manifest: every identifier in it is a function of the vectors'
    # bytes, so it runs after the corpus generator and is owned like a vector.
    # The MCP response-phase corpus. It builds its manifest and index in the
    # same run, so it has no ordering relationship with anything above; every
    # member identifier and the corpus digest are functions of the operation
    # bytes, which is the reason it is derived rather than hand-placed.
    "corpora/vectors-mcp-response-phase/gen_vectors.py",
    # The AI generation predicate corpus. It signs with fixed test keys, so its
    # members, sidecars, manifest and index are all functions of the generator
    # and the vendored text; nothing in it is placed by hand.
    "corpora/vectors-ai-generation/gen_vectors.py",
    # The receipt-signature corpus. It builds its own manifest, index and key
    # sets in the same run, and its lifted members are re-signed from a public
    # key recipe rather than copied, so the generator is the only place their
    # bytes come from.
    "corpora/vectors-print-witness/gen_vectors.py",
    "corpora/vectors-assertion-grade/gen_vectors.py",
    "corpora/vectors-receipt-signature/gen_vectors.py",
    "corpora/vectors-source-coverage/gen_vectors.py",
    "corpora/vectors-open-weight-art53/gen_vectors.py",
    "corpora/vectors-anchored-chain/gen_vectors.py",
    "corpora/vectors-principal-binding/gen_vectors.py",
    "corpora/vectors-empty-interval-statement/gen_vectors.py",
    "corpora/vectors-key-revocation-list/gen_vectors.py",
    "corpora/vectors-model-preservation/gen_vectors.py",
    "corpora/vectors-revocation-fence/gen_vectors.py",
    "corpora/vectors-authority-epoch-fence/gen_vectors.py",
    "corpora/vectors-receipt-chain-end/gen_vectors.py",
    "corpora/vectors-identity-binding/gen_vectors.py",
    "corpora/vectors-key-directory-observation/gen_vectors.py",
    "corpora/vectors-status-receipt-binding/gen_vectors.py",
    "corpora/vectors-delegation-chain/gen_vectors.py",
    "corpora/vectors-revocation-list/gen_vectors.py",
    "corpora/vectors-authority-at-dispatch/gen_vectors.py",
    "corpora/vectors-card-mandate/gen_vectors.py",
    "corpora/vectors-approval-binding/gen_vectors.py",
    "corpora/vectors-dispatch-fence/gen_vectors.py",
    "corpora/vectors-dns-aid-sig-v01/gen_vectors.py",
    "corpora/vectors-dns-aid-rrset-v01/gen_vectors.py",
    "corpora/vectors-refund-connected/gen_vectors.py",
    "corpora/vectors-aggregate-accounting/gen_vectors.py",
    "corpora/vectors-budget-lineage/gen_vectors.py",
    "corpora/vectors-uncertain-effect/gen_vectors.py",
    "corpora/vectors-claim-evidence/gen_vectors.py",
    "corpora/vectors-monitor-coverage/gen_vectors.py",
    "corpora/vectors-signature-coverage/gen_vectors.py",
    "corpora/vectors-evidence-state/gen_vectors.py",
    "corpora/vectors-incident-evidence-cell/gen_vectors.py",
    "corpora/vectors-propagation-step/gen_vectors.py",
    "corpora/vectors-payment-chain-join/gen_vectors.py",
    "corpora/vectors-approval-visibility/gen_vectors.py",
    "corpora/vectors-containment-journal/gen_vectors.py",
    "corpora/vectors-gateway-revocation-replay/gen_vectors.py",
    "corpora/vectors-capability-requirement/gen_vectors.py",
    "corpora/vectors-decision-client-failure-modes/gen_vectors.py",
    "corpora/vectors-refusal-reason-priority/gen_vectors.py",
    "corpora/vectors-rttp-route-shard/gen_vectors.py",
    "corpora/vectors-attestation-envelope/gen_vectors.py",
    "corpora/vectors-responsibility-escalation/gen_vectors.py",
    "corpora/vectors-htx-cases/gen_vectors.py",
    "corpora/vectors-lifecycle-binding/gen_vectors.py",
    "corpora/vectors-telemetry-evidence/gen_vectors.py",
    "corpora/vectors-rsa-digestinfo/gen_vectors.py",
    "corpora/vectors-execution-billing-finality/gen_vectors.py",
    "corpora/vectors-agent-request-proof/gen_vectors.py",
    "corpora/vectors-physical-completion/gen_vectors.py",
    "corpora/vectors-actor-marker-survival/gen_vectors.py",
    "corpora/vectors-destination-narrowed-exchange/gen_vectors.py",
    "corpora/vectors-cbor-receipt-chain/gen_vectors.py",
    "corpora/vectors-tool-descriptor-digest/gen_vectors.py",
    "corpora/vectors-agent-card-receipt/gen_vectors.py",
    "corpora/vectors-agent-identity-statement/gen_vectors.py",
    "corpora/vectors-credential-reachability/gen_vectors.py",
    "corpora/vectors-credential-release/gen_vectors.py",
    "corpora/vectors-converted-argument-binding/gen_vectors.py",
    "corpora/vectors-delegator-right/gen_vectors.py",
    "corpora/vectors-oasf-record/gen_vectors.py",
    "corpora/vectors-badge-vc-verify/gen_vectors.py",
    "corpora/vectors-catalog-trust-manifest/gen_vectors.py",
    "corpora/vectors-completion-confirmation/gen_vectors.py",
    "corpora/vectors-chunked-export/gen_vectors.py",
    "corpora/vectors-done-contract/gen_vectors.py",
    "corpora/vectors-done-receipt/gen_vectors.py",
    "corpora/vectors-spoofed-tool-output/gen_vectors.py",
    "corpora/vectors-test-tampering/gen_vectors.py",
    "corpora/vectors-grader-isolation/gen_vectors.py",
    "corpora/vectors-done-probes/gen_vectors.py",
    "corpora/vectors-trace-anchor/gen_vectors.py",
    "corpora/vectors-grade-floor/gen_vectors.py",
    "corpora/vectors-ocsf-decision/gen_vectors.py",
    "corpora/vectors-connector-scope/gen_vectors.py",
    "corpora/vectors-mcp-authz/gen_vectors.py",
    "corpora/vectors-agent-payment-mandate/gen_vectors.py",
    "corpora/vectors-x402-evidence-join/gen_vectors.py",
    "corpora/vectors-x402-payment-binding/gen_vectors.py",
    "corpora/vectors-verification-fee/gen_vectors.py",

    "corpora/vectors-x402-identity-wg-use-cases/gen_vectors.py",
    "corpora/vectors-agent-change-admission/gen_vectors.py",
    "corpora/vectors-agentic-process-evidence/gen_vectors.py",
    "corpora/vectors-delegation-lifecycle/gen_vectors.py",
    "corpora/vectors-restart-records/gen_vectors.py",
    # The recorded-set corpus. Its recorded members are a publisher's bytes and
    # are never generated, so only its synthetic cases, manifest and index are
    # owned below; the generator refuses to run when a recorded member no
    # longer matches the digest list its SOURCE.json pins.
    "corpora/vectors-recorded/gen_vectors.py",
    "corpora/vectors-mcp-owasp/gen_vectors.py",
    # The MCP receipt examples import the observed-effect generator's helpers,
    # so they run after it and regenerate with it.
    "examples/mcp-receipts/gen_examples.py",
    # The admission corpus: statements copied from vectors/ or rewritten in a
    # field the run binding does not cover, the policies beside them, and the
    # manifest and index emitted from both.
    "corpora/vectors-admission/gen_vectors.py",
    "scripts/gen-w3c-appendix.py",
    # The jcsvectors Go module's byte copies of two corpora. It reads the
    # committed corpora and writes nothing they depend on, so it runs last.
    "scripts/gen-jcsvectors-data.py",
)

# Every file a generator above is responsible for, as a directory and a glob.
# Declared rather than discovered: a gate that compared whatever the generators
# happened to write could not tell a file that was not regenerated from a file
# that was never meant to be.
OWNED = (
    # One flat directory of content-addressed statements, so the pattern is the
    # identifier shape rather than a prefix that named the verdict.
    ("vectors/statements", "v*.json"),
    # The vate-* prefix is listed beside each id prefix it joins rather than
    # folded into it, because a pattern that enumerates ids by prefix skips a
    # family it was not told about and then reports the corpus clean -- which is
    # the shape of failure this gate exists to catch. Eight vector files sat
    # outside this tuple while the gate printed a total that agreed with itself.
    ("vectors/reject", "INDEX.md"),
    # Emitted since the accept identifiers became a function of the bytes:
    # a content digest is not something a person can write into a table.
    ("vectors/accept", "INDEX.md"),
    # The indeterminate family is built by the reject generator, from the same
    # parents, the same derived keys and the same second-fault self-check; only
    # the claim its manifest entry makes differs. It is listed here and not
    # under its own generator for that reason, and it is listed at all because a
    # bucket outside this gate is a bucket whose files can be hand-placed, which
    # is the defect the gate was written for.
    ("vectors/indeterminate", "INDEX.md"),
    ("vectors", "MANIFEST.json"),
    # The AI Agent Action suite. The record sidecars are listed because the
    # chain-hash members are preimages rather than Statements: a sidecar that
    # stopped being regenerated would leave the vector claiming a divergence
    # over bytes no generator writes.
    # Named after their own bytes and no longer sorted into a directory per
    # verdict, so the pattern is the identifier shape rather than a prefix that
    # said which answer the file carried.
    ("corpora/vectors-ai-agent-action/statements", "v*.json"),
    ("corpora/vectors-ai-agent-action/records", "*.jsonl"),
    ("corpora/vectors-ai-agent-action", "MANIFEST.json"),
    # The artifact-binding corpus. INDEX.md is emitted here rather than authored
    # by hand, unlike its siblings, because every row restates an identifier
    # that is a function of the bytes it names.
    ("corpora/vectors-artifact-binding", "MANIFEST.json"),
    ("corpora/vectors-artifact-binding", "INDEX.md"),
    ("corpora/vectors-artifact-binding", "public.key"),
    ("corpora/vectors-dependency-selection", "MANIFEST.json"),
    ("corpora/vectors-dependency-selection", "INDEX.md"),
    ("corpora/vectors-dependency-selection", "public.key"),
    # The SCITT/COSE carriage suite. Its INDEX.md is OWNED here, unlike the
    # hand-authored indexes above, because that file is emitted from the
    # manifest: an index a person maintains beside a corpus drifts from it and
    # both halves keep looking authoritative, which this repository has already
    # paid for once.
    ("corpora/vectors-scitt-cose/statements", "v*.json"),
    ("corpora/vectors-scitt-cose", "MANIFEST.json"),
    ("corpora/vectors-scitt-cose", "INDEX.md"),
    ("corpora/vectors-aci/deployment-members", "v*.json"),
    ("corpora/vectors-aci", "MANIFEST.json"),
    # The Observed Effect suite. Its INDEX.md is emitted from the manifest for
    # the reason the SCITT/COSE entry above gives, and its members are named
    # after their own bytes: the corpus digest and all 31 identifiers move
    # together whenever any member does, which is how this corpus's README came
    # to publish a digest no member set produces.
    ("corpora/vectors-observed-effect/statements", "v*.json"),
    ("corpora/vectors-observed-effect", "MANIFEST.json"),
    ("corpora/vectors-observed-effect", "INDEX.md"),
    # The OCSF decision-record corpus. Members are the format's published sample records,
    # a chain this generator emits over them with a published test key, and the ways a
    # stream breaks; it builds its own manifest and index.
    ("corpora/vectors-ocsf-decision/members", "*.json"),
    ("corpora/vectors-ocsf-decision", "MANIFEST.json"),
    ("corpora/vectors-ocsf-decision", "INDEX.md"),
    ("examples/mcp-receipts/chain", "*.json"),
    ("examples/mcp-receipts/fanout", "*.json"),
    ("examples/mcp-receipts", "authority.json"),
    ("corpora/vectors-w3c-report/vectors", "v*.json"),
    ("corpora/vectors-w3c-report", "MANIFEST.json"),
    ("corpora/vectors-w3c-report", "INDEX.md"),
    ("corpora/vectors-w3c-report", "MUTATION-SWEEP.md"),
    ("docs", "W3C-V01-CONFORMANCE-APPENDIX.md"),
    # The MCP response-phase corpus. Its INDEX.md is emitted from the manifest,
    # and its members are named after their own bytes, so the digest and every
    # identifier move together whenever any member does.
    ("corpora/vectors-mcp-response-phase/vectors", "v*.json"),
    ("corpora/vectors-mcp-response-phase", "MANIFEST.json"),
    ("corpora/vectors-mcp-response-phase", "INDEX.md"),
    # The AI generation predicate corpus: the members, the artifact and trailer
    # sidecars they are checked against, and the manifest and index built from
    # them. A sidecar no generator writes would let a member's digest name bytes
    # nobody can reproduce.
    ("corpora/vectors-ai-generation/statements", "v*.json"),
    ("corpora/vectors-ai-generation/artifacts", "*.txt"),
    ("corpora/vectors-ai-generation/trailers", "*.txt"),
    ("corpora/vectors-ai-generation", "MANIFEST.json"),
    ("corpora/vectors-ai-generation", "INDEX.md"),
    # The receipt-signature corpus: receipts named after their own bytes, both
    # key sets, and the manifest and index emitted from them.
    ("corpora/vectors-receipt-signature/receipts", "v*.json"),
    ("corpora/vectors-receipt-signature/keys", "*.json"),
    ("corpora/vectors-receipt-signature", "MANIFEST.json"),
    ("corpora/vectors-receipt-signature", "INDEX.md"),
    ("corpora/vectors-source-coverage", "MANIFEST.json"),
    ("corpora/vectors-empty-interval-statement", "MANIFEST.json"),
    ("corpora/vectors-empty-interval-statement/cases", "**/case.json"),
    ("corpora/vectors-empty-interval-statement/cases", "**/ledger.jsonl"),
    ("corpora/vectors-empty-interval-statement/cases", "**/statement.json"),
    ("corpora/vectors-key-revocation-list", "MANIFEST.json"),
    ("corpora/vectors-key-revocation-list/cases", "**/case.json"),
    ("corpora/vectors-key-revocation-list/cases", "**/list.json"),
    ("corpora/vectors-model-preservation", "MANIFEST.json"),
    ("corpora/vectors-model-preservation/cases", "**/case.json"),
    ("corpora/vectors-model-preservation/cases", "**/record.dsse.json"),
    ("corpora/vectors-model-preservation/cases", "**/copy-*"),
    ("corpora/vectors-model-preservation/cases", "**/bom.json"),
    ("corpora/vectors-revocation-fence", "MANIFEST.json"),
    ("corpora/vectors-revocation-fence/cases", "**/*.json"),
    ("corpora/vectors-revocation-fence/cases", "**/set.jws"),
    ("corpora/vectors-authority-epoch-fence", "MANIFEST.json"),
    ("corpora/vectors-authority-epoch-fence/cases", "**/*.json"),
    ("corpora/vectors-authority-epoch-fence/cases", "**/set.jws"),
    ("corpora/vectors-anchored-chain", "MANIFEST.json"),
    ("corpora/vectors-principal-binding", "MANIFEST.json"),
    ("corpora/vectors-print-witness", "MANIFEST.json"),
    ("corpora/vectors-trace-anchor", "MANIFEST.json"),
    ("corpora/vectors-grade-floor", "MANIFEST.json"),
    ("corpora/vectors-grade-floor", "INDEX.md"),
    ("corpora/vectors-grade-floor/cases", "**/case.json"),
    ("corpora/vectors-assertion-grade", "MANIFEST.json"),
    ("corpora/vectors-assertion-grade", "INDEX.md"),
    ("corpora/vectors-assertion-grade/cases", "**/case.json"),
    ("corpora/vectors-connector-scope", "MANIFEST.json"),
    ("corpora/vectors-connector-scope", "INDEX.md"),
    ("corpora/vectors-connector-scope", "profile.json"),
    ("corpora/vectors-connector-scope/cases", "**/case.json"),
    ("corpora/vectors-mcp-authz", "MANIFEST.json"),
    ("corpora/vectors-mcp-authz", "INDEX.md"),
    ("corpora/vectors-mcp-authz/observations", "*.json"),
    ("corpora/vectors-agent-payment-mandate", "MANIFEST.json"),
    ("corpora/vectors-agent-payment-mandate", "INDEX.md"),
    ("corpora/vectors-agent-payment-mandate", "profile.json"),
    ("corpora/vectors-agent-payment-mandate/cases", "**/case.json"),
    ("corpora/vectors-x402-evidence-join", "MANIFEST.json"),
    ("corpora/vectors-x402-evidence-join", "INDEX.md"),
    ("corpora/vectors-x402-evidence-join", "profile.json"),
    ("corpora/vectors-x402-evidence-join/cases", "**/case.json"),
    ("corpora/vectors-x402-payment-binding", "MANIFEST.json"),
    ("corpora/vectors-x402-payment-binding", "INDEX.md"),
    ("corpora/vectors-x402-payment-binding", "profile.json"),
    ("corpora/vectors-x402-payment-binding/cases", "**/case.json"),
    ("corpora/vectors-verification-fee", "MANIFEST.json"),
    ("corpora/vectors-verification-fee", "INDEX.md"),
    ("corpora/vectors-verification-fee", "profile.json"),
    ("corpora/vectors-verification-fee/cases", "**/case.json"),

    ("corpora/vectors-x402-identity-wg-use-cases", "MANIFEST.json"),
    ("corpora/vectors-x402-identity-wg-use-cases", "INDEX.md"),
    ("corpora/vectors-x402-identity-wg-use-cases/cases", "**/case.json"),
    ("corpora/vectors-x402-identity-wg-use-cases/cases", "**/authority.json"),
    ("corpora/vectors-x402-identity-wg-use-cases/cases", "**/dispatched.bin"),
    ("corpora/vectors-x402-identity-wg-use-cases/tests", "perturbations.json"),
    ("corpora/vectors-agent-change-admission", "MANIFEST.json"),
    ("corpora/vectors-agent-change-admission", "INDEX.md"),
    ("corpora/vectors-agent-change-admission/cases", "**/*.json"),
    ("corpora/vectors-agentic-process-evidence", "MANIFEST.json"),
    ("corpora/vectors-agentic-process-evidence", "INDEX.md"),
    ("corpora/vectors-agentic-process-evidence/cases", "**/*.json"),
    ("corpora/vectors-delegation-lifecycle", "MANIFEST.json"),
    ("corpora/vectors-delegation-lifecycle", "INDEX.md"),
    ("corpora/vectors-delegation-lifecycle/cases", "**/*.json"),
    ("corpora/vectors-restart-records", "MANIFEST.json"),
    ("corpora/vectors-restart-records", "INDEX.md"),
    ("corpora/vectors-restart-records/cases", "**/*.json"),
    ("corpora/vectors-recorded", "MANIFEST.json"),
    ("corpora/vectors-recorded", "INDEX.md"),
    ("corpora/vectors-recorded/cases", "**/*.*"),
    ("corpora/vectors-recorded/cases", "**/SHA256SUMS"),
    ("corpora/vectors-mcp-owasp", "MANIFEST.json"),
    ("corpora/vectors-mcp-owasp", "INDEX.md"),
    ("corpora/vectors-mcp-owasp/records", "v*.json"),
    ("corpora/vectors-mcp-owasp/drafts", "*.md"),
    ("corpora/vectors-anchored-chain/cases", "**/case.json"),
    ("corpora/vectors-anchored-chain/cases", "**/store.jsonl"),
    ("corpora/vectors-anchored-chain/cases", "**/anchor.json"),
    ("corpora/vectors-principal-binding/cases", "**/case.json"),
    ("corpora/vectors-principal-binding/cases", "**/binding.json"),
    ("corpora/vectors-principal-binding/cases", "**/binding.jws"),
    ("corpora/vectors-print-witness/cases", "**/case.json"),
    ("corpora/vectors-print-witness/cases", "**/log.jsonl"),
    ("corpora/vectors-print-witness/cases", "**/job.gcode"),
    ("corpora/vectors-receipt-chain-end", "MANIFEST.json"),
    ("corpora/vectors-receipt-chain-end/cases", "**/case.json"),
    ("corpora/vectors-receipt-chain-end/cases", "**/chain.jsonl"),
    ("corpora/vectors-receipt-chain-end/cases", "**/head.json"),
    ("corpora/vectors-receipt-chain-end/cases", "**/endorsement.json"),
    ("corpora/vectors-identity-binding", "MANIFEST.json"),
    ("corpora/vectors-identity-binding/cases", "**/case.json"),
    ("corpora/vectors-identity-binding/cases", "**/envelope.json"),
    ("corpora/vectors-identity-binding/cases", "**/did-*.json"),
    ("corpora/vectors-key-directory-observation", "MANIFEST.json"),
    ("corpora/vectors-key-directory-observation/cases", "**/case.json"),
    ("corpora/vectors-key-directory-observation/cases", "**/response.body"),
    ("corpora/vectors-status-receipt-binding", "MANIFEST.json"),
    ("corpora/vectors-status-receipt-binding/cases", "**/*.json"),
    ("corpora/vectors-delegation-chain", "MANIFEST.json"),
    ("corpora/vectors-delegation-chain/cases", "**/*.json"),
    ("corpora/vectors-revocation-list", "MANIFEST.json"),
    ("corpora/vectors-revocation-list/cases", "**/*.json"),
    ("corpora/vectors-authority-at-dispatch", "MANIFEST.json"),
    ("corpora/vectors-authority-at-dispatch/cases", "**/record.json"),
    ("corpora/vectors-authority-at-dispatch/cases", "**/dispatched.bin"),
    ("corpora/vectors-card-mandate", "MANIFEST.json"),
    ("corpora/vectors-card-mandate/cases", "**/case.json"),
    ("corpora/vectors-approval-binding", "MANIFEST.json"),
    ("corpora/vectors-approval-binding/cases", "**/record.json"),
    ("corpora/vectors-approval-binding/cases", "**/payload.bin"),
    ("corpora/vectors-dispatch-fence", "MANIFEST.json"),
    ("corpora/vectors-dispatch-fence/cases", "**/record.json"),
    ("corpora/vectors-dns-aid-sig-v01", "MANIFEST.json"),
    ("corpora/vectors-dns-aid-sig-v01", "INDEX.md"),
    ("corpora/vectors-dns-aid-sig-v01/cases", "*.json"),
    ("corpora/vectors-dns-aid-rrset-v01", "MANIFEST.json"),
    ("corpora/vectors-dns-aid-rrset-v01", "INDEX.md"),
    ("corpora/vectors-dns-aid-rrset-v01/cases", "*.json"),
    ("corpora/vectors-refund-connected", "MANIFEST.json"),
    # The input_aps contract fixtures: the check order, the retained cases with
    # their frozen instants, and one case directory and expected.json per fixture.
    ("corpora/vectors-refund-connected/input-aps", "*.json"),
    ("corpora/vectors-refund-connected/input-aps/cases", "**/*.json"),
    ("corpora/vectors-aggregate-accounting", "MANIFEST.json"),
    ("corpora/vectors-aggregate-accounting/cases", "**/record.json"),
    ("corpora/vectors-budget-lineage", "MANIFEST.json"),
    ("corpora/vectors-budget-lineage/cases", "**/record.json"),
    ("corpora/vectors-uncertain-effect", "MANIFEST.json"),
    ("corpora/vectors-uncertain-effect/cases", "**/record.json"),
    ("corpora/vectors-claim-evidence", "MANIFEST.json"),
    ("corpora/vectors-claim-evidence/cases", "**/record.json"),
    ("corpora/vectors-monitor-coverage", "MANIFEST.json"),
    ("corpora/vectors-signature-coverage", "MANIFEST.json"),
    ("corpora/vectors-signature-coverage", "signer-pairs.json"),
    ("corpora/vectors-signature-coverage/cases", "**/record.json"),
    ("corpora/vectors-evidence-state", "MANIFEST.json"),
    ("corpora/vectors-incident-evidence-cell", "MANIFEST.json"),
    ("corpora/vectors-monitor-coverage/cases", "**/record.json"),
    ("corpora/vectors-evidence-state/cases", "**/record.json"),
    ("corpora/vectors-incident-evidence-cell/cases", "**/record.json"),
    ("corpora/vectors-propagation-step", "MANIFEST.json"),
    ("corpora/vectors-propagation-step/cases", "**/record.json"),
    ("corpora/vectors-payment-chain-join", "MANIFEST.json"),
    ("corpora/vectors-approval-visibility", "MANIFEST.json"),
    ("corpora/vectors-payment-chain-join/cases", "**/record.json"),
    ("corpora/vectors-approval-visibility/cases", "**/record.json"),
    ("corpora/vectors-containment-journal", "MANIFEST.json"),
    ("corpora/vectors-containment-journal/cases", "**/*.json"),
    ("corpora/vectors-gateway-revocation-replay", "MANIFEST.json"),
    ("corpora/vectors-gateway-revocation-replay/cases", "**/*"),
    ("corpora/vectors-capability-requirement", "MANIFEST.json"),
    ("corpora/vectors-capability-requirement/cases", "**/record.json"),
    ("corpora/vectors-decision-client-failure-modes", "MANIFEST.json"),
    ("corpora/vectors-decision-client-failure-modes/cases", "**/record.json"),
    ("corpora/vectors-refusal-reason-priority", "MANIFEST.json"),
    ("corpora/vectors-rttp-route-shard", "MANIFEST.json"),
    ("corpora/vectors-attestation-envelope", "MANIFEST.json"),
    ("corpora/vectors-agent-request-proof", "MANIFEST.json"),
    ("corpora/vectors-refusal-reason-priority/cases", "**/record.json"),
    ("corpora/vectors-rttp-route-shard/cases", "**/record.json"),
    ("corpora/vectors-attestation-envelope/cases", "**/record.json"),
    ("corpora/vectors-responsibility-escalation", "MANIFEST.json"),
    ("corpora/vectors-responsibility-escalation/cases", "**/record.json"),
    ("corpora/vectors-htx-cases", "MANIFEST.json"),
    ("corpora/vectors-htx-cases/cases", "**/record.json"),
    ("corpora/vectors-lifecycle-binding", "MANIFEST.json"),
    ("corpora/vectors-lifecycle-binding/cases", "**/record.json"),
    ("corpora/vectors-telemetry-evidence", "MANIFEST.json"),
    ("corpora/vectors-telemetry-evidence/cases", "**/record.json"),
    ("corpora/vectors-rsa-digestinfo", "MANIFEST.json"),
    ("corpora/vectors-rsa-digestinfo/cases", "**/record.json"),
    ("corpora/vectors-execution-billing-finality", "MANIFEST.json"),
    ("corpora/vectors-execution-billing-finality/cases", "**/record.json"),
    ("corpora/vectors-agent-request-proof/cases", "**/*.json"),
    ("corpora/vectors-physical-completion", "MANIFEST.json"),
    ("corpora/vectors-physical-completion/cases", "**/record.json"),
    ("corpora/vectors-actor-marker-survival", "MANIFEST.json"),
    ("corpora/vectors-actor-marker-survival", "TRUST.json"),
    ("corpora/vectors-actor-marker-survival/cases", "**/*"),
    ("corpora/vectors-destination-narrowed-exchange", "MANIFEST.json"),
    ("corpora/vectors-destination-narrowed-exchange", "TRUST.json"),
    ("corpora/vectors-destination-narrowed-exchange/cases", "**/*"),
    ("corpora/vectors-cbor-receipt-chain", "MANIFEST.json"),
    ("corpora/vectors-cbor-receipt-chain", "profile.json"),
    ("corpora/vectors-cbor-receipt-chain/cases", "**/case.json"),
    ("corpora/vectors-cbor-receipt-chain/cases", "**/chain.jsonl"),
    ("corpora/vectors-tool-descriptor-digest", "MANIFEST.json"),
    ("corpora/vectors-tool-descriptor-digest/cases", "**/record.json"),
    ("corpora/vectors-agent-card-receipt", "MANIFEST.json"),
    ("corpora/vectors-agent-identity-statement", "MANIFEST.json"),
    ("corpora/vectors-agent-identity-statement/cases", "**/context.json"),
    ("corpora/vectors-agent-identity-statement/cases", "**/decision.json"),
    ("corpora/vectors-agent-identity-statement/cases", "**/history.json"),
    ("corpora/vectors-credential-reachability", "MANIFEST.json"),
    ("corpora/vectors-credential-reachability/cases", "**/case.json"),
    ("corpora/vectors-credential-reachability/cases", "**/envelope.json"),
    ("corpora/vectors-credential-release", "MANIFEST.json"),
    ("corpora/vectors-agent-card-receipt/cases", "**/card.json"),
    ("corpora/vectors-agent-card-receipt/cases", "**/context.json"),
    ("corpora/vectors-agent-card-receipt/cases", "**/revocations.json"),
    ("corpora/vectors-agent-card-receipt/cases", "**/statement.json"),
    ("corpora/vectors-credential-release/cases", "**/context.json"),
    ("corpora/vectors-credential-release/cases", "**/receipt.json"),
    ("corpora/vectors-credential-release/cases", "**/revocations.json"),
    ("corpora/vectors-credential-release/cases", "**/statement.json"),
    ("corpora/vectors-converted-argument-binding", "MANIFEST.json"),
    ("corpora/vectors-converted-argument-binding/cases", "**/record.json"),
    ("corpora/vectors-converted-argument-binding/cases", "**/raw.json"),
    ("corpora/vectors-converted-argument-binding/cases", "**/shown.json"),
    ("corpora/vectors-converted-argument-binding/cases", "**/rebuilt.json"),
    ("corpora/vectors-converted-argument-binding/cases", "**/executed.json"),
    ("corpora/vectors-converted-argument-binding/cases", "**/modified.json"),
    ("corpora/vectors-delegator-right", "MANIFEST.json"),
    ("corpora/vectors-oasf-record", "MANIFEST.json"),
    ("corpora/vectors-delegator-right/cases", "**/record.json"),
    ("corpora/vectors-oasf-record/cases", "**/record.json"),
    ("corpora/vectors-badge-vc-verify", "MANIFEST.json"),
    ("corpora/vectors-badge-vc-verify/cases", "**/case.json"),
    ("corpora/vectors-catalog-trust-manifest", "MANIFEST.json"),
    ("corpora/vectors-catalog-trust-manifest", "CASES.json"),
    ("corpora/vectors-catalog-trust-manifest/cases", "**/*.json"),
    ("corpora/vectors-completion-confirmation", "MANIFEST.json"),
    ("corpora/vectors-completion-confirmation/cases", "**/record.json"),
    ("corpora/vectors-chunked-export", "MANIFEST.json"),
    ("corpora/vectors-chunked-export/cases", "**/record.json"),
    ("corpora/vectors-chunked-export/cases", "**/chunk-*.bin"),
    ("corpora/vectors-done-contract", "MANIFEST.json"),
    ("corpora/vectors-done-receipt", "MANIFEST.json"),
    ("corpora/vectors-spoofed-tool-output", "MANIFEST.json"),
    ("corpora/vectors-test-tampering", "MANIFEST.json"),
    ("corpora/vectors-grader-isolation", "MANIFEST.json"),
    ("corpora/vectors-done-probes", "MANIFEST.json"),
    ("corpora/vectors-done-contract/cases", "**/*.json"),
    ("corpora/vectors-done-receipt/cases", "**/*.json"),
    ("corpora/vectors-spoofed-tool-output/cases", "**/*.json"),
    ("corpora/vectors-test-tampering/cases", "**/*.json"),
    ("corpora/vectors-grader-isolation/cases", "**/*.json"),
    ("corpora/vectors-done-probes/cases", "**/*.json"),
    ("corpora/vectors-trace-anchor/cases", "**/case.json"),
    ("corpora/vectors-source-coverage/cases", "**/case.json"),
    ("corpora/vectors-source-coverage/cases", "**/policy.json"),
    ("corpora/vectors-source-coverage/cases", "**/report.txt"),
    ("corpora/vectors-source-coverage/cases", "**/source.html"),
    ("corpora/vectors-open-weight-art53", "MANIFEST.json"),
    ("corpora/vectors-open-weight-art53/cases", "**/case.json"),
    ("corpora/vectors-open-weight-art53/cases", "**/release.json"),
    ("corpora/vectors-admission/statements", "v*.json"),
    ("corpora/vectors-admission/policies", "v*.json"),
    ("corpora/vectors-admission", "MANIFEST.json"),
    ("corpora/vectors-admission", "INDEX.md"),
    ("corpora/vectors-self-reported-record/statements", "v*.json"),
    ("corpora/vectors-self-reported-record", "MANIFEST.json"),
    ("corpora/vectors-self-reported-record", "INDEX.md"),
    ("corpora/vectors-agent-decision/statements", "v*.json"),
    ("corpora/vectors-agent-decision/arguments", "v*.json"),
    ("corpora/vectors-agent-decision", "MANIFEST.json"),
    ("corpora/vectors-agent-decision", "INDEX.md"),
    ("corpora/vectors-acs-decision-record/members", "*.json"),
    ("corpora/vectors-acs-decision-record", "MANIFEST.json"),
    ("corpora/vectors-acs-decision-record", "INDEX.md"),
    ("corpora/vectors-ave-id-resolution/cases", "*/output.*"),
    ("corpora/vectors-ave-id-resolution", "MANIFEST.json"),
    ("corpora/vectors-ave-id-resolution", "INDEX.md"),
    ("corpora/vectors-decision-record/members", "*.json"),
    ("corpora/vectors-decision-record", "MANIFEST.json"),
    ("corpora/vectors-decision-record", "INDEX.md"),
    ("corpora/vectors-w3c-intake/vectors", "v*.json"),
    # Every fixture file carries an extension and no fixture directory does, so
    # this names the files under trees/ and never a directory the gate would
    # try to unlink.
    ("corpora/vectors-w3c-intake/trees", "**/*.*"),
    ("corpora/vectors-w3c-intake", "MANIFEST.json"),
    ("corpora/vectors-w3c-intake", "INDEX.md"),
    ("corpora/vectors-ietf-agent-record-drafts/cases", "v*.json"),
    ("corpora/vectors-ietf-agent-record-drafts", "MANIFEST.json"),
    ("corpora/vectors-ietf-agent-record-drafts", "INDEX.md"),
    # The Go module embeds copies, because go:embed cannot reach corpora/, and
    # the Rust crate and the npm package do too, because each published package
    # holds only its own directory. Each also carries the digest table of what
    # it embeds.
    ("jcsvectors/vectors-a2a-jcs-v01", "**/*.json"),
    ("jcsvectors/jcs-byte-vectors", "*.json"),
    ("jcsvectors", "digests.go"),
    ("crates/jcsvectors/data/vectors-a2a-jcs-v01", "**/*.json"),
    ("crates/jcsvectors/data/jcs-byte-vectors", "*.json"),
    ("crates/jcsvectors/src", "files.rs"),
    ("crates/jcsvectors/npm/data/vectors-a2a-jcs-v01", "**/*.json"),
    ("crates/jcsvectors/npm/data/jcs-byte-vectors", "*.json"),
    ("crates/jcsvectors/npm", "digests.mjs"),
)

# Deliberately NOT owned above, for the two reasons the header already gives.
# ``corpora/vectors-ai-agent-action/{accept,reject}/INDEX.md`` are authored by hand, as
# ``vectors/accept/INDEX.md`` is. ``corpora/vectors-ai-agent-action/attacks/artifacts/``
# is the output of a run rather than a source: run_attacks.py shells out to a
# node process to demonstrate that ECMAScript orders object members differently,
# so listing it here would make this gate refuse on any machine without node --
# a gate that fails for a reason unrelated to the property it checks.

REMEDY = (
    "A committed file that its generator does not reproduce cannot be "
    "regenerated by anyone, and the determinism recipe both vector indexes "
    "publish is false for it. Fix the generator so it emits the committed bytes, "
    "or -- if the committed bytes are the wrong ones -- regenerate them, say so, "
    "and re-vendor the consumer copies with "
    "scripts/consumer-lag-gate.py --sync. Never edit a generated file by hand: "
    "the next run of its generator silently reverts it."
)


def tracked(root: Path) -> list[str]:
    listed = subprocess.run(
        ["git", "-C", str(root), "ls-files"],
        capture_output=True,
        text=True,
        check=True,
    )
    return listed.stdout.split()


def stage(root: Path, destination: Path) -> None:
    """Copy the tracked tree, so the generators write over a copy and not a source."""
    for rel in tracked(root):
        origin = root / rel
        if not origin.is_file():
            continue
        target = destination / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(origin, target)


def wipe(destination: Path) -> None:
    """Delete every owned file from the copy before the generators run.

    Without this the gate has a blind spot in the exact shape of the defect it
    exists to catch. The copy starts as the committed tree, so a file the
    generators never touch is still sitting there when the comparison runs, and
    it compares equal to itself: a vector with no builder passes, silently,
    because nothing distinguishes 'regenerated identically' from 'never written'.
    Emptying the owned set first makes absence visible as absence.
    """
    for rel, path in owned_files(destination).items():
        del rel
        path.unlink()


def regenerate(destination: Path) -> list[str]:
    failures: list[str] = []
    for rel in GENERATORS:
        proc = subprocess.run(
            [sys.executable, str(destination / rel)],
            cwd=str(destination),
            capture_output=True,
            text=True,
            check=False,
        )
        if proc.returncode != 0:
            failures.append(
                f"{rel}: exited {proc.returncode} rather than regenerating its "
                f"files.\n{(proc.stdout + proc.stderr).strip()}"
            )
    return failures


def owned_files(root: Path) -> dict[str, Path]:
    found: dict[str, Path] = {}
    for directory, pattern in OWNED:
        for path in sorted((root / directory).glob(pattern)):
            if path.is_file():
                found[str(path.relative_to(root))] = path
    return found


def committed_files(root: Path) -> dict[str, Path]:
    """The owned files git tracks in ``root``.

    A glob over the working tree is not the committed set: an untracked file left
    under an owned path (a case from another branch, a half-finished generator
    run) was reported as "committed and no generator produced it", naming a file
    no commit holds. ``stage`` copies only tracked files, so this is the set the
    copy started from.
    """
    tracked_set = set(tracked(root))
    return {rel: path for rel, path in owned_files(root).items() if rel in tracked_set}


def compare(root: Path, destination: Path) -> list[str]:
    committed = committed_files(root)
    regenerated = owned_files(destination)
    failures: list[str] = []
    for rel in sorted(set(committed) - set(regenerated)):
        failures.append(
            f"{rel} is committed and no generator produced it. A file no generator "
            "writes is a file nobody can reproduce, and it is how five vectors "
            "entered this corpus."
        )
    for rel in sorted(set(regenerated) - set(committed)):
        failures.append(
            f"{rel} is produced by a generator and is not committed, so the "
            "corpus a reader clones is smaller than the one the generators build."
        )
    for rel in sorted(set(committed) & set(regenerated)):
        if not filecmp.cmp(committed[rel], regenerated[rel], shallow=False):
            failures.append(f"{rel} differs from what its generator produces.")
    return failures


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(
        description="every generated file is the file its generator produces"
    )
    parser.add_argument(
        "--root",
        type=Path,
        default=REPO_ROOT,
        help="the tree to check; a staged copy when this gate's own tests run it",
    )
    root = parser.parse_args(argv[1:]).root.resolve()

    with tempfile.TemporaryDirectory() as raw:
        destination = Path(raw) / "regenerated"
        destination.mkdir()
        stage(root, destination)
        wipe(destination)
        failures = regenerate(destination)
        failures.extend(compare(root, destination))
        checked = len(committed_files(root))

    if failures:
        print(
            f"FAIL: {len(failures)} generated file(s) or generator(s) do not hold:",
            file=sys.stderr,
        )
        for failure in failures:
            print(f"  {failure}", file=sys.stderr)
        print(f"\n{REMEDY}", file=sys.stderr)
        return 1
    print(
        f"OK: all {checked} generated file(s) regenerate byte-identically from "
        f"the {len(GENERATORS)} generators that own them."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
