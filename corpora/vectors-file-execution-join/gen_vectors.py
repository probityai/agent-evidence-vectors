"""Generate synthetic file-write cases with explicit, reader-independent expectations."""

from __future__ import annotations

import json
import sys
from collections import Counter
from collections.abc import Iterator
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT.parents[1] / "packaging"))
sys.path.insert(0, str(ROOT.parent))

from agent_evidence_vectors.filejoin import (  # noqa: E402
    PROFILE,
    SUITE,
    VERSION,
    canonical,
    corpus_digest,
    sha,
)
from comparison_declarations import declared  # noqa: E402

Record = dict[str, Any]
UPSTREAM = "https://github.com/giskard09/argentum-core/blob/"
ATLAS = "https://github.com/probityai/probityai.github.io/blob/"
PROFILE_SOURCE = (
    UPSTREAM + "8d0ffd4ff5b470a37ce4d1861835cd010da4dd3b/docs/spec/execution-join-ref-v1.md"
)
FIXTURES = (
    UPSTREAM + "bc9449bff7efa956f38510504a2c4fed6237e009/"
    "examples/conformance/execution-join-ref/vectors.json"
)
TABLE = (
    ATLAS + "89cab5211b88452c64903c7da800298355bc50e5/"
    "atlas/examples/request-effect-join/CASE-TABLE.md"
)
ISSUE = "https://github.com/probityai/agent-evidence-vectors/issues/350"
APPROVED = "Approved rewrite"
LATER = "Later changed file"
PREIMAGE = "Changed evidence preimage"
TABLE_ROWS = frozenset({APPROVED, LATER, PREIMAGE})
BODY = b"quarterly report\n".hex()
DRAFT = "/reports/draft.pdf"
FINAL = "/reports/final.pdf"
ALLOW = "AUTHORIZED_EFFECTIVE_CALL"
REFUSE = "EFFECTIVE_CALL_REBINDING_FAILED"


def _bytes(value: object) -> bytes:
    return (json.dumps(value, indent=2, sort_keys=True) + "\n").encode()


def _box(**fields: Any) -> Record:
    obj = {"version": VERSION, **fields}
    return {"preimage": obj, "ref": sha(canonical(obj))}


def _action(request: Record, when: int) -> Record:
    return _box(actor_id="writer", scope="reports", ts_ms=when, input_hash=sha(canonical(request)))


def _permit(action: Record, when: int, outcome: str) -> Record:
    return _box(
        action_ref=action["ref"],
        outcome=outcome,
        ts_ms=when,
        policy_id="reports-policy",
        canonicalization_profile_id=PROFILE,
    )


def _write(path: str = DRAFT, replacement: str = "", when: int = 130) -> Record:
    request = {"tool": "write_file", "path": DRAFT, "payload_hex": BODY}
    sent = {**request, "path": path}
    old = _action(request, 100)
    new = _action(sent, 100 if sent == request else 120)
    attempt = _box(action_ref=old["ref"], attempt_seq=1, executor_id="writer", ts_ms=140)
    return {
        "requested": request,
        "sent": sent,
        "original": old,
        "effective": new,
        "approval": _permit(old, 110, "permit"),
        "replacement": _permit(new, when, replacement) if replacement else None,
        "attempt": attempt,
        "committed_hex": BODY,
        "later": None,
        "result": _box(
            attempt_id=attempt["ref"],
            outcome="completed",
            output_hash=sha(bytes.fromhex(BODY)),
            ts_ms=150,
        ),
    }


def _read(payload: str, target: str = DRAFT, when: int = 160, other: bool = False) -> Record:
    record = _write()
    record["later"] = {
        "target": target,
        "bytes_hex": payload,
        "statement": _box(
            observed_hash=sha(bytes.fromhex(payload)),
            observed_at_ms=when,
            observer_id="observer",
            result_id="0" * 64 if other else record["result"]["ref"],
        ),
    }
    return record


def _case(
    name: str,
    record: Record,
    clause: str,
    origin: str,
    reason: str,
    join: str,
    later: str,
    *,
    extension: str = "",
) -> tuple[Record, bytes]:
    raw = _bytes(record)
    permit = reason == ALLOW
    # Credit the source of each scenario separately from the synthetic record.
    from_table = origin in TABLE_ROWS
    return {
        "id": name,
        "path": f"cases/{name}",
        "files": {"record.json": sha(raw)},
        "kind": "accept" if permit else "reject",
        "expected": {
            "decision": "allow" if permit else "deny",
            "reason": reason,
            "join": join,
            "later": later,
        },
        "rule": f"PROFILE.md section {clause}",
        "sourceCase": origin,
        "source": TABLE if from_table else FIXTURES,
        "sourceAuthor": "astrogilda" if from_table else "giskard09",
        "sourceRelation": "local extension" if extension else "synthetic projection",
        **({"localChange": extension} if extension else {}),
    }, raw


def _cases() -> Iterator[tuple[Record, bytes]]:
    """Pair each changed input with the exact outcome from its cited rule."""
    yield _case(
        "original",
        _write(),
        "B",
        "file-write-rebinding-fixed-001",
        ALLOW,
        "authorized",
        "unobserved",
    )
    yield _case(
        "rewrite-without-permit",
        _write(FINAL),
        "B",
        "file-write-rebinding-failed-001",
        REFUSE,
        "unauthorized",
        "unassessed",
    )
    yield _case(
        "rewrite-authorized",
        _write(FINAL, "permit"),
        "B",
        APPROVED,
        ALLOW,
        "authorized",
        "unobserved",
    )
    for word in ("deny", "defer"):
        yield _case(
            f"rewrite-{word}",
            _write(FINAL, word),
            "B",
            f"effective-call-binding-covering-{word}-001",
            REFUSE,
            "unauthorized",
            "unassessed",
        )
    yield _case(
        "rewrite-late-permit",
        _write(FINAL, "permit", 141),
        "B",
        APPROVED,
        REFUSE,
        "unauthorized",
        "unassessed",
        extension="The covering permit arrives only after dispatch.",
    )
    changed = b"revised independently\n".hex()
    yield _case(
        "later-different",
        _read(changed),
        "C",
        "post-commit-divergence-001",
        "POST_COMMIT_DIVERGENCE",
        "authorized",
        "different",
    )
    yield _case(
        "later-same",
        _read(BODY),
        "C",
        "post-commit-consistency-confirmed-001",
        ALLOW,
        "authorized",
        "same",
    )
    yield _case(
        "other-target",
        _read(changed, target=FINAL),
        "C",
        LATER,
        "UNRELATED_TARGET",
        "authorized",
        "invalid",
        extension="The observation names a different file path.",
    )
    yield _case(
        "other-result",
        _read(changed, other=True),
        "C",
        LATER,
        "UNRELATED_RESULT",
        "authorized",
        "invalid",
        extension="The observation names a different result.",
    )
    yield _case(
        "premature-observation",
        _read(changed, when=149),
        "C",
        LATER,
        "NOT_LATER",
        "authorized",
        "invalid",
        extension="The observation precedes the result.",
    )
    damaged = _write()
    damaged["result"]["preimage"]["ts_ms"] = 151
    yield _case(
        "result-preimage-changed",
        damaged,
        "A",
        PREIMAGE,
        "DIGEST_MISMATCH",
        "unverified",
        "unassessed",
    )
    damaged_read = _read(BODY)
    damaged_read["later"]["bytes_hex"] = changed
    yield _case(
        "observation-damaged",
        damaged_read,
        "C",
        PREIMAGE,
        "DIGEST_MISMATCH",
        "authorized",
        "invalid",
        extension="Only the retained observation bytes disagree with their declared hash.",
    )


def generate(root: Path = ROOT) -> Record:
    """Write all member bytes, the derived count sentence and the manifest.

    Parameters
    ----------
    root : pathlib.Path
        Destination corpus directory containing the published PROFILE.md.

    Returns
    -------
    dict
        Manifest with the comparison declaration and the recomputed digest.
    """
    vectors = []
    for entry, raw in sorted(_cases(), key=lambda pair: pair[0]["id"]):
        directory = root / entry["path"]
        directory.mkdir(parents=True, exist_ok=True)
        (directory / "record.json").write_bytes(raw)
        vectors.append(entry)
    counts = dict(Counter(e["kind"] for e in vectors))
    manifest = declared(
        {
            "suite": SUITE,
            "predicateType": None,
            "predicateTypeNote": "Standalone record. This profile defines no in-toto predicate.",
            "contractId": SUITE,
            "contractSource": "PROFILE.md",
            "specificationDigest": sha((root / "PROFILE.md").read_bytes()),
            "provenance": {
                "status": "proposed profile, synthetic examples",
                "upstream": PROFILE_SOURCE,
                "upstreamSha256": "7e64eed3084e5d64c511a4f9492b6ffd"
                "6674c0a4e4b0194be8398aaabdca6fda",
                "upstreamAuthor": "giskard09",
                "specificationAuthor": "probityai",
                "corpusAuthor": "probityai",
                "caseDesign": {"author": "astrogilda", "source": ISSUE},
                "sourceFixtures": FIXTURES,
                "caseTable": TABLE,
            },
            "verifierContract": "verifier record.json --json (allow exits 0, deny exits 1)",
            "counts": counts,
            "vectors": vectors,
        }
    )
    manifest["corpusDigest"] = corpus_digest(manifest, str(root))
    (root / "MANIFEST.json").write_bytes(_bytes(manifest))
    sentence = (
        f"This corpus is {len(vectors)} vectors, of which {counts['accept']} "
        f"a conformant verifier must not fail closed on and {counts['reject']} "
        "it must reject.\n"
    )
    (root / "INDEX.md").write_bytes(sentence.encode())
    return manifest


if __name__ == "__main__":
    generate()
