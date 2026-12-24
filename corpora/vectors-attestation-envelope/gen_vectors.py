"""Build the attestation-envelope cases byte-identically.

Every case is one frame of section 7.2 of draft-li-rttp-iqa-addressing-03 as a receiver
read it: the octets as hex and the instant of reading. Twenty-one members come from the
aicent-ae128-fail-closed family (issue 962 on this repository). Each frame is built here
from the parameters section 7.2.1 prints and the one edit the family states, and its
SHA-256 is held to the frame the family publishes, so a frame that drifts from the
family's stops the build. Seven members are written here (marked ``own``) for checks the
family leaves out: three accepted frames with the other standing values, a lease that
ended before the frame was read, and three records that are not well-formed.
"""

from __future__ import annotations

import copy
import hashlib
import hmac
import json
import shutil
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT.parents[1] / "packaging"))

from agent_evidence_vectors import attestationenvelope as reader  # noqa: E402

SUITE = reader.SUITE
FAMILY = "https://github.com/Aicent-Stack/conformance/tree/main/candidates/aicent-ae128-fail-closed"
SOURCE = {
    "author": "ShaoBao Li (Lee), Aicent Stack",
    "families": [FAMILY],
    "familyRevision": {
        "commit": "76ec7e509a8ee9eb52f098f8761405d48627c105",
        "vectorsSha256": "5b05eb8da7f3d8637d5e6e3fd7fcc49068019247ea669293dbd1791a1495d11f",
    },
    "issue": "https://github.com/probityai/agent-evidence-vectors/issues/962",
    "note": (
        "The family is cited, not copied: each frame is built here from the draft's own "
        "parameters and the edit the family states, equals the frame the family publishes, "
        "and carries the family's case id in source. The members marked own are written here."
    ),
    "source": "Aicent Stack, issue 962",
}
SPEC = {
    "draft": "draft-li-rttp-iqa-addressing-03",
    "posted": "2026-11-21",
    "sections": ["6.1", "7", "7.2", "7.2.1"],
    "sha256": "73470850daae844c51f281d6acf6d74419bb1b8c762270f1c411469c78cbc52c",
    "status": (
        "Informational Internet-Draft published for the public record; not the agreed "
        "text of any working group, and a later revision can change it."
    ),
    "url": "https://www.ietf.org/archive/id/draft-li-rttp-iqa-addressing-03.txt",
}

#: Sentences of the draft, by the rule that rests on them. Whitespace is normalised and the
#: draft's *emphasis* marks are dropped; a clause of step (1) is quoted with its verb.
ANCHORS = {
    "reproduce": (
        "7.2.1",
        "Any implementation MUST reproduce the following frame byte for byte from the "
        "parameters alone, and MUST accept the frame after a round trip.",
    ),
    "length": (
        "7",
        "a receiver MUST reject any frame whose length is not exactly 128 octets, or whose "
        "magic or version it does not know",
    ),
    "step-1": (
        "7.2",
        'rejects the frame if its length is not 128, its magic is not "IQAE", its version is '
        "not 1, its algorithm is not 0x01, its flags are not 0x0000, its organ is not exactly "
        "8 octets of US-ASCII, its standing byte is outside the closed set, its reserved or "
        "extension fields are not all zero",
    ),
    "standing": (
        "7.2",
        "a closed set fixed in this document: "
        "0x00 (ghost), 0x01 (probation), 0x02 (radiant), 0x03 (genesis).",
    ),
    "step-2": (
        "7.2",
        "rejects the frame if lease_expiry is earlier than the current time, checked against "
        "the receiver's own clock (Section 6.1)",
    ),
    "canonical": (
        "7.2",
        "The attestation field covers the entire frame with the attestation field itself zeroed, "
        "keyed as specified by HMAC [RFC2104]",
    ),
    "envelope": (
        "n/a",
        "The record names the contract it is written against and carries the frame and the "
        "instant of reading, as the registry entry of this type says.",
    ),
}

#: SHA-256 of each frame's octets as the family publishes it in vectors.json.
FAMILY_FRAMES = {
    "AE-P01": "5768f1ee0f9b9180fb9fe24ccf75c95cdb98c7cf21496e29b3c6870451309aba",
    "AE-N01": "e2abf13228cf3376b46388738bd17511cff4ddb4fca804b48de02decf2b67eaa",
    "AE-N02": "71c125cfba3e954a6902c6cfa6ab947eef742b85791041b85c8d71707690d4cb",
    "AE-N03": "179475ef75f3f0b7e9294ea1aa4ca3c121015862e5f41aa72f5c0ad18a50337c",
    "AE-N04": "ead02fcc0d8c9228d5d48440aaa37751465f6bf254fb5d20e010f8ceb710e279",
    "AE-N05": "d475ce4eefb2e13d231d4a360b3659c4038e97806d4f4e5585f83aece0dc6ea7",
    "AE-N06": "11d6a7af46b11496ad66fc6e4c17c51909aa00fc63d6838a416083b511a1b000",
    "AE-N07": "1442402695a963b30728f2d1d4c944b25798f76b74d3a8b2ea3e94d519508f98",
    "AE-N08": "2e1de9f816f5cd39e237db0d712105c755cc35676e5ba24d1cd51159e3af1386",
    "AE-N09": "f3c930c12cff0248bcc960e7dfe9e68766014f7e53778fa3797f99a1ca85b7f6",
    "AE-N10": "50204ab2e3d6e3850fc24bbd2586fd614fae615893205bf110870ee88f6d6fd3",
    "AE-N11": "b743825b92fa06c7c7eae81e45769edf0ed28af5a2f65b53be7262a4fcc6be8e",
    "AE-N12": "b6c4b0a50f07f8b3647850bcc2aac8f16af40db415724c568dbda80b3d743b0f",
    "AE-N13": "beee5b65b04e56716bb7b723f29497f183f481567ba53be41f6def44ce20f0e2",
    "AE-T01": "aa69267d57a1eab6a9c18975140dfe0acd61fff20646ae9ce0b5306c0e071d75",
    "AE-T02": "bc7c717f7f8c81fc1b96a696aa8b62a2cac65c1e2b2e9f76cd832edda5f07660",
    "AE-T03": "0f80c403437f10eced8b3929aaa49dd169337c4436fa13780cb6a60ec09e374a",
    "AE-T04": "1c6f4f863522c87c08d2e2ee0acb5eba5c68c7fa43e2dca0114672a157c33a73",
    "AE-T05": "ca0106564d328222387146c791e76f3a24ae8f85dbf1cb557614b77a98a033b2",
    "AE-T06": "8551275fe08dd7df57ba8c7d3daa63bfd9693d00508790dad5928b9865853614",
    "AE-T07": "0ddec0c2160b0a7d8ac2535dbac9261123defae6181a4b229fa29b5bb4a40604",
}

AUTHORITY = b"f3b2a1c4.pillar.example"
LEASE = 1798761600
#: One minute before the published lease ends, so step (2) passes unless a member forces it.
READ_AT = LEASE - 60
ATTESTATION = slice(32, 64)
#: The attestation of AE-T07 as the family publishes it. The key behind it is not stated
#: there, so the octets are carried as they are; the reader finds that they are not the
#: attestation of this frame under the published key.
OTHER_KEY_ATTESTATION = bytes.fromhex(
    "7dff5e97f9ff451e7989f47b670fe003964a26aced4df399a9f242541dcd93f8"
)


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _json(value: object) -> bytes:
    return (json.dumps(value, indent=2, sort_keys=True, ensure_ascii=True) + "\n").encode()


def attest(frame: bytes) -> bytes:
    """The frame with its attestation computed by the canonical rule and the published key."""
    covered = frame[:32] + bytes(32) + frame[64:]
    mac = hmac.new(reader.PUBLISHED_TEST_KEY, covered, hashlib.sha256).digest()
    return frame[:32] + mac + frame[64:]


def published_frame() -> bytes:
    """AE128-VECTOR-1, from the parameters section 7.2.1 prints."""
    shard = hashlib.sha256(AUTHORITY).digest()[:16]
    head = b"IQAE" + bytes([1, 1]) + bytes(2) + LEASE.to_bytes(8, "big") + shard
    tail = b"ORG-TEST" + (1).to_bytes(8, "big") + bytes([2]) + bytes(47)
    return attest(head + bytes(32) + tail)


BASE = published_frame()


def edited(offset: int, octets: bytes) -> bytes:
    """The published frame with ``octets`` written at ``offset`` and nothing recomputed."""
    return BASE[:offset] + octets + BASE[offset + len(octets):]


Case = tuple[str, dict[str, Any], str, str, str, dict[str, Any]]


def record(name: str, frame: bytes, **top: Any) -> dict[str, Any]:
    """One frame as one receiver read it. A ``None`` in ``top`` leaves that member out."""
    body: dict[str, Any] = {
        "contractId": reader.CONTRACT_ID,
        "frame": frame.hex(),
        "readAt": READ_AT,
        "recordId": f"record-{name}",
    }
    body.update(top)
    return {key: value for key, value in body.items() if value is not None}


def meta(source: str, rule: str, anchor: str) -> dict[str, Any]:
    """The family case, the rule that decides and the sentence it rests on."""
    section, quote = ANCHORS[anchor]
    return {"anchor": {"quote": quote, "section": section}, "rule": rule, "source": source}


def family(
    case_id: str, name: str, frame: bytes, reason: str, edit: str, rule: str, anchor: str
) -> Case:
    """A member of the family, held to the frame the family publishes."""
    if _sha(frame) != FAMILY_FRAMES[case_id]:
        raise SystemExit(f"{name}: the frame is not the one {case_id} publishes")
    decision = reader.ACCEPT if reason == reader.ACCEPT_REASON else reader.REJECT
    source = f"aicent-ae128-fail-closed {case_id}"
    return (name, record(name, frame), decision, reason, edit, meta(source, rule, anchor))


def _published() -> list[Case]:
    return [
        family("AE-P01", "accept-published-vector", BASE, reader.ACCEPT_REASON,
               "the frame of section 7.2.1, rebuilt from its printed parameters",
               "R-REPRODUCE", "reproduce"),
    ]


def _malformed() -> list[Case]:
    rule = "R-PARSE-FAIL-CLOSED"
    rows = (
        ("AE-N01", "reject-length-127", BASE[:-1], "length_not_128",
         "the last octet is cut", "length"),
        ("AE-N02", "reject-length-129", BASE + bytes(1), "length_not_128",
         "one zero octet is appended", "length"),
        ("AE-N03", "reject-pulse-magic", edited(0, b"RTTP"), "magic_unknown",
         "the magic is the one of the pulse header", "step-1"),
        ("AE-N04", "reject-version-2", edited(4, b"\x02"), "version_unknown",
         "the version is 2", "step-1"),
        ("AE-N05", "reject-algorithm-0", edited(5, b"\x00"), "algorithm_not_hmac_sha256",
         "the algorithm is 0x00, which the field table calls invalid", "step-1"),
        ("AE-N06", "reject-algorithm-2", edited(5, b"\x02"), "algorithm_not_hmac_sha256",
         "the algorithm is 0x02, which version 1 leaves undefined", "step-1"),
        ("AE-N07", "reject-flags-nonzero", edited(6, b"\x01\x00"), "flags_nonzero",
         "the flags are 0x0100 and the attestation is the published one", "step-1"),
        ("AE-N08", "reject-standing-4", edited(80, b"\x04"), "standing_outside_set",
         "the standing byte is 0x04", "step-1"),
        ("AE-N09", "reject-reserved-nonzero", edited(85, b"\x01"), "reserved_nonzero",
         "the reserved octet at offset 85 is 1", "step-1"),
        ("AE-N10", "reject-extension-nonzero", edited(100, b"\x01"), "extension_nonzero",
         "the extension octet at offset 100 is 1", "step-1"),
        ("AE-N11", "reject-organ-not-ascii", edited(64, b"\xff"), "organ_not_ascii",
         "the first organ octet is 0xFF and the attestation is the published one", "step-1"),
        ("AE-N12", "reject-flags-nonzero-attested", attest(edited(6, b"\x01\x00")),
         "flags_nonzero",
         "the flags are 0x0100 and the attestation is computed over this frame, so the flags "
         "are the only defect", "step-1"),
        ("AE-N13", "reject-organ-not-ascii-attested", attest(edited(64, b"\xff")),
         "organ_not_ascii",
         "the first organ octet is 0xFF and the attestation is computed over this frame, so "
         "the organ is the only defect", "step-1"),
    )
    return [family(cid, name, frame, reason, edit, rule, anchor)
            for cid, name, frame, reason, edit, anchor in rows]


def _rewritten() -> list[Case]:
    rows = (
        ("AE-T01", "reject-attestation-bit-flipped", edited(32, bytes([BASE[32] ^ 1])),
         "one bit of the attestation is flipped"),
        ("AE-T02", "reject-organ-rewritten", edited(64, b"ORG-TESU"),
         "the organ tag reads ORG-TESU"),
        ("AE-T03", "reject-nonce-rewritten", edited(72, (2).to_bytes(8, "big")),
         "the nonce is 2"),
        ("AE-T04", "reject-standing-rewritten", edited(80, b"\x03"),
         "the standing is genesis where radiant was attested"),
        ("AE-T05", "reject-lease-rewritten", edited(8, (LEASE + 1).to_bytes(8, "big")),
         "the lease ends one second later than was attested"),
        ("AE-T06", "reject-shard-rewritten", edited(16, bytes(range(16))),
         "the frame names another subject"),
        ("AE-T07", "reject-attested-under-another-key", edited(32, OTHER_KEY_ATTESTATION),
         "the attestation was computed under a different key"),
    )
    return [family(cid, name, frame, "attestation_mismatch", edit, "R-HMAC-COVERS-FRAME",
                   "canonical")
            for cid, name, frame, edit in rows]


def _own_accepted() -> list[Case]:
    """The other three standing values, attested: a constant compare fails all of them."""
    cases: list[Case] = []
    for value, word in ((0, "ghost"), (1, "probation"), (3, "genesis")):
        name = f"accept-standing-{word}"
        frame = attest(edited(80, bytes([value])))
        cases.append((
            name, record(name, frame), reader.ACCEPT, reader.ACCEPT_REASON,
            f"the standing is {word} and the attestation is computed over this frame",
            meta("own, draft section 7.2", "R-STANDING-SET", "standing"),
        ))
    return cases


def _own_lease() -> list[Case]:
    name = "reject-lease-ended"
    return [(
        name, record(name, BASE, readAt=LEASE + 1), reader.REJECT, "lease_expired",
        "the published frame, read one second after its lease ended",
        meta("own, draft section 7.2", "R-LEASE", "step-2"),
    )]


def _own_records() -> list[Case]:
    unknown = reader.CONTRACT_ID.replace("/predicate/v1/", "/contract/v0/")
    rows: tuple[tuple[str, dict[str, Any], str, str], ...] = (
        ("reject-contract-id-missing", {"contractId": None}, "contract_id_missing",
         "the record names no contract"),
        ("reject-contract-id-unknown", {"contractId": unknown}, "contract_id_unknown",
         "the record names a contract version that does not exist"),
        ("reject-read-instant-missing", {"readAt": None}, "record_malformed",
         "the record does not say when the frame was read, so step (2) has no clock"),
    )
    return [(name, record(name, BASE, **top), reader.REJECT, reason, edit,
             meta("envelope", "envelope", "envelope"))
            for name, top, reason, edit in rows]


def cases() -> list[Case]:
    """Every case: id, record, decision, reason, what it shows and its provenance."""
    return [
        *_published(),
        *_malformed(),
        *_rewritten(),
        *_own_accepted(),
        *_own_lease(),
        *_own_records(),
    ]


def corpus_digest(manifest: dict[str, Any], root: str) -> str:
    """Recompute the digest from the committed files, not their declared hashes."""
    base_dir = Path(root)
    entries = []
    for entry in manifest["vectors"]:
        directory = base_dir / entry["path"]
        declared = entry["files"]
        if {p.name for p in directory.iterdir() if p.is_file()} != set(declared):
            raise ValueError(f"{entry['id']}: file set changed")
        files = {name: _sha((directory / name).read_bytes()) for name in declared}
        if files != declared:
            raise ValueError(f"{entry['id']}: file digest mismatch")
        entries.append({**entry, "files": files})
    return _sha(_json(entries))


def generate(root: Path = ROOT) -> dict[str, Any]:
    """Write every case and the manifest, and return the manifest."""
    if (root / "cases").exists():
        shutil.rmtree(root / "cases")
    entries = []
    for name, body, decision, reason, edit, provenance in cases():
        directory = root / "cases" / name
        directory.mkdir(parents=True)
        data = _json(body)
        (directory / "record.json").write_bytes(data)
        expected = {"decision": decision, "reason": reason}
        observed = reader.verify(directory / "record.json")
        if observed != expected:
            raise SystemExit(f"{name}: the reader says {observed}, the case {expected}")
        entries.append(
            {
                "basis": provenance.pop("basis", [provenance["anchor"]["section"]]),
                **provenance,
                "edit": edit,
                "expected": expected,
                "files": {"record.json": _sha(data)},
                "id": name,
                "path": f"cases/{name}",
                "retained": reader.retained(copy.deepcopy(body)),
            }
        )
    words = [entry["expected"]["decision"] for entry in entries]
    manifest = {
        "contractId": reader.CONTRACT_ID,
        "corpusDigest": _sha(_json(entries)),
        "counts": {word: words.count(word) for word in sorted(set(words))},
        "provenance": SOURCE,
        "spec": SPEC,
        "suite": SUITE,
        "synthetic": True,
        "verifierContract": "verifier record.json --json; exit 0 accept, 1 reject",
        "vectors": entries,
    }
    import sys
    from pathlib import Path as _Path

    sys.path.insert(0, str(_Path(__file__).resolve().parent.parent))
    from comparison_declarations import declared
    manifest = declared(manifest)
    (root / "MANIFEST.json").write_bytes(_json(manifest))
    return manifest


if __name__ == "__main__":
    generate()
