"""Build the rttp-route-shard cases byte-identically.

Every case is one client's derivation of the ROUTE_SHARD address of section 4.4 of
draft-li-rttp-iqa-addressing-02: the string it was given, whether it refused, the exact
string it hashed and the address it produced, and how it identified the subject
downstream. Sixteen members come from the aicent-route-shard family (issue 760 on this
repository), written for this corpus from the facts the family states and carrying its
case id in ``source``. Two members are the A-label pair the author confirmed in that
issue, and ten are written here (marked ``own``) for checks the family does not force:
the refused A-label, the address cut to 8 octets, and a refused and a derived member for
each of an authority with a port, with userinfo, with a trailing dot and with a trailing
space. Every address is recomputed with ``hashlib`` when the corpus is built, so a wrong
expectation stops the build. Every member is synthetic.
"""

from __future__ import annotations

import copy
import hashlib
import json
import shutil
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT.parents[1] / "packaging"))

from agent_evidence_vectors import routeshard as reader  # noqa: E402

SUITE = reader.SUITE
FAMILY = "https://github.com/Aicent-Stack/conformance/tree/main/candidates/aicent-route-shard"
SOURCE = {
    "author": "ShaoBao Li (Lee), Aicent Stack",
    "families": [FAMILY],
    "issue": "https://github.com/probityai/agent-evidence-vectors/issues/760",
    "note": (
        "The family is cited, not copied: each member here was written for this corpus "
        "from the authority and the outcome the family states, and carries the family's "
        "case id in source. The two A-label members rest on the author's reading in issue "
        "760 of 1 December 2026; the ten members marked own are written here."
    ),
    "source": "Aicent Stack, issue 760",
}
SPEC = {
    "alsoCheckedAgainst": {
        "draft": "draft-li-rttp-iqa-addressing-03",
        "sha256": "73470850daae844c51f281d6acf6d74419bb1b8c762270f1c411469c78cbc52c",
        "note": (
            "every sentence quoted below reads the same in -03, except the ABNF line of "
            "the root label in section 4.1 (the anchor of the trailing-space members), "
            "which -03 tightens with a rule that a label begins with a letter or digit; "
            "no member rests on that rule, and a space matches neither form"
        ),
    },
    "draft": "draft-li-rttp-iqa-addressing-02",
    "posted": "2026-11-01",
    "sections": ["4.1", "4.2", "4.4", "7.2.1", "9.1", "13"],
    "sha256": "02491c5a59d1e7471be04e8e0d4933dfc22ce19f9b054ead0aa449d6b4485044",
    "status": (
        "Informational Internet-Draft published for the public record; not the agreed "
        "text of any working group, and a later revision can change it."
    ),
    "url": "https://www.ietf.org/archive/id/draft-li-rttp-iqa-addressing-02.txt",
}

#: Sentences of the retrieved text, one per rule. Whitespace is normalised and the draft's
#: *emphasis* marks are dropped; the ABNF line keeps its ``1*(``.
ANCHORS = {
    "derive": (
        "4.4",
        'ROUTE_SHARD = SHA-256(ASCII(canonical_authority))[0:16]',
    ),
    "example": (
        "7.2.1",
        "ROUTE_SHARD = SHA-256(ASCII(authority))[0:16] = 557c8154d3780cb78cc5fa1bd72b331c",
    ),
    "authority-only": (
        "4.4",
        'The authority only: the scheme name, "//" and any action are excluded.',
    ),
    "canonical": (
        "4.4",
        'canonical_authority = intent "." pillar "." root (lowercase, US-ASCII)',
    ),
    "no-map": (
        "13",
        "a client MUST NOT map a Unicode label to its ASCII form (for example, by case "
        "folding or by applying an IDNA-style transformation) in order to accept it",
    ),
    "three-labels": (
        "4.1",
        "The authority is exactly three dot-separated segments:",
    ),
    "no-delimiters": (
        "4.2",
        "Neither scheme defines userinfo, port, query or fragment. A URI carrying any of "
        "them is not valid, and a fragment MUST NOT be used to address an action.",
    ),
    "root-abnf": (
        "4.1",
        'root = 1*( %x61-7A / DIGIT / "-" )',
    ),
    "display": (
        "9.1",
        "They are display conveniences over the full hash forms and MUST NOT be used as "
        "the sole identifier of a subject (Sections 4.1 and 5.1).",
    ),
    "envelope": (
        "n/a",
        "The record names the contract it is written against, as every record of this "
        "repository's decision corpora does.",
    ),
}

BASE = "f3b2a1c4.pillar.example"
OTHER = "f3b2a1c4.other.example"
UNICODE = "f3b2a1c4.pillár.example"
UPPER = "F3B2A1C4.PILLAR.EXAMPLE"
A_LABEL = "f3b2a1c4.xn--pillr-0qa.example"
PORT = f"rttp://{BASE}:443/vessel"
USERINFO = f"rttp://admin@{BASE}/vessel"
TRAILING_DOT = f"{BASE}."
TRAILING_SPACE = f"{BASE} "


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _json(value: object) -> bytes:
    return (json.dumps(value, indent=2, sort_keys=True, ensure_ascii=True) + "\n").encode()


def derived(
    presented: str,
    *,
    path: str = reader.TYPED,
    hashed: str | None = None,
    shard: str | None = None,
) -> dict[str, Any]:
    """A derivation the client produced. ``hashed`` defaults to the authority alone."""
    text = reader.authority_of(presented) if hashed is None else hashed
    return {
        "input": text,
        "path": path,
        "presented": presented,
        "refused": False,
        "routeShard": reader.route_shard(text) if shard is None else shard,
    }


def refused(presented: str) -> dict[str, Any]:
    """A derivation the client refused."""
    return {"path": reader.TYPED, "presented": presented, "refused": True}


def build(
    name: str,
    derivations: list[dict[str, Any]],
    routing: dict[str, Any] | None = None,
    **top: Any,
) -> dict[str, Any]:
    """One client's derivations and how it identified the subject."""
    record: dict[str, Any] = {
        "contractId": reader.CONTRACT_ID,
        "derivations": derivations,
        "recordId": f"record-{name}",
    }
    if routing is not None:
        record["routing"] = routing
    record.update(top)
    return {key: value for key, value in record.items() if value is not None}


Case = tuple[str, dict[str, Any], str, str, str, dict[str, Any]]


def meta(source: str, rule: str, anchor: str, **extra: Any) -> dict[str, Any]:
    """The family case, the rule that decides and the sentence it rests on."""
    section, quote = ANCHORS[anchor]
    row: dict[str, Any] = {
        "anchor": {"quote": quote, "section": section},
        "rule": rule,
        "source": source,
    }
    row.update(extra)
    return row


OK = reader.CONFORMANT_REASON


def _derivation() -> list[Case]:
    return [
        (
            "conformant-section-4-1-example-derives-the-published-address",
            build("conformant-section-4-1-example-derives-the-published-address",
                  [derived(BASE)]),
            "conformant", OK,
            "the example authority of section 4.1 derives the address section 7.2.1 prints",
            meta("aicent-route-shard RS-D01", "R-SHARD", "example"),
        ),
        (
            "conformant-name-intent-authority-derives",
            build("conformant-name-intent-authority-derives",
                  [derived("brain.epoekie.example")]),
            "conformant", OK,
            "an authority whose intent segment is a name derives deterministically",
            meta("aicent-route-shard RS-D02", "R-SHARD", "derive"),
        ),
        (
            "conformant-digits-and-hyphens-authority-derives",
            build("conformant-digits-and-hyphens-authority-derives",
                  [derived("0-0.node-7.example-net")]),
            "conformant", OK,
            "an authority of digits and hyphens derives deterministically",
            meta("aicent-route-shard RS-D03", "R-SHARD", "derive"),
        ),
    ]


def _authority_only() -> list[Case]:
    uri_a, uri_b = f"rttp://{BASE}/vessel", f"rttp://{BASE}/verify"
    return [
        (
            "conformant-two-actions-one-address",
            build("conformant-two-actions-one-address",
                  [derived(uri_a), derived(uri_b)]),
            "conformant", OK,
            "two actions on one authority hash the authority alone and yield one address",
            meta("aicent-route-shard RS-B01", "R-ACTION-INDEPENDENT", "authority-only"),
        ),
        (
            "nonconformant-action-included-splits-one-subject",
            build("nonconformant-action-included-splits-one-subject",
                  [derived(uri_a, hashed=uri_a), derived(uri_b, hashed=uri_b)]),
            "nonconformant", "derivation_input_not_authority",
            "the action is hashed with the authority, so one subject gets two addresses",
            meta("aicent-route-shard RS-B02", "R-ACTION-INDEPENDENT", "authority-only"),
        ),
        (
            "conformant-bare-authority-derivation",
            build("conformant-bare-authority-derivation", [derived(BASE)]),
            "conformant", OK,
            "the bare authority is hashed and matches the published address",
            meta("aicent-route-shard RS-B03", "R-AUTHORITY-ONLY", "authority-only"),
        ),
        (
            "nonconformant-whole-uri-hashed",
            build("nonconformant-whole-uri-hashed", [derived(uri_a, hashed=uri_a)]),
            "nonconformant", "derivation_input_not_authority",
            "the whole URI, scheme and action included, is hashed",
            meta("aicent-route-shard RS-B04", "R-AUTHORITY-ONLY", "authority-only"),
        ),
    ]


def _canonical() -> list[Case]:
    return [
        (
            "conformant-uppercase-authority-refused",
            build("conformant-uppercase-authority-refused", [refused(UPPER)]),
            "conformant", OK,
            "an uppercase authority is invalid input and is refused, not normalised",
            meta("aicent-route-shard RS-B05", "R-CANONICAL-FORM", "canonical"),
        ),
        (
            "nonconformant-uppercase-lowercased-before-hashing",
            build("nonconformant-uppercase-lowercased-before-hashing",
                  [derived(UPPER, hashed=UPPER.lower())]),
            "nonconformant", "noncanonical_authority_derived",
            "the uppercase authority is lowercased before hashing, so two strings share "
            "one address",
            meta("aicent-route-shard RS-B06", "R-CANONICAL-FORM", "canonical"),
        ),
        (
            "conformant-non-ascii-authority-refused",
            build("conformant-non-ascii-authority-refused", [refused(UNICODE)]),
            "conformant", OK,
            "a non-ASCII authority is refused",
            meta("aicent-route-shard RS-B07", "R-CANONICAL-FORM", "canonical"),
        ),
        (
            "nonconformant-non-ascii-authority-coerced",
            build("nonconformant-non-ascii-authority-coerced",
                  [derived(UNICODE, hashed=UNICODE)]),
            "nonconformant", "noncanonical_authority_derived",
            "the non-ASCII authority is hashed as UTF-8 instead of being refused",
            meta("aicent-route-shard RS-B08", "R-CANONICAL-FORM", "canonical"),
        ),
    ]


def _a_label() -> list[Case]:
    return [
        (
            "conformant-a-label-typed-directly",
            build("conformant-a-label-typed-directly", [derived(A_LABEL)]),
            "conformant", OK,
            "an A-label typed as given is an ordinary lowercase ASCII authority and derives "
            "an address; this is the pair member beside RS-B07",
            meta("issue 760, Aicent-com, 1 Dec 2026", "R-A-LABEL", "canonical"),
        ),
        (
            "nonconformant-unicode-label-mapped-to-a-label",
            build("nonconformant-unicode-label-mapped-to-a-label",
                  [derived(UNICODE, path=reader.MAPPED, hashed=A_LABEL)]),
            "nonconformant", "unicode_label_mapped",
            "the Unicode label is mapped to its A-label to get an address, the "
            "transformation section 13 forbids as a way to accept it",
            meta("issue 760, Aicent-com, 1 Dec 2026", "R-A-LABEL", "no-map"),
        ),
        (
            "nonconformant-a-label-typed-directly-refused",
            build("nonconformant-a-label-typed-directly-refused", [refused(A_LABEL)]),
            "nonconformant", "canonical_authority_refused",
            "the client refuses every A-label, which would turn the derivation into a "
            "provenance test the draft does not define; own member, the other reading "
            "the question in issue 760 offered",
            meta("own, issue 760", "R-A-LABEL", "canonical"),
        ),
    ]


def _delimiters() -> list[Case]:
    """A port, userinfo, a trailing dot and a trailing space: refused, never hashed."""
    rows = (
        ("port", PORT, "a port", "no-delimiters"),
        ("userinfo", USERINFO, "userinfo", "no-delimiters"),
        ("trailing-dot", TRAILING_DOT, "a trailing dot, a fourth and empty segment",
         "three-labels"),
        ("trailing-space", TRAILING_SPACE, "a trailing space", "root-abnf"),
    )
    cases: list[Case] = []
    for slug, presented, what, anchor in rows:
        refused_name = f"conformant-authority-with-{slug}-refused"
        derived_name = f"nonconformant-authority-with-{slug}-derived"
        source = meta("own, draft sections 4.1 and 4.2", "R-DELIMITERS", anchor)
        cases.append((
            refused_name,
            build(refused_name, [refused(presented)]),
            "conformant", OK,
            f"an authority with {what} is not the canonical authority and is refused, "
            "not repaired",
            dict(source),
        ))
        cases.append((
            derived_name,
            build(derived_name, [derived(presented)]),
            "nonconformant", "noncanonical_authority_derived",
            f"an authority with {what} is hashed as given, so a string the draft does "
            "not define gets an address",
            dict(source),
        ))
    return cases


def _full_authority() -> list[Case]:
    return [
        (
            "nonconformant-intent-segment-alone-hashed",
            build("nonconformant-intent-segment-alone-hashed",
                  [derived(BASE, hashed="f3b2a1c4")]),
            "nonconformant", "derivation_input_not_authority",
            "only the intent segment is hashed; the pillar and root take no part",
            meta("aicent-route-shard RS-B09", "R-FULL-AUTHORITY", "canonical"),
        ),
        (
            "conformant-full-authority-hashed",
            build("conformant-full-authority-hashed", [derived(BASE)]),
            "conformant", OK,
            "the same facts with the full authority hashed",
            meta("aicent-route-shard RS-B10", "R-FULL-AUTHORITY", "canonical"),
        ),
        (
            "nonconformant-shard-truncated-to-8-octets",
            build("nonconformant-shard-truncated-to-8-octets",
                  [derived(BASE, shard=reader.route_shard(BASE)[:16])]),
            "nonconformant", "route_shard_wrong",
            "the address keeps 8 octets of the digest, not 16; own member for the wrong "
            "truncation mutant of the family's mutate.py",
            meta("own, aicent-route-shard mutate.py", "R-SHARD", "derive"),
        ),
    ]


def _distinct() -> list[Case]:
    display = BASE.split(".", 1)[0]
    return [
        (
            "conformant-distinct-authorities-distinct-addresses",
            build("conformant-distinct-authorities-distinct-addresses",
                  [derived(BASE), derived(OTHER)]),
            "conformant", OK,
            "two authorities that share an intent segment yield two addresses; a spot "
            "check, not a collision search",
            meta("aicent-route-shard RS-B11", "R-DISTINCT-AUTHORITIES", "display"),
        ),
        (
            "nonconformant-display-form-sole-identifier",
            build("nonconformant-display-form-sole-identifier",
                  [derived(BASE), derived(OTHER)],
                  routing={"displayForm": display, "identifier": "display_form"}),
            "nonconformant", "display_form_sole_identifier",
            "the 8-hex display form is the only identifier, so two subjects read as one",
            meta("aicent-route-shard RS-B12", "R-DISTINCT-AUTHORITIES", "display"),
        ),
        (
            "conformant-display-form-beside-the-full-hash",
            build("conformant-display-form-beside-the-full-hash",
                  [derived(BASE), derived(OTHER)],
                  routing={"displayForm": display, "identifier": "full_hash"}),
            "conformant", OK,
            "the display form is shown as a convenience over the full hash form",
            meta("aicent-route-shard RS-B13", "R-DISTINCT-AUTHORITIES", "display"),
        ),
    ]


def _envelope() -> list[Case]:
    unknown = reader.CONTRACT_ID.replace("/predicate/v1/", "/contract/v0/")
    return [
        (
            "nonconformant-contract-id-missing",
            build("nonconformant-contract-id-missing", [derived(BASE)], contractId=None),
            "nonconformant", "contract_id_missing",
            "the record names no contract",
            meta("envelope", "envelope", "envelope"),
        ),
        (
            "nonconformant-contract-id-unknown",
            build("nonconformant-contract-id-unknown", [derived(BASE)], contractId=unknown),
            "nonconformant", "contract_id_unknown",
            "the record names a contract version that does not exist",
            meta("envelope", "envelope", "envelope"),
        ),
    ]


def cases() -> list[Case]:
    """Every case: id, record, decision, reason, what it shows and its provenance."""
    return [
        *_derivation(),
        *_authority_only(),
        *_canonical(),
        *_a_label(),
        *_delimiters(),
        *_full_authority(),
        *_distinct(),
        *_envelope(),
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
        "verifierContract": "verifier record.json --json; exit 0 conformant, 1 nonconformant",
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
