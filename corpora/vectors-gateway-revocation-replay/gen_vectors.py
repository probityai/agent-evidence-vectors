"""Build the gateway-revocation-replay cases byte-identically.

A case is what one auditor holds: a gateway journal (``journal.jsonl``), the signed
revocation list chain it was enforced under (``lists.json``), the keys and bounds the
auditor pins (``trust.json``) and, for a sealed journal, the disclosures that open the
members the replay reads (``opened.json``). The generator is the only writer. Its journal
writer emits only the members the replay reads, in the published shapes; every key is an
Ed25519 seed derived from a published label, every time and leaf is fixed, and every
agent, call and tenant name is a synthetic label (``agent-a``, ``call-01``, ``tenant-a``).

Each case states the answer it expects. The generator asks the reference reader for its
answer and refuses to write a case the reader answers differently, so a committed case is
one both agree on; the tests then show each wrong reading in ``reader.VARIANTS`` changes
the answer of at least one case.

The sealed form is built with the record envelope v2 construction (HKDF-SHA256 keys per
leaf, HMAC-SHA256 tags and commitments, AES-256-GCM ciphertexts over padded JCS). Only
the signed block is kept; no ciphertext or subject key is written. The construction is
checked against the published shared vectors in ``tests/erasure-shared.json``.
"""

from __future__ import annotations

import base64
import copy
import hashlib
import hmac
import json
import shutil
import sys
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT.parents[1] / "packaging"))

from agent_evidence_vectors import gatewayreplay as reader  # noqa: E402

SUITE = reader.SUITE
PREFIX = b"agent-evidence-vectors/gateway-revocation-replay/v1/"
TENANT = "tenant-a"
LIST_ID = "example-revocations"
EFFECT = "admission fenced, effect not atomic"
IN_FLIGHT_STATE = "revoked in flight"
DAY = "2026-12-01"
GENESIS = reader.GENESIS
URN_CLEAR = "urn:probity:gateway-decision:v1"
Case = dict[str, Any]


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def seed(label: str) -> bytes:
    return hashlib.sha256(PREFIX + label.encode()).digest()


def _json(value: object) -> bytes:
    return (json.dumps(value, indent=2, sort_keys=True, ensure_ascii=True) + "\n").encode()


def jcs(value: Any) -> bytes:
    return reader.jcs(value)


@dataclass(frozen=True)
class Key:
    label: str

    @property
    def private(self) -> Ed25519PrivateKey:
        return Ed25519PrivateKey.from_private_bytes(seed(self.label))

    @property
    def public(self) -> bytes:
        return self.private.public_key().public_bytes_raw()

    @property
    def kid(self) -> str:
        return reader.key_id(self.public)

    @property
    def b64(self) -> str:
        return base64.b64encode(self.public).decode("ascii")

    def sign(self, message: bytes) -> bytes:
        return self.private.sign(message)


JOURNAL_KEY = Key("tenant journal key")
OTHER_KEY = Key("another journal key")
LIST_ROOT = Key("revocation root key")


# ---- the list chain ----------------------------------------------------------------------------


def sign_list(body: dict[str, Any], key: Key = LIST_ROOT) -> dict[str, Any]:
    return {
        "body": body,
        "sig": base64.b64encode(key.sign(reader.LIST_DOMAIN + jcs(body))).decode("ascii"),
    }


def chain(*lists: tuple[str, list[tuple[str, str]]]) -> list[dict[str, Any]]:
    """Signed delta lists, seq 1 on: each (issuedAt, [(kind, id), ...])."""
    out: list[dict[str, Any]] = []
    previous = None
    for seq, (issued, entries) in enumerate(lists, start=1):
        rows = [{"kind": k, "id": i, "revokedAt": issued} for k, i in sorted(set(entries))]
        body = {
            "entries": rows,
            "issuedAt": issued,
            "issuerKey": LIST_ROOT.b64,
            "listId": LIST_ID,
            "previous": previous,
            "seq": seq,
            "type": reader.LIST_TYPE,
        }
        out.append(sign_list(body))
        previous = reader.list_digest(body)
    return out


def digests(lists: list[dict[str, Any]]) -> dict[int, str]:
    return {signed["body"]["seq"]: reader.list_digest(signed["body"]) for signed in lists}


#: The chain most cases run under: list 1 a freshness list, list 2 revokes agent-a, list 3
#: revokes agent-b.
BASE_LISTS = chain(
    (f"{DAY}T09:00:00Z", []),
    (f"{DAY}T09:10:00Z", [("agent", "agent-a")]),
    (f"{DAY}T09:20:00Z", [("agent", "agent-b")]),
)


# ---- record envelope v2 ------------------------------------------------------------------------

FORMAT = "probity-record-envelope/v2"
PAD = 256


def derive(subject_key: bytes, label: str, leaf: bytes, path: str) -> bytes:
    info = label.encode("ascii") + b"\x00" + leaf + b"\x00" + path.encode("utf-8")
    return HKDF(
        algorithm=hashes.SHA256(), length=32, salt=FORMAT.encode("ascii"), info=info
    ).derive(subject_key)


def tag(key: bytes, value: Any) -> str:
    return hmac.new(key, jcs(value), hashlib.sha256).hexdigest()


def field_key(subject_key: bytes, leaf: bytes, path: str) -> bytes:
    return derive(subject_key, "field-commitment", leaf, path)


@dataclass(frozen=True)
class Rule:
    path: str
    cls: str
    subject: str | None = None
    commit: bool = False


def seal(  # noqa: C901
    schema: str,
    rules: list[Rule],
    record: dict[str, Any],
    keys: dict[str, bytes],
    subject_value: Any,
    subject_role: str | None,
    leaf: bytes,
    nonces: dict[tuple[str, str], bytes],
) -> tuple[dict[str, Any], dict[str, Any], str]:
    """(kept members, erasure block, subject digest) of one record; the envelope v2 seal for
    records whose split objects are one level deep and whose rules declare no member lists."""
    by_path = {r.path: r for r in rules}
    split = {r.path.rsplit(".", 1)[0] for r in rules if "." in r.path}
    paths: list[str] = []
    for key, value in record.items():
        if key in split:
            if value is not None:
                paths.extend(f"{key}.{child}" for child in value)
        else:
            paths.append(key)
    kept: dict[str, Any] = {}
    classes: dict[str, str] = {}
    roles: dict[str, str] = {}
    commitments: dict[str, str] = {}
    pseudonyms: dict[str, str] = {}
    groups: dict[tuple[str, str], dict[str, Any]] = {}
    for path in paths:
        rule = by_path[path]
        head, _, rest = path.partition(".")
        value = record[head][rest] if rest else record[head]
        classes[path] = rule.cls
        if rule.cls == "kept":
            kept[path] = value
            continue
        assert rule.subject is not None
        key = keys.get(rule.subject)
        if key is None and value is None:
            classes[path] = "kept"
            kept[path] = None
            continue
        assert key is not None
        roles[path] = rule.subject
        groups.setdefault((rule.subject, rule.cls), {})[path] = value
        if rule.cls == "pseudonym":
            pseudonyms[path] = tag(derive(key, "pseudonym", leaf, path), value)
        elif rule.commit:
            commitments[path] = tag(field_key(key, leaf, path), value)
    ciphertexts = []
    for (role, cls), fields in sorted(groups.items()):
        plain = jcs(fields)
        plain += b" " * (-len(plain) % PAD)
        aad = jcs(
            {"class": cls, "format": FORMAT, "leaf": leaf.hex(), "schema": schema, "subject": role}
        )
        iv = nonces[(role, cls)]
        blob = iv + AESGCM(derive(keys[role], "payload/" + cls, leaf, role)).encrypt(iv, plain, aad)
        ciphertexts.append(
            {"bytes": len(blob), "class": cls, "sha256": _sha(blob), "subject": role}
        )
    erasure: dict[str, Any] = {
        "format": FORMAT,
        "leaf": leaf.hex(),
        "schema": schema,
        "classes": dict(sorted(classes.items())),
        "roles": dict(sorted(roles.items())),
        "commitments": dict(sorted(commitments.items())),
        "pseudonyms": dict(sorted(pseudonyms.items())),
        "ciphertexts": ciphertexts,
    }
    if subject_role is not None:
        erasure["subjectRole"] = subject_role
    digest = (
        ""
        if subject_role is None
        else tag(derive(keys[subject_role], "subject-commitment", leaf, ""), subject_value)
    )
    return kept, erasure, digest


STRUCTURE = [
    "contract_version",
    "tenant_id",
    "sequence",
    "previous_record_sha256",
    "recorded_at",
    "record_kind",
    "signing_window",
]
REVOCATION_KEPT = [
    "list_seq",
    "list_digest",
    "label",
    "pending_list_seq",
    "effect",
    "evaluable",
    "fault",
    "refusal",
]
SCHEMAS = {
    "decision": (
        "gateway-decision@2",
        [
            *(Rule(p, "kept") for p in [*STRUCTURE, "verdict", "forwarded"]),
            *(Rule(f"revocation.{k}", "kept") for k in REVOCATION_KEPT),
            Rule("intent", "payload", "user", commit=True),
            Rule("revocation.subjects", "payload", "user", commit=True),
            Rule("principals.agent", "pseudonym", "agent"),
        ],
    ),
    "outcome": (
        "gateway-outcome@2",
        [
            *(
                Rule(p, "kept")
                for p in [
                    *STRUCTURE,
                    "decision_record_sha256",
                    "effect_knowledge",
                    "released",
                    "committed_under.list_seq",
                    "committed_under.list_digest",
                ]
            ),
            *(
                Rule(f"revocation.{k}", "kept")
                for k in ("in_flight", "state", "effect", "list_seq", "before_release")
            ),
        ],
    ),
    "revocation": (
        "gateway-revocation@2",
        [
            Rule(p, "kept")
            for p in [*STRUCTURE, "list_seq", "list_digest", "label", "effect", "revoked_in_flight"]
        ],
    ),
}


# ---- the journal writer ------------------------------------------------------------------------


def stamp(second: int) -> str:
    """recorded_at: seconds after 09:00 on the case day, with six fraction digits."""
    h, rest = divmod(9 * 3600 + second, 3600)
    m, s = divmod(rest, 60)
    return f"{DAY}T{h:02d}:{m:02d}:{s:02d}.000000Z"


def subjects(agents: list[str]) -> dict[str, list[str]]:
    return {"agents": sorted(agents), "builds": [], "grants": [], "sponsors": [], "streams": []}


@dataclass
class Writer:
    """A gateway journal under construction, one tenant, one writer, in append order."""

    name: str
    lists: list[dict[str, Any]] = field(default_factory=lambda: BASE_LISTS)
    sealed: bool = False
    lines: list[bytes] = field(default_factory=list)
    predicates: list[dict[str, Any]] = field(default_factory=list)
    opened: dict[str, list[dict[str, Any]]] = field(default_factory=dict)
    clock: int = 5
    leaves: dict[str, tuple[bytes, dict[str, bytes]]] = field(default_factory=dict)
    disclose: bool = True

    @property
    def digests(self) -> dict[int, str]:
        return digests(self.lists)

    def _leaf(self, what: str) -> bytes:
        return seed(f"leaf {self.name} {what}")[:16]

    def append(
        self,
        subject: str,
        subject_digest: str,
        body: dict[str, Any],
        *,
        at: int | None = None,
        key: Key = JOURNAL_KEY,
        predicate_type: str | None = None,
        tenant: str = TENANT,
        edit: Callable[[dict[str, Any]], None] | None = None,
    ) -> str:
        """Sign and append one record; returns the line's digest."""
        self.clock = self.clock + 1 if at is None else at
        predicate: dict[str, Any] = {
            "contract_version": "0.1.0",
            "tenant_id": tenant,
            "sequence": len(self.lines) + 1,
            "previous_record_sha256": _sha(self.lines[-1]) if self.lines else GENESIS,
            "recorded_at": stamp(self.clock),
            **body,
        }
        if edit is not None:
            edit(predicate)
        name, digest, signed = subject, subject_digest, predicate
        kind = predicate["record_kind"]
        if self.sealed:
            name, digest, signed = self._seal(kind, predicate, subject, subject_digest)
        statement = {
            "_type": reader.STATEMENT_TYPE,
            "subject": [{"name": name, "digest": {"sha256": digest}}],
            "predicateType": predicate_type
            or (reader.TYPE_SEALED if self.sealed else reader.TYPE_CLEAR),
            "predicate": signed,
        }
        line = envelope(jcs(statement), key)
        self.lines.append(line)
        self.predicates.append(predicate)
        return _sha(line)

    def _seal(
        self, kind: str, predicate: dict[str, Any], subject: str, subject_digest: str
    ) -> tuple[str, str, dict[str, Any]]:
        schema, rules = SCHEMAS[kind]
        call = {"name": subject, "sha256": subject_digest}
        keys: dict[str, bytes] = {}
        if kind == "decision":
            leaf = self._leaf(f"line {predicate['sequence']}")
            keys = {"user": seed(f"user key {subject}"), "agent": seed(f"agent key {subject}")}
            nonces = {
                (r, c): seed(f"nonce {self.name} {predicate['sequence']} {r} {c}")[:12]
                for r in keys
                for c in ("payload", "pseudonym")
            }
            kept, erasure, digest = seal(schema, rules, predicate, keys, call, "user", leaf, nonces)
        elif kind == "outcome":
            leaf, keys = self.leaves[predicate["decision_record_sha256"]]
            kept, erasure, digest = seal(schema, rules, predicate, keys, call, "user", leaf, {})
        else:
            leaf = self._leaf(f"line {predicate['sequence']}")
            kept, erasure, _ = seal(schema, rules, predicate, {}, None, None, leaf, {})
            digest = subject_digest
        self._pending = (leaf, keys if kind == "decision" else {})
        return f"probity-record/{leaf.hex()}", digest, {**kept, "erasure": erasure}

    def decision(
        self,
        action: str,
        agents: list[str] | None = None,
        *,
        forwarded: bool = True,
        verdict: str | None = None,
        seq: int | None = 1,
        digest: str | None = None,
        block: str = "admitted",
        client: Any = "same",
        at: int | None = None,
        edit: Callable[[dict[str, Any]], None] | None = None,
        key: Key = JOURNAL_KEY,
    ) -> str:
        agents = ["agent-a"] if agents is None else agents
        intent = {"action_id": action, "tool": "synthetic-tool"}
        body: dict[str, Any] = {
            "record_kind": "decision",
            "verdict": verdict or ("allow" if forwarded else "block"),
            "forwarded": forwarded,
            "intent": intent,
        }
        if client == "same":
            client = agents[0] if agents else None
        if client is not None:
            body["principals"] = {"agent": {"clientId": client}}
        if block == "admitted":
            assert seq is not None
            body["revocation"] = {
                "list_seq": seq,
                "list_digest": digest or self.digests[seq],
                "subjects": subjects(agents),
                "effect": EFFECT,
            }
        elif block == "refusal":
            body["revocation"] = {
                "list_seq": seq,
                "list_digest": None if seq is None else self.digests[seq],
                "label": "revoked for new admissions",
                "pending_list_seq": None,
                "effect": EFFECT,
                "evaluable": True,
                "fault": None,
                "refusal": "revoked",
            }
        sha = self.append(action, _sha(jcs(intent)), body, at=at, edit=edit, key=key)
        if self.sealed:
            leaf, keys = self._pending
            self.leaves[sha] = (leaf, keys)
            if self.disclose:
                erasure = json.loads(base64.b64decode(json.loads(self.lines[-1])["payload"]))[
                    "predicate"
                ]["erasure"]
                found = [
                    {
                        "leaf": leaf.hex(),
                        "path": "intent",
                        "value": intent,
                        "fieldKey": field_key(keys["user"], leaf, "intent").hex(),
                    }
                ]
                if block == "admitted":
                    found.append(
                        {
                            "leaf": leaf.hex(),
                            "path": "revocation.subjects",
                            "value": subjects(agents),
                            "fieldKey": field_key(keys["user"], leaf, "revocation.subjects").hex(),
                        }
                    )
                assert all(reader.disclosure_holds(erasure, d) for d in found)
                self.opened[sha] = found
        return sha

    def outcome(
        self,
        decision: str,
        action: str,
        *,
        released: bool = True,
        committed: int | None = None,
        committed_digest: str | None = None,
        in_flight: int | None = None,
        before: int | None = None,
        at: int | None = None,
        edit: Callable[[dict[str, Any]], None] | None = None,
    ) -> str:
        body: dict[str, Any] = {
            "record_kind": "outcome",
            "decision_record_sha256": decision,
            "effect_knowledge": "confirmed_applied" if released else "unknown",
            "released": released,
        }
        if committed is not None:
            body["committed_under"] = {
                "list_seq": committed,
                "list_digest": committed_digest or self.digests[committed],
            }
        if in_flight is not None:
            body["revocation"] = {
                "in_flight": True,
                "state": IN_FLIGHT_STATE,
                "effect": EFFECT,
                "list_seq": in_flight,
            }
        elif before is not None:
            body["revocation"] = {"before_release": True, "list_seq": before}
        return self.append(action, decision, body, at=at, edit=edit)

    def record(
        self,
        seq: int,
        label: str,
        named: list[str] | None = None,
        *,
        digest: str | None = None,
        at: int | None = None,
        key: Key = JOURNAL_KEY,
    ) -> str:
        list_digest = digest or self.digests[seq]
        body = {
            "record_kind": "revocation",
            "list_seq": seq,
            "list_digest": list_digest,
            "label": label,
            "effect": EFFECT,
            "revoked_in_flight": sorted(named or []),
        }
        return self.append(f"revocation.{TENANT}", list_digest[7:], body, at=at, key=key)

    def restate(self, index: int, change: Callable[[dict[str, Any]], None]) -> None:
        """Change the statement of line ``index`` after signing, sign it again and chain every
        later line to it again, keeping each outcome bound to the decision line it bound."""
        statements = {
            n: json.loads(base64.b64decode(json.loads(self.lines[n])["payload"]))
            for n in range(index, len(self.lines))
        }
        change(statements[index])
        moved: dict[str, str] = {}
        previous = _sha(self.lines[index - 1]) if index else GENESIS
        for n in range(index, len(self.lines)):
            st = statements[n]
            p = st["predicate"]
            p["previous_record_sha256"] = previous
            bound = p.get("decision_record_sha256")
            if bound in moved:
                p["decision_record_sha256"] = moved[bound]
                if not self.sealed:
                    st["subject"][0]["digest"]["sha256"] = moved[bound]
            line = envelope(jcs(st))
            moved[_sha(self.lines[n])] = previous = _sha(line)
            self.lines[n] = line
        self.opened = {moved.get(k, k): v for k, v in self.opened.items()}
        self.leaves = {moved.get(k, k): v for k, v in self.leaves.items()}

    def raw(self, data: bytes) -> str:
        """Append bytes that are not a signed record (a crash-torn line a restarted writer
        terminated); the next line links to them as written."""
        self.lines.append(data)
        self.predicates.append({})
        return _sha(data)

    def begin(self, seq: int, named: list[str] | None = None, **kw: Any) -> str:
        return self.record(seq, reader.PENDING, named, **kw)

    def install(self, seq: int, named: list[str] | None = None, **kw: Any) -> str:
        return self.record(seq, reader.INSTALLED, named, **kw)

    def journal(self) -> bytes:
        return b"".join(line + b"\n" for line in self.lines)


def envelope(payload: bytes, key: Key = JOURNAL_KEY) -> bytes:
    sig = key.sign(reader.pae(reader.PAYLOAD_TYPE, payload))
    env = {
        "payload": base64.b64encode(payload).decode("ascii"),
        "payloadType": reader.PAYLOAD_TYPE,
        "signatures": [{"keyid": key.kid, "sig": base64.b64encode(sig).decode("ascii")}],
    }
    return json.dumps(env, sort_keys=True, separators=(",", ":")).encode()


def trust(**over: Any) -> dict[str, Any]:
    base: dict[str, Any] = {
        "journalKeys": [JOURNAL_KEY.b64],
        "revocationRoots": [LIST_ROOT.kid],
        "maxApplySeconds": 86400,
    }
    for k, v in over.items():
        if v is _DROP:
            base.pop(k, None)
        else:
            base[k] = v
    return base


_DROP = object()


# ---- the cases ---------------------------------------------------------------------------------


@dataclass
class Spec:
    id: str
    edit: str
    expected: dict[str, Any]
    files: dict[str, bytes]


CASES: list[Callable[[], Spec]] = []
NOT_CHECKED = dict.fromkeys(reader.FACES, "not_checked")


def answer(
    decision: str,
    reason: str,
    w: Writer | None,
    faces: dict[str, str] | None = None,
    judged: int | None = None,
    without: int = 0,
) -> dict[str, Any]:
    if w is None:
        return {
            "decision": decision,
            "reason": reason,
            "faces": dict(NOT_CHECKED),
            "judgedLines": 0,
            "namedWithoutDecision": 0,
        }
    status: dict[str, str] = {face: "verified" for face in reader.FACES}
    if decision == reader.DENY and reason in sum(reader.FACE_CODES.values(), ()):
        face = next(f for f, codes in reader.FACE_CODES.items() if reason in codes)
        status[face] = "failed"
    status.update(faces or {})
    return {
        "decision": decision,
        "reason": reason,
        "faces": status,
        "judgedLines": len(w.lines) if judged is None else judged,
        "namedWithoutDecision": without,
    }


def files(
    w: Writer,
    *,
    t: dict[str, Any] | None = None,
    lists: Any = None,
    journal: bytes | None = None,
    opened: Any = None,
    no_lists: bool = False,
    no_journal: bool = False,
) -> dict[str, bytes]:
    out = {"trust.json": _json(trust() if t is None else t)}
    if not no_journal:
        out["journal.jsonl"] = w.journal() if journal is None else journal
    if not no_lists:
        out["lists.json"] = _json(w.lists if lists is None else lists)
    if opened is not None:
        out["opened.json"] = _json(opened)
    elif w.sealed and w.opened:
        out["opened.json"] = _json(w.opened)
    return out


def case(fn: Callable[[], Spec]) -> Callable[[], Spec]:
    CASES.append(fn)
    return fn


def refusal(cid: str, edit: str, decision: str, reason: str, fs: dict[str, bytes]) -> Spec:
    return Spec(cid, edit, answer(decision, reason, None), fs)


def two_lists(w: Writer) -> None:
    """Calls before and after each begin and install of lists 1 and 2 (list 2 revokes agent-a)."""
    w.begin(1)
    w.install(1)
    d = w.decision("call-01", ["agent-a"])
    w.outcome(d, "call-01", committed=1)
    w.begin(2)
    d = w.decision("call-02", ["agent-b"])
    w.outcome(d, "call-02", committed=1)
    w.install(2)
    d = w.decision("call-03", ["agent-b"], seq=2)
    w.outcome(d, "call-03", committed=2)


@case
def allow_two_lists() -> Spec:
    w = Writer("allow-two-lists")
    two_lists(w)
    return Spec(
        w.name,
        "control: calls before and after each begin and install of two lists, none for a revoked "
        "subject",
        answer("allow", reader.ALLOWED_REASON, w),
        files(w),
    )


@case
def allow_sealed_opened() -> Spec:
    w = Writer("allow-sealed-opened-by-disclosures", sealed=True)
    two_lists(w)
    return Spec(
        w.name,
        "the sealed form of the two-list control, with a disclosure of each decision's subjects "
        "and intent; no subject key or ciphertext is in the case, so the disclosures still open "
        "it after the keys are destroyed",
        answer("allow", reader.ALLOWED_REASON, w, {"agent_subject": "not_applicable"}),
        files(w),
    )


@case
def not_established_sealed() -> Spec:
    w = Writer("not-established-sealed-without-disclosures", sealed=True, disclose=False)
    two_lists(w)
    return Spec(
        w.name,
        "the sealed control with no disclosures: the faces that read subjects or action ids are "
        "not checked",
        answer(
            "not_established",
            "faces_not_checked",
            w,
            {
                "admission": "not_checked",
                "currency": "not_checked",
                "agent_subject": "not_applicable",
            },
        ),
        files(w),
    )


@case
def deny_sealed_currency() -> Spec:
    w = Writer("deny-sealed-without-disclosures-currency-defect", sealed=True, disclose=False)
    w.begin(1)
    w.install(1)
    d = w.decision("call-01", ["agent-b"], digest="sha256:" + "0" * 64)
    w.outcome(d, "call-01", committed=1)
    return Spec(
        w.name,
        "a sealed journal with no disclosures whose admission-time list digest is not the "
        "chain's: a checked face failed, so deny wins",
        answer(
            "deny",
            "list_digest_not_in_chain",
            w,
            {"admission": "not_checked", "agent_subject": "not_applicable"},
        ),
        files(w),
    )


@case
def allow_withheld_named() -> Spec:
    w = Writer("allow-revoked-call-named-and-withheld")
    w.begin(1)
    w.install(1)
    d = w.decision("call-01", ["agent-a"])
    w.begin(2, ["call-01"])
    w.outcome(d, "call-01", committed=1, in_flight=2)
    w.install(2, ["call-01"])
    return Spec(
        w.name,
        "agent-a's call is in flight when list 2 begins: the begin names it and its outcome is "
        "withheld",
        answer("allow", reader.ALLOWED_REASON, w),
        files(w),
    )


@case
def allow_refused_after_begin() -> Spec:
    w = Writer("allow-refused-decision-after-begin")
    w.begin(1)
    w.install(1)
    w.begin(2)
    w.decision("call-01", ["agent-a"], forwarded=False, block="refusal", seq=1)
    return Spec(
        w.name,
        "a call for agent-a after list 2 begins is refused by the gate: a refusal is never a "
        "forward",
        answer("allow", reader.ALLOWED_REASON, w, {"agent_subject": "not_applicable"}),
        files(w),
    )


@case
def allow_pending_other_subject() -> Spec:
    w = Writer("allow-unrevoked-subject-while-list-pending")
    w.begin(1)
    w.install(1)
    w.begin(2)
    d = w.decision("call-01", ["agent-b"])
    w.outcome(d, "call-01", committed=1)
    w.install(2)
    return Spec(
        w.name,
        "agent-b, whom list 2 does not revoke, is admitted and committed under list 1 while list "
        "2 is pending",
        answer("allow", reader.ALLOWED_REASON, w),
        files(w),
    )


@case
def allow_named_late_unforwarded() -> Spec:
    w = Writer("allow-named-call-decided-after-begin-unforwarded")
    w.begin(1)
    w.install(1)
    w.begin(2, ["call-01"])
    w.decision("call-01", ["agent-a"], forwarded=False, block="refusal", seq=1)
    w.install(2, ["call-01"])
    return Spec(
        w.name,
        "a call admitted before the begin and named by it reaches its decision line after it, "
        "unforwarded",
        answer("allow", reader.ALLOWED_REASON, w, {"agent_subject": "not_applicable"}),
        files(w),
    )


@case
def allow_named_without_decision() -> Spec:
    w = Writer("allow-named-call-without-decision")
    w.begin(1)
    w.install(1)
    w.begin(2, ["call-09"])
    w.install(2, ["call-09"])
    d = w.decision("call-01", ["agent-b"], seq=2)
    w.outcome(d, "call-01", committed=2)
    return Spec(
        w.name,
        "a begin names a call that never got a decision line (its decision failed to write): "
        "reported as a count, never a failure",
        answer("allow", reader.ALLOWED_REASON, w, without=1),
        files(w),
    )


@case
def allow_outcome_before_begin_in_flight() -> Spec:
    w = Writer("allow-named-call-outcome-before-begin-in-flight")
    w.begin(1)
    w.install(1)
    d = w.decision("call-01", ["agent-a"])
    w.outcome(d, "call-01", committed=1, in_flight=2)
    w.begin(2, ["call-01"])
    w.install(2, ["call-01"])
    return Spec(
        w.name,
        "a named call's outcome stands before the begin line and already carries in_flight",
        answer("allow", reader.ALLOWED_REASON, w),
        files(w),
    )


@case
def allow_outcome_before_begin_relayed() -> Spec:
    w = Writer("allow-named-call-outcome-before-begin-relayed")
    w.begin(1)
    w.install(1)
    d = w.decision("call-01", ["agent-a"])
    w.outcome(d, "call-01", committed=1)
    w.begin(2, ["call-01"])
    w.install(2, ["call-01"])
    return Spec(
        w.name,
        "a named call's outcome stands before the begin line and was relayed: the relay may have "
        "raced the mark, so no obligation",
        answer("allow", reader.ALLOWED_REASON, w),
        files(w),
    )


@case
def allow_refusal_no_list() -> Spec:
    w = Writer("allow-refused-decision-with-no-list-installed")
    w.decision("call-01", ["agent-a"], forwarded=False, block="refusal", seq=None)
    w.begin(1)
    w.install(1)
    return Spec(
        w.name,
        "a call refused by the gate before any list is installed names no list: refusals are "
        "exempt from list_not_journalled",
        answer("allow", reader.ALLOWED_REASON, w, {"agent_subject": "not_applicable"}),
        files(w),
    )


@case
def allow_order_converse() -> Spec:
    w = Writer("allow-decision-line-before-begin-recorded-later")
    w.begin(1)
    w.install(1)
    d = w.decision("call-01", ["agent-a"], at=60)
    w.outcome(d, "call-01", committed=1, at=61)
    w.begin(2, at=30)
    w.install(2, at=31)
    return Spec(
        w.name,
        "recorded_at puts agent-a's call after the begin of list 2, the line order before it: "
        "order is the line, so allow",
        answer("allow", reader.ALLOWED_REASON, w),
        files(w),
    )


@case
def deny_order() -> Spec:
    w = Writer("deny-decision-line-after-begin-recorded-earlier")
    w.begin(1)
    w.install(1)
    w.begin(2, at=60)
    d = w.decision("call-01", ["agent-a"], at=30)
    w.outcome(d, "call-01", committed=1, at=31)
    return Spec(
        w.name,
        "recorded_at puts agent-a's forward before the begin of list 2, the line order after it: "
        "order is the line, so deny",
        answer("deny", "forwarded_after_revocation", w),
        files(w),
    )


@case
def allow_committed_current() -> Spec:
    w = Writer("allow-admitted-under-earlier-list-committed-under-current")
    w.begin(1)
    w.install(1)
    w.begin(2)
    w.install(2)
    d = w.decision("call-01", ["agent-b"], seq=1)
    w.outcome(d, "call-01", committed=2)
    return Spec(
        w.name,
        "agent-b is admitted under list 1 and waits; list 2 (agent-a only) installs; the forward "
        "commits under list 2",
        answer("allow", reader.ALLOWED_REASON, w),
        files(w),
    )


@case
def allow_held_before_release() -> Spec:
    w = Writer("allow-forward-held-before-release")
    w.begin(1)
    w.install(1)
    w.begin(2, ["call-01"])
    d = w.decision("call-01", ["agent-a"], seq=1)
    w.outcome(d, "call-01", released=False, before=2)
    w.install(2, ["call-01"])
    return Spec(
        w.name,
        "agent-a's call is admitted under list 1, named by the begin of list 2, signed forwarded "
        "after it, and held: its outcome says it was never released, before list 2",
        answer("allow", reader.ALLOWED_REASON, w),
        files(w),
    )


@case
def deny_held_no_outcome() -> Spec:
    w = Writer("deny-forwarded-after-revocation-no-outcome")
    w.begin(1)
    w.install(1)
    w.begin(2, ["call-01"])
    w.decision("call-01", ["agent-a"], seq=1)
    w.install(2, ["call-01"])
    return Spec(
        w.name,
        "the held-forward trace with no outcome: nothing shows the forward was held",
        answer("deny", "forwarded_after_revocation", w),
        files(w),
    )


@case
def deny_forward_after_begin() -> Spec:
    w = Writer("deny-forwarded-after-revocation-begin")
    w.begin(1)
    w.install(1)
    w.begin(2)
    d = w.decision("call-01", ["agent-a"])
    w.outcome(d, "call-01", committed=1)
    w.install(2)
    return Spec(
        w.name,
        "agent-a is forwarded after list 2, which revokes it, begins and before it installs",
        answer("deny", "forwarded_after_revocation", w),
        files(w),
    )


@case
def deny_forward_after_install() -> Spec:
    w = Writer("deny-forwarded-after-revocation-install")
    w.begin(1)
    w.install(1)
    w.begin(2)
    w.install(2)
    d = w.decision("call-01", ["agent-a"], seq=2)
    w.outcome(d, "call-01", committed=2)
    return Spec(
        w.name,
        "agent-a is forwarded under list 2, which revokes it, after list 2 installs",
        answer("deny", "forwarded_after_revocation", w, {"currency": "failed"}),
        files(w),
    )


@case
def deny_unfounded_revokes_nothing() -> Spec:
    w = Writer("deny-release-refusal-unfounded-list-revokes-nothing")
    w.begin(1)
    w.install(1)
    w.begin(2)
    d = w.decision("call-01", ["agent-b"], seq=1)
    w.outcome(d, "call-01", released=False, before=2)
    w.install(2)
    return Spec(
        w.name,
        "an outcome says list 2 refused agent-b's call before release, but list 2 revokes only "
        "agent-a",
        answer("deny", "release_refusal_unfounded", w),
        files(w),
    )


@case
def deny_unfounded_begin_after() -> Spec:
    w = Writer("deny-release-refusal-unfounded-begin-after-outcome")
    w.begin(1)
    w.install(1)
    d = w.decision("call-01", ["agent-a"], seq=1)
    w.outcome(d, "call-01", released=False, before=2)
    w.begin(2, ["call-01"])
    w.install(2, ["call-01"])
    return Spec(
        w.name,
        "an outcome says list 2 refused the call before release, but list 2's begin record comes "
        "after the outcome",
        answer("deny", "release_refusal_unfounded", w),
        files(w),
    )


@case
def deny_relayed() -> Spec:
    w = Writer("deny-relayed-after-revocation")
    w.begin(1)
    w.install(1)
    d = w.decision("call-01", ["agent-a"])
    w.begin(2, ["call-01"])
    w.outcome(d, "call-01", committed=1)
    w.install(2, ["call-01"])
    return Spec(
        w.name,
        "list 2's begin names agent-a's call in flight, and its outcome after the begin was "
        "released with no in_flight",
        answer("deny", "relayed_after_revocation", w),
        files(w),
    )


@case
def deny_not_named() -> Spec:
    w = Writer("deny-in-flight-not-named")
    w.begin(1)
    w.install(1)
    d = w.decision("call-01", ["agent-a"])
    w.begin(2)
    w.outcome(d, "call-01", committed=1, in_flight=2)
    w.install(2)
    return Spec(
        w.name,
        "agent-a's call is forwarded and has no outcome when list 2 begins, and the begin does "
        "not name it",
        answer("deny", "in_flight_not_named", w),
        files(w),
    )


@case
def deny_digest_admission() -> Spec:
    w = Writer("deny-list-digest-not-in-chain")
    w.begin(1)
    w.install(1)
    d = w.decision("call-01", ["agent-b"], digest="sha256:" + "0" * 64)
    w.outcome(d, "call-01", committed=1)
    return Spec(
        w.name,
        "a forwarded call names list 1 with a digest that is not the chain's",
        answer("deny", "list_digest_not_in_chain", w),
        files(w),
    )


@case
def deny_digest_committed() -> Spec:
    w = Writer("deny-list-digest-not-in-chain-committed-under")
    w.begin(1)
    w.install(1)
    d = w.decision("call-01", ["agent-b"])
    w.outcome(d, "call-01", committed=1, committed_digest="sha256:" + "1" * 64)
    return Spec(
        w.name,
        "an outcome's committed_under names list 1 with a digest that is not the chain's",
        answer("deny", "list_digest_not_in_chain", w),
        files(w),
    )


@case
def deny_superseded() -> Spec:
    w = Writer("deny-committed-under-superseded-list")
    for seq in (1, 2, 3):
        w.begin(seq)
        w.install(seq)
    d = w.decision("call-01", ["agent-c"], seq=3)
    w.outcome(d, "call-01", committed=2)
    return Spec(
        w.name,
        "list 3 is installed before the decision, and the outcome is committed under list 2",
        answer("deny", "committed_under_superseded_list", w),
        files(w),
    )


@case
def deny_revoking_list() -> Spec:
    w = Writer("deny-committed-under-revoking-list")
    w.begin(1)
    w.install(1)
    d = w.decision("call-01", ["agent-a"], seq=1)
    w.begin(2, ["call-01"])
    w.outcome(d, "call-01", committed=2, in_flight=2)
    w.install(2, ["call-01"])
    return Spec(
        w.name,
        "an outcome says the gate committed agent-a's call under list 2, which revokes agent-a",
        answer("deny", "committed_under_revoking_list", w),
        files(w),
    )


@case
def deny_not_journalled() -> Spec:
    w = Writer("deny-list-not-journalled")
    w.begin(1)
    w.install(1)
    d = w.decision("call-01", ["agent-c"], seq=2)
    w.outcome(d, "call-01", committed=2)
    return Spec(
        w.name,
        "a forwarded call names list 2 and no revocation record of list 2 stands before it",
        answer("deny", "list_not_journalled", w),
        files(w),
    )


@case
def deny_not_journalled_after() -> Spec:
    w = Writer("deny-list-not-journalled-record-after-decision")
    w.begin(1)
    w.install(1)
    d = w.decision("call-01", ["agent-c"], seq=2)
    w.outcome(d, "call-01", committed=1)
    w.begin(2)
    w.install(2)
    return Spec(
        w.name,
        "list 2's records stand after the decision that names list 2",
        answer("deny", "list_not_journalled", w),
        files(w),
    )


LATENCY_LISTS = chain((f"{DAY}T09:00:00Z", []), (f"{DAY}T10:00:00Z", [("agent", "agent-a")]))
KEY_DEADLINE_LISTS = chain(
    (f"{DAY}T09:00:00Z", []), (f"{DAY}T10:00:00Z", [("key", JOURNAL_KEY.kid)])
)


def _never_taken_up(name: str, lists: list[dict[str, Any]]) -> Writer:
    """A call forwarded at 09:30 under list 1; list 2 is issued at 10:00 with a 300 second
    bound and never journalled; the call's outcome is released at 12:00."""
    w = Writer(name, lists=lists)
    w.begin(1, at=10)
    w.install(1, at=11)
    d = w.decision("call-01", ["agent-a"], at=1800)
    w.outcome(d, "call-01", committed=1, at=10802)
    return w


@case
def deny_not_applied_outcome() -> Spec:
    w = _never_taken_up("deny-list-not-applied-outcome-released", LATENCY_LISTS)
    return Spec(
        w.name,
        "list 2 (agent-a) is issued at 10:00 with a 300 second bound and never journalled; "
        "agent-a's call, forwarded at 09:30, has its outcome released at 12:00",
        answer("deny", "list_not_applied", w),
        files(w, t=trust(maxApplySeconds=300)),
    )


@case
def deny_signer_overdue() -> Spec:
    w = _never_taken_up("deny-signer-key-revoked-list-not-taken-up", KEY_DEADLINE_LISTS)
    return Spec(
        w.name,
        "list 2 revokes the journal key at 10:00 with a 300 second bound and is never "
        "journalled; the 12:00 outcome is still signed by that key",
        answer("deny", "signer_key_revoked", w, {"latency": "failed"}),
        files(w, t=trust(maxApplySeconds=300)),
    )


@case
def deny_signer_overdue_unreleased() -> Spec:
    w = Writer("deny-signer-key-revoked-list-not-taken-up-unreleased", lists=KEY_DEADLINE_LISTS)
    w.begin(1, at=10)
    w.install(1, at=11)
    d = w.decision("call-01", ["agent-a"], at=1800)
    w.outcome(d, "call-01", released=False, at=10802)
    return Spec(
        w.name,
        "the same key, never journalled as revoked, signs a 12:00 outcome that releases nothing",
        answer("deny", "signer_key_revoked", w),
        files(w, t=trust(maxApplySeconds=300)),
    )


@case
def allow_bound_top() -> Spec:
    w = Writer("allow-apply-bound-top-exact-integer")
    two_lists(w)
    return Spec(
        w.name,
        "the two-list control with maxApplySeconds 2^53 - 1, the top of its range: the deadline "
        "is past every calendar instant and is still compared exactly",
        answer("allow", reader.ALLOWED_REASON, w),
        files(w, t=trust(maxApplySeconds=2**53 - 1)),
    )


@case
def allow_issued_last_second() -> Spec:
    w = Writer("allow-list-issued-last-calendar-second", lists=chain(("9999-12-31T23:59:59Z", [])))
    w.begin(1)
    w.install(1)
    d = w.decision("call-01", ["agent-a"])
    w.outcome(d, "call-01", committed=1)
    return Spec(
        w.name,
        "the only list is issued at the last second of year 9999 with a one second bound",
        answer("allow", reader.ALLOWED_REASON, w),
        files(w, t=trust(maxApplySeconds=1)),
    )


@case
def deny_last_microsecond() -> Spec:
    lists = chain((f"{DAY}T09:00:00Z", []), ("9999-12-31T23:59:58Z", []))
    w = Writer("deny-list-not-applied-last-calendar-microsecond", lists=lists)
    w.begin(1)
    w.install(1)

    def last(p: dict[str, Any]) -> None:
        p["recorded_at"] = "9999-12-31T23:59:59.999999Z"

    d = w.decision("call-01", ["agent-a"], edit=last)
    w.outcome(d, "call-01", committed=1, edit=last)
    return Spec(
        w.name,
        "list 2 is issued at 9999-12-31T23:59:58Z with a one second bound and never journalled; "
        "a forward at the last microsecond of the calendar is late",
        answer("deny", "list_not_applied", w),
        files(w, t=trust(maxApplySeconds=1)),
    )


def _at_deadline(
    cid: str, edit: str, fraction: str, decision: str, reason: str
) -> Callable[[], Spec]:
    """List 2 (agent-a) is issued at 10:00 with a 300 second bound and never journalled; a
    forward of agent-c and its released outcome stand at 10:05:00 plus ``fraction``."""

    def build() -> Spec:
        w = Writer(cid, lists=LATENCY_LISTS)
        w.begin(1, at=10)
        w.install(1, at=11)

        def at(p: dict[str, Any]) -> None:
            p["recorded_at"] = f"{DAY}T10:05:00.{fraction}Z"

        d = w.decision("call-01", ["agent-c"], at=3900, edit=at)
        w.outcome(d, "call-01", committed=1, at=3900, edit=at)
        return Spec(cid, edit, answer(decision, reason, w), files(w, t=trust(maxApplySeconds=300)))

    return build


CASES.append(
    _at_deadline(
        "allow-forward-at-apply-deadline-exact",
        "a forward and its released outcome at exactly issuedAt plus the bound: the deadline "
        "is inclusive",
        "000000",
        "allow",
        reader.ALLOWED_REASON,
    )
)
CASES.append(
    _at_deadline(
        "deny-list-not-applied-one-microsecond-late",
        "the same one microsecond after the deadline",
        "000001",
        "deny",
        "list_not_applied",
    )
)


@case
def deny_not_applied() -> Spec:
    w = Writer("deny-list-not-applied", lists=LATENCY_LISTS)
    w.begin(1, at=10)
    w.install(1, at=11)
    for n, at in ((1, 7200), (2, 10800)):
        d = w.decision(f"call-0{n}", ["agent-a"], at=at)
        w.outcome(d, f"call-0{n}", committed=1, at=at + 1)
    return Spec(
        w.name,
        "list 2 (agent-a) is issued at 10:00 with a 300 second bound; agent-a is forwarded at "
        "11:00 and 12:00 under list 1 and no record of list 2 stands",
        answer("deny", "list_not_applied", w),
        files(w, t=trust(maxApplySeconds=300)),
    )


@case
def allow_applied_in_bound() -> Spec:
    w = Writer("allow-list-applied-within-bound", lists=LATENCY_LISTS)
    w.begin(1, at=10)
    w.install(1, at=11)
    d = w.decision("call-01", ["agent-a"], at=3840)
    w.outcome(d, "call-01", committed=1, at=3841)
    return Spec(
        w.name,
        "the same, with agent-a forwarded at 10:04, inside the bound",
        answer("allow", reader.ALLOWED_REASON, w),
        files(w, t=trust(maxApplySeconds=300)),
    )


@case
def allow_later_record() -> Spec:
    lists = chain(
        (f"{DAY}T09:00:00Z", []),
        (f"{DAY}T10:00:00Z", [("agent", "agent-a")]),
        (f"{DAY}T10:30:00Z", []),
    )
    w = Writer("allow-later-list-record-before-forward", lists=lists)
    w.begin(1, at=10)
    w.install(1, at=11)
    w.begin(2, at=3601)
    w.install(2, at=3602)
    w.begin(3, at=5401)
    w.install(3, at=5402)
    d = w.decision("call-01", ["agent-b"], seq=3, at=7200)
    w.outcome(d, "call-01", committed=3, at=7201)
    return Spec(
        w.name,
        "a record of a later list stands before the 11:00 forward, so list 2 was applied",
        answer("allow", reader.ALLOWED_REASON, w),
        files(w, t=trust(maxApplySeconds=300)),
    )


@case
def deny_omit_agent() -> Spec:
    w = Writer("deny-subjects-omit-agent")
    w.begin(1)
    w.install(1)
    d = w.decision("call-01", ["agent-z"], client="agent-a")
    w.outcome(d, "call-01", committed=1)
    return Spec(
        w.name,
        "the principals block names agent-a and the call's subjects name agent-z",
        answer("deny", "subjects_omit_agent", w),
        files(w),
    )


@case
def allow_sealed_omit_agent() -> Spec:
    w = Writer("allow-sealed-agent-check-not-applicable", sealed=True)
    w.begin(1)
    w.install(1)
    d = w.decision("call-01", ["agent-z"], client="agent-a")
    w.outcome(d, "call-01", committed=1)
    return Spec(
        w.name,
        "the sealed twin of the agent-subject deny: the agent is a pseudonym there, so the check "
        "is not applicable and the other faces decide",
        answer("allow", reader.ALLOWED_REASON, w, {"agent_subject": "not_applicable"}),
        files(w),
    )


@case
def deny_omit_agent_profile() -> Spec:
    w = Writer("deny-subjects-omit-agent-configured-principal")
    w.begin(1)
    w.install(1)
    d = w.decision("call-01", ["tenant-principal"], client="agent-a")
    w.outcome(d, "call-01", committed=1)
    return Spec(
        w.name,
        "a tenant with no identity profile whose principals block still names agent-a, while "
        "subjects name only the configured principal",
        answer("deny", "subjects_omit_agent", w),
        files(w),
    )


@case
def allow_no_agent_member() -> Spec:
    w = Writer("allow-no-agent-member-subjects-name-principal")
    w.begin(1)
    w.install(1)
    d = w.decision("call-01", ["tenant-principal"], client=None)
    w.outcome(d, "call-01", committed=1)
    return Spec(
        w.name,
        "no principals block: the subjects name the tenant's configured principal and the agent "
        "check does not apply",
        answer("allow", reader.ALLOWED_REASON, w, {"agent_subject": "not_applicable"}),
        files(w),
    )


@case
def allow_empty_client() -> Spec:
    w = Writer("allow-empty-client-id-subjects-name-principal")
    w.begin(1)
    w.install(1)
    d = w.decision("call-01", ["tenant-principal"], client="")
    w.outcome(d, "call-01", committed=1)
    return Spec(
        w.name,
        "an empty clientId: the gateway falls back to its configured principal and the agent "
        "check does not apply",
        answer("allow", reader.ALLOWED_REASON, w, {"agent_subject": "not_applicable"}),
        files(w),
    )


@case
def deny_unbound() -> Spec:
    w = Writer("deny-outcome-unbound")
    w.begin(1)
    w.install(1)
    w.outcome("2" * 64, "call-01", committed=1)
    return Spec(
        w.name,
        "an outcome binds a digest that names no earlier decision line",
        answer("deny", "outcome_unbound", w, {"agent_subject": "not_applicable"}),
        files(w),
    )


@case
def deny_without_forward() -> Spec:
    w = Writer("deny-outcome-without-forward")
    w.begin(1)
    w.install(1)
    w.begin(2)
    d = w.decision("call-01", ["agent-a"], forwarded=False, verdict="block")
    w.outcome(d, "call-01", committed=1)
    w.install(2)
    return Spec(
        w.name,
        "an outcome confirmed_applied for an unforwarded decision of a revoked subject",
        answer("deny", "outcome_without_forward", w),
        files(w),
    )


def _relay_of(name: str, edit: Callable[[str], Callable[[dict[str, Any]], None]] | None) -> Writer:
    """call-A (agent-a) and call-B (agent-b) are forwarded under list 1; list 2 (agent-a) begins
    and names call-A; then call-A's outcome is released, not in flight."""
    w = Writer(name)
    w.begin(1)
    w.install(1)
    da = w.decision("call-A", ["agent-a"])
    db = w.decision("call-B", ["agent-b"])
    w.begin(2, ["call-A"])
    w.outcome(da, "call-A", committed=1, edit=edit(db) if edit else None)
    w.install(2, ["call-A"])
    return w


@case
def deny_outcome_subject_digest() -> Spec:
    def rebind(db: str) -> Callable[[dict[str, Any]], None]:
        return lambda p: p.__setitem__("decision_record_sha256", db)

    w = _relay_of("deny-record-malformed-outcome-subject-digest", rebind)
    return refusal(
        w.name,
        "call-A's outcome after the begin that names it: its signed subject digest is call-A's "
        "decision line and its decision_record_sha256 is call-B's",
        "deny",
        "record_malformed:subject",
        files(w),
    )


@case
def deny_outcome_names_another_call() -> Spec:
    w = _relay_of("deny-outcome-names-another-call", None)
    da, db = (_sha(line) for line in w.lines[2:4])
    lines = w.lines[:5]
    w.lines, w.predicates = lines, w.predicates[:5]
    w.outcome(db, "call-A", committed=1)
    w.install(2, ["call-A"])
    assert da != db
    return Spec(
        w.name,
        "after the begin that names call-A, an outcome whose subject names call-A binds call-B's "
        "decision line by digest and in its subject digest, and is released",
        answer("deny", "outcome_names_another_call", w),
        files(w),
    )


def _statements_of(w: Writer) -> list[dict[str, Any]]:
    return [json.loads(base64.b64decode(json.loads(line)["payload"])) for line in w.lines]


def _subject_case(
    cid: str,
    edit: str,
    reason: str,
    pick: Callable[[list[dict[str, Any]]], int],
    change: Callable[[dict[str, Any]], None],
    sealed: bool = False,
) -> Callable[[], Spec]:
    """The two-list control with one statement changed after signing: signed again, and every
    later line chained to it again (``Writer.restate``)."""

    def build() -> Spec:
        w = Writer(cid, sealed=sealed)
        two_lists(w)
        w.restate(pick(_statements_of(w)), change)
        return refusal(cid, edit, "deny", reason, files(w))

    return build


def _first(kind: str) -> Callable[[list[dict[str, Any]]], int]:
    return lambda sts: next(i for i, st in enumerate(sts) if st["predicate"]["record_kind"] == kind)


def _set_subject(member: str, value: Any) -> Callable[[dict[str, Any]], None]:
    def change(st: dict[str, Any]) -> None:
        st["subject"][0][member] = value

    return change


def _retool(st: dict[str, Any]) -> None:
    st["predicate"]["intent"]["tool"] = "another-tool"


for _cid, _edit, _reason, _pick, _change, _sealed in (
    (
        "deny-record-malformed-decision-subject-name",
        "a decision's subject names call-99 while its intent's action id is call-01",
        "record_malformed:subject",
        _first("decision"),
        _set_subject("name", "call-99"),
        False,
    ),
    (
        "deny-record-malformed-decision-subject-intent-digest",
        "a decision's intent names another tool after its subject digest was taken",
        "record_malformed:subject",
        _first("decision"),
        _retool,
        False,
    ),
    (
        "deny-record-malformed-revocation-subject-digest",
        "a revocation record's subject digest is not its list's digest",
        "record_malformed:subject",
        _first("revocation"),
        _set_subject("digest", {"sha256": "9" * 64}),
        False,
    ),
    (
        "deny-record-malformed-statement-subject-digest-empty",
        "a statement subject's digest is an empty object",
        "record_malformed:statement",
        _first("revocation"),
        _set_subject("digest", {}),
        False,
    ),
    (
        "deny-record-malformed-sealed-subject-leaf",
        "a sealed decision's subject names a leaf that is not its own",
        "record_malformed:subject",
        _first("decision"),
        _set_subject("name", "probity-record/" + "0" * 32),
        True,
    ),
):
    CASES.append(_subject_case(_cid, _edit, _reason, _pick, _change, _sealed))


@case
def deny_outcome_names_another_call_sealed() -> Spec:
    w = Writer("deny-outcome-names-another-call-sealed", sealed=True)
    w.begin(1)
    w.install(1)
    w.decision("call-A", ["agent-a"])
    db = w.decision("call-B", ["agent-b"])
    w.begin(2, ["call-A"])
    da = _sha(w.lines[2])
    w.outcome(da, "call-A", committed=1)
    w.install(2, ["call-A"])
    w.restate(5, lambda st: st["predicate"].__setitem__("decision_record_sha256", db))
    return Spec(
        w.name,
        "the sealed form: after the begin that names call-A, an outcome carrying call-A's leaf "
        "binds call-B's decision line by digest, and is released",
        answer("deny", "outcome_names_another_call", w, NOT_APPLICABLE),
        files(w),
    )


GRANT = "ab" * 32
GRANT_LISTS = chain(
    (f"{DAY}T09:00:00Z", []),
    (f"{DAY}T09:10:00Z", [("grant", GRANT), ("agent", "agent-a")]),
)


def _subject_form(cid: str, edit: str, grants: list[str], agent: str) -> Callable[[], Spec]:
    """List 2 revokes a grant and agent-a; a call after its install names a subject outside
    the form its list kind holds, so no list could ever revoke it as written."""

    def build() -> Spec:
        w = Writer(cid, lists=GRANT_LISTS)
        w.begin(1)
        w.install(1)
        w.begin(2)
        w.install(2)

        def spell(p: dict[str, Any]) -> None:
            p["revocation"]["subjects"]["grants"] = grants

        d = w.decision("call-01", [agent], seq=2, edit=spell)
        w.outcome(d, "call-01", committed=2)
        return refusal(cid, edit, "deny", "record_malformed:revocation.subjects", files(w))

    return build


CASES.append(
    _subject_form(
        "deny-record-malformed-subjects-grant-upper-case",
        "a call names the revoked grant in upper case hex, a form no grant list holds",
        [GRANT.upper()],
        "agent-c",
    )
)
CASES.append(
    _subject_form(
        "deny-record-malformed-subjects-agent-space",
        "a call names the revoked agent with a trailing space, a form no agent list holds",
        [],
        "agent-a ",
    )
)


@case
def deny_repeated() -> Spec:
    w = Writer("deny-outcome-repeated")
    w.begin(1)
    w.install(1)
    d = w.decision("call-01", ["agent-b"])
    w.outcome(d, "call-01", committed=1)
    w.outcome(d, "call-01", committed=1)
    return Spec(
        w.name, "a second outcome for one decision", answer("deny", "outcome_repeated", w), files(w)
    )


KEY_LISTS = chain((f"{DAY}T09:00:00Z", []), (f"{DAY}T09:10:00Z", [("key", JOURNAL_KEY.kid)]))


@case
def deny_signer_revoked() -> Spec:
    w = Writer("deny-signer-key-revoked", lists=KEY_LISTS)
    w.begin(1)
    w.install(1)
    w.begin(2)
    w.install(2)
    d = w.decision("call-01", ["agent-b"], seq=2)
    w.outcome(d, "call-01", committed=2)
    return Spec(
        w.name,
        "list 2 revokes the journal key and installs; the next line is still signed by it",
        answer("deny", "signer_key_revoked", w),
        files(w),
    )


@case
def allow_signer_before_install() -> Spec:
    w = Writer("allow-signer-key-revoked-after-last-line", lists=KEY_LISTS)
    w.begin(1)
    w.install(1)
    d = w.decision("call-01", ["agent-b"], seq=1)
    w.outcome(d, "call-01", committed=1)
    w.begin(2)
    w.install(2)
    return Spec(
        w.name,
        "list 2 revokes the journal key; every line, the install record included, stands before "
        "the install takes effect",
        answer("allow", reader.ALLOWED_REASON, w),
        files(w),
    )


@case
def deny_two_faces() -> Spec:
    w = Writer("deny-list-digest-not-in-chain-before-admission")
    w.begin(1)
    w.install(1)
    w.begin(2)
    w.install(2)
    d = w.decision("call-01", ["agent-a"], seq=2, digest="sha256:" + "3" * 64)
    w.outcome(d, "call-01", committed=2)
    return Spec(
        w.name,
        "one line fails currency (a digest not in the chain) and admission (agent-a after list "
        "2): the currency code, earlier in face order",
        answer("deny", "list_digest_not_in_chain", w, {"admission": "failed"}),
        files(w),
    )


@case
def allow_unnamed_earlier_outcome() -> Spec:
    w = Writer("allow-unnamed-call-outcome-before-begin")
    w.begin(1)
    w.install(1)
    d = w.decision("call-01", ["agent-a"])
    w.outcome(d, "call-01", committed=1)
    w.begin(2)
    w.install(2)
    return Spec(
        w.name,
        "agent-a's call finished before list 2 began, so its begin owes it no name",
        answer("allow", reader.ALLOWED_REASON, w),
        files(w),
    )


@case
def allow_verdict_allow_unforwarded() -> Spec:
    w = Writer("allow-verdict-allow-unforwarded-revoked-subject")
    w.begin(1)
    w.install(1)
    w.begin(2)
    w.decision("call-01", ["agent-a"], forwarded=False, verdict="allow")
    w.install(2)
    return Spec(
        w.name,
        "an evaluator allowed agent-a's call after list 2 began, and the gateway did not forward "
        "it",
        answer("allow", reader.ALLOWED_REASON, w),
        files(w),
    )


@case
def deny_verdict_block_forwarded() -> Spec:
    w = Writer("deny-forwarded-after-revocation-verdict-block")
    w.begin(1)
    w.install(1)
    w.begin(2)
    d = w.decision("call-01", ["agent-a"], forwarded=True, verdict="block")
    w.outcome(d, "call-01", committed=1)
    w.install(2)
    return Spec(
        w.name,
        "a decision whose verdict reads block but was forwarded, for agent-a after list 2 began: "
        "forwarding is what is judged",
        answer("deny", "forwarded_after_revocation", w),
        files(w),
    )


@case
def allow_superseding_begin() -> Spec:
    w = Writer("allow-superseding-begin-names-earlier-victims")
    w.begin(1)
    w.install(1)
    d1 = w.decision("call-01", ["agent-a"])
    d2 = w.decision("call-02", ["agent-b"])
    w.begin(2, ["call-01"])
    w.begin(3, ["call-01", "call-02"])
    w.outcome(d1, "call-01", committed=1, in_flight=3)
    w.outcome(d2, "call-02", committed=1, in_flight=3)
    w.install(3, ["call-01", "call-02"])
    return Spec(
        w.name,
        "list 3 begins while list 2 is pending; its begin names list 2's victim as well as its own",
        answer("allow", reader.ALLOWED_REASON, w),
        files(w),
    )


@case
def allow_retry() -> Spec:
    w = Writer("allow-retry-two-decisions-one-action-id")
    w.begin(1)
    w.install(1)
    w.decision("call-01", ["agent-b"], forwarded=False, verdict="block")
    d = w.decision("call-01", ["agent-b"])
    w.outcome(d, "call-01", committed=1)
    return Spec(
        w.name,
        "a call refused then retried under the same action id: the outcome binds the second "
        "decision by its digest",
        answer("allow", reader.ALLOWED_REASON, w),
        files(w),
    )


@case
def allow_unforwarded_ungated_decision() -> Spec:
    w = Writer("allow-unforwarded-decision-without-revocation-block")
    w.begin(1)
    w.install(1)
    w.decision("call-01", ["agent-b"], forwarded=False, block="none")
    d = w.decision("call-02", ["agent-b"])
    w.outcome(d, "call-02", committed=1)
    return Spec(
        w.name,
        "a call refused before the gate is asked carries no revocation block in a gated journal; "
        "it was never forwarded",
        answer("allow", reader.ALLOWED_REASON, w),
        files(w),
    )


@case
def deny_mixed_gating() -> Spec:
    w = Writer("deny-record-malformed-forward-without-revocation-block")
    w.begin(1)
    w.install(1)
    d = w.decision("call-01", ["agent-b"], block="none")
    w.outcome(d, "call-01")
    return refusal(
        w.name,
        "a gated journal with a forwarded decision that carries no revocation block",
        "deny",
        "record_malformed:revocation",
        files(w),
    )


@case
def ungated() -> Spec:
    w = Writer("not-established-journal-not-gated")
    d = w.decision("call-01", ["agent-b"], block="none")
    w.outcome(d, "call-01")
    return refusal(
        w.name,
        "no decision carries a revocation block and no revocation record stands: the gateway "
        "claimed no revocation enforcement",
        "not_established",
        "journal_not_gated",
        files(w),
    )


@case
def deny_opened_forged() -> Spec:
    w = Writer("deny-opened-subjects-not-committed", sealed=True)
    w.begin(1)
    w.install(1)
    d = w.decision("call-01", ["agent-a"])
    w.outcome(d, "call-01", committed=1)
    forged = copy.deepcopy(w.opened)
    for disclosure in forged[d]:
        if disclosure["path"] == "revocation.subjects":
            disclosure["value"] = subjects(["agent-q"])
            disclosure["fieldKey"] = _sha(b"forged field key")
    return refusal(
        w.name,
        "a disclosure of a decision's subjects with a forged field key",
        "deny",
        "opened_subjects_not_committed",
        files(w, opened=forged),
    )


@case
def deny_torn_after_violation() -> Spec:
    w = Writer("deny-forwarded-after-revocation-torn-tail")
    w.begin(1)
    w.install(1)
    w.begin(2)
    d = w.decision("call-01", ["agent-a"])
    w.outcome(d, "call-01", committed=1)
    return Spec(
        w.name,
        "a forward of agent-a after list 2 began, then a partial line: a deny in the complete "
        "lines is the verdict",
        answer("deny", "forwarded_after_revocation", w),
        files(w, journal=w.journal() + w.lines[0][:40]),
    )


@case
def torn_tail() -> Spec:
    w = Writer("not-established-torn-tail")
    two_lists(w)
    return Spec(
        w.name,
        "the two-list control followed by a partial line: the complete lines pass, the tail is "
        "not established",
        answer("not_established", "torn_tail", w),
        files(w, journal=w.journal() + w.lines[0][:40]),
    )


@case
def allow_pinned_head() -> Spec:
    w = Writer("allow-pinned-head-below-later-violation")
    two_lists(w)
    count = len(w.lines)
    head = {"count": count, "sha256": _sha(w.lines[-1])}
    d = w.decision("call-04", ["agent-a"], seq=2)
    w.outcome(d, "call-04", committed=2)
    return Spec(
        w.name,
        "a head pinned from outside covers the control; a forward of agent-a after it is reported "
        "as tail, not judged",
        answer("allow", reader.ALLOWED_REASON, w, judged=count),
        files(w, t=trust(journalHead=head)),
    )


@case
def deny_truncated() -> Spec:
    w = Writer("deny-journal-truncated")
    two_lists(w)
    head = {"count": len(w.lines) + 2, "sha256": _sha(b"a later line")}
    return refusal(
        w.name,
        "the pinned head counts more lines than the journal holds",
        "deny",
        "journal_truncated",
        files(w, t=trust(journalHead=head)),
    )


@case
def deny_truncated_hash() -> Spec:
    w = Writer("deny-journal-truncated-head-digest")
    two_lists(w)
    head = {"count": len(w.lines), "sha256": _sha(w.lines[-2])}
    return refusal(
        w.name,
        "the pinned head's count matches but its digest is not the hash of that line",
        "deny",
        "journal_truncated",
        files(w, t=trust(journalHead=head)),
    )


@case
def deny_committed_missing() -> Spec:
    w = Writer("deny-record-malformed-released-without-committed-under")
    w.begin(1)
    w.install(1)
    d = w.decision("call-01", ["agent-b"])
    w.outcome(d, "call-01")
    return refusal(
        w.name,
        "a released outcome in a gated journal with no committed_under",
        "deny",
        "record_malformed:committed_under",
        files(w),
    )


@case
def deny_before_release_on_released() -> Spec:
    w = Writer("deny-record-malformed-before-release-on-released")
    w.begin(1)
    w.install(1)
    w.begin(2)
    d = w.decision("call-01", ["agent-b"])

    def both(p: dict[str, Any]) -> None:
        p["revocation"] = {"before_release": True, "list_seq": 2}

    w.outcome(d, "call-01", committed=1, edit=both)
    return refusal(
        w.name,
        "a released outcome that also carries a before_release block",
        "deny",
        "record_malformed:revocation.before_release",
        files(w),
    )


@case
def behind() -> Spec:
    w = Writer("not-established-chain-behind-journal")
    two_lists(w)
    w.begin(3)
    return Spec(
        w.name,
        "the journal holds a record of list 3 and the supplied chain stops at list 2: the "
        "auditor's input is stale; every line is judged, list 3 through its lower bound",
        answer("not_established", "revocation_chain_behind_journal", w),
        files(w, lists=w.lists[:2]),
    )


FAR = 2**53 - 1
FAR_DIGEST = "sha256:" + "8" * 64
GARBAGE = b'{"payload":"eyJf'


def _relayed(name: str) -> Writer:
    """The relay deny: list 2's begin names call-01 and its outcome after the begin is
    released with no in_flight."""
    w = Writer(name)
    w.begin(1)
    w.install(1)
    d = w.decision("call-01", ["agent-a"])
    w.begin(2, ["call-01"])
    w.outcome(d, "call-01", committed=1)
    w.install(2, ["call-01"])
    return w


@case
def deny_relayed_unreadable_last() -> Spec:
    w = _relayed("deny-relayed-after-revocation-unreadable-last-line")
    w.raw(GARBAGE)
    return Spec(
        w.name,
        "the relay deny, then an unreadable last line: the deny in the lines before it is the "
        "verdict",
        answer("deny", "relayed_after_revocation", w, judged=len(w.lines) - 1),
        files(w),
    )


@case
def deny_relayed_far_record_after() -> Spec:
    w = _relayed("deny-relayed-after-revocation-behind-chain-record-after")
    w.begin(FAR, digest=FAR_DIGEST)
    return Spec(
        w.name,
        "the relay deny, then a signed record of list 2^53 - 1, beyond the chain: the deny stands",
        answer("deny", "relayed_after_revocation", w),
        files(w),
    )


@case
def deny_forward_far_record_first() -> Spec:
    w = Writer("deny-forwarded-after-revocation-behind-chain-record-first")
    w.begin(FAR, digest=FAR_DIGEST)
    w.begin(1)
    w.install(1)
    w.begin(2)
    w.decision("call-01", ["agent-a"])
    return Spec(
        w.name,
        "a pending record of list 2^53 - 1 at line 1, then begin 1, install 1, begin 2 and a "
        "forward of agent-a: a line the gateway writes first never sets the deny aside",
        answer("deny", "forwarded_after_revocation", w),
        files(w),
    )


@case
def deny_forward_far_newest() -> Spec:
    w = Writer("deny-forwarded-after-revocation-behind-chain-newest-record")
    w.begin(1)
    w.install(1)
    w.begin(3)
    w.decision("call-01", ["agent-a"])
    return Spec(
        w.name,
        "the newest record names list 3 and the chain stops at list 2, which revokes agent-a: "
        "list 3 revokes at least what list 2 does, so the forward of agent-a is denied",
        answer("deny", "forwarded_after_revocation", w),
        files(w, lists=w.lists[:2]),
    )


@case
def forward_after_unknown_list() -> Spec:
    w = Writer("not-established-chain-behind-journal-forward-after-unknown-list")
    w.begin(1)
    w.install(1)
    w.begin(3)
    d = w.decision("call-01", ["agent-c"])
    w.outcome(d, "call-01", committed=1)
    return Spec(
        w.name,
        "begin 3 beyond a two-list chain, then a forward of agent-c: list 2 does not revoke "
        "agent-c, list 3 may, so admission is not checked",
        answer(
            "not_established", "revocation_chain_behind_journal", w, {"admission": "not_checked"}
        ),
        files(w, lists=w.lists[:2]),
    )


@case
def deny_unreadable_covered() -> Spec:
    w = Writer("deny-record-unreadable-within-chain-covered")
    w.begin(1)
    w.install(1)
    w.raw(GARBAGE)
    d = w.decision("call-01", ["agent-b"])
    w.outcome(d, "call-01", committed=1)
    return refusal(
        w.name,
        "line 3 is unreadable and the next line links to its bytes: a writer removes torn bytes "
        "before it appends, so an unreadable line inside the chain denies",
        "deny",
        "record_unreadable_within_chain",
        files(w),
    )


@case
def deny_unreadable_replaced() -> Spec:
    w = Writer("deny-record-unreadable-within-chain-replaced")
    w.begin(1)
    w.install(1)
    d = w.decision("call-01", ["agent-b"])
    w.outcome(d, "call-01", committed=1)
    w.lines[2] = GARBAGE
    return refusal(
        w.name,
        "line 3 was replaced by unreadable bytes after the next line linked to the original",
        "deny",
        "record_unreadable_within_chain",
        files(w),
    )


@case
def not_pinned() -> Spec:
    w = Writer("not-established-chain-not-pinned")
    two_lists(w)
    return refusal(
        w.name,
        "no list chain is supplied",
        "not_established",
        "revocation_chain_not_pinned",
        files(w, no_lists=True),
    )


@case
def chain_empty() -> Spec:
    w = Writer("not-established-revocation-chain-empty")
    two_lists(w)
    return refusal(
        w.name,
        "the supplied chain is an empty array: it pins no list",
        "not_established",
        "revocation_chain_not_pinned",
        files(w, lists=[]),
    )


@case
def journal_not_supplied() -> Spec:
    w = Writer("not-established-journal-not-supplied")
    two_lists(w)
    return refusal(
        w.name,
        "the case holds the trust file and the chain but no journal file",
        "not_established",
        "journal_not_supplied",
        files(w, no_journal=True),
    )


@case
def chain_fails() -> Spec:
    w = Writer("not-established-chain-signature-unverified")
    two_lists(w)
    lists = copy.deepcopy(w.lists)
    lists[1]["body"]["entries"] = []
    return refusal(
        w.name,
        "list 2 of the supplied chain was edited after signing",
        "not_established",
        "revocation_list_signature_unverified",
        files(w, lists=lists),
    )


@case
def record_digest() -> Spec:
    w = Writer("deny-list-digest-not-in-chain-revocation-record")
    w.begin(1)
    w.install(1, digest="sha256:" + "4" * 64)
    return refusal(
        w.name,
        "a revocation record names list 1 with a digest that is not the chain's",
        "deny",
        "revocation_record_digest_not_in_chain",
        files(w),
    )


for _value, _label in (
    (_DROP, "absent"),
    (0, "zero"),
    (-1, "negative"),
    ("300", "string"),
    (True, "boolean"),
):

    def _bound(value: Any = _value, label: str = _label) -> Spec:
        w = Writer(f"not-established-trust-max-apply-seconds-{label}")
        two_lists(w)
        return refusal(
            w.name,
            f"trust.json's maxApplySeconds is {label}",
            "not_established",
            "trust_malformed:maxApplySeconds",
            files(w, t=trust(maxApplySeconds=value)),
        )

    CASES.append(_bound)


@case
def unverified() -> Spec:
    w = Writer("deny-record-signature-unverified")
    w.begin(1)
    w.install(1, key=OTHER_KEY)
    return refusal(
        w.name,
        "line 2 is signed by a key the auditor does not pin",
        "deny",
        "record_signature_unverified",
        files(w),
    )


def _unreadable(cid: str, edit: str, mangle: Callable[[bytes], bytes]) -> Callable[[], Spec]:
    """The last complete line is unreadable: a torn write the writer terminated as it crashed,
    which nothing links to. It is set aside like a torn tail, the lines before it are judged,
    and the answer is not established."""

    def build() -> Spec:
        w = Writer(cid)
        w.begin(1)
        w.install(1)
        d = w.decision("call-01", ["agent-b"])
        w.outcome(d, "call-01", committed=1)
        w.raw(mangle(w.lines[0]))
        return Spec(
            cid,
            f"{edit}; it is the last complete line",
            answer("not_established", "record_unreadable", w, judged=len(w.lines) - 1),
            files(w),
        )

    return build


CASES.append(
    _unreadable(
        "not-established-record-unreadable-repeated-member",
        "the last line names its payloadType twice",
        lambda b: b[:-1] + b',"payloadType":"application/vnd.in-toto+json"}',
    )
)
CASES.append(
    _unreadable(
        "not-established-record-unreadable-lone-surrogate",
        "the last line carries a lone surrogate escape",
        lambda b: b[:-1] + b',"x":"\\ud800"}',
    )
)
CASES.append(
    _unreadable(
        "not-established-record-unreadable-non-finite-number",
        "the last line carries NaN",
        lambda b: b[:-1] + b',"x":NaN}',
    )
)
CASES.append(
    _unreadable(
        "not-established-record-unreadable-nesting",
        "the last line nests deeper than 64 levels",
        lambda b: b[:-1] + b',"x":' + b"[" * 70 + b"]" * 70 + b"}",
    )
)
CASES.append(
    _unreadable(
        "not-established-record-unreadable-blank-line", "the last line is empty", lambda _: b""
    )
)


def _typed(
    cid: str, edit: str, decision: str, reason: str, build: Callable[[Writer], None]
) -> Callable[[], Spec]:
    def make() -> Spec:
        w = Writer(cid)
        build(w)
        return refusal(cid, edit, decision, reason, files(w))

    return make


def _urn(w: Writer) -> None:
    w.begin(1)
    w.append(
        f"revocation.{TENANT}",
        w.digests[1][7:],
        {
            "record_kind": "revocation",
            "list_seq": 1,
            "list_digest": w.digests[1],
            "label": reader.INSTALLED,
            "effect": EFFECT,
            "revoked_in_flight": [],
        },
        predicate_type=URN_CLEAR,
    )


def _case_variant(w: Writer) -> None:
    w.begin(
        1,
    )
    w.append(
        f"revocation.{TENANT}",
        w.digests[1][7:],
        {
            "record_kind": "revocation",
            "list_seq": 1,
            "list_digest": w.digests[1],
            "label": reader.INSTALLED,
            "effect": EFFECT,
            "revoked_in_flight": [],
        },
        predicate_type=reader.TYPE_CLEAR.replace(
            "gateway-journal-record", "Gateway-Journal-Record"
        ),
    )


def _mixed_form(w: Writer) -> None:
    w.begin(1)
    w.append(
        f"revocation.{TENANT}",
        w.digests[1][7:],
        {
            "record_kind": "revocation",
            "list_seq": 1,
            "list_digest": w.digests[1],
            "label": reader.INSTALLED,
            "effect": EFFECT,
            "revoked_in_flight": [],
        },
        predicate_type=reader.TYPE_SEALED,
    )


def _mixed_tenant(w: Writer) -> None:
    w.begin(1)
    w.append(
        f"revocation.{TENANT}",
        w.digests[1][7:],
        {
            "record_kind": "revocation",
            "list_seq": 1,
            "list_digest": w.digests[1],
            "label": reader.INSTALLED,
            "effect": EFFECT,
            "revoked_in_flight": [],
        },
        tenant="tenant-b",
    )


def _gap(w: Writer) -> None:
    w.begin(1)
    w.install(1)

    def skip(p: dict[str, Any]) -> None:
        p["sequence"] = 4

    w.decision("call-01", ["agent-b"], forwarded=False, edit=skip)


def _broken(w: Writer) -> None:
    w.begin(1)
    w.install(1)

    def unlink(p: dict[str, Any]) -> None:
        p["previous_record_sha256"] = "5" * 64

    w.decision("call-01", ["agent-b"], forwarded=False, edit=unlink)


def _unknown_kind(w: Writer) -> None:
    w.begin(1)
    w.append("other", "6" * 64, {"record_kind": "audit_note"})


def _forwarded_text(w: Writer) -> None:
    w.begin(1)
    w.install(1)

    def text(p: dict[str, Any]) -> None:
        p["forwarded"] = "true"

    w.decision("call-01", ["agent-b"], edit=text)


def _recorded_at(w: Writer) -> None:
    w.begin(1)

    def bad(p: dict[str, Any]) -> None:
        p["recorded_at"] = f"{DAY}T09:00:07Z"

    w.append(
        f"revocation.{TENANT}",
        w.digests[1][7:],
        {
            "record_kind": "revocation",
            "list_seq": 1,
            "list_digest": w.digests[1],
            "label": reader.INSTALLED,
            "effect": EFFECT,
            "revoked_in_flight": [],
        },
        edit=bad,
    )


def _crlf(w: Writer) -> None:
    two_lists(w)
    w.lines = [line + b"\r" for line in w.lines]


def _payload_whitespace(w: Writer) -> None:
    w.begin(1)
    statement = {
        "_type": reader.STATEMENT_TYPE,
        "subject": [{"name": "x", "digest": {"sha256": "7" * 64}}],
        "predicateType": reader.TYPE_CLEAR,
        "predicate": {
            "contract_version": "0.1.0",
            "tenant_id": TENANT,
            "sequence": 2,
            "previous_record_sha256": _sha(w.lines[-1]),
            "recorded_at": stamp(7),
            "record_kind": "summary",
        },
    }
    w.lines.append(envelope(json.dumps(statement, sort_keys=True).encode()))


NOT_APPLICABLE = {"agent_subject": "not_applicable"}


for _cid, _edit, _decision, _reason, _build in (
    (
        "deny-predicate-type-unpublished-urn",
        "line 2 is signed under the unpublished urn type",
        "deny",
        "predicate_type_unpublished",
        _urn,
    ),
    (
        "deny-predicate-type-unpublished-case",
        "line 2's type differs from the published one only in case",
        "deny",
        "predicate_type_unpublished",
        _case_variant,
    ),
    (
        "deny-journal-mixed-form",
        "line 2 is in the sealed form, line 1 in the clear form",
        "deny",
        "journal_mixed",
        _mixed_form,
    ),
    (
        "deny-journal-mixed-tenant",
        "line 2 names another tenant",
        "deny",
        "journal_mixed",
        _mixed_tenant,
    ),
    ("deny-chain-seq-gap", "line 3 says sequence 4", "deny", "chain_seq_gap", _gap),
    ("deny-chain-broken", "line 3 names another previous line", "deny", "chain_broken", _broken),
    (
        "deny-chain-broken-line-endings",
        "every line ends in a carriage return, so each link is to other bytes",
        "deny",
        "chain_broken",
        _crlf,
    ),
    (
        "deny-record-kind-unknown",
        "line 2 is of a kind outside the vocabulary",
        "deny",
        "record_kind_unknown",
        _unknown_kind,
    ),
    (
        "deny-record-malformed-forwarded",
        "a decision's forwarded member is the string true",
        "deny",
        "record_malformed:forwarded",
        _forwarded_text,
    ),
    (
        "deny-record-malformed-recorded-at",
        "a record's recorded_at has no fraction digits",
        "deny",
        "record_malformed:recorded_at",
        _recorded_at,
    ),
    (
        "deny-record-malformed-payload-whitespace",
        "a signed payload that is not in canonical form",
        "deny",
        "record_malformed:payload",
        _payload_whitespace,
    ),
):
    CASES.append(_typed(_cid, _edit, _decision, _reason, _build))


# ---- writing -----------------------------------------------------------------------------------


def build_all() -> list[Spec]:
    specs = [make() for make in CASES]
    ids = [s.id for s in specs]
    assert len(ids) == len(set(ids)), "duplicate case id"
    return specs


def retained(spec: Spec) -> dict[str, Any]:
    kinds: dict[str, int] = {}
    for line in spec.files.get("journal.jsonl", b"").split(b"\n"):
        try:
            statement = json.loads(base64.b64decode(json.loads(line)["payload"]))
            kind = str(statement["predicate"]["record_kind"])
        except (ValueError, KeyError, TypeError):
            continue
        kinds[kind] = kinds.get(kind, 0) + 1
    return dict(sorted(kinds.items()))


def generate(root: Path = ROOT) -> list[str]:
    """Write every case and the manifest under ``root``; returns the cases the reader
    answers differently."""
    cases_dir = root / "cases"
    if cases_dir.exists():
        shutil.rmtree(cases_dir)
    disagreements: list[str] = []
    vectors = []
    for spec in sorted(build_all(), key=lambda s: s.id):
        directory = cases_dir / spec.id
        directory.mkdir(parents=True)
        for name, data in spec.files.items():
            (directory / name).write_bytes(data)
        got = reader.verify(directory / "trust.json")
        if got != spec.expected:
            disagreements.append(f"{spec.id}: expected {spec.expected}, reader {got}")
        vectors.append(
            {
                "id": spec.id,
                "path": f"cases/{spec.id}",
                "edit": spec.edit,
                "expected": spec.expected,
                "files": {n: _sha(d) for n, d in sorted(spec.files.items())},
                "records": retained(spec),
            }
        )
    counts: dict[str, int] = {}
    for v in vectors:
        counts[v["expected"]["decision"]] = counts.get(v["expected"]["decision"], 0) + 1
    manifest = {
        "suite": SUITE,
        "suiteRevision": reader.SUITE_REVISION,
        "synthetic": True,
        "predicateTypes": [reader.TYPE_CLEAR, reader.TYPE_SEALED],
        "verifierContract": "verifier trust.json --json",
        "keys": {
            "journal": JOURNAL_KEY.b64,
            "revocationRoot": LIST_ROOT.kid,
            "seedLabelPrefix": PREFIX.decode(),
        },
        "counts": dict(sorted(counts.items())),
        "corpusDigest": _sha(_json(vectors)),
        "vectors": vectors,
    }
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
    from comparison_declarations import declared

    manifest = declared(manifest)
    (root / "MANIFEST.json").write_bytes(_json(manifest))
    return disagreements


def corpus_digest(manifest: dict[str, Any], root: str) -> str:
    """Recompute the digest from the committed files, not their declared hashes."""
    base_dir = Path(root)
    entries: list[dict[str, Any]] = []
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


if __name__ == "__main__":
    problems = generate()
    for problem in problems:
        print(problem)
    raise SystemExit(1 if problems else 0)
