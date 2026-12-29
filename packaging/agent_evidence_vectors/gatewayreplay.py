"""Replay a gateway journal's revocation records against its decision and outcome records.

A gateway that enforces a signed revocation list in front of a tool server writes one
journal per tenant: each line a DSSE envelope of an in-toto Statement whose predicate is a
``gateway-journal-record`` (clear) or ``gateway-journal-record-sealed`` (the form whose
personal members are sealed for erasure). The journal holds the gateway's own account of
each call (``decision``), what came back (``outcome``), and each list it began and
installed (``revocation``). This reader asks one question of it, from the journal and the
signed list chain alone: did the gateway forward or relay anything a list it had already
taken up revokes?

The rule. Journal order decides, never ``recorded_at``. At a line n, B(n) is the set of
subjects revoked by every list whose ``revocation`` record, of either label, stands before
n, and I(n) is the ``list_seq`` of the newest list whose ``revoked for new admissions``
record stands before n. A call is forwarded or relayed at line n only if B(n) revokes
nothing it answers to and it was committed under list I(n) or later; a call that a begin
record catches in flight is named by that begin, and its outcome is withheld.

The rule is judged as eight faces, each its own dimension with its own codes
(``FACES``); every face reports ``verified``, ``failed``, ``not_checked`` or
``not_applicable``. The verdict is ``deny`` with the first failure in line order, then in
the face order ``FACE_ORDER``; otherwise ``allow`` when every face was checked, or
``not_established`` naming why. Before any face runs, the inputs are read whole: the
trust file, the list chain (folded under the pinned roots) and every journal line (I-JSON,
signed by a pinned journal key, a published predicate type, one form and one tenant, an
unbroken chain, a known record kind, typed read members, a subject bound to its record). A
defect that denies refuses the journal and no face runs; an unreadable line inside the chain
is such a defect. Two lines the reader cannot judge are answered after the faces, never
before them (``SET_ASIDE``): an unreadable last line is set aside like a torn tail, and a
line naming a list beyond the auditor's chain is judged with that list read through its
known lower bound. A deny the faces find is the verdict wherever such a line stands.

The normative text is ``spec/predicates/gateway-journal-record.md``. A case hands a
verifier ``trust.json``; the journal, the list chain and any opened disclosures are the
files beside it. The verifier prints ``{"decision", "reason", "faces", "judgedLines",
"namedWithoutDecision"}`` and exits 0 for ``allow``, 1 for ``deny`` and 2 for
``not_established``. A fault inside the reader is answered, never raised: ``not_established``
with reason ``reader_fault`` and every face ``not_checked``.

``VARIANTS`` names readings of the rule that are wrong; each one turns at least one case
of the corpus to another answer, which is how the corpus shows it tells them apart.
"""

from __future__ import annotations

import argparse
import base64
import binascii
import hashlib
import hmac
import importlib
import json
import re
import shlex
import subprocess
import sys
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime, timedelta
from functools import lru_cache
from pathlib import Path
from typing import Any, TypeGuard

from agent_evidence_vectors import strictjson
from agent_evidence_vectors.identifiers import identifier, same_identifier

SUITE = "gateway-revocation-replay/v1"
SUITE_REVISION = 1
TYPE_CLEAR = identifier("agent-evidence-vectors/predicate/v1/gateway-journal-record")
TYPE_SEALED = identifier("agent-evidence-vectors/predicate/v1/gateway-journal-record-sealed")
LIST_TYPE = identifier("agent-evidence-vectors/predicate/v2/revocation-list")
PAYLOAD_TYPE = "application/vnd.in-toto+json"
STATEMENT_TYPE = "https://in-toto.io/Statement/v1"
LIST_DOMAIN = b"probity-revocation-v1\x00"
ENVELOPE_FORMAT = "probity-record-envelope/v2"
GENESIS = "0" * 64
MAX_LINE_BYTES = 1 << 20
MAX_DEPTH = 64
MAX_EXACT = 2**53 - 1

ALLOW, DENY, NOT_ESTABLISHED = "allow", "deny", "not_established"
EXIT_FOR = {ALLOW: 0, DENY: 1, NOT_ESTABLISHED: 2}
ALLOWED_REASON = "replay_consistent"

PENDING = "pending"
INSTALLED = "revoked for new admissions"

#: Every record kind a journal may carry. Only decision, outcome and revocation are read.
RECORD_KINDS = (
    "admission",
    "approval",
    "approval_vote",
    "credential_echo",
    "credential_release",
    "decision",
    "degradation",
    "outcome",
    "promotion",
    "release_refusal",
    "revocation",
    "revocation_refusal",
    "summary",
    "token_grant_receipt",
)
#: The subject members of an admitted call, and the list kind each one is revoked by.
SUBJECT_KINDS = {
    "agents": "agent",
    "streams": "stream",
    "grants": "grant",
    "sponsors": "sponsor",
    "builds": "build",
}
LIST_KINDS = ("agent", "build", "grant", "idp-key", "key", "permit", "sponsor", "stream")

FACES = (
    "admission",
    "currency",
    "enumeration",
    "relay",
    "latency",
    "outcome_binding",
    "agent_subject",
    "signer_key",
)
#: The order the faces of one line are judged in: a line that fails two faces is denied
#: with the earlier one's code.
FACE_ORDER = (
    "outcome_binding",
    "signer_key",
    "currency",
    "admission",
    "enumeration",
    "relay",
    "latency",
    "agent_subject",
)
FACE_CODES = {
    "outcome_binding": (
        "outcome_unbound",
        "outcome_names_another_call",
        "outcome_without_forward",
        "outcome_repeated",
    ),
    "signer_key": ("signer_key_revoked",),
    "currency": (
        "list_digest_not_in_chain",
        "list_not_journalled",
        "committed_under_superseded_list",
        "committed_under_revoking_list",
    ),
    "admission": ("forwarded_after_revocation", "release_refusal_unfounded"),
    "enumeration": ("in_flight_not_named",),
    "relay": ("relayed_after_revocation",),
    "latency": ("list_not_applied",),
    "agent_subject": ("subjects_omit_agent",),
}
#: The codes the fold of the list chain refuses with, in the order it checks them.
FOLD_CODES = (
    "revocation_list_shape",
    "revocation_list_signer_not_a_root",
    "revocation_list_signature_unverified",
    "revocation_list_other_chain",
    "revocation_list_rollback",
    "revocation_list_gap",
    "revocation_list_previous_mismatch",
    "revocation_list_time_reversed",
    "revocation_entry_from_future",
    "revocation_entry_repeated",
)
#: Refusals of the inputs, in the order they are checked; none runs a face, except the two
#: of ``SET_ASIDE``, which are answered after the faces and never set a deny aside.
INPUT_CODES = (
    "trust_malformed",
    "revocation_chain_not_pinned",
    *FOLD_CODES,
    "journal_not_supplied",
    "journal_truncated",
    "record_unreadable",
    "record_unreadable_within_chain",
    "record_signature_unverified",
    "record_malformed",
    "predicate_type_unpublished",
    "journal_mixed",
    "chain_seq_gap",
    "chain_broken",
    "record_kind_unknown",
    "journal_not_gated",
    "revocation_chain_behind_journal",
    "revocation_record_digest_not_in_chain",
    "opened_subjects_not_committed",
)
DENY_INPUTS = frozenset(
    {
        "journal_truncated",
        "record_unreadable_within_chain",
        "record_signature_unverified",
        "record_malformed",
        "predicate_type_unpublished",
        "journal_mixed",
        "chain_seq_gap",
        "chain_broken",
        "record_kind_unknown",
        "revocation_record_digest_not_in_chain",
        "opened_subjects_not_committed",
    }
)
#: The two input codes answered after the faces, not before them: a line the reader cannot
#: judge (the last judged line unreadable, or a line naming a list beyond the chain's head)
#: never sets aside a deny the faces find, and alone it answers not_established.
SET_ASIDE = ("record_unreadable", "revocation_chain_behind_journal")
CHECKS = INPUT_CODES + tuple(code for face in FACE_ORDER for code in FACE_CODES[face])
#: The answer of a verifier that fails inside itself: never an exit 1 (read as deny) and
#: never an exit with nothing printed.
READER_FAULT = "reader_fault"

#: Wrong readings of the rule. ``verify(..., variant=...)`` reads a journal under one of
#: them; the corpus tests show every one gives another answer on at least one case.
VARIANTS = {
    "subjects-fenced-from-install": "B(n) folds only installed lists, not begun ones",
    "currency-from-begin": "I(n) is the newest begun list, not the newest installed one",
    "order-by-recorded-at": "lines are judged in recorded_at order, not journal order",
    "named-must-be-forwarded-before-begin": "every id a begin names must be a forwarded call "
    "before it",
    "relay-binds-before-begin": "a named call's outcome before its begin record is judged too",
    "outcome-bound-by-action-id": "an outcome binds the first decision of its action id",
    "missing-record-is-no-list": "a list no revocation record names is read as no list",
    "sealed-subjects-empty": "sealed subjects without a disclosure read as an empty set",
    "unpublished-type-accepted": "a journal signed under an unpublished type is read",
    "refusals-are-forwards": "a decision with a gate refusal block is judged as a forward",
    "disclosure-taken-on-trust": "a disclosed value is used without checking its commitment",
    "held-forward-not-exempt": "a forward its outcome says was never released is still judged",
    "before-release-on-trust": "a before-release block is taken without checking it is founded",
    "admission-seq-against-install": "the admission-time list is judged against I(n)",
    "committed-under-ignored": "an outcome's committed-under list is not judged",
    "behind-chain-is-deny": "a list beyond the supplied chain's head is a deny",
    "torn-tail-refuses": "bytes after the last newline refuse the journal before any face",
    "latency-inverted": "the apply deadline is compared the wrong way round",
    "latency-unjudged": "an unapplied list is not judged",
    "outcome-binding-unjudged": "an outcome is not checked against its decision",
    "signer-key-from-begin": "a revoked journal key is refused from the begin record",
    "signer-key-unjudged": "the journal key is not checked against the lists",
    "agent-subject-unjudged": "the agent of the principals block is not checked against subjects",
    "currency-after-admission": "a line failing two faces is denied with the admission code",
    "enumeration-ignores-earlier-outcome": "a call whose outcome stands before the begin is still "
    "owed",
    "record-anywhere-journals": "a revocation record anywhere in the journal journals its list",
    "exemption-by-verdict": "a call is a forward when its verdict is allow, not when it was "
    "forwarded",
    "named-set-is-the-delta": "a begin may name only the calls its own list's delta revokes",
    "head-count-only": "a pinned head is checked by count and not by digest",
    "agent-subject-on-sealed": "the sealed form's agent pseudonym is compared with the subjects",
    "apply-bound-defaulted": "a missing or boolean maxApplySeconds is read as a default",
    "released-without-commit-skipped": "a released outcome without committed_under skips currency",
    "revoking-list-unjudged": "a committed-under list that revokes the call is not judged",
    "committed-digest-unjudged": "a committed-under digest is not compared with the chain",
    "ungated-judged-as-gated": "a journal with no revocation block is judged as gated",
    "agent-subject-on-any-string": "the agent check fires on an empty client id or no agent member",
    "outcome-subject-unjudged": "an outcome's subject is not compared with the decision it binds",
    "statement-subject-unread": "a statement subject is not bound to its record",
    "subject-id-any-string": "a call's subject id outside its list kind's form is read as written",
    "latency-forwards-only": "an unapplied list is judged at forwards, not at released outcomes",
    "signer-key-installed-only": "a journal key is fenced only by an installed list, never by a "
    "list's apply deadline",
    "empty-chain-pinned": "an empty list chain is read as a pinned chain of no list",
    "unjudged-line-refuses": "an unreadable line or a line naming a list beyond the chain "
    "refuses the whole journal before any face, so a deny elsewhere is lost",
    "unreadable-line-set-aside": "an unreadable line inside the chain is set aside with every "
    "line after it, as a torn tail is",
    "behind-chain-cuts": "a line naming a list beyond the chain is set aside with every line "
    "after it, so a deny after it is lost",
    "unknown-list-read-as-empty": "a list beyond the chain's head is read as revoking nothing",
    "unknown-list-verified": "a check that reads a list beyond the chain's head and passes is "
    "reported as verified",
}

_HEX64 = re.compile(r"[0-9a-f]{64}")
_HEX32 = re.compile(r"[0-9a-f]{32}")
_DIGEST = re.compile(r"sha256:[0-9a-f]{64}")
_LIST_TIME = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z")
_RECORDED_AT = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{6}Z")
_IDENT = re.compile(r"[\x21-\x7e]{1,512}")
_THUMBPRINT = re.compile(r"[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]")
_B64 = re.compile(r"[A-Za-z0-9+/]*={0,2}")

_HERE = Path(__file__).resolve().parent
ROOT = (
    _HERE / "corpora" / "vectors-gateway-revocation-replay"
    if (_HERE / "corpora").exists()
    else _HERE.parents[1] / "corpora" / "vectors-gateway-revocation-replay"
)
_RAIL_NAMES = ("agent_evidence_vectors.run_vectors", "run_vectors", "__main__")
_RAIL_PRIMITIVES = ("ed25519_verify", "jcs_dumps")


def _rail() -> Any:
    """The rail module, resolved at call time: the rail imports this module to dispatch the
    suite, so a module-level import would be a cycle."""
    for name in _RAIL_NAMES:
        module = sys.modules.get(name)
        if module is not None and all(hasattr(module, p) for p in _RAIL_PRIMITIVES):
            return module
    for name in _RAIL_NAMES[:2]:
        try:
            module = importlib.import_module(name)
        except ImportError:
            continue
        if all(hasattr(module, p) for p in _RAIL_PRIMITIVES):
            return module
    raise ImportError("the reference rail's Ed25519 and RFC 8785 primitives are unavailable")


@lru_cache(maxsize=65536)
def _ed25519(public: bytes, message: bytes, signature: bytes) -> bool:
    return bool(_rail().ed25519_verify(public, message, signature))


def jcs(value: Any) -> bytes:
    """RFC 8785 bytes of an integer-only JSON value."""
    return bytes(_rail().jcs_dumps(value))


def pae(payload_type: str, payload: bytes) -> bytes:
    """The DSSE pre-authentication encoding a signature covers."""
    kind = payload_type.encode("utf-8")
    return b"DSSEv1 %d %s %d %s" % (len(kind), kind, len(payload), payload)


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def key_id(public: bytes) -> str:
    """A key's id: the hex SHA-256 of its raw Ed25519 public key bytes."""
    return sha256_hex(public)


class Refused(Exception):
    """An input the reader cannot judge: ``code`` is the reason, ``detail`` says where."""

    def __init__(self, code: str, detail: str = "") -> None:
        super().__init__(f"{code}: {detail}" if detail else code)
        self.code = code
        self.detail = detail


# ---- strict JSON -------------------------------------------------------------------------------


def _refuse_float(literal: str) -> Any:
    raise strictjson.NotStrictJson(f"a number with a fraction or exponent: {literal}", literal, 0)


def _held(value: Any, depth: int = 0) -> bool:
    """Whether a parsed value stays inside the profile: depth, exact integers, no lone surrogate."""
    if depth > MAX_DEPTH:
        return False
    if isinstance(value, bool) or value is None:
        return True
    if isinstance(value, int):
        return -MAX_EXACT <= value <= MAX_EXACT
    if isinstance(value, str):
        return not any(0xD800 <= ord(ch) <= 0xDFFF for ch in value)
    if isinstance(value, list):
        return all(_held(item, depth + 1) for item in value)
    if isinstance(value, dict):
        return all(_held(k, depth + 1) and _held(v, depth + 1) for k, v in value.items())
    return False


def ijson(data: bytes) -> Any:
    """One I-JSON text: UTF-8, no repeated member, exact integers only, no lone surrogate,
    nesting at most ``MAX_DEPTH`` deep. ValueError otherwise."""
    try:
        text = data.decode("utf-8")
        value = strictjson.loads(text, parse_float=_refuse_float)
    except (UnicodeDecodeError, strictjson.NotStrictJson) as exc:
        raise ValueError(str(exc)) from None
    if not _held(value):
        raise ValueError("outside the I-JSON profile")
    return value


def _b64(text: Any) -> bytes:
    """Standard base64 with padding, in its one canonical spelling."""
    if not isinstance(text, str) or not _B64.fullmatch(text) or len(text) % 4:
        raise ValueError("not base64")
    try:
        raw = base64.b64decode(text, validate=True)
    except binascii.Error:
        raise ValueError("not base64") from None
    if base64.b64encode(raw).decode("ascii") != text:
        raise ValueError("not canonical base64")
    return raw


def _int(value: Any, low: int = 1) -> TypeGuard[int]:
    return type(value) is int and low <= value <= MAX_EXACT


_EPOCH = datetime(1970, 1, 1, tzinfo=UTC)
_MICROSECOND = timedelta(microseconds=1)
MICROS = 1_000_000


def _micros(moment: datetime) -> int:
    """An instant as whole microseconds from the Unix epoch. Every time the replay compares is
    an exact integer, so a bound up to 2^53 - 1 seconds added to any instant of years 1 to 9999
    is plain integer arithmetic and never leaves a calendar or a C integer."""
    return (moment - _EPOCH) // _MICROSECOND


def _when(text: str) -> int:
    """A ``recorded_at`` instant in microseconds; ValueError when it names no calendar instant."""
    return _micros(datetime.strptime(text, "%Y-%m-%dT%H:%M:%S.%fZ").replace(tzinfo=UTC))


def _list_when(text: str) -> int:
    """A list's ``issuedAt`` in microseconds; ValueError when it names no calendar instant."""
    return _micros(datetime.strptime(text, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=UTC))


# ---- the list chain ----------------------------------------------------------------------------


@dataclass(frozen=True)
class ListState:
    """The chain as of one list: its digest, issue time (microseconds from the epoch), every
    (kind, id) it and the earlier lists revoked, and the delta it added."""

    seq: int
    digest: str
    issued: int
    revoked: frozenset[tuple[str, str]]
    delta: frozenset[tuple[str, str]]


def _shape(why: str) -> Refused:
    return Refused("revocation_list_shape", why)


def _list_time(value: Any, what: str) -> str:
    if not isinstance(value, str) or not _LIST_TIME.fullmatch(value):
        raise _shape(f"{what}_not_a_utc_second")
    try:
        _list_when(value)
    except ValueError:
        raise _shape(f"{what}_not_a_calendar_instant") from None
    return value


def _raw_key(value: Any, what: str) -> bytes:
    try:
        raw = _b64(value)
    except ValueError:
        raise _shape(f"{what}_not_base64") from None
    if len(raw) != 32:
        raise _shape(f"{what}_not_an_ed25519_key")
    return raw


def id_holds(kind: str, ident: Any) -> bool:
    """Whether an id is in the one form its list kind holds: 64 lowercase hex for a grant, key
    or permit, a key thumbprint for an idp-key, and 1 to 512 printable ASCII without a space
    for the others. A list can revoke only an id in its kind's form, so a call's subject
    outside that form could never meet a revocation and is refused as malformed."""
    form = (
        _HEX64
        if kind in ("grant", "key", "permit")
        else _THUMBPRINT
        if kind == "idp-key"
        else _IDENT
    )
    return isinstance(ident, str) and form.fullmatch(ident) is not None


def _list_entry(entry: Any) -> tuple[str, str]:
    if not isinstance(entry, dict):
        raise _shape("entry_not_an_object")
    members = set(entry)
    if not {"kind", "id", "revokedAt"} <= members or not members <= {
        "kind",
        "id",
        "revokedAt",
        "reason",
        "successor",
    }:
        raise _shape("entry_members")
    kind, ident = entry["kind"], entry["id"]
    if kind not in LIST_KINDS:
        raise _shape("entry_kind_unknown")
    if not id_holds(kind, ident):
        raise _shape(f"entry_id_form:{kind}")
    _list_time(entry["revokedAt"], "revokedAt")
    if "reason" in entry and not isinstance(entry["reason"], str):
        raise _shape("entry_reason_not_text")
    if "successor" in entry:
        if kind != "key":
            raise _shape("successor_on_non_key_entry")
        _raw_key(entry["successor"], "successor")
    return kind, ident


def _list_body(body: Any) -> None:
    members = {"type", "listId", "seq", "previous", "issuedAt", "issuerKey", "entries"}
    if not isinstance(body, dict) or set(body) != members:
        raise _shape("body_members")
    if not same_identifier(body["type"], LIST_TYPE):
        raise _shape("type")
    if not isinstance(body["listId"], str) or not _IDENT.fullmatch(body["listId"]):
        raise _shape("list_id_form")
    if not _int(body["seq"]):
        raise _shape("seq_not_a_positive_exact_integer")
    previous = body["previous"]
    if (body["seq"] == 1) != (previous is None) or (
        previous is not None and not (isinstance(previous, str) and _DIGEST.fullmatch(previous))
    ):
        raise _shape("previous_form")
    _list_time(body["issuedAt"], "issuedAt")
    _raw_key(body["issuerKey"], "issuerKey")
    if not isinstance(body["entries"], list):
        raise _shape("entries_not_a_list")
    order = [_list_entry(e) for e in body["entries"]]
    if any(a >= b for a, b in zip(order, order[1:], strict=False)):
        raise _shape("entries_not_strictly_ascending")


def list_digest(body: Mapping[str, Any]) -> str:
    return "sha256:" + sha256_hex(jcs(dict(body)))


def fold(lists: Any, roots: Iterable[str]) -> dict[int, ListState]:  # noqa: C901
    """Every list of a signed delta chain folded from seq 1 under the pinned root key ids, by
    seq; Refused with the first defect."""
    if not isinstance(lists, list):
        raise _shape("chain_not_a_list")

    def seq_of(signed: Any) -> int:
        body = signed.get("body") if isinstance(signed, dict) else None
        seq = body.get("seq") if isinstance(body, dict) else None
        return seq if type(seq) is int else 0

    held: set[str] = set(roots)
    states: dict[int, ListState] = {}
    list_id: str | None = None
    seq, head, issued = 0, None, None
    revoked: frozenset[tuple[str, str]] = frozenset()
    for signed in sorted(lists, key=seq_of):
        if not isinstance(signed, dict) or set(signed) != {"body", "sig"}:
            raise _shape("signed_list_members")
        body = signed["body"]
        _list_body(body)
        issuer = _b64(body["issuerKey"])
        if key_id(issuer) not in held:
            raise Refused("revocation_list_signer_not_a_root")
        try:
            sig = _b64(signed["sig"])
        except ValueError:
            raise Refused("revocation_list_signature_unverified") from None
        if len(sig) != 64 or not _ed25519(issuer, LIST_DOMAIN + jcs(body), sig):
            raise Refused("revocation_list_signature_unverified")
        if list_id is not None and body["listId"] != list_id:
            raise Refused("revocation_list_other_chain")
        if body["seq"] <= seq:
            raise Refused("revocation_list_rollback", f"{body['seq']}<={seq}")
        if body["seq"] > seq + 1:
            raise Refused("revocation_list_gap", f"{body['seq']}>{seq + 1}")
        if body["previous"] != head:
            raise Refused("revocation_list_previous_mismatch")
        if issued is not None and body["issuedAt"] < issued:
            raise Refused("revocation_list_time_reversed")
        delta = {(e["kind"], e["id"]): e for e in body["entries"]}
        if any(e["revokedAt"] > body["issuedAt"] for e in delta.values()):
            raise Refused("revocation_entry_from_future")
        for pair in delta:
            if pair in revoked:
                raise Refused("revocation_entry_repeated", f"{pair[0]}:{pair[1][:12]}")
        revoked_keys = {ident for kind, ident in delta if kind == "key"}
        successors = {
            key_id(_b64(e["successor"]))
            for (kind, ident), e in delta.items()
            if kind == "key" and ident in held and "successor" in e
        }
        successors = {kid for kid in successors if ("key", kid) not in revoked}
        held = (held | successors) - revoked_keys
        list_id, seq, issued = body["listId"], body["seq"], body["issuedAt"]
        head = list_digest(body)
        revoked = revoked | frozenset(delta)
        states[seq] = ListState(seq, head, _list_when(issued), revoked, frozenset(delta))
    return states


# ---- the journal -------------------------------------------------------------------------------


@dataclass
class Line:
    """One journal line read whole: its place, its bytes' digest, its signer, its statement
    subject (name and SHA-256 digest) and its record."""

    index: int
    sha: str
    signer: str
    subject: str
    subject_digest: str
    predicate: dict[str, Any]

    @property
    def kind(self) -> str:
        return str(self.predicate["record_kind"])


@dataclass
class Decision:
    line: Line
    action_id: str | None
    forwarded: bool
    verdict: str
    block: str  # "none", "refusal" or "admitted"
    list_seq: int | None = None
    list_digest: str | None = None
    subjects: frozenset[tuple[str, str]] | None = None
    agents: tuple[str, ...] | None = None


@dataclass
class Outcome:
    line: Line
    bound: str
    released: bool
    committed: tuple[int, str] | None
    in_flight: bool
    before_release: int | None


@dataclass
class Record:
    line: Line
    seq: int
    digest: str
    label: str
    named: frozenset[str]


@dataclass
class Journal:
    """The lines read whole, in journal order. ``set_aside`` is the index of the last judged
    line when the reader cannot read it (a crash-torn write a restarted writer terminated):
    the faces run over the lines before it. ``cut`` is set only under a variant that sets
    aside every line from an unjudgeable line on."""

    sealed: bool
    lines: list[Line]
    decisions: dict[str, Decision] = field(default_factory=dict)
    outcomes: list[Outcome] = field(default_factory=list)
    records: list[Record] = field(default_factory=list)
    set_aside: int | None = None
    cut: int | None = None


def _before(journal: Journal, cut: int) -> Journal:
    """The journal of the lines before ``cut``, for the variants that set aside a suffix."""
    return Journal(
        journal.sealed,
        [line for line in journal.lines if line.index < cut],
        {sha: d for sha, d in journal.decisions.items() if d.line.index < cut},
        [o for o in journal.outcomes if o.line.index < cut],
        [r for r in journal.records if r.line.index < cut],
    )


def _malformed(member: str) -> Refused:
    return Refused("record_malformed", member)


def _read_line(  # noqa: C901
    raw: bytes, index: int, keys: Mapping[str, bytes], variant: frozenset[str]
) -> tuple[Line, str]:
    """One journal line read in the refusal order of the published document."""
    if len(raw) > MAX_LINE_BYTES:
        raise Refused("record_unreadable", f"line {index + 1} is over 1 MiB")
    try:
        envelope = ijson(raw)
    except ValueError as exc:
        raise Refused("record_unreadable", f"line {index + 1}: {exc}") from None
    if (
        not isinstance(envelope, dict)
        or set(envelope) != {"payload", "payloadType", "signatures"}
        or envelope["payloadType"] != PAYLOAD_TYPE
        or not isinstance(envelope["signatures"], list)
        or len(envelope["signatures"]) != 1
        or not isinstance(envelope["signatures"][0], dict)
        or set(envelope["signatures"][0]) != {"keyid", "sig"}
    ):
        raise Refused(
            "record_signature_unverified", f"line {index + 1} is not one signed DSSE envelope"
        )
    try:
        payload = _b64(envelope["payload"])
        sig = _b64(envelope["signatures"][0]["sig"])
    except ValueError:
        raise Refused("record_signature_unverified", f"line {index + 1}") from None
    message = pae(PAYLOAD_TYPE, payload)
    signer = next(
        (kid for kid, public in keys.items() if len(sig) == 64 and _ed25519(public, message, sig)),
        None,
    )
    if signer is None:
        raise Refused("record_signature_unverified", f"line {index + 1}")
    try:
        statement = ijson(payload)
        canonical = jcs(statement) == payload
    except (ValueError, TypeError):
        raise _malformed("payload") from None
    if not canonical:
        raise _malformed("payload")
    if (
        not isinstance(statement, dict)
        or set(statement) != {"_type", "subject", "predicateType", "predicate"}
        or statement["_type"] != STATEMENT_TYPE
        or not isinstance(statement["subject"], list)
        or len(statement["subject"]) != 1
        or not isinstance(statement["subject"][0], dict)
        or set(statement["subject"][0]) != {"name", "digest"}
        or not isinstance(statement["subject"][0]["name"], str)
        or not isinstance(statement["subject"][0]["digest"], dict)
        or set(statement["subject"][0]["digest"]) != {"sha256"}
        or not isinstance(statement["subject"][0]["digest"]["sha256"], str)
        or not _HEX64.fullmatch(statement["subject"][0]["digest"]["sha256"])
        or not isinstance(statement["predicate"], dict)
    ):
        raise _malformed("statement")
    kind = statement["predicateType"]
    if not (
        "unpublished-type-accepted" in variant and isinstance(kind, str) and kind.startswith("urn:")
    ):
        if not (same_identifier(kind, TYPE_CLEAR) or same_identifier(kind, TYPE_SEALED)):
            raise Refused("predicate_type_unpublished", f"line {index + 1}")
    subject = statement["subject"][0]
    line = Line(
        index,
        sha256_hex(raw),
        signer,
        subject["name"],
        subject["digest"]["sha256"],
        statement["predicate"],
    )
    return line, str(kind)


def _structure(line: Line, expected_sequence: int, previous: str) -> None:  # noqa: C901
    p = line.predicate
    for member in ("contract_version", "tenant_id"):
        if not isinstance(p.get(member), str):
            raise _malformed(member)
    if not _int(p.get("sequence")):
        raise _malformed("sequence")
    if not isinstance(p.get("previous_record_sha256"), str) or not _HEX64.fullmatch(
        p["previous_record_sha256"]
    ):
        raise _malformed("previous_record_sha256")
    recorded = p.get("recorded_at")
    if not isinstance(recorded, str) or not _RECORDED_AT.fullmatch(recorded):
        raise _malformed("recorded_at")
    try:
        _when(recorded)
    except ValueError:
        raise _malformed("recorded_at") from None
    if "signing_window" in p and not isinstance(p["signing_window"], dict):
        raise _malformed("signing_window")
    if not isinstance(p.get("record_kind"), str):
        raise _malformed("record_kind")
    if p["sequence"] != expected_sequence:
        raise Refused("chain_seq_gap", f"sequence {p['sequence']} where {expected_sequence} stands")
    if p["previous_record_sha256"] != previous:
        raise Refused("chain_broken", f"sequence {p['sequence']}")
    if p["record_kind"] not in RECORD_KINDS:
        raise Refused("record_kind_unknown", p["record_kind"])


def _subjects(
    value: Any, member: str, variant: frozenset[str]
) -> tuple[frozenset[tuple[str, str]], tuple[str, ...]]:
    """A call's subjects: every member an array of ids, each in the form its list kind holds."""
    if not isinstance(value, dict) or set(value) != set(SUBJECT_KINDS):
        raise _malformed(member)
    pairs: set[tuple[str, str]] = set()
    for name, kind in SUBJECT_KINDS.items():
        ids = value[name]
        if not isinstance(ids, list) or not all(isinstance(i, str) for i in ids):
            raise _malformed(member)
        if "subject-id-any-string" not in variant and not all(id_holds(kind, i) for i in ids):
            raise _malformed(member)
        pairs.update((kind, i) for i in ids)
    return frozenset(pairs), tuple(value["agents"])


def _subject_is(line: Line, digest: str, variant: frozenset[str], name: str | None = None) -> None:
    """The statement subject names what the record is about: its digest, and its name when
    the clear form names the call."""
    if "statement-subject-unread" in variant:
        return
    if line.subject_digest != digest or (name is not None and line.subject != name):
        raise _malformed("subject")


SEALED_SUBJECT_PREFIX = "probity-record/"


def _sealed_subject(line: Line, erasure: Mapping[str, Any], variant: frozenset[str]) -> None:
    """A sealed line's subject names its own leaf (``probity-record/<leaf>``); an outcome
    carries its decision's leaf, so the name also says which call it is about."""
    if "statement-subject-unread" in variant:
        return
    if line.subject != SEALED_SUBJECT_PREFIX + str(erasure["leaf"]):
        raise _malformed("subject")


def _erasure(line: Line) -> dict[str, Any]:
    block = line.predicate.get("erasure")
    if (
        not isinstance(block, dict)
        or block.get("format") != ENVELOPE_FORMAT
        or not isinstance(block.get("leaf"), str)
        or not _HEX32.fullmatch(block["leaf"])
        or not isinstance(block.get("commitments"), dict)
        or not all(
            isinstance(v, str) and _HEX64.fullmatch(v) for v in block["commitments"].values()
        )
        or not isinstance(block.get("classes"), dict)
    ):
        raise _malformed("erasure")
    return block


def _nest(predicate: dict[str, Any]) -> dict[str, Any]:
    """The sealed form keeps a member of a split object under its dotted path
    (``revocation.list_seq``); read it as the clear form nests it."""
    out: dict[str, Any] = {}
    for key, value in predicate.items():
        head, dot, rest = key.partition(".")
        if not dot or key == "erasure":
            if head in out:
                raise _malformed(head or "predicate")
            out[key] = value
            continue
        node = out.setdefault(head, {})
        if not isinstance(node, dict) or rest in node or "." in rest:
            raise _malformed(head or "predicate")
        node[rest] = value
    return out


def _read_decision(line: Line, sealed: bool, variant: frozenset[str]) -> Decision:  # noqa: C901
    p = line.predicate
    if not isinstance(p.get("forwarded"), bool):
        raise _malformed("forwarded")
    if not isinstance(p.get("verdict"), str):
        raise _malformed("verdict")
    if sealed:
        commitments = _erasure(line)["commitments"]
        if "intent" not in commitments:
            raise _malformed("erasure")
    else:
        intent = p.get("intent")
        if not isinstance(intent, dict) or not isinstance(intent.get("action_id"), str):
            raise _malformed("intent")
        _subject_is(line, sha256_hex(jcs(intent)), variant, intent["action_id"])
    block = p.get("revocation")
    decision = Decision(
        line, None if sealed else line.subject, p["forwarded"], p["verdict"], "none"
    )
    if block is None:
        return decision
    if not isinstance(block, dict):
        raise _malformed("revocation")
    if "refusal" in block:
        if not isinstance(block["refusal"], str):
            raise _malformed("revocation.refusal")
        decision.block = "refusal"
        return decision
    if not _int(block.get("list_seq")):
        raise _malformed("revocation.list_seq")
    if not isinstance(block.get("list_digest"), str) or not _DIGEST.fullmatch(block["list_digest"]):
        raise _malformed("revocation.list_digest")
    if not isinstance(block.get("effect"), str):
        raise _malformed("revocation.effect")
    decision.block, decision.list_seq, decision.list_digest = (
        "admitted",
        block["list_seq"],
        block["list_digest"],
    )
    if sealed:
        if "subjects" in block or "revocation.subjects" not in _erasure(line)["commitments"]:
            raise _malformed("revocation.subjects")
    else:
        decision.subjects, decision.agents = _subjects(
            block.get("subjects"), "revocation.subjects", variant
        )
    return decision


def _read_outcome(line: Line, sealed: bool, variant: frozenset[str]) -> Outcome:  # noqa: C901
    p = line.predicate
    bound = p.get("decision_record_sha256")
    if not isinstance(bound, str) or not _HEX64.fullmatch(bound):
        raise _malformed("decision_record_sha256")
    if not sealed:
        _subject_is(line, bound, variant)
    if not isinstance(p.get("effect_knowledge"), str):
        raise _malformed("effect_knowledge")
    if not isinstance(p.get("released"), bool):
        raise _malformed("released")
    committed: tuple[int, str] | None = None
    if "committed_under" in p:
        cu = p["committed_under"]
        if (
            not p["released"]
            or not isinstance(cu, dict)
            or set(cu) != {"list_seq", "list_digest"}
            or not _int(cu["list_seq"])
            or not isinstance(cu["list_digest"], str)
            or not _DIGEST.fullmatch(cu["list_digest"])
        ):
            raise _malformed("committed_under")
        committed = (cu["list_seq"], cu["list_digest"])
    in_flight, before = False, None
    block = p.get("revocation")
    if block is not None:
        if not isinstance(block, dict):
            raise _malformed("revocation")
        if "before_release" in block:
            if p["released"]:
                raise _malformed("revocation.before_release")
            if block.get("before_release") is not True or not _int(block.get("list_seq")):
                raise _malformed("revocation.before_release")
            before = block["list_seq"]
        elif block.get("in_flight") is True:
            if (
                not isinstance(block.get("state"), str)
                or not isinstance(block.get("effect"), str)
                or not _int(block.get("list_seq"), 0)
            ):
                raise _malformed("revocation.in_flight")
            in_flight = True
        else:
            raise _malformed("revocation")
    return Outcome(line, bound, p["released"], committed, in_flight, before)


def _read_record(line: Line, variant: frozenset[str]) -> Record:
    p = line.predicate
    if not _int(p.get("list_seq")):
        raise _malformed("list_seq")
    if not isinstance(p.get("list_digest"), str) or not _DIGEST.fullmatch(p["list_digest"]):
        raise _malformed("list_digest")
    _subject_is(line, p["list_digest"][len("sha256:") :], variant)
    if p.get("label") not in (PENDING, INSTALLED):
        raise _malformed("label")
    if not isinstance(p.get("effect"), str):
        raise _malformed("effect")
    named = p.get("revoked_in_flight")
    if not isinstance(named, list) or not all(isinstance(n, str) for n in named):
        raise _malformed("revoked_in_flight")
    return Record(line, p["list_seq"], p["list_digest"], p["label"], frozenset(named))


def read_journal(  # noqa: C901
    raw_lines: list[bytes], keys: Mapping[str, bytes], variant: frozenset[str]
) -> Journal:
    """Every judged line read whole, in journal order; Refused with the first defect. An
    unreadable line that is not the last judged line is ``record_unreadable_within_chain``
    (deny) whether or not the next line links to its bytes: a writer that restarts after a
    torn write removes the torn bytes before it appends. The last judged line, unreadable,
    is set aside like a torn tail (``Journal.set_aside``)."""
    lines: list[Line] = []
    previous, form, tenant = GENESIS, None, None
    journal = Journal(sealed=False, lines=lines)
    last = len(raw_lines) - 1
    for index, raw in enumerate(raw_lines):
        try:
            line, kind = _read_line(raw, index, keys, variant)
        except Refused as exc:
            if exc.code != "record_unreadable" or "unjudged-line-refuses" in variant:
                raise
            if index == last:
                journal.set_aside = index
                break
            if "unreadable-line-set-aside" not in variant:
                raise Refused("record_unreadable_within_chain", f"line {index + 1}") from None
            journal.cut = index if journal.cut is None else journal.cut
            previous = sha256_hex(raw)
            continue
        if "unpublished-type-accepted" in variant and kind.startswith("urn:"):
            kind = TYPE_SEALED if kind.endswith(":v2") else TYPE_CLEAR
        sealed = same_identifier(kind, TYPE_SEALED)
        if form is None:
            form, journal.sealed = sealed, sealed
        elif form != sealed:
            raise Refused("journal_mixed", f"line {index + 1} changes the form")
        _structure(line, index + 1, previous)
        if tenant is not None and line.predicate["tenant_id"] != tenant:
            raise Refused("journal_mixed", f"line {index + 1} names another tenant")
        tenant = line.predicate["tenant_id"]
        if sealed:
            _sealed_subject(line, _erasure(line), variant)
            line.predicate = _nest(line.predicate)
        elif "erasure" in line.predicate:
            raise _malformed("erasure")
        if line.kind == "decision":
            journal.decisions[line.sha] = _read_decision(line, sealed, variant)
        elif line.kind == "outcome":
            journal.outcomes.append(_read_outcome(line, sealed, variant))
        elif line.kind == "revocation":
            journal.records.append(_read_record(line, variant))
        lines.append(line)
        previous = sha256_hex(raw)
    return journal


# ---- trust and disclosures ---------------------------------------------------------------------


@dataclass(frozen=True)
class Trust:
    keys: dict[str, bytes]
    roots: tuple[str, ...]
    max_apply: int
    head: tuple[int, str] | None


def read_trust(value: Any, variant: frozenset[str]) -> Trust:  # noqa: C901
    if not isinstance(value, dict) or not set(value) <= {
        "journalKeys",
        "revocationRoots",
        "maxApplySeconds",
        "journalHead",
    }:
        raise Refused("trust_malformed", "members")
    keys: dict[str, bytes] = {}
    raw_keys = value.get("journalKeys")
    if not isinstance(raw_keys, list) or not raw_keys:
        raise Refused("trust_malformed", "journalKeys")
    for text in raw_keys:
        try:
            public = _b64(text)
        except ValueError:
            raise Refused("trust_malformed", "journalKeys") from None
        if len(public) != 32:
            raise Refused("trust_malformed", "journalKeys")
        keys[key_id(public)] = public
    roots = value.get("revocationRoots")
    if (
        not isinstance(roots, list)
        or not roots
        or not all(isinstance(r, str) and _HEX64.fullmatch(r) for r in roots)
    ):
        raise Refused("trust_malformed", "revocationRoots")
    bound = value.get("maxApplySeconds")
    if _int(bound):
        max_apply = bound
    elif "apply-bound-defaulted" in variant and (bound is None or isinstance(bound, bool)):
        max_apply = 300
    else:
        raise Refused("trust_malformed", "maxApplySeconds")
    head = None
    if "journalHead" in value:
        pinned = value["journalHead"]
        if (
            not isinstance(pinned, dict)
            or set(pinned) != {"count", "sha256"}
            or not _int(pinned["count"])
            or not isinstance(pinned["sha256"], str)
            or not _HEX64.fullmatch(pinned["sha256"])
        ):
            raise Refused("trust_malformed", "journalHead")
        head = (pinned["count"], pinned["sha256"])
    return Trust(keys, tuple(roots), max_apply, head)


def disclosure_holds(block: Mapping[str, Any], disclosure: Mapping[str, Any]) -> bool:
    """Whether one disclosure ``{leaf, path, value, fieldKey}`` opens the commitment the sealed
    line carries for its path: HMAC-SHA256 under the field key over the value's JCS bytes."""
    if disclosure.get("leaf") != block.get("leaf"):
        return False
    want = block.get("commitments", {}).get(disclosure.get("path"))
    key = disclosure.get("fieldKey")
    if not isinstance(want, str) or not isinstance(key, str) or not _HEX64.fullmatch(key):
        return False
    try:
        got = hmac.new(bytes.fromhex(key), jcs(disclosure["value"]), hashlib.sha256).hexdigest()
    except (KeyError, TypeError, ValueError):
        return False
    return hmac.compare_digest(got, want)


def apply_disclosures(journal: Journal, opened: Any, variant: frozenset[str]) -> None:
    """Fill each sealed decision's subjects and action id from the disclosures that open them."""
    if not isinstance(opened, dict):
        raise Refused("opened_subjects_not_committed", "opened.json is not an object")
    for sha, disclosures in opened.items():
        decision = journal.decisions.get(sha)
        if decision is None or not journal.sealed or not isinstance(disclosures, list):
            raise Refused("opened_subjects_not_committed", f"{sha[:12]} names no sealed decision")
        block = decision.line.predicate["erasure"]
        for disclosure in disclosures:
            if (
                not isinstance(disclosure, dict)
                or set(disclosure) != {"leaf", "path", "value", "fieldKey"}
                or disclosure["path"] not in ("revocation.subjects", "intent")
            ):
                raise Refused("opened_subjects_not_committed", f"{sha[:12]}: not a disclosure")
            if "disclosure-taken-on-trust" not in variant and not disclosure_holds(
                block, disclosure
            ):
                raise Refused("opened_subjects_not_committed", f"{sha[:12]}: {disclosure['path']}")
            if disclosure["path"] == "intent":
                value = disclosure["value"]
                if not isinstance(value, dict) or not isinstance(value.get("action_id"), str):
                    raise _malformed("intent")
                decision.action_id = value["action_id"]
            elif decision.block == "admitted":
                decision.subjects, decision.agents = _subjects(
                    disclosure["value"], "revocation.subjects", variant
                )


# ---- the faces ---------------------------------------------------------------------------------


@dataclass
class Faces:
    failures: list[tuple[int, int, int, str]] = field(default_factory=list)
    unchecked: set[str] = field(default_factory=set)
    applicable: set[str] = field(default_factory=set)

    def fail(
        self, line: Line, face: str, code: str, skip: frozenset[str], order: tuple[str, ...]
    ) -> None:
        if code not in skip:
            self.failures.append(
                (line.index, order.index(face), FACE_CODES[face].index(code), code)
            )

    def status(self, face: str) -> str:
        if any(code in FACE_CODES[face] for *_, code in self.failures):
            return "failed"
        if face in self.unchecked:
            return "not_checked"
        if face == "agent_subject" and face not in self.applicable:
            return "not_applicable"
        return "verified"


def _ordered(journal: Journal, variant: frozenset[str]) -> list[Line]:
    if "order-by-recorded-at" not in variant:
        return journal.lines
    return sorted(journal.lines, key=lambda line: (str(line.predicate["recorded_at"]), line.index))


Revoked = frozenset[tuple[str, str]]
_EMPTY: Revoked = frozenset()


class _Replay:
    """One replay of a read journal: the line order, B and I at each line, a method per face."""

    def __init__(
        self,
        journal: Journal,
        chain: dict[int, ListState],
        trust: Trust,
        skip: frozenset[str],
        variant: frozenset[str],
    ) -> None:
        self.journal, self.chain, self.trust, self.skip, self.variant = (
            journal,
            chain,
            trust,
            skip,
            variant,
        )
        order: tuple[str, ...] = FACE_ORDER
        if "currency-after-admission" in variant:
            swap = {"admission": "currency", "currency": "admission"}
            order = tuple(swap.get(f, f) for f in order)
        self.order = order
        self.faces = Faces()
        self.lines = _ordered(journal, variant)
        self.rank = {line.index: rank for rank, line in enumerate(self.lines)}
        self.records = sorted(journal.records, key=lambda r: self.pos(r.line))
        self.decisions = sorted(journal.decisions.values(), key=lambda d: self.pos(d.line))
        self.bound: dict[int, Decision] = {}
        self.first_outcome: dict[str, Outcome] = {}
        self.head = max(chain, default=0)

    def pos(self, line: Line) -> int:
        return self.rank[line.index]

    def on(self, variant: str) -> bool:
        return variant in self.variant

    def state(self, seq: int, face: str) -> Revoked:
        """What list ``seq`` revokes, read for ``face``. A list beyond the chain's head is read
        as its known lower bound, the head's set: the fold is cumulative and never re-adds an
        entry, so any list the chain may later hold at that seq revokes a superset of it. A
        check that fails on the lower bound fails on every such list; one that passes is not
        established, so the read marks ``face`` not checked (a failure still reports failed)."""
        if seq == 0:
            return _EMPTY
        if seq in self.chain:
            return self.chain[seq].revoked
        if self.on("unknown-list-read-as-empty"):
            return _EMPTY
        self.unknown(face)
        return self.chain[self.head].revoked if self.head else _EMPTY

    def unknown(self, face: str) -> None:
        """A check of ``face`` read a list beyond the chain's head and did not fail."""
        if not self.on("unknown-list-verified"):
            self.faces.unchecked.add(face)

    def newest(self, at: int, labels: tuple[str, ...]) -> int:
        """The newest list with a record of one of ``labels`` before ``at``; 0 for none."""
        seqs = [r.seq for r in self.records if self.pos(r.line) < at and r.label in labels]
        return max(seqs) if seqs else 0

    def fenced(self, at: int) -> Revoked:
        """B: the subjects revoked by the newest list with a record before ``at``."""
        labels = (INSTALLED,) if self.on("subjects-fenced-from-install") else (PENDING, INSTALLED)
        return self.state(self.newest(at, labels), "admission")

    def journalled(self, seq: int, at: int) -> bool:
        if self.on("missing-record-is-no-list"):
            return True
        if self.on("record-anywhere-journals"):
            return any(r.seq == seq for r in self.records)
        return any(r.seq == seq and self.pos(r.line) < at for r in self.records)

    def fail(self, line: Line, face: str, code: str) -> None:
        self.faces.fail(replace(line, index=self.pos(line)), face, code, self.skip, self.order)

    def overdue(self, line: Line) -> int:
        """The newest list whose apply deadline (``issuedAt`` plus ``maxApplySeconds``) is
        earlier than the line's ``recorded_at``; 0 for none. A gateway that writes the line
        has had that list for longer than the bound allows, whether or not it journalled it."""
        when = _when(str(line.predicate["recorded_at"]))
        apply_micros = self.trust.max_apply * MICROS
        late = [seq for seq, listed in self.chain.items() if when > listed.issued + apply_micros]
        return max(late, default=0)

    def forward(self, d: Decision) -> bool:
        if self.on("refusals-are-forwards") and d.block == "refusal":
            return True
        if self.on("exemption-by-verdict"):
            return d.verdict == "allow" and d.block == "admitted"
        return d.forwarded and d.block == "admitted"

    def subjects(self, d: Decision, face: str) -> Revoked | None:
        """The call's subjects, or None (``face`` not checked) when sealed and unopened."""
        if d.subjects is None and self.on("sealed-subjects-empty"):
            return _EMPTY
        if d.subjects is None:
            self.faces.unchecked.add(face)
        return d.subjects

    # ---- faces ---------------------------------------------------------------------------------

    def _binding_of(self, o: Outcome) -> Decision | None:
        if self.on("outcome-bound-by-action-id"):
            return next(
                (
                    x
                    for x in self.decisions
                    if self.pos(x.line) < self.pos(o.line) and x.line.subject == o.line.subject
                ),
                None,
            )
        d = self.journal.decisions.get(o.bound)
        return d if d is not None and self.pos(d.line) < self.pos(o.line) else None

    def _unbound(self, o: Outcome, d: Decision | None, seen: set[str]) -> bool:
        """Whether the outcome fails to bind ``d``, the decision its digest names; a failure is
        recorded with its code."""
        if self.on("outcome-binding-unjudged"):
            return False
        if d is None:
            self.fail(o.line, "outcome_binding", "outcome_unbound")
        elif d.line.subject != o.line.subject and not self.on("outcome-subject-unjudged"):
            self.fail(o.line, "outcome_binding", "outcome_names_another_call")
        elif not d.forwarded:
            self.fail(o.line, "outcome_binding", "outcome_without_forward")
        elif d.line.sha in seen:
            self.fail(o.line, "outcome_binding", "outcome_repeated")
        else:
            return False
        return True

    def outcome_binding(self) -> None:
        """An outcome binds the earlier decision line its digest names, and only when its
        statement subject names the same call: in the clear form the action id, in the sealed
        form the record the decision's subject names."""
        seen: set[str] = set()
        for o in sorted(self.journal.outcomes, key=lambda o: self.pos(o.line)):
            d = self._binding_of(o)
            if self._unbound(o, d, seen) or d is None:
                continue
            seen.add(d.line.sha)
            self.bound[o.line.index] = d
            self.first_outcome.setdefault(d.line.sha, o)

    def signer_key(self) -> None:
        if self.on("signer-key-unjudged"):
            return
        labels = (PENDING, INSTALLED) if self.on("signer-key-from-begin") else (INSTALLED,)
        for line in self.lines:
            key = ("key", line.signer)
            installed = key in self.state(self.newest(self.pos(line), labels), "signer_key")
            due = not self.on("signer-key-installed-only") and key in self.state(
                self.overdue(line), "signer_key"
            )
            if installed or due:
                self.fail(line, "signer_key", "signer_key_revoked")

    def _named_list(self, line: Line, seq: int, digest: str | None) -> None:
        """A list a forward or commit names: the chain's digest, and a record of it before. The
        digest of a list beyond the chain's head is unknown, so it is never failed there."""
        if seq not in self.chain:
            self.unknown("currency")
        elif not self.on("committed-digest-unjudged") and self.chain[seq].digest != digest:
            self.fail(line, "currency", "list_digest_not_in_chain")
        if not self.journalled(seq, self.pos(line)):
            self.fail(line, "currency", "list_not_journalled")

    def currency(self) -> None:
        for d in self.decisions:
            if not self.forward(d) or d.list_seq is None:
                continue
            self._named_list(d.line, d.list_seq, d.list_digest)
            if self.on("admission-seq-against-install") and d.list_seq < self.newest(
                self.pos(d.line), (INSTALLED,)
            ):
                self.fail(d.line, "currency", "committed_under_superseded_list")
        for o in self.journal.outcomes:
            bound = self.bound.get(o.line.index)
            if bound is not None and o.released and self.forward(bound):
                self._committed(o, bound)

    def _committed(self, o: Outcome, d: Decision) -> None:
        """A released forward's committed_under: a list the chain and the journal hold, no older
        than the list installed at its decision, and revoking none of its subjects."""
        if self.on("committed-under-ignored"):
            return
        if o.committed is None:
            if not self.on("released-without-commit-skipped"):
                raise _malformed("committed_under")
            return
        seq, digest = o.committed
        self._named_list(o.line, seq, digest)
        labels = (PENDING, INSTALLED) if self.on("currency-from-begin") else (INSTALLED,)
        if seq < self.newest(self.pos(d.line), labels):
            self.fail(o.line, "currency", "committed_under_superseded_list")
        if not self.on("revoking-list-unjudged"):
            subs = self.subjects(d, "currency")
            if subs is not None and subs & self.state(seq, "currency"):
                self.fail(o.line, "currency", "committed_under_revoking_list")

    def admission(self) -> None:
        for d in self.decisions:
            if not self.forward(d):
                continue
            subs = self.subjects(d, "admission")
            if subs is None or not subs & self.fenced(self.pos(d.line)):
                continue
            held = self.first_outcome.get(d.line.sha)
            if held is not None and not held.released and not self.on("held-forward-not-exempt"):
                continue
            self.fail(d.line, "admission", "forwarded_after_revocation")
        self._release_refusals()

    def _release_refusals(self) -> None:
        """An outcome's before_release list: a pending record of it before the outcome, and a
        fold that revokes a subject of the call."""
        if self.on("before-release-on-trust"):
            return
        for o in self.journal.outcomes:
            bound = self.bound.get(o.line.index)
            if bound is None or o.before_release is None:
                continue
            subs = self.subjects(bound, "admission")
            if subs is None:
                continue
            begun = any(
                r.seq == o.before_release
                and r.label == PENDING
                and self.pos(r.line) < self.pos(o.line)
                for r in self.records
            )
            if not begun:
                self.fail(o.line, "admission", "release_refusal_unfounded")
            elif o.before_release not in self.chain and not self.on("unknown-list-read-as-empty"):
                self.unknown("admission")  # a larger list may found it: never failed here
            elif not subs & self.state(o.before_release, "admission"):
                self.fail(o.line, "admission", "release_refusal_unfounded")

    def _owed(self, r: Record) -> set[str]:
        """The action ids a begin must name: forwards before it, without an earlier outcome, of a
        subject its list revokes."""
        b = self.pos(r.line)
        owed: set[str] = set()
        for d in self.decisions:
            if not self.forward(d) or self.pos(d.line) >= b:
                continue
            o = self.first_outcome.get(d.line.sha)
            if (
                o is not None
                and self.pos(o.line) < b
                and not self.on("enumeration-ignores-earlier-outcome")
            ):
                continue
            subs = self.subjects(d, "enumeration")
            if subs is None or d.action_id is None:
                self.faces.unchecked.add("enumeration")
                continue
            if not self.on("named-set-is-the-delta"):
                revoked = self.state(r.seq, "enumeration")
            elif r.seq in self.chain:
                revoked = self.chain[r.seq].delta
            else:
                self.unknown("enumeration")
                continue
            if subs & revoked:
                owed.add(d.action_id)
        return owed

    def _enumerated(self, r: Record) -> bool:
        owed = self._owed(r)
        if not owed <= r.named:
            return False
        if self.on("named-set-is-the-delta"):
            return r.named <= owed
        if self.on("named-must-be-forwarded-before-begin"):
            b = self.pos(r.line)
            return r.named <= {
                d.action_id for d in self.decisions if self.forward(d) and self.pos(d.line) < b
            }
        return True

    def _relayed(self, r: Record) -> None:
        b = self.pos(r.line)
        for o in self.journal.outcomes:
            d = self.bound.get(o.line.index)
            if d is None or (self.pos(o.line) < b and not self.on("relay-binds-before-begin")):
                continue
            if d.action_id is None:
                if r.named:
                    self.faces.unchecked.add("relay")
                continue
            if d.action_id in r.named and o.released and not o.in_flight:
                self.fail(o.line, "relay", "relayed_after_revocation")

    def enumeration_and_relay(self) -> None:
        for r in self.records:
            if r.label != PENDING:
                continue
            if not self._enumerated(r):
                self.fail(r.line, "enumeration", "in_flight_not_named")
            self._relayed(r)

    def acting(self) -> list[Line]:
        """The lines that act on a call: each forward, and each released outcome (its answer
        left the gateway)."""
        acts = [d.line for d in self.decisions if self.forward(d)]
        if not self.on("latency-forwards-only"):
            acts += [o.line for o in self.journal.outcomes if o.released]
        return sorted(acts, key=self.pos)

    def latency(self) -> None:
        """A line that acts after a list's apply deadline with no record of that list, or of a
        later one, before it. Times are exact integers (microseconds), so every in-range bound
        and calendar instant compares without overflow."""
        if self.on("latency-unjudged"):
            return
        apply_micros = self.trust.max_apply * MICROS
        for line in self.acting():
            at = self.pos(line)
            when = _when(str(line.predicate["recorded_at"]))
            for seq, listed in self.chain.items():
                deadline = listed.issued + apply_micros
                late = when < deadline if self.on("latency-inverted") else when > deadline
                if not late:
                    continue
                taken = [r.seq for r in self.records if r.seq >= seq and self.pos(r.line) < at]
                if not taken:
                    self.fail(line, "latency", "list_not_applied")
                    break
                if all(s > self.head for s in taken):
                    self.unknown("latency")  # taken up only by a list nobody holds

    def _agent(self, d: Decision) -> str | None:
        """The agent the call's subjects must name, or None when the face does not apply to it."""
        if self.journal.sealed:
            if not self.on("agent-subject-on-sealed") or d.agents is None:
                return None
            tag = d.line.predicate["erasure"].get("pseudonyms", {}).get("principals.agent")
            return tag if isinstance(tag, str) else None
        principals = d.line.predicate.get("principals")
        agent = principals.get("agent") if isinstance(principals, dict) else None
        client = agent.get("clientId") if isinstance(agent, dict) else None
        if self.on("agent-subject-on-any-string"):
            return client if isinstance(client, str) else ""
        return client if isinstance(client, str) and client else None

    def agent_subject(self) -> None:
        if self.on("agent-subject-unjudged"):
            return
        for d in self.decisions:
            if d.block != "admitted":
                continue
            agent = self._agent(d)
            if agent is None:
                continue
            self.faces.applicable.add("agent_subject")
            if agent not in (d.agents or ()):
                self.fail(d.line, "agent_subject", "subjects_omit_agent")

    def without_decision(self) -> int:
        if any(d.action_id is None for d in self.decisions):
            return 0
        known = {d.action_id for d in self.decisions}
        return len({n for r in self.records for n in r.named} - known)


def judge(
    journal: Journal,
    chain: dict[int, ListState],
    trust: Trust,
    skip: frozenset[str],
    variant: frozenset[str],
) -> tuple[Faces, int]:
    """Every face over the whole journal; returns the faces and the count of named ids that
    have no decision line."""
    replay = _Replay(journal, chain, trust, skip, variant)
    replay.outcome_binding()
    replay.signer_key()
    replay.currency()
    replay.admission()
    replay.enumeration_and_relay()
    replay.latency()
    replay.agent_subject()
    return replay.faces, replay.without_decision()


# ---- the reader --------------------------------------------------------------------------------


def _answer(
    decision: str, reason: str, faces: Faces | None = None, judged: int = 0, without: int = 0
) -> dict[str, Any]:
    status = {face: (faces.status(face) if faces is not None else "not_checked") for face in FACES}
    return {
        "decision": decision,
        "reason": reason,
        "faces": status,
        "judgedLines": judged,
        "namedWithoutDecision": without,
    }


def _refusal(exc: Refused, skip: frozenset[str]) -> dict[str, Any] | None:
    if exc.code in skip:
        return None
    reason = (
        exc.code
        if exc.code not in ("record_malformed", "trust_malformed")
        else f"{exc.code}:{exc.detail}"
    )
    return _answer(DENY if exc.code in DENY_INPUTS else NOT_ESTABLISHED, reason)


def _load_json(path: Path) -> Any:
    try:
        return ijson(path.read_bytes())
    except (OSError, ValueError):
        return _UNREADABLE


_UNREADABLE = object()


def verify(
    trust_path: Path, skip: frozenset[str] = frozenset(), variant: frozenset[str] = frozenset()
) -> dict[str, Any]:
    """The reference reader's answer for one case: ``trust.json`` and the files beside it.

    It always answers. A fault inside the reader, under any skip or variant too, is
    ``not_established`` with reason ``reader_fault`` and every face ``not_checked``: never
    ``allow``, never an exit 1 (read as deny) and never an exit with nothing printed."""
    try:
        try:
            return _verify(Path(trust_path).parent, skip, variant)
        except Refused as exc:  # answered inside the net: a fault here is a fault too
            answer = _refusal(exc, skip)
            if answer is None:  # a test switched this refusal off: the check is not made
                return _answer(ALLOW, ALLOWED_REASON)
            return answer
    except Exception as exc:  # noqa: BLE001 - every fault is answered, never raised
        print(f"{READER_FAULT}: {type(exc).__name__}: {exc}", file=sys.stderr)
        return _answer(NOT_ESTABLISHED, READER_FAULT)


def _check(code: str, failed: bool, skip: frozenset[str], detail: str = "") -> None:
    if failed and code not in skip:
        raise Refused(code, detail)


def _journal_bytes(path: Path) -> bytes:
    """The journal file's bytes; a missing or unreadable file is ``journal_not_supplied``."""
    try:
        return path.read_bytes()
    except OSError as exc:
        raise Refused("journal_not_supplied", type(exc).__name__) from None


def _verify(case: Path, skip: frozenset[str], variant: frozenset[str]) -> dict[str, Any]:  # noqa: C901
    trust_doc = _load_json(case / "trust.json")
    if trust_doc is _UNREADABLE:
        raise Refused("trust_malformed", "members")
    trust = read_trust(trust_doc, variant)
    if not (case / "lists.json").is_file():
        raise Refused("revocation_chain_not_pinned")
    lists = _load_json(case / "lists.json")
    if lists is _UNREADABLE:
        raise Refused("revocation_list_shape", "lists.json is not I-JSON")
    chain = fold(lists, trust.roots)
    if not chain and "empty-chain-pinned" not in variant:
        raise Refused("revocation_chain_not_pinned", "the chain holds no list")
    head = max(chain, default=0)
    parts = _journal_bytes(case / "journal.jsonl").split(b"\n")
    complete, torn = parts[:-1], parts[-1]
    judged = complete
    if trust.head is not None:
        count, digest = trust.head
        _check(
            "journal_truncated", len(complete) < count, skip, f"{len(complete)} of {count} lines"
        )
        judged = complete[:count]
        _check(
            "journal_truncated",
            "head-count-only" not in variant and bool(judged) and sha256_hex(judged[-1]) != digest,
            skip,
            "the pinned head's digest",
        )
        torn = b""
    if torn and "torn-tail-refuses" in variant:
        return _answer(NOT_ESTABLISHED, "torn_tail")
    journal = read_journal(judged, trust.keys, variant)
    decisions = list(journal.decisions.values())
    gated = any(d.block != "none" for d in decisions) or bool(journal.records)
    # an ungated reading may hide the gate in the line set aside: the line decides the answer
    unread = journal.set_aside is not None or journal.cut is not None
    _check("record_unreadable", not gated and unread, skip, "an ungated journal")
    if "ungated-judged-as-gated" not in variant:
        _check("journal_not_gated", not gated, skip)
    for d in decisions:
        _check(
            "record_malformed", gated and d.forwarded and d.block != "admitted", skip, "revocation"
        )
    for o in journal.outcomes:
        _check(
            "record_malformed",
            gated
            and o.released
            and o.committed is None
            and "released-without-commit-skipped" not in variant,
            skip,
            "committed_under",
        )
    beyond = _beyond(journal, head, skip, variant)
    for r in journal.records:
        _check(
            "revocation_record_digest_not_in_chain",
            r.seq <= head and chain[r.seq].digest != r.digest,
            skip,
            f"sequence {r.line.predicate['sequence']}",
        )
    if (case / "opened.json").is_file():
        opened = _load_json(case / "opened.json")
        if opened is _UNREADABLE:
            raise Refused("opened_subjects_not_committed", "opened.json is not I-JSON")
        apply_disclosures(journal, opened, variant)
    cut = journal.cut
    judging = journal if cut is None else _before(journal, cut)
    count = len(judging.lines) if cut is None else cut
    faces, without = judge(judging, chain, trust, skip, variant)
    reasons = (
        ("record_unreadable", unread),
        ("revocation_chain_behind_journal", beyond),
        ("torn_tail", bool(torn)),
        ("faces_not_checked", bool(faces.unchecked)),
    )
    return _verdict(faces, reasons, skip, count, without)


def _beyond(journal: Journal, head: int, skip: frozenset[str], variant: frozenset[str]) -> bool:
    """Whether a judged line names a list beyond the chain's head (a record's, an admission's,
    a ``committed_under`` or a ``before_release`` seq). Every face still runs over every line
    and reads such a list through its lower bound; the variants refuse, deny or cut instead."""
    far = [line for line in journal.lines if any(s > head for s in _named_seqs(journal, line))]
    if far:
        where = f"sequence {far[0].predicate['sequence']}"
        _check("revocation_record_digest_not_in_chain", "behind-chain-is-deny" in variant, skip)
        _check("revocation_chain_behind_journal", "unjudged-line-refuses" in variant, skip, where)
        if "behind-chain-cuts" in variant:
            journal.cut = min(far[0].index, far[0].index if journal.cut is None else journal.cut)
    return bool(far)


def _verdict(
    faces: Faces,
    reasons: tuple[tuple[str, bool], ...],
    skip: frozenset[str],
    count: int,
    without: int,
) -> dict[str, Any]:
    """Deny with the first failure in line order; otherwise not_established with the first
    reason that holds, in the order ``record_unreadable``, ``revocation_chain_behind_journal``,
    ``torn_tail``, ``faces_not_checked``; otherwise allow."""
    if faces.failures:
        _, _, _, code = min(faces.failures)
        return _answer(DENY, code, faces, count, without)
    for reason, holds in reasons:
        if holds and reason not in skip:
            return _answer(NOT_ESTABLISHED, reason, faces, count, without)
    return _answer(ALLOW, ALLOWED_REASON, faces, count, without)


def _named_seqs(journal: Journal, line: Line) -> list[int]:
    """Every list sequence number one line names: a record's, an admitted call's, and an
    outcome's committed-under and before-release lists."""
    if line.kind == "revocation":
        return [int(line.predicate["list_seq"])]
    d = journal.decisions.get(line.sha)
    if d is not None:
        return [d.list_seq] if d.list_seq is not None else []
    if line.kind == "outcome":
        o = next(o for o in journal.outcomes if o.line is line)
        return [s for s in ((o.committed or (None, ""))[0], o.before_release) if s is not None]
    return []


# ---- the corpus --------------------------------------------------------------------------------


def _json_bytes(value: object) -> bytes:
    return (json.dumps(value, indent=2, sort_keys=True, ensure_ascii=True) + "\n").encode()


def external_answer(command: list[str], path: Path) -> tuple[bool, dict[str, Any] | str]:
    """Run one verifier on one case's trust.json and read its answer."""
    try:
        result = subprocess.run(
            [*command, str(path), "--json"],
            capture_output=True,
            text=True,
            timeout=120,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        return False, f"verifier did not run: {exc}"
    try:
        answer = strictjson.loads(result.stdout)
        observed = {
            key: answer[key]
            for key in ("decision", "reason", "faces", "judgedLines", "namedWithoutDecision")
        }
    except (ValueError, KeyError, TypeError):
        return True, f"verifier returned no answer (exit {result.returncode})"
    if EXIT_FOR.get(str(observed["decision"])) != result.returncode:
        return True, f"exit {result.returncode} disagrees with decision {observed['decision']}"
    return True, observed


def check(  # noqa: C901
    verifier: str | list[str] | None = None,
    root: Path = ROOT,
    skip: frozenset[str] = frozenset(),
    variant: frozenset[str] = frozenset(),
) -> tuple[int, list[str]]:
    """Check every case, through the named verifier or the reference reader."""
    try:
        manifest = strictjson.loads((root / "MANIFEST.json").read_text(encoding="utf-8"))
        entries = manifest["vectors"]
        if sha256_hex(_json_bytes(entries)) != manifest["corpusDigest"]:
            return 0, ["manifest digest mismatch"]
        if manifest.get("suite") != SUITE:
            return 0, ["unexpected suite"]
        if {p.name for p in (root / "cases").iterdir() if p.is_dir()} != {e["id"] for e in entries}:
            return 0, ["case directories do not match manifest"]
    except (OSError, ValueError, KeyError, TypeError) as exc:
        return 0, [f"invalid corpus: {exc}"]
    command = shlex.split(verifier) if isinstance(verifier, str) else verifier
    if command is not None and not command:
        return 0, ["verifier command is empty"]
    errors: list[str] = []
    answered = 0
    for entry in entries:
        name, directory = entry["id"], root / entry["path"]
        actual = {p.name for p in directory.iterdir() if p.is_file()}
        if actual != set(entry["files"]) or any(
            sha256_hex((directory / n).read_bytes()) != d for n, d in entry["files"].items()
        ):
            errors.append(f"{name}: fixture digest mismatch")
            continue
        observed: dict[str, Any] | str
        if command is None:
            ran, observed = True, verify(directory / "trust.json", skip, variant)
        else:
            ran, observed = external_answer(command, directory / "trust.json")
        answered += int(ran)
        if isinstance(observed, str):
            errors.append(f"{name}: {observed}")
        elif observed != entry["expected"]:
            errors.append(f"{name}: expected {entry['expected']}, got {observed}")
    return answered, errors


def run(root: str, verifier: list[str] | None, report_path: str, rail_note: str) -> int:
    """Judge the corpus and write the report the package's other suites write."""
    directory = Path(root)
    answered, errors = check(verifier, directory)
    try:
        manifest = strictjson.loads((directory / "MANIFEST.json").read_text(encoding="utf-8"))
        total = len(manifest["vectors"])
    except (OSError, ValueError, KeyError, TypeError):
        manifest, total = {}, 0
    for error in errors:
        print(error)
    rail = "reference reader" if verifier is None else shlex.join(verifier)
    print(f"{SUITE}: {rail} answered {answered} of {total} cases, {len(errors)} disagreements")
    if not answered or not total:
        print("no report written: no case was answered")
        return 2
    report = {
        "suite": SUITE,
        "rail": "own-reader" if verifier is None else "external",
        "verifier": {"command": verifier, "vectorsExecuted": answered, "note": rail_note},
        "corpusDigest": manifest["corpusDigest"],
        "totals": {
            "vectors": total,
            "conform": total - len(errors),
            "fail": len(errors),
            "suiteRefusals": 0,
        },
        "failures": errors,
    }
    Path(report_path).write_text(
        json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    return 1 if errors or answered != total else 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=(__doc__ or "").splitlines()[0])
    parser.add_argument(
        "trust", nargs="?", help="judge one case's trust.json with the reference reader"
    )
    parser.add_argument("--json", action="store_true", help="print the answer as JSON")
    parser.add_argument("--verifier", help="run every case through this verifier instead")
    args = parser.parse_args(argv)
    if args.trust:
        answer = verify(Path(args.trust))
        print(
            json.dumps(answer, sort_keys=True)
            if args.json
            else f"{answer['decision']} {answer['reason']}"
        )
        return EXIT_FOR[answer["decision"]]
    answered, errors = check(args.verifier)
    for error in errors:
        print(error)
    total = len(strictjson.loads((ROOT / "MANIFEST.json").read_text(encoding="utf-8"))["vectors"])
    print(f"answered {answered} of {total} cases")
    return 1 if errors or answered != total else 0


if __name__ == "__main__":
    raise SystemExit(main())
