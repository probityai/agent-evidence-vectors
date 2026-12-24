"""Judge DSSE-signed agent records whose subject is a DID.

A record signed by an agent names its subject by DID. A verifier that checks the
DSSE signature and nothing else learns that some key signed the bytes; it does
not learn that the key belongs to the DID the record is about. The corpus this
module reads separates those questions. Most of its rejected records carry a
signature that verifies under the key the envelope names, and are still wrong:
the key belongs to a different DID, was rotated out before the record was
signed, was never authorised for authentication or assertion, or is served
under a did:wba path whose binding fingerprint names a different key.

Each case ships the DID documents a resolver would return, as resolution
fixtures with their version history, so no network is read, and ``provenAt``:
the earliest time the verifier itself can prove the record existed (the time of
a transparency-log inclusion or a timestamp it checked, or else its own clock
when it decides). ``signedAt`` is the signer's word; a key that was rotated out
or a DID that was deactivated before ``provenAt`` cannot be told apart from a
signature backdated to before the change, so the key must hold from
``signedAt`` through ``provenAt``. Each fixture also states ``observedAt``: the
last time its resolver read the DID's current document. A history is evidence
only up to then; a change after it (a rotation, a deactivation, or a did:web
domain passing to another registrant, which publishes no new version at all)
is simply absent from it. The fixtures and ``provenAt`` are what the caller
supplies; their authenticity is the caller's to establish, and a decision here
is over the inputs as given.

The reader runs nine checks, in a fixed order, and gives each one of five
statuses (the check statuses agent-evidence-verify uses): ``verified``,
``failed``, ``not_checked`` (an input it needs is absent, so it did not run),
``unavailable`` (it ran and the evidence to decide it is not there) and
``not_supported`` (never produced here). A check that holds vacuously, such as
the binding fingerprint of a did:web DID, is ``verified``.

1. ``did_syntax``: the subject DID and the signer DID are well formed did:web
   or did:wba strings (failed: ``did_malformed``);
2. ``signer_is_subject``: the DID the signing key belongs to is the record's
   subject (failed: ``signer_not_subject``);
3. ``resolution``: a resolution fixture exists for that DID (unavailable:
   ``did_unresolvable``);
4. ``signing_time``: the case states ``provenAt`` (unavailable:
   ``signing_time_unproven``) and ``signedAt`` is not later than it (failed:
   ``signed_after_proven``);
5. ``history_observed``: the fixture states ``observedAt`` and it is not
   earlier than ``provenAt`` (unavailable: ``history_unobserved``): silence
   after the last observation is not evidence that the key still held;
6. ``binding_fingerprint``: a did:wba path DID's final ``e1_`` segment is the
   RFC 7638 thumbprint of an Ed25519 Multikey its document authorises for
   authentication (failed: ``binding_fingerprint_mismatch``);
7. ``key_held``: every document version in effect from the signing time
   through ``provenAt`` still authorises ``keyid``, gives it the same key
   material as the version in effect at signing (compared as decoded bytes, so
   re-encoding one key from a JWK to a Multikey is no change, and a key refused
   at decode is no material), and is not deactivated, where a version at or
   before the signing time authorised it (failed: ``key_rotated_out``; without
   ``provenAt`` a pass is ``not_checked``, because the span has no end). A
   record that names a key first published after its own ``signedAt`` fails
   here: its signing time is provably false;
8. ``key_authorized``: the version in effect at signing lists ``keyid`` under
   ``authentication`` or ``assertionMethod`` (failed: ``key_not_authorized``).
   The id is this check's question; continuity of the material is check 7's;
9. ``signature``: the DSSE signature verifies under the key ``keyid`` names in
   the newest version that names it and took effect no later than ``provenAt``
   (any version without ``provenAt``). A version after the proof is an event
   this corpus does not decide on, so it is never read; and an older version's
   key is never read in place of a newer version's absent or malformed one
   (failed: ``signature_invalid``).

Checks 5 to 9 read the DID document, so without a resolution fixture they are
``not_checked``. Every other check runs on what the inputs allow, so a check
that cannot be decided never hides a refutation the inputs still carry. The
decision follows from the statuses:

- any ``failed`` check: ``rejected``, with the failed reason of the first failed
  check in the order above;
- otherwise any ``unavailable`` check: ``not_established``, with the
  unavailable reason of the first such check;
- otherwise ``verified``, with reason ``subject_bound``.

The external-verifier contract: ``<verifier> <case-dir>/case.json --json``
prints one JSON object carrying ``decision`` and ``reason`` (the reference
reader adds ``checks``), and exits 0 for ``verified``, 1 for ``rejected`` and 2
for ``not_established``: the codes of the vocabulary term
``evaluation_claim.verification_decision`` (accepted, rejected, indeterminate),
so one exit code means one verdict across every reader. Input it cannot read
also exits 2 and prints no decision: neither outcome is a pass or a refutation,
and the JSON on stdout is what tells them apart. A fault of the reader itself is
no decision either, and exits 2 the same way.

Every file is read under the two-rail byte profile
(:func:`strictjson.loads_profiled`), the rule the Go reader reads with, so the
two refuse the same bytes, and only when it is a regular file
(:func:`regularfile.read_regular`): a FIFO, a device or a directory at a name
the case gives is not there, so an optional resolution fixture is unresolvable
and a required file is invalid input, never a hang.

Four more rules are shared with the Go reader, each held by data both rails read
(corpusreaders/testdata/reader-byte-probes.json):

- an instant is the one RFC 3339 profile :data:`INSTANT_PATTERN` states, offset
  minutes 00 to 59 and hours 00 to 23;
- a public key is accepted only when it is canonical and not of small order
  (:func:`ed25519key.acceptable`), applied where the key is decoded, so every
  check that reads key material sees a refused key as absent;
- a resolution's versions are ordered by ``updated`` as instants, and two
  versions at one instant are invalid input: the order a resolver lists them in
  decides nothing;
- a DID document that defines one verification-method id twice is invalid
  input: which definition counts would otherwise be decided by position.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import importlib
import json
import re
import shlex
import subprocess
import sys
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any

from . import boundedrun, ed25519key, regularfile, strictb64, strictjson

SUITE = "agent-did-identity-binding/v1"
VERIFIED, REJECTED, NOT_ESTABLISHED = "verified", "rejected", "not_established"
DECISIONS = (VERIFIED, REJECTED, NOT_ESTABLISHED)
EXIT_FOR = {VERIFIED: 0, REJECTED: 1, NOT_ESTABLISHED: 2}
EXIT_INVALID = 2
# The five check statuses agent-evidence-verify uses. This reader never
# produces not_supported; it is listed so a report is read against the full set.
CHECK_VERIFIED, CHECK_FAILED = "verified", "failed"
CHECK_NOT_CHECKED, CHECK_UNAVAILABLE, CHECK_NOT_SUPPORTED = (
    "not_checked", "unavailable", "not_supported")
CHECK_STATUSES = (CHECK_VERIFIED, CHECK_FAILED, CHECK_NOT_CHECKED, CHECK_UNAVAILABLE,
                  CHECK_NOT_SUPPORTED)


@dataclass(frozen=True)
class Check:
    """One check: its name, the reason it gives when it fails, and the reason it
    gives when it is unavailable (None where that status cannot occur)."""

    name: str
    failed: str | None
    unavailable: str | None


# The order is the contract: the first failed check names a rejection, and,
# when none failed, the first unavailable check names a not_established.
CHECKS = (
    Check("did_syntax", "did_malformed", None),
    Check("signer_is_subject", "signer_not_subject", None),
    Check("resolution", None, "did_unresolvable"),
    Check("signing_time", "signed_after_proven", "signing_time_unproven"),
    Check("history_observed", None, "history_unobserved"),
    Check("binding_fingerprint", "binding_fingerprint_mismatch", None),
    Check("key_held", "key_rotated_out", None),
    Check("key_authorized", "key_not_authorized", None),
    Check("signature", "signature_invalid", None),
)
CHECK_NAMES = tuple(check.name for check in CHECKS)
AUTHORISING = ("authentication", "assertionMethod")
MULTIKEY_ED25519 = b"\xed\x01"
_HERE = Path(__file__).resolve().parent
ROOT = (_HERE / "corpora" / "vectors-identity-binding" if
        (_HERE / "corpora").exists() else _HERE.parents[1] / "corpora" / "vectors-identity-binding")
_RAIL_NAMES = ("agent_evidence_vectors.run_vectors", "run_vectors", "__main__")
_RAIL_PRIMITIVES = ("ed25519_verify", "pae")

_HOST = (r"(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+"
         r"[A-Za-z](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:%3A[0-9]{1,5})?")
_SEGMENT = r"[A-Za-z0-9._-]+"
_DID_WEB = re.compile(rf"did:web:{_HOST}(?::{_SEGMENT})*")
_DID_WBA = re.compile(rf"did:wba:{_HOST}(?:(?::{_SEGMENT})*:e1_[A-Za-z0-9_-]{{43}})?")
_B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


def _rail() -> Any:
    """The rail module, resolved at call time: the rail imports this module to
    dispatch the suite, so a module-level import would be a cycle."""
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
    raise ImportError("the reference rail's Ed25519 and DSSE primitives are unavailable")


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _json(value: object) -> bytes:
    return (json.dumps(value, indent=2, sort_keys=True, ensure_ascii=True) + "\n").encode()


def well_formed(did: str) -> bool:
    """Whether a string is a did:web DID or a did:wba DID this suite accepts.

    A did:wba path DID must end in an ``e1_`` binding fingerprint segment, the
    default path scheme of the did:wba method specification, Section 2.2.1.
    """
    return bool(_DID_WEB.fullmatch(did) or _DID_WBA.fullmatch(did))


def b58decode(text: str) -> bytes:
    """Decode base58-btc, the alphabet of a ``z`` multibase value."""
    number = 0
    for char in text:
        index = _B58.find(char)
        if index < 0:
            raise ValueError(f"{char!r} is not a base58-btc character")
        number = number * 58 + index
    body = number.to_bytes((number.bit_length() + 7) // 8, "big")
    return b"\x00" * (len(text) - len(text.lstrip("1"))) + body


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def jwk_thumbprint(public: bytes) -> str:
    """The RFC 7638 thumbprint of an Ed25519 public key, base64url without padding."""
    member = json.dumps({"crv": "Ed25519", "kty": "OKP", "x": _b64url(public)},
                        separators=(",", ":"), sort_keys=True)
    return _b64url(hashlib.sha256(member.encode()).digest())


def public_key(method: dict[str, Any]) -> bytes | None:
    """The raw Ed25519 public key bytes of a verification method, or None.

    A key that :func:`ed25519key.acceptable` refuses (non-canonical, or of small
    order) decodes to None: it names no key, for every check that reads one.
    """
    raw = _decoded_key(method)
    return raw if raw is not None and ed25519key.acceptable(raw) else None


def _decoded_key(method: dict[str, Any]) -> bytes | None:
    """The 32 bytes a method's key material decodes to, before the key rule."""
    multibase = method.get("publicKeyMultibase")
    if isinstance(multibase, str):
        # A method that states a multibase key is judged on it alone: a value
        # outside the z (base58-btc) form names no key, and a publicKeyJwk
        # beside it is never read instead, as in the Go reader.
        if not multibase.startswith("z"):
            return None
        try:
            raw = b58decode(multibase[1:])
        except ValueError:
            return None
        if raw[:2] == MULTIKEY_ED25519 and len(raw) == 34:
            return raw[2:]
        return None
    jwk = method.get("publicKeyJwk")
    if isinstance(jwk, dict) and jwk.get("kty") == "OKP" and jwk.get("crv") == "Ed25519":
        # x is a JSON string (RFC 7517, RFC 8037): a number or any other value is
        # never turned into text and read as a key, as in the Go reader.
        x = jwk.get("x")
        if not isinstance(x, str):
            return None
        try:
            raw = strictb64.url(x)
        except ValueError:
            return None
        return raw if len(raw) == 32 else None
    return None


class InvalidCase(ValueError):
    """Input the reader cannot read: no decision is made, and the CLI exits 2 with no JSON."""


# One spelling of an instant, the RFC 3339 profile both readers accept: a full
# date, ``T``, a time with seconds (hour 00 to 23, minute and second 00 to 59),
# an optional fraction of up to six digits and ``Z`` or a numeric offset (hours
# 00 to 23, minutes 00 to 59). ``datetime.fromisoformat`` alone also reads a
# space separator, a date with no time, a time with no zone, lowercase ``t`` and
# ``z``, non-ASCII digits and offset minutes 60 to 99 (+00:60 as +01:00), none of
# which the Go reader reads; a naive time also raises when it meets an aware one.
# Anything outside this pattern is invalid input in both readers, never a time.
# The string is the Go reader's ibInstant byte for byte, and
# reader-byte-probes.json states it, so the two cannot drift. It is used with
# fullmatch: Python's $ also matches before a final newline.
INSTANT_PATTERN = (
    r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T(?:[01][0-9]|2[0-3]):[0-5][0-9]:[0-5][0-9]"
    r"(?:\.[0-9]{1,6})?(?:Z|[+-](?:[01][0-9]|2[0-3]):[0-5][0-9])$")
_INSTANT = re.compile(INSTANT_PATTERN, re.ASCII)


def instant(value: Any, what: str) -> datetime:
    """Parse one RFC 3339 instant in the profile both readers share, or raise."""
    if not isinstance(value, str) or not _INSTANT.fullmatch(value):
        raise InvalidCase(f"{what} {value!r} is not an RFC 3339 instant")
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise InvalidCase(f"{what} {value!r} is not an RFC 3339 instant: {exc}") from exc
    if parsed.utcoffset() is None:  # pragma: no cover - the pattern requires a zone
        raise InvalidCase(f"{what} {value!r} has no offset")
    return parsed


def _absolute(doc: dict[str, Any], ref: str) -> str:
    if not ref.startswith("#"):
        return ref
    base = doc.get("id")
    return (base if isinstance(base, str) else "") + ref


def _entries(doc: dict[str, Any], relationship: str) -> list[Any]:
    """The entries of one verification relationship; anything but a list is none."""
    value = doc.get(relationship)
    return value if isinstance(value, list) else []


def _ref(entry: Any) -> str | None:
    """The id an entry names: a string reference or an embedded method's id."""
    if isinstance(entry, str):
        return entry
    ref = entry.get("id") if isinstance(entry, dict) else None
    return ref if isinstance(ref, str) else None


def _methods(doc: dict[str, Any]) -> dict[str, dict[str, Any]]:
    """Every verification method a document carries, by absolute id."""
    found: dict[str, dict[str, Any]] = {}
    for relationship in ("verificationMethod", *AUTHORISING):
        for entry in _entries(doc, relationship):
            ref = _ref(entry)
            if isinstance(entry, dict) and ref is not None:
                found[_absolute(doc, ref)] = entry
    return found


def authorised(doc: dict[str, Any], keyid: str) -> bool:
    """Whether a document lists keyid under authentication or assertionMethod."""
    for relationship in AUTHORISING:
        for entry in _entries(doc, relationship):
            ref = _ref(entry)
            if ref is not None and _absolute(doc, ref) == keyid:
                return True
    return False


def _deactivated(version: _Version) -> bool:
    return version.doc.get("deactivated") is True or version.meta.get("deactivated") is True


@dataclass(frozen=True)
class _Version:
    updated: datetime
    doc: dict[str, Any]
    meta: dict[str, Any]


@dataclass(frozen=True)
class _Case:
    envelope: dict[str, Any]
    payload: bytes
    subject: str
    signed_at: datetime
    keyid: str
    signer: str
    # None when the signer DID has no resolution fixture.
    versions: tuple[_Version, ...] | None
    # None when the fixture states no observedAt.
    observed_at: datetime | None
    # None when the case states no provenAt.
    proven_at: datetime | None

    def reached(self) -> list[_Version]:
        """Every version updated at or before the signing time, oldest first."""
        return [v for v in self.versions or () if v.updated <= self.signed_at]

    def in_effect(self) -> _Version | None:
        """The document version in effect when the record was signed."""
        reached = self.reached()
        return reached[-1] if reached else None

    def until_proven(self) -> list[_Version]:
        """The versions that took effect after signing and no later than ``provenAt``."""
        if self.proven_at is None:
            return []
        return [v for v in self.versions or ()
                if self.signed_at < v.updated <= self.proven_at]

    def method(self) -> dict[str, Any] | None:
        """The verification method keyid names in the newest version that names it and
        took effect no later than ``provenAt`` (any version without it), even when that
        method's key is absent or malformed."""
        for version in reversed(self.versions or ()):
            if self.proven_at is not None and version.updated > self.proven_at:
                continue
            method = _methods(version.doc).get(self.keyid)
            if method is not None:
                return method
        return None


def _object(value: Any, what: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise InvalidCase(f"{what} is not a JSON object")
    return value


def _text(value: Any, what: str) -> str:
    if not isinstance(value, str):
        raise InvalidCase(f"{what} is not a string")
    return value


def _file_name(value: Any, what: str) -> str:
    """A file a case names: a bare name inside the case directory, nothing else."""
    name = _text(value, what)
    if name in ("", ".", "..") or "/" in name or "\\" in name or "\x00" in name:
        raise InvalidCase(f"{what} {name!r} is not a file name inside the case directory")
    return name


def _read_json(path: Path, what: str) -> Any:
    try:
        return strictjson.loads_profiled(regularfile.read_regular(path))
    except (OSError, ValueError) as exc:
        raise InvalidCase(f"{what} cannot be read: {exc}") from exc


def _is_file(path: Path) -> bool:
    """Whether ``path`` names a regular file (after following links); a name the file
    system refuses names none, as in Go's existsIn."""
    try:
        return path.is_file()
    except OSError:
        return False


def subject_of(envelope: dict[str, Any]) -> str:
    """The subject DID a DSSE envelope's payload names."""
    record = _object(strictjson.loads_profiled(strictb64.std(envelope["payload"])),
                     "the payload")
    return _text(_object(record.get("subject"), "subject").get("id"), "subject.id")


def _methods_defined_once(doc: dict[str, Any], what: str) -> None:
    """Refuse a document that defines one verification-method id twice, across
    ``verificationMethod`` and the methods embedded in ``authentication`` and
    ``assertionMethod``: which definition counts would be decided by position."""
    seen: set[str] = set()
    for relationship in ("verificationMethod", *AUTHORISING):
        for entry in _entries(doc, relationship):
            ref = _ref(entry)
            if isinstance(entry, dict) and ref is not None:
                full = _absolute(doc, ref)
                if full in seen:
                    raise InvalidCase(f"{what} defines the method {full} twice")
                seen.add(full)


def _versions(resolution: dict[str, Any], name: str) -> tuple[_Version, ...]:
    """The versions of a resolution, ordered by ``updated`` as instants.

    A history is a set of dated versions; the order a resolver lists them in is not
    evidence, so it decides nothing. Two versions at one instant (compared as
    instants, so one time written in two offsets is one instant) are invalid input:
    neither is the newer.
    """
    raw = resolution.get("versions")
    if not isinstance(raw, list):
        raise InvalidCase(f"{name}: versions is not a list")
    out = []
    for i, version in enumerate(raw):
        version = _object(version, f"{name}: version {i}")
        doc = _object(version.get("didDocument"), f"{name}: version {i} didDocument")
        meta = _object(version.get("didDocumentMetadata"),
                       f"{name}: version {i} didDocumentMetadata")
        _methods_defined_once(doc, f"{name}: version {i} didDocument")
        out.append(_Version(instant(meta.get("updated"), f"{name}: updated"), doc, meta))
    ordered = sorted(out, key=lambda v: v.updated)
    for earlier, later in zip(ordered, ordered[1:], strict=False):
        if earlier.updated == later.updated:
            raise InvalidCase(f"{name}: two versions take effect at one instant "
                              f"{later.updated.isoformat()}")
    return tuple(ordered)


def load(case_path: Path) -> _Case:
    """Read one case, or raise :class:`InvalidCase`."""
    try:
        return _load(case_path)
    except InvalidCase:
        raise
    except (ValueError, TypeError, KeyError, IndexError, AttributeError) as exc:
        raise InvalidCase(f"the case cannot be read: {exc!r}") from exc


def _load(case_path: Path) -> _Case:
    case = _object(_read_json(case_path, "case.json"), "case.json")
    base = case_path.parent
    envelope = _object(_read_json(base / _file_name(case.get("envelope"), "envelope"),
                                  "the envelope"), "the envelope")
    signatures = envelope.get("signatures")
    if not isinstance(signatures, list) or not signatures:
        raise InvalidCase("the envelope carries no signature")
    first = _object(signatures[0], "the first signature")
    payload = strictb64.std(_text(envelope.get("payload"), "payload"))
    _text(envelope.get("payloadType"), "payloadType")
    _text(first.get("sig"), "sig")
    record = _object(strictjson.loads_profiled(payload), "the payload")
    subject = _text(_object(record.get("subject"), "subject").get("id"), "subject.id")
    signed_at = instant(record.get("signedAt"), "signedAt")
    keyid = _text(first.get("keyid"), "keyid")
    signer = keyid.split("#", 1)[0]
    proven_at = instant(case["provenAt"], "provenAt") if "provenAt" in case else None
    resolutions = _object(case.get("resolutions", {}), "resolutions")
    versions = observed_at = None
    # A DID with no entry does not resolve; an entry that is present must name a
    # file, so a null entry is invalid input in both readers, never "unresolved".
    name = _file_name(resolutions[signer], "resolution") if signer in resolutions else None
    if name is not None and _is_file(base / name):
        resolution = _object(_read_json(base / name, name), name)
        versions = _versions(resolution, name)
        if "observedAt" in resolution:
            observed_at = instant(resolution["observedAt"], f"{name}: observedAt")
    return _Case(envelope, payload, subject, signed_at, keyid, signer, versions,
                 observed_at, proven_at)


def _fingerprint_mismatch(c: _Case) -> bool:
    if not c.signer.startswith("did:wba:") or ":e1_" not in c.signer:
        return False
    version = c.in_effect()
    if version is None:
        return False
    segment = c.signer.rsplit(":", 1)[1]
    methods = _methods(version.doc)
    for entry in _entries(version.doc, "authentication"):
        ref = _ref(entry)
        method = methods.get(_absolute(version.doc, ref)) if ref is not None else None
        key = public_key(method) if method and method.get("type") == "Multikey" else None
        if key is not None and segment == "e1_" + jwk_thumbprint(key):
            return False
    return True


def _material(version: _Version, keyid: str) -> bytes | None:
    """The key material a version gives keyid, decoded under the key rule; None when the
    version names no such method, or its key is absent, malformed or refused."""
    method = _methods(version.doc).get(keyid)
    return public_key(method) if method is not None else None


def _rotated_out(c: _Case) -> bool:
    version = c.in_effect()
    if version is None or not any(authorised(v.doc, c.keyid) for v in c.reached()):
        return False
    held = _material(version, c.keyid)
    return any(_deactivated(v) or not authorised(v.doc, c.keyid)
               or _material(v, c.keyid) != held
               for v in (version, *c.until_proven()))


def _not_authorised(c: _Case) -> bool:
    version = c.in_effect()
    return version is None or not authorised(version.doc, c.keyid)


def signature_verifies(c: _Case) -> bool:
    """Whether the DSSE signature verifies under the key keyid names in the document."""
    method = c.method()
    key = public_key(method) if method else None
    if key is None:
        return False
    try:
        sig = strictb64.std(c.envelope["signatures"][0]["sig"])
    except ValueError:
        return False
    rail = _rail()
    return bool(rail.ed25519_verify(key, rail.pae(c.envelope["payloadType"], c.payload), sig))


def _history_status(c: _Case) -> str:
    if c.proven_at is None:
        return CHECK_NOT_CHECKED
    if c.observed_at is None or c.observed_at < c.proven_at:
        return CHECK_UNAVAILABLE
    return CHECK_VERIFIED


def _signing_time_status(c: _Case) -> str:
    if c.proven_at is None:
        return CHECK_UNAVAILABLE
    return CHECK_FAILED if c.signed_at > c.proven_at else CHECK_VERIFIED


def _key_held_status(c: _Case) -> str:
    if _rotated_out(c):
        return CHECK_FAILED
    return CHECK_NOT_CHECKED if c.proven_at is None else CHECK_VERIFIED


def _holds(fails: bool) -> str:
    return CHECK_FAILED if fails else CHECK_VERIFIED


def statuses(c: _Case, skip: frozenset[str] = frozenset()) -> dict[str, str]:
    """The status of every check, in ``CHECKS`` order.

    ``skip`` switches named checks off (each reads ``verified``) so the corpus's
    own tests can prove each check is forced by some member; a verifier never
    sets it. Every check is total on its own, so switching one off cannot crash
    another.
    """
    resolved = c.versions is not None
    rules: dict[str, Callable[[], str]] = {
        "did_syntax": lambda: _holds(not (well_formed(c.subject) and well_formed(c.signer))),
        "signer_is_subject": lambda: _holds(c.signer != c.subject),
        "resolution": lambda: CHECK_VERIFIED if resolved else CHECK_UNAVAILABLE,
        "signing_time": lambda: _signing_time_status(c),
        "history_observed": lambda: _history_status(c),
        "binding_fingerprint": lambda: _holds(_fingerprint_mismatch(c)),
        "key_held": lambda: _key_held_status(c),
        "key_authorized": lambda: _holds(_not_authorised(c)),
        "signature": lambda: _holds(not signature_verifies(c)),
    }
    needs_document = {"history_observed", "binding_fingerprint", "key_held", "key_authorized",
                      "signature"}
    out = {}
    for check in CHECKS:
        if check.name in skip:
            out[check.name] = CHECK_VERIFIED
        elif check.name in needs_document and not resolved:
            out[check.name] = CHECK_NOT_CHECKED
        else:
            out[check.name] = rules[check.name]()
    return out


def decide(checks: dict[str, str]) -> dict[str, str]:
    """The decision and reason the check statuses give, by the order rule."""
    for check in CHECKS:
        if checks[check.name] == CHECK_FAILED:
            return {"decision": REJECTED, "reason": str(check.failed)}
    for check in CHECKS:
        if checks[check.name] == CHECK_UNAVAILABLE:
            return {"decision": NOT_ESTABLISHED, "reason": str(check.unavailable)}
    return {"decision": VERIFIED, "reason": "subject_bound"}


def report(case_path: Path, skip: frozenset[str] = frozenset()) -> dict[str, Any]:
    """The reference reader's decision, reason and every check's status for one case."""
    checks = statuses(load(case_path), skip)
    return {**decide(checks), "checks": checks}


def verify(case_path: Path, skip: frozenset[str] = frozenset()) -> dict[str, str]:
    """The reference reader's decision and reason for one case."""
    answer = report(case_path, skip)
    return {"decision": answer["decision"], "reason": answer["reason"]}


def _fixture_error(directory: Path, entry: dict[str, Any]) -> str | None:
    files = entry["files"]
    actual = {path.name for path in directory.iterdir() if path.is_file()}
    if actual != set(files):
        return "file set changed"
    if any(_sha(regularfile.read_regular(directory / name)) != digest
           for name, digest in files.items()):
        return "fixture digest mismatch"
    return None


def _validated_entries(root: Path) -> tuple[list[dict[str, Any]], str | None]:
    manifest = strictjson.loads(regularfile.read_regular(root / "MANIFEST.json"))
    entries = manifest["vectors"]
    if _sha(_json(entries)) != manifest["corpusDigest"]:
        return [], "manifest digest mismatch"
    if manifest.get("suite") != SUITE:
        return [], "unexpected suite"
    if not entries or len({entry["id"] for entry in entries}) != len(entries):
        return [], "empty or duplicate vector identifiers"
    if any(entry.get("path") != f"cases/{entry['id']}" for entry in entries):
        return [], "case path does not match identifier"
    actual_dirs = {p.name for p in (root / "cases").iterdir() if p.is_dir()}
    if actual_dirs != {entry["id"] for entry in entries}:
        return [], "case directories do not match manifest"
    return entries, None


def _external_answer(command: list[str], case_path: Path) -> tuple[bool, dict[str, Any] | str]:
    try:
        result = boundedrun.run([*command, str(case_path), "--json"], capture_output=True,
                                text=True, timeout=90, check=False)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return False, f"verifier did not run: {exc}"
    try:
        answer = strictjson.loads(result.stdout)
        observed = {key: answer[key] for key in ("decision", "reason")}
    except (ValueError, KeyError, TypeError):
        return True, f"verifier returned no decision (exit {result.returncode})"
    if EXIT_FOR.get(str(observed["decision"])) != result.returncode:
        return True, f"exit {result.returncode} disagrees with decision {observed['decision']}"
    return True, observed


def check(
    verifier: str | list[str] | None = None, root: Path = ROOT,
    skip: frozenset[str] = frozenset(),
) -> tuple[int, list[str]]:
    """Check every case, through the named verifier or the reference reader.

    Returns the number of cases answered and every disagreement. A case whose
    declared signature property does not hold is a corpus error, whichever
    verifier is under test.
    """
    try:
        entries, manifest_error = _validated_entries(root)
    except (OSError, ValueError, KeyError, TypeError) as exc:
        return 0, [f"invalid corpus: {exc}"]
    if manifest_error:
        return 0, [manifest_error]
    command = shlex.split(verifier) if isinstance(verifier, str) else verifier
    if command is not None and not command:
        return 0, ["verifier command is empty"]
    errors: list[str] = []
    answered = 0
    for entry in entries:
        answered += _check_entry(entry, root, command, skip, errors)
    return answered, errors


def _check_entry(entry: dict[str, Any], root: Path, command: list[str] | None,
                 skip: frozenset[str], errors: list[str]) -> int:
    """Judge one manifest entry, append its disagreements, and return 1 when it was answered."""
    name, directory = entry["id"], root / entry["path"]
    fixture_error = _fixture_error(directory, entry)
    if fixture_error:
        errors.append(f"{name}: {fixture_error}")
        return 0
    case_path = directory / "case.json"
    try:
        loaded = load(case_path)
    except InvalidCase as exc:
        errors.append(f"{name}: the reference reader cannot read the case: {exc}")
        return 0
    if signature_verifies(loaded) != entry["signatureVerifies"]:
        errors.append(f"{name}: declared signature property does not hold")
    observed: dict[str, Any] | str
    if command is None:
        checks = statuses(loaded, skip)
        ran, observed = True, decide(checks)
        if checks != entry.get("checks"):
            errors.append(f"{name}: expected checks {entry.get('checks')}, got {checks}")
    else:
        ran, observed = _external_answer(command, case_path)
    if isinstance(observed, str):
        errors.append(f"{name}: {observed}")
    elif observed != entry["expected"]:
        errors.append(f"{name}: expected {entry['expected']}, got {observed}")
    return int(ran)


def run(root: str, verifier: list[str] | None, report_path: str, rail_note: str) -> int:
    """Judge the corpus and write the report the package's other suites write."""
    directory = Path(root)
    answered, errors = check(verifier, directory)
    try:
        manifest = strictjson.loads(regularfile.read_regular(directory / "MANIFEST.json"))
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
        "suite": SUITE, "rail": "own-reader" if verifier is None else "external",
        "verifier": {"command": verifier, "vectorsExecuted": answered, "note": rail_note},
        "corpusDigest": manifest["corpusDigest"],
        "totals": {"vectors": total, "conform": total - len(errors), "fail": len(errors),
                   "suiteRefusals": 0},
        "failures": errors,
    }
    Path(report_path).write_text(json.dumps(report, indent=2, sort_keys=True) + "\n",
                                 encoding="utf-8")
    return 1 if errors or answered != total else 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=(__doc__ or SUITE).splitlines()[0])
    parser.add_argument("case", nargs="?", help="judge one case.json with the reference reader")
    parser.add_argument("--json", action="store_true", help="print the decision as JSON")
    parser.add_argument("--verifier", help="run every case through this verifier instead")
    args = parser.parse_args(argv)
    if args.case:
        try:
            answer = report(Path(args.case))
        except InvalidCase as exc:
            print(f"invalid input: {exc}", file=sys.stderr)
            return EXIT_INVALID
        except Exception as exc:  # a reader fault is no decision, never a refutation
            print(f"no decision, the reader failed: {exc!r}", file=sys.stderr)
            return EXIT_INVALID
        print(json.dumps(answer, sort_keys=True) if args.json else
              f"{answer['decision']} {answer['reason']}")
        return EXIT_FOR[answer["decision"]]
    answered, errors = check(args.verifier)
    for error in errors:
        print(error)
    total = len(strictjson.loads(regularfile.read_regular(ROOT / "MANIFEST.json"))["vectors"])
    print(f"answered {answered} of {total} cases")
    return 1 if errors or answered != total else 0


if __name__ == "__main__":
    raise SystemExit(main())
