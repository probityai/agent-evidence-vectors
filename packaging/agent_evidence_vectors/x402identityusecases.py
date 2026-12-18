"""x402 identity use cases: the reference reader for the `x402-identity-wg-use-cases/v1` corpus.

Three use cases from the x402 identity working group are read as records a relying
party keeps and a third party recomputes later:

* ``accountability-pair`` (issue 8): the decision made before settlement and the
  record written after it carry one attestation identity, the decision names the
  revocation state it checked, and each record recomputes from its own bytes.
* ``authority-at-transaction`` (issue 13): a business, an authorized person and an
  agent form a chain of authority, and the chain is judged at the time of the
  transaction, never at the time of the dispute. The authority rules (revocation,
  expiry, scope, freshness, approved bytes) are decided by the
  ``authority-at-dispatch/v1`` reader, which this reader calls rather than repeats.
* ``demonstration`` (issue 25): a liability holder's demonstration is judged on
  whether its claims rest on more than their issuer's signature, whether a
  completeness claim comes from a party other than the ones whose omissions it
  would reveal, and whether the accountable party resolves to a legal identity
  that is marked as verified or declared.

Every rule has a code. A record is accepted only when no rule fires; any other
record names the first rule that fired, in the order of ``RULES_BY_KIND``. A rule in
``INDETERMINATE_RULES`` fires when the evidence needed to decide is absent and yields
``indeterminate``; every other rule fires when the evidence present contradicts the
use case and yields ``rejected``. In every kind the rejected rules come before the
indeterminate ones, so removing a field never turns a contradiction into an absence.
The fixtures are synthetic.

The reading is shared with the Go reader (``corpusreaders/x402identityusecases.go``),
which reads the same bytes the same way:

* A member is a verdict, never an exception. A case.json, or an order's authority.json,
  that is absent, is not UTF-8, does not parse strictly (a repeated member, a number
  outside the I-JSON range, a lone surrogate, nesting deeper than 64) or is not an
  object is ``rejected`` with ``record_unreadable``, which sits outside ``RULES``.
* A time is an RFC 3339 date-time with an upper-case ``T`` and ``Z`` or a ``+hh:mm`` or
  ``-hh:mm`` offset, fractional seconds allowed, and times compare as instants. Any
  other spelling is unreadable, and an unreadable time is never "not after": each rule
  says what an unreadable time of its field means.
* A party identifier is read after surrounding white space is removed: it is readable
  only when every remaining character is printable ASCII (U+0021 to U+007E), and ASCII
  letters are then lower-cased. An unreadable identifier is absent for its rule. A legal
  identity name is free text, unresolved when nothing but white space and
  Default_Ignorable code points remains.
* ``completeness.claimed`` is "not claimed" only when ``completeness`` is an object whose
  ``claimed`` is JSON ``false``; an absent flag or an absent completeness is read as claimed.
* An authority.json is checked before the authority-at-dispatch reader sees it: its
  member names, the shape and type of every member that reader reads, its times
  (whole seconds, and the decision time and the evidence observation time no more than
  9223372036 seconds apart, the range a Go duration holds) and its payload file. One that
  fails is ``record_unreadable``.

External-verifier contract: ``<verifier> <case-dir>/case.json --json`` prints one JSON
object carrying ``decision`` and ``reason``, and exits 0 for ``accepted``, 1 for
``rejected`` and 2 for ``indeterminate``.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import re
import shlex
import subprocess
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from agent_evidence_vectors import authoritydispatch, strictjson

SUITE = "x402-identity-wg-use-cases/v1"
ACCEPTED, REJECTED, INDETERMINATE = "accepted", "rejected", "indeterminate"
EXIT_FOR = {ACCEPTED: 0, REJECTED: 1, INDETERMINATE: 2}
KINDS = ("accountability-pair", "authority-at-transaction", "demonstration")
ACCEPT_REASON = {
    "accountability-pair": "pair_joins",
    "authority-at-transaction": "authority_held_at_transaction",
    "demonstration": "demonstration_holds",
}
RECORD_UNREADABLE = "record_unreadable"
BASES = ("verified", "declared")
_HERE = Path(__file__).resolve().parent
ROOT = (
    _HERE / "corpora" / "vectors-x402-identity-wg-use-cases"
    if (_HERE / "corpora").exists()
    else _HERE.parents[1] / "corpora" / "vectors-x402-identity-wg-use-cases"
)

# The time grammar both readers share; [0-9] rather than \d, which admits other digits.
_TIME = re.compile(
    r"([0-9]{4})-([0-9]{2})-([0-9]{2})T([0-9]{2}):([0-9]{2}):([0-9]{2})(?:\.([0-9]+))?"
    r"(?:Z|([+-])([0-9]{2}):([0-9]{2}))"
)
# The Unicode White_Space set, written out so both readers strip the same characters.
_WHITE_SPACE = "\t\n\x0b\x0c\r \x85\xa0                　"
_ASCII_LOWER = str.maketrans("ABCDEFGHIJKLMNOPQRSTUVWXYZ", "abcdefghijklmnopqrstuvwxyz")
# Every Default_Ignorable_Code_Point of Unicode 15.1, as one literal range table the Go
# reader carries too, so the two agree whatever Unicode version each runtime ships.
IGNORABLE_RANGES = (
    (0x00AD, 0x00AD),
    (0x034F, 0x034F),
    (0x061C, 0x061C),
    (0x115F, 0x1160),
    (0x17B4, 0x17B5),
    (0x180B, 0x180F),
    (0x200B, 0x200F),
    (0x202A, 0x202E),
    (0x2060, 0x206F),
    (0x3164, 0x3164),
    (0xFE00, 0xFE0F),
    (0xFEFF, 0xFEFF),
    (0xFFA0, 0xFFA0),
    (0xFFF0, 0xFFF8),
    (0x1BCA0, 0x1BCA3),
    (0x1D173, 0x1D17A),
    (0xE0000, 0xE0FFF),
)
# The largest whole number of seconds a Go time.Duration holds: floor((2**63 - 1) ns).
AGE_BOUND_SECONDS = 9223372036
_I_JSON_MAX = 2**53 - 1
_MAX_DEPTH = 64
# The member names the authority-at-dispatch readers read. The Go reader matches a name to
# a field without regard to case, so a name equal to one of these but for case is refused.
_AUTHORITY_NAMES = {
    name.translate(_ASCII_LOWER): name
    for name in (
        "contractId",
        "decisionTime",
        "approvedAction",
        "tool",
        "target",
        "payloadSha256",
        "dispatch",
        "payloadFile",
        "delegation",
        "grantId",
        "scope",
        "notBefore",
        "expiresAt",
        "authorityEvidence",
        "evidenceAgeSeconds",
        "maxAgeSeconds",
        "observedAt",
        "revokedGrants",
        "revokedAt",
    )
}

Instant = tuple[int, str]


class Unreadable(Exception):
    """Bytes this reader does not read as a record."""


@dataclass
class Context:
    """What a rule reads besides the case record: the member directory and its authority."""

    directory: Path
    authority: dict[str, Any]


Rule = tuple[str, Callable[[dict[str, Any], Context], bool]]


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _json(value: object) -> bytes:
    return (json.dumps(value, indent=2, sort_keys=True, ensure_ascii=True) + "\n").encode()


def _holds_float(value: Any) -> bool:
    if isinstance(value, float):
        return True
    if isinstance(value, dict):
        return any(_holds_float(item) for item in value.values())
    return isinstance(value, list) and any(_holds_float(item) for item in value)


def digest_of(record: dict[str, Any]) -> str:
    """The digest a record carries: SHA-256 over its canonical bytes without ``digest``."""
    body = {key: value for key, value in record.items() if key != "digest"}
    return _sha(json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode())


def _digest_or_none(record: dict[str, Any]) -> str | None:
    """``digest_of``, or None for a record holding a non-integer number: the two readers
    spell a float differently, so no digest over one is shared."""
    return None if _holds_float(record) else digest_of(record)


# Reading bytes


def _has_surrogate(text: str) -> bool:
    return any("\ud800" <= char <= "\udfff" for char in text)


def _interoperable(value: Any, depth: int = 0) -> bool:
    """Whether a parsed value is one both readers hold alike: integers inside the I-JSON
    range, no lone surrogate, nesting no deeper than 64."""
    if isinstance(value, (list, dict)):
        depth += 1
        if depth > _MAX_DEPTH:
            return False
    if isinstance(value, bool) or value is None:
        return True
    if isinstance(value, int):
        return -_I_JSON_MAX <= value <= _I_JSON_MAX
    if isinstance(value, float):
        return math.isfinite(value)
    if isinstance(value, str):
        return not _has_surrogate(value)
    if isinstance(value, list):
        return all(_interoperable(item, depth) for item in value)
    return all(
        not _has_surrogate(key) and _interoperable(item, depth) for key, item in value.items()
    )


def read_json(path: Path) -> Any:
    """The parsed file, or :class:`Unreadable`."""
    try:
        value = strictjson.loads(path.read_bytes().decode("utf-8"))
    except (OSError, UnicodeDecodeError, ValueError) as exc:
        raise Unreadable(str(exc)) from None
    if not _interoperable(value):
        raise Unreadable("a value outside the shared profile")
    return value


# Values


def _map(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _list(value: Any) -> list[Any]:
    return value if isinstance(value, list) else []


def _str(value: Any) -> str:
    return value if isinstance(value, str) else ""


def _dig(record: Any, *path: str) -> Any:
    for step in path:
        if not isinstance(record, dict):
            return None
        record = record.get(step)
    return record


def _present(value: Any) -> bool:
    if value is None:
        return False
    if isinstance(value, (str, list, dict)):
        return len(value) > 0
    return True


def _same(a: Any, b: Any) -> bool:
    """JSON equality that keeps types apart: 1, 1.0 and true are three values."""
    if isinstance(a, bool) or isinstance(b, bool):
        return type(a) is type(b) and a == b
    if isinstance(a, (int, float)) or isinstance(b, (int, float)):
        return type(a) is type(b) and a == b
    if isinstance(a, list) and isinstance(b, list):
        return len(a) == len(b) and all(_same(x, y) for x, y in zip(a, b, strict=True))
    if isinstance(a, dict) and isinstance(b, dict):
        return a.keys() == b.keys() and all(_same(a[key], b[key]) for key in a)
    return type(a) is type(b) and a == b


def _party(value: Any) -> str | None:
    """A party identifier as compared: surrounding white space removed, ASCII letters
    lower-cased; None for a non-string, a blank one, or one holding a character outside
    printable ASCII (a zero-width space, a byte order mark, a full-width or accented letter,
    an inner space)."""
    if not isinstance(value, str):
        return None
    trimmed = value.strip(_WHITE_SPACE)
    if not trimmed or any(not "\x21" <= char <= "\x7e" for char in trimmed):
        return None
    return trimmed.translate(_ASCII_LOWER)


def _ignorable(char: str) -> bool:
    code = ord(char)
    return char in _WHITE_SPACE or any(low <= code <= high for low, high in IGNORABLE_RANGES)


# Times


def _days_in(year: int, month: int) -> int:
    if month == 2:
        return 29 if year % 4 == 0 and (year % 100 != 0 or year % 400 == 0) else 28
    return 30 if month in (4, 6, 9, 11) else 31


def _days_from_civil(year: int, month: int, day: int) -> int:
    year -= month <= 2
    era = year // 400
    yoe = year - era * 400
    doy = (153 * (month + (-3 if month > 2 else 9)) + 2) // 5 + day - 1
    return era * 146097 + yoe * 365 + yoe // 4 - yoe // 100 + doy - 719468


def instant(value: Any) -> Instant | None:
    """A time as (seconds since the epoch, fraction digits), or None when unreadable."""
    match = _TIME.fullmatch(value) if isinstance(value, str) else None
    if match is None:
        return None
    year, month, day, hour, minute, second = (int(match.group(i)) for i in range(1, 7))
    offset = 0
    if match.group(8):
        hours, minutes = int(match.group(9)), int(match.group(10))
        if hours > 23 or minutes > 59:
            return None
        offset = (hours * 3600 + minutes * 60) * (1 if match.group(8) == "+" else -1)
    if year < 1 or not 1 <= month <= 12 or not 1 <= day <= _days_in(year, month):
        return None
    if hour > 23 or minute > 59 or second > 59:
        return None
    seconds = _days_from_civil(year, month, day) * 86400 + hour * 3600 + minute * 60 + second
    return seconds - offset, (match.group(7) or "").rstrip("0")


def _later(a: Instant, b: Instant) -> bool:
    if a[0] != b[0]:
        return a[0] > b[0]
    width = max(len(a[1]), len(b[1]))
    return a[1].ljust(width, "0") > b[1].ljust(width, "0")


def _after(later: Any, earlier: Any) -> bool:
    """Whether ``later`` is a readable time after the readable time ``earlier``."""
    a, b = instant(later), instant(earlier)
    return a is not None and b is not None and _later(a, b)


# accountability-pair (issue 8)


def _decision(r: dict[str, Any]) -> dict[str, Any]:
    return _map(r.get("decisionRecord"))


def _settlement(r: dict[str, Any]) -> dict[str, Any]:
    return _map(r.get("settlementRecord"))


def _digest_mismatch(record: dict[str, Any]) -> bool:
    declared = record.get("digest")
    return not isinstance(declared, str) or not declared or declared != _digest_or_none(record)


def _record_digest_mismatch(r: dict[str, Any], _: Context) -> bool:
    return _digest_mismatch(_decision(r)) or _digest_mismatch(_settlement(r))


def _attestation_not_shared(r: dict[str, Any], _: Context) -> bool:
    before, after = _dig(_decision(r), "attestation"), _dig(_settlement(r), "attestation")
    return _present(before) and _present(after) and not _same(before, after)


def _pair_status_after_action(r: dict[str, Any], _: Context) -> bool:
    decision = _decision(r)
    return _after(_dig(decision, "revocationState", "checkedAt"), decision.get("actionTime"))


DECISION_FIELDS = (
    ("attestation", "jti"),
    ("attestation", "keyId"),
    ("revocationState", "listVersion"),
    ("revocationState", "checkedAt"),
    ("policy", "version"),
    ("policy", "runningState"),
    ("decision",),
    ("actionTime",),
)


def _decision_field_missing(r: dict[str, Any], _: Context) -> bool:
    decision = _decision(r)
    if any(not _present(_dig(decision, *path)) for path in DECISION_FIELDS):
        return True
    times = (decision.get("actionTime"), _dig(decision, "revocationState", "checkedAt"))
    if any(instant(value) is None for value in times):
        return True
    return not _present(_dig(_settlement(r), "attestation"))


# authority-at-transaction (issue 13)


def _whole_time(value: Any) -> bool:
    return isinstance(value, str) and "." not in value and instant(value) is not None


def _number(value: Any) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool)


def _strings(record: Any, *names: str) -> bool:
    return isinstance(record, dict) and all(isinstance(record.get(n), str) for n in names)


def _names_unreadable(value: Any) -> bool:
    """A member name that is not ASCII, two names equal but for case, or a name equal to
    one the authority readers read but for case."""
    if isinstance(value, list):
        return any(_names_unreadable(item) for item in value)
    if not isinstance(value, dict):
        return False
    seen: set[str] = set()
    for name, item in value.items():
        lowered = name.translate(_ASCII_LOWER)
        if not name.isascii() or lowered in seen:
            return True
        if _AUTHORITY_NAMES.get(lowered, name) != name:
            return True
        seen.add(lowered)
        if _names_unreadable(item):
            return True
    return False


def _bare_file(name: Any, directory: Path) -> bool:
    if not isinstance(name, str) or name in ("", ".", "..") or any(c in name for c in "/\\\0"):
        return False
    path = directory / name
    return not path.is_symlink() and path.is_file()


def _hop_readable(hop: Any) -> bool:
    return (
        _strings(hop, "grantId")
        and isinstance(hop.get("scope"), list)
        and all(isinstance(s, str) for s in hop["scope"])
        and _whole_time(hop.get("notBefore"))
        and _whole_time(hop.get("expiresAt"))
    )


def _evidence_readable(evidence: Any) -> bool:
    if not isinstance(evidence, dict) or not _whole_time(evidence.get("observedAt")):
        return False
    if not (_number(evidence.get("evidenceAgeSeconds")) and _number(evidence.get("maxAgeSeconds"))):
        return False
    revoked = evidence.get("revokedGrants", [])
    return isinstance(revoked, list) and all(
        _strings(entry, "grantId") and _whole_time(entry.get("revokedAt")) for entry in revoked
    )


def _age_out_of_range(authority: dict[str, Any]) -> bool:
    """Whether the decision time and the evidence observation time are further apart than a
    Go duration holds, counted in whole seconds (both are whole-second times)."""
    decided = instant(authority.get("decisionTime"))
    observed = instant(_dig(authority, "authorityEvidence", "observedAt"))
    if decided is None or observed is None:
        return True
    return abs(decided[0] - observed[0]) > AGE_BOUND_SECONDS


def authority_unreadable(authority: dict[str, Any], directory: Path) -> bool:
    """Whether the authority record is one the two authority-at-dispatch readers could read
    differently, or that would make one of them fail."""
    hops = authority.get("delegation")
    dispatch = authority.get("dispatch")
    return (
        _names_unreadable(authority)
        or ("contractId" in authority and not isinstance(authority["contractId"], str))
        or not _whole_time(authority.get("decisionTime"))
        or not _strings(authority.get("approvedAction"), "tool", "target", "payloadSha256")
        or not _strings(dispatch, "tool", "target", "payloadFile")
        or not _bare_file(_map(dispatch).get("payloadFile"), directory)
        or not _evidence_readable(authority.get("authorityEvidence"))
        or not isinstance(hops, list)
        or not hops
        or not all(_hop_readable(hop) for hop in hops)
        or _age_out_of_range(authority)
    )


def _hops(c: Context) -> list[dict[str, Any]]:
    return [hop for hop in _list(c.authority.get("delegation")) if isinstance(hop, dict)]


def _chain_person(c: Context) -> str | None:
    hops = _hops(c)
    person = hops[0].get("grantee") if hops else None
    return person if isinstance(person, str) else None


def _employment_of_chain_person(r: dict[str, Any], c: Context) -> dict[str, Any] | None:
    employment = r.get("employment")
    if not isinstance(employment, dict):
        return None
    person = employment.get("person")
    if not isinstance(person, str) or person != _chain_person(c):
        return None
    return employment


def _status_read_after_transaction(r: dict[str, Any], c: Context) -> bool:
    """A status or link read after the order, or a grant signed after it."""
    when = c.authority.get("decisionTime")
    return (
        _after(_dig(c.authority, "authorityEvidence", "observedAt"), when)
        or any(_after(_map(link).get("verifiedAt"), when) for link in _list(r.get("links")))
        or any(_after(s.get("signedAt"), when) for s in _signatures(r))
    )


def _authorizer_left(r: dict[str, Any], c: Context) -> bool:
    """Only a missing endedAt means still employed; any present value that is not a time
    after the order is an end of employment at or before it."""
    employment = _employment_of_chain_person(r, c)
    if employment is None or "endedAt" not in employment:
        return False
    end, decided = instant(employment["endedAt"]), instant(c.authority.get("decisionTime"))
    return end is None or decided is None or not _later(end, decided)


def _chain_root_not_business(_: dict[str, Any], c: Context) -> bool:
    """The delegation is one chain from a business through a person to agents: every hop
    after the first is granted by the previous hop's grantee to an agent."""
    hops = _hops(c)
    if len(hops) < 2:
        return True
    business, person = _str(hops[0].get("grantor")), _str(hops[0].get("grantee"))
    agent = _str(hops[-1].get("grantee"))
    if not (
        business.startswith("business:")
        and person.startswith("person:")
        and agent.startswith("agent:")
        and len({business, person, agent}) == 3
    ):
        return True
    return any(
        _str(hop.get("grantor")) != _str(previous.get("grantee"))
        or not _str(hop.get("grantee")).startswith("agent:")
        for previous, hop in zip(hops, hops[1:], strict=False)
    )


def _signatures(r: dict[str, Any]) -> list[dict[str, Any]]:
    return [s for s in _list(r.get("signatures")) if isinstance(s, dict)]


def _window(r: dict[str, Any], signature: dict[str, Any]) -> dict[str, Any] | None:
    key = signature.get("keyId")
    window = _map(r.get("keys")).get(key) if isinstance(key, str) else None
    return window if isinstance(window, dict) else None


def _key_not_valid_at_signing(r: dict[str, Any], _: Context) -> bool:
    """A signature with no readable signing time, or one made outside its key's window."""
    for signature in _signatures(r):
        signed = instant(signature.get("signedAt"))
        if signed is None:
            return True
        window = _window(r, signature)
        if window is None:
            continue
        start, end = instant(window.get("validFrom")), instant(window.get("validUntil"))
        if start is None or end is None:
            return True
        if _later(start, signed) or not _later(end, signed):
            return True
    return False


def _employment_record_absent(r: dict[str, Any], c: Context) -> bool:
    return _employment_of_chain_person(r, c) is None


def _key_history_absent(r: dict[str, Any], c: Context) -> bool:
    raw = _list(r.get("signatures"))
    if any(not _strings(signature, "grantId") for signature in raw):
        return True
    signatures = _signatures(r)
    if any(_window(r, signature) is None for signature in signatures):
        return True
    signed = {s.get("grantId") for s in signatures if isinstance(s.get("grantId"), str)}
    return any(hop.get("grantId") not in signed for hop in _hops(c))


def _link_readable(link: Any) -> bool:
    return _strings(link, "grantId") and instant(link.get("verifiedAt")) is not None


def _link_validity_missing(r: dict[str, Any], c: Context) -> bool:
    """Any link that is not a grant with a readable verification time, or a hop with no
    such link: one readable link never vouches for another whose time cannot be read."""
    links = _list(r.get("links"))
    if not all(_link_readable(link) for link in links):
        return True
    verified = {link["grantId"] for link in links}
    return any(hop.get("grantId") not in verified for hop in _hops(c))


# demonstration (issue 25)


def _claims(r: dict[str, Any]) -> list[Any]:
    return _list(r.get("claims"))


def _claim_state_after_transaction(r: dict[str, Any], _: Context) -> bool:
    when = r.get("transactionTime")
    return any(_after(_map(claim).get("observedAt"), when) for claim in _claims(r))


def _claimed(r: dict[str, Any]) -> bool:
    """Completeness is claimed unless the record says otherwise: a completeness object whose
    ``claimed`` is JSON false. A record that says nothing has not said so."""
    done = r.get("completeness")
    return not (isinstance(done, dict) and done.get("claimed") is False)


def _parties(done: dict[str, Any]) -> tuple[set[str], bool]:
    """The readable parties as compared, and whether the list is a list every entry of which
    is readable; when it is not, who the parties are cannot be read."""
    raw = done.get("parties")
    if not isinstance(raw, list):
        return set(), False
    read = [_party(entry) for entry in raw]
    return {entry for entry in read if entry is not None}, None not in read


def _completeness_by_party(r: dict[str, Any], _: Context) -> bool:
    done = _map(r.get("completeness"))
    committer = _party(done.get("committedBy"))
    return _claimed(r) and committer is not None and committer in _parties(done)[0]


def _binding_unmarked(r: dict[str, Any], _: Context) -> bool:
    legal = _dig(r, "accountable", "legalIdentity")
    return _present(legal) and _dig(legal, "basis") not in BASES


def _claim_time_missing(r: dict[str, Any], _: Context) -> bool:
    claims = _claims(r)
    if instant(r.get("transactionTime")) is None or not claims:
        return True
    return any(instant(_map(claim).get("observedAt")) is None for claim in claims)


def _issuer_only(r: dict[str, Any], _: Context) -> bool:
    """A claim with no readable issuer, or with no readable corroborator other than it."""
    for claim in _claims(r):
        if not isinstance(claim, dict):
            return True
        issuer = _party(claim.get("assertedBy"))
        if issuer is None:
            return True
        corroborators = {_party(p) for p in _list(claim.get("corroboratedBy"))} - {None}
        if not corroborators - {issuer}:
            return True
    return False


def _completeness_uncommitted(r: dict[str, Any], _: Context) -> bool:
    done = _map(r.get("completeness"))
    parties, all_read = _parties(done)
    return _claimed(r) and (_party(done.get("committedBy")) is None or not parties or not all_read)


def _legal_identity_unresolved(r: dict[str, Any], _: Context) -> bool:
    name = _dig(r, "accountable", "legalIdentity", "name")
    return not (isinstance(name, str) and any(not _ignorable(char) for char in name))


RULES_BY_KIND: dict[str, tuple[Rule, ...]] = {
    "accountability-pair": (
        ("record_digest_mismatch", _record_digest_mismatch),
        ("attestation_not_shared", _attestation_not_shared),
        ("status_read_after_transaction", _pair_status_after_action),
        ("decision_field_missing", _decision_field_missing),
    ),
    "authority-at-transaction": (
        ("status_read_after_transaction", _status_read_after_transaction),
        # The authority-at-dispatch checks run next, in that reader's own order (see decide).
        ("authorizer_left_before_transaction", _authorizer_left),
        ("chain_root_not_business", _chain_root_not_business),
        ("key_not_valid_at_signing", _key_not_valid_at_signing),
        ("employment_record_absent", _employment_record_absent),
        ("key_history_absent", _key_history_absent),
        ("chain_link_validity_missing", _link_validity_missing),
    ),
    "demonstration": (
        ("status_read_after_transaction", _claim_state_after_transaction),
        ("completeness_committed_by_party", _completeness_by_party),
        ("binding_basis_unmarked", _binding_unmarked),
        ("claim_time_missing", _claim_time_missing),
        ("identity_claim_issuer_signed_only", _issuer_only),
        ("completeness_commitment_absent", _completeness_uncommitted),
        ("legal_identity_unresolved", _legal_identity_unresolved),
    ),
}
INDETERMINATE_RULES = frozenset(
    {
        "decision_field_missing",
        "employment_record_absent",
        "key_history_absent",
        "chain_link_validity_missing",
        "claim_time_missing",
        "identity_claim_issuer_signed_only",
        "completeness_commitment_absent",
        "legal_identity_unresolved",
    }
)
# The authority-at-dispatch checks that decide a case of kind authority-at-transaction and
# that this corpus forces. Its other checks (the contract identifier and the stated age of
# the evidence) still run and are forced by the authority-at-dispatch corpus.
AUTHORITY_RULES = (
    "authority_evidence_stale",
    "grant_revoked",
    "grant_expired",
    "scope_amplified",
    "dispatch_not_approved",
)
RULES = tuple(
    dict.fromkeys(
        [name for rules in RULES_BY_KIND.values() for name, _ in rules] + list(AUTHORITY_RULES)
    )
)
# The authority checks run after the status-time rule and before the others.
_AUTHORITY_AFTER = "status_read_after_transaction"
_UNREADABLE = {"decision": REJECTED, "reason": RECORD_UNREADABLE}


def _authority_answer(c: Context, skip: frozenset[str]) -> dict[str, str] | None:
    """The authority-at-dispatch reader's refusal, ``_UNREADABLE``, or None when it allows."""
    if authority_unreadable(c.authority, c.directory):
        return _UNREADABLE
    try:
        answer = authoritydispatch.verify(
            c.directory / "authority.json", skip & frozenset(AUTHORITY_RULES)
        )
    except Exception:  # noqa: BLE001 -- any failure of the called reader is the record's
        return _UNREADABLE
    if answer["decision"] != authoritydispatch.ALLOW:
        return {"decision": REJECTED, "reason": answer["reason"]}
    return None


def decide(record: Any, case_path: Path, skip: frozenset[str] = frozenset()) -> dict[str, str]:
    """The reference reader's decision: the first rule that fires, else accepted."""
    if not isinstance(record, dict):
        return dict(_UNREADABLE)
    kind = record.get("kind")
    if not isinstance(kind, str) or kind not in RULES_BY_KIND:
        return {"decision": REJECTED, "reason": "kind_unknown"}
    context = Context(case_path.parent, {})
    if kind == "authority-at-transaction":
        try:
            authority = read_json(case_path.parent / "authority.json")
        except Unreadable:
            return dict(_UNREADABLE)
        if not isinstance(authority, dict):
            return dict(_UNREADABLE)
        context.authority = authority
    for name, fires in RULES_BY_KIND[kind]:
        if name not in skip and fires(record, context):
            return {
                "decision": INDETERMINATE if name in INDETERMINATE_RULES else REJECTED,
                "reason": name,
            }
        if kind == "authority-at-transaction" and name == _AUTHORITY_AFTER:
            refusal = _authority_answer(context, skip)
            if refusal is not None:
                return dict(refusal)
    return {"decision": ACCEPTED, "reason": ACCEPT_REASON[kind]}


def verify(case_path: Path, skip: frozenset[str] = frozenset()) -> dict[str, str]:
    """The decision for one case.json; an unreadable record is a verdict, never an error."""
    try:
        record = read_json(case_path)
    except Unreadable:
        return dict(_UNREADABLE)
    return decide(record, case_path, skip)


def _fixture_error(directory: Path, entry: dict[str, Any]) -> str | None:
    files = entry["files"]
    actual = {path.name for path in directory.iterdir() if path.is_file()}
    if actual != set(files):
        return "file set changed"
    if any(_sha((directory / name).read_bytes()) != digest for name, digest in files.items()):
        return "fixture digest mismatch"
    return None


def _validated_entries(root: Path) -> tuple[list[dict[str, Any]], str | None]:
    manifest = strictjson.loads((root / "MANIFEST.json").read_text(encoding="utf-8"))
    entries = manifest["vectors"]
    if _sha(_json(entries)) != manifest["corpusDigest"]:
        return [], "manifest digest mismatch"
    if manifest.get("suite") != SUITE:
        return [], "unexpected suite"
    ids = {entry["id"] for entry in entries}
    if not entries or len(ids) != len(entries):
        return [], "empty or duplicate vector identifiers"
    if any(entry.get("path") != f"cases/{entry['id']}" for entry in entries):
        return [], "case path does not match identifier"
    actual_dirs = {p.name for p in (root / "cases").iterdir() if p.is_dir()}
    if actual_dirs != ids:
        return [], "case directories do not match manifest"
    by_id = {entry["id"]: entry for entry in entries}
    for entry in entries:
        decision, reason = entry["expected"]["decision"], entry["expected"]["reason"]
        if decision == ACCEPTED:
            continue
        twin = by_id.get(entry.get("twin", ""))
        if twin is None or twin["expected"]["decision"] != ACCEPTED:
            return [], f"{entry['id']}: a non-accepted member must name an accepted twin"
        if reason not in RULES or (decision == INDETERMINATE) != (reason in INDETERMINATE_RULES):
            return [], f"{entry['id']}: {decision}/{reason} is not a rule this reader applies"
    return entries, None


def _external_answer(command: list[str], case_path: Path) -> tuple[bool, dict[str, Any] | str]:
    try:
        result = subprocess.run(
            [*command, str(case_path), "--json"],
            capture_output=True,
            text=True,
            timeout=90,
            check=False,
        )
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
    verifier: str | list[str] | None = None,
    root: Path = ROOT,
    skip: frozenset[str] = frozenset(),
) -> tuple[int, list[str]]:
    """Check every case through the named verifier or the reference reader.

    Returns the number of cases answered and every disagreement.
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
        name, directory = entry["id"], root / entry["path"]
        fixture_error = _fixture_error(directory, entry)
        if fixture_error:
            errors.append(f"{name}: {fixture_error}")
            continue
        observed: dict[str, Any] | str
        if command is None:
            ran, observed = True, verify(directory / "case.json", skip)
        else:
            ran, observed = _external_answer(command, directory / "case.json")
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
    parser = argparse.ArgumentParser(description=(__doc__ or SUITE).splitlines()[0])
    parser.add_argument("case", nargs="?", help="judge one case.json with the reference reader")
    parser.add_argument("--json", action="store_true", help="print the decision as JSON")
    parser.add_argument("--verifier", help="run every case through this verifier instead")
    args = parser.parse_args(argv)
    if args.case:
        answer = verify(Path(args.case))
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
