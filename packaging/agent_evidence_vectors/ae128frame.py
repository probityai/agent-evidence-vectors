"""Reader for the 128-octet iqa attestation envelope ("AE128").

Written solely from the excerpt of draft-li-rttp-iqa-addressing-03 (Section 6.1
in part, the opening of Section 7, Section 7.2 and Section 7.2.1).

"accept" means what Section 7.2 says it means: the bytes are well-formed, the
lease has not run out, and the attestation verifies. It is not reliance or
authorisation, which belong to the caller. Replay detection, a SHOULD that
needs state across frames, is also left to the caller. The points the text
leaves open are listed in corpora/vectors-attestation-envelope/README.md.

This module was written before its author saw any case or any other checker. The
only change since is that step (1) is two functions instead of the opening of
one. attestationenvelope.py wraps it for the corpus.
"""

from __future__ import annotations

import hashlib
import hmac
from collections.abc import Iterator
from typing import Final

FRAME_LENGTH: Final = 128
MAGIC: Final = b"IQAE"
VERSION: Final = b"\x01"
ALGORITHM_HMAC_SHA256: Final = b"\x01"
FLAGS: Final = b"\x00\x00"
ORGAN_LENGTH: Final = 8
STANDINGS: Final = {
    b"\x00": "ghost",
    b"\x01": "probation",
    b"\x02": "radiant",
    b"\x03": "genesis",
}

# Section 6.1: implementations SHOULD declare which lease boundary they use.
# This one follows step (2): only an expiry *earlier* than now is expired.
LEASE_INSTANT_IS_FRESH: Final = True

# One name per distinct check, in the order the verification procedure lists
# them. Each name is also the reason returned when that check rejects.
CHECKS: Final[tuple[str, ...]] = (
    # step (1)
    "length_not_128",
    "magic_unknown",
    "version_unknown",
    "algorithm_not_hmac_sha256",
    "flags_nonzero",
    "organ_not_ascii",
    "standing_outside_set",
    "reserved_nonzero",
    "extension_nonzero",
    # step (2)
    "lease_expired",
    # step (3)
    "organ_key_not_carried",
    "attestation_mismatch",
)


def _failed_header(frame: bytes) -> Iterator[str]:
    """Step (1), octets 0 to 7: the length and the fixed values of the header."""
    if len(frame) != FRAME_LENGTH:
        yield "length_not_128"
    if frame[0:4] != MAGIC:
        yield "magic_unknown"
    if frame[4:5] != VERSION:
        yield "version_unknown"
    if frame[5:6] != ALGORITHM_HMAC_SHA256:
        yield "algorithm_not_hmac_sha256"
    if frame[6:8] != FLAGS:
        yield "flags_nonzero"


def _failed_body(frame: bytes) -> Iterator[str]:
    """Step (1), octets 64 to 127: the organ, the closed set and the zero fields."""
    organ = frame[64:72]
    if len(organ) != ORGAN_LENGTH or not organ.isascii():
        yield "organ_not_ascii"
    if frame[80:81] not in STANDINGS:
        yield "standing_outside_set"
    if any(frame[81:96]):
        yield "reserved_nonzero"
    if any(frame[96:128]):
        yield "extension_nonzero"


def _failed_checks(frame: bytes, key: bytes | None, now: int) -> Iterator[str]:
    """Yield the name of every check the frame fails, in procedure order.

    Fields are taken as slices, never by index, so evaluation can go on past a
    failed length check (when a test has switched it off) without raising.
    """
    # Step (1): fixed layout and closed value sets.
    yield from _failed_header(frame)
    yield from _failed_body(frame)

    # Step (2): the lease, against the receiver's own clock.
    if int.from_bytes(frame[8:16], "big") < now:
        yield "lease_expired"

    # Step (3): the attestation, over the frame with its own field zeroed.
    if key is None:
        yield "organ_key_not_carried"
        key = b""  # reached only when a test has switched that check off
    covered = frame[0:32] + bytes(32) + frame[64:128]
    expected = hmac.new(key, covered, hashlib.sha256).digest()
    if not hmac.compare_digest(expected, frame[32:64]):
        yield "attestation_mismatch"

    # Step (4), interpreting the standing byte, rejects nothing further: the
    # closed set was enforced in step (1). STANDINGS gives the names.


def read_frame(
    frame: bytes,
    key: bytes | None,
    now: int,
    *,
    skip: frozenset[str] = frozenset(),
) -> tuple[str, str]:
    """Decide on one frame: ("accept", "frame_accepted") or ("reject", reason).

    key  -- the key material this receiver carries for the frame's organ, or
            None when it carries none.
    now  -- the receiver's clock, Unix seconds.
    skip -- names from CHECKS to switch off. For tests only: a reader with any
            check off does not implement the specification. An unknown name is
            a ValueError, so a misspelt name cannot pass for a disabled check.

    Never raises, whatever octets the frame holds.
    """
    unknown = skip.difference(CHECKS)
    if unknown:
        raise ValueError(f"unknown check names: {sorted(unknown)}")
    for reason in _failed_checks(frame, key, now):
        if reason not in skip:
            return ("reject", reason)
    return ("accept", "frame_accepted")
