"""The one encoding rule both identity-binding readers apply to an Ed25519 public key.

A 32-byte key is accepted only when it is canonical and not of small order:

1. with bit 255 (the sign of x) cleared, the little-endian y is below p = 2^255 - 19, and
   the sign bit is not set where x is 0 (y = 1 and y = p - 1);
2. it is not one of the eight canonical encodings of the points of small order.

A signature under a small-order key can be made with no private key (R the identity and
s = 0 verifies under the identity), and Go's ``crypto/ed25519.Verify`` accepts a
non-canonical key, so a DID document publishing either would bind records anyone can make,
or bind them in one reader and not the other. The rule is applied where a key is decoded,
so every check that reads key material sees a refused key as absent. It is about the
encoding only: whether y is on the curve stays the verify primitive's question, which both
rails answer the same way.

The Go twin is ``corpusreaders.ed25519KeyAcceptable``, and
corpusreaders/testdata/reader-byte-probes.json (``ed25519Keys``) holds both to the same rows.
"""

from __future__ import annotations

P = 2**255 - 19
SMALL_ORDER = frozenset(bytes.fromhex(h) for h in (
    "0100000000000000000000000000000000000000000000000000000000000000",  # identity
    "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",  # order 2
    "0000000000000000000000000000000000000000000000000000000000000000",  # order 4
    "0000000000000000000000000000000000000000000000000000000000000080",  # order 4
    "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",  # order 8
    "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa",  # order 8
    "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",  # order 8
    "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85",  # order 8
))


def acceptable(raw: bytes) -> bool:
    """Whether 32 bytes are a canonical Ed25519 public key that is not of small order."""
    if len(raw) != 32:
        return False
    y = int.from_bytes(raw, "little") & ((1 << 255) - 1)
    if y >= P:
        return False
    if raw[31] >> 7 and y in (1, P - 1):
        return False
    return raw not in SMALL_ORDER
