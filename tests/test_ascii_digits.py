"""A decimal the Python readers take from untrusted text is ASCII digits, as the Go readers'.

``str.isdigit()`` is true for other scripts' digits ("\\u0661", ARABIC-INDIC DIGIT ONE) and for
superscripts ("\\u00b2"); ``int()`` reads the first as 1 and raises on the second. The Go twins
read ``^[0-9]+$`` or round-trip through ``strconv``, so each reader here holds to ASCII digits.
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "packaging"))
from agent_evidence_vectors import assertiongrade, recorded, x402binding  # noqa: E402

NOT_ASCII = ("١٢", "²", "１", "1٠")


def _past(before: object, head: object = 2_000_000_000) -> bool:
    record = {
        "payment": {"authorization": {"validBefore": before}},
        "chain_read": {"head": {"timestamp": head, "finalized": True}},
    }
    return x402binding._past_valid_before(record)


def test_valid_before_is_ascii_digits() -> None:
    assert _past("1999999999")
    assert not _past("2000000001")
    for before in NOT_ASCII:
        assert not _past(before), before
    assert not _past("")
    assert not _past(1)
    assert not _past("1", head=True)


def test_pointer_index_is_an_rfc6901_index() -> None:
    document = {"a": [10, 11, 12]}
    assert recorded._pointer(document, "/a/0") == 10
    assert recorded._pointer(document, "/a/2") == 12
    for token in ("01", "00", "+1", "-0", "3", *NOT_ASCII):
        with pytest.raises(KeyError):
            recorded._pointer(document, "/a/" + token)


def test_checkpoint_size_is_ascii_digits() -> None:
    root = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
    origin, size, _ = assertiongrade.parse_checkpoint_body(f"log\n12\n{root}\n".encode())
    assert (origin, size) == ("log", 12)
    for text in ("012", "", "+1", *NOT_ASCII):
        with pytest.raises(assertiongrade.Malformed):
            assertiongrade.parse_checkpoint_body(f"log\n{text}\n{root}\n".encode())
