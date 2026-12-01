"""network_id names a chain only in its one canonical spelling.

The table (corpusreaders/testdata/network-spellings.json) holds network_id and the Go reader's
xbNetwork to one set of answers. The property test states the eip155 grammar on its own, apart
from the code: under the eip155 namespace a reference names a chain exactly when it is the chain
id in base 10, ASCII digits with no leading zero, at most 32 characters (CAIP-2's bound).
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

from hypothesis import given, settings
from hypothesis import strategies as st

REPO = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(REPO / "packaging"))

from agent_evidence_vectors.x402binding import network_id  # noqa: E402

TABLE = json.loads(
    (REPO / "corpusreaders" / "testdata" / "network-spellings.json").read_text(encoding="utf-8")
)
CAIP2_REFERENCE_ALPHABET = "-_" + "".join(chr(c) for c in range(48, 58)) + "abcdefABCDEFxXz"


def test_every_served_spelling_names_what_the_table_says() -> None:
    wrong = [
        (case["served"], network_id(case["served"]), case["names"])
        for case in TABLE["cases"]
        if network_id(case["served"]) != case["names"]
    ]
    assert wrong == []
    assert all(network_id(value) is None for value in TABLE["nonString"])


def _canonical_base10(reference: str) -> bool:
    digits = all("0" <= c <= "9" for c in reference)
    return digits and 1 <= len(reference) <= 32 and (reference == "0" or reference[0] != "0")


@settings(max_examples=3000, deadline=None)
@given(st.text(alphabet=CAIP2_REFERENCE_ALPHABET, min_size=1, max_size=34))
def test_an_eip155_reference_names_a_chain_only_in_base_10(reference: str) -> None:
    served = f"eip155:{reference}"
    expected = served if _canonical_base10(reference) else None
    assert network_id(served) == expected


@settings(max_examples=1000, deadline=None)
@given(st.integers(min_value=0, max_value=10**32 - 1), st.integers(min_value=1, max_value=4))
def test_one_chain_has_one_spelling(chain: int, zeros: int) -> None:
    assert network_id(f"eip155:{chain}") == f"eip155:{chain}"
    assert network_id(f"eip155:{'0' * zeros}{chain}") is None
    assert network_id(f"eip155:{hex(chain)}") is None
