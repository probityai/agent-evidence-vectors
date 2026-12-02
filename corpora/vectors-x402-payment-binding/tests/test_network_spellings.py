"""network_id names a chain only in its one canonical spelling; evm_network names an EVM chain only.

The table (corpusreaders/testdata/network-spellings.json) holds network_id and evm_network and
the Go reader's caip2Network and evmNetwork to one set of answers. The property tests state the
grammars on their own, apart from the code: under the eip155 namespace a reference names a chain
exactly when it is the chain id in base 10, ASCII digits with no leading zero, at most 32
characters (CAIP-2's bound); it names an EVM chain, the chainId an EIP-3009 authorization is
signed under, exactly when it is also 1 to 19 digits and not zero; no other namespace names one.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

REPO = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(REPO / "packaging"))

from agent_evidence_vectors import evmsig  # noqa: E402
from agent_evidence_vectors.caip2 import eip155_chain_id, evm_network, network_id  # noqa: E402

TABLE = json.loads(
    (REPO / "corpusreaders" / "testdata" / "network-spellings.json").read_text(encoding="utf-8")
)
CAIP2_REFERENCE_ALPHABET = "-_" + "".join(chr(c) for c in range(48, 58)) + "abcdefABCDEFxXz"
CAIP2_ALPHABET = CAIP2_REFERENCE_ALPHABET + ":eipvmEIPVM\u0661\uff11 \n"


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


def test_every_served_spelling_names_the_evm_chain_the_table_says() -> None:
    wrong = [
        (case["served"], evm_network(case["served"]), case["evm"])
        for case in TABLE["cases"]
        if evm_network(case["served"]) != case["evm"]
    ]
    assert wrong == []
    assert all(evm_network(value) is None for value in TABLE["nonString"])


def _evm_chain(served: str) -> bool:
    namespace, _, reference = served.partition(":")
    in_grammar = _canonical_base10(reference) and len(reference) <= 19
    return namespace == "eip155" and in_grammar and reference != "0"


@settings(max_examples=2000, deadline=None)
@given(st.text(alphabet=CAIP2_ALPHABET, min_size=1, max_size=40))
def test_an_identifier_names_an_evm_chain_only_in_the_eip155_grammar(served: str) -> None:
    # The alphabet spells no x402 v1 name (each needs a letter it lacks), so no mapping applies.
    assert evm_network(served) == (served if _evm_chain(served) else None)


@settings(max_examples=2000, deadline=None)
@given(st.text(alphabet=CAIP2_REFERENCE_ALPHABET, min_size=1, max_size=34))
def test_an_eip155_reference_names_an_evm_chain_only_up_to_19_digits(reference: str) -> None:
    served = f"eip155:{reference}"
    assert evm_network(served) == (served if _evm_chain(served) else None)


AUTHORIZATION: dict[str, object] = {
    "from": "0x" + "11" * 20,
    "to": "0x" + "22" * 20,
    "value": "1",
    "validAfter": "0",
    "validBefore": "1",
    "nonce": "0x" + "33" * 32,
}


@pytest.mark.parametrize("case", TABLE["cases"], ids=lambda case: repr(case["served"]))
def test_an_authorization_is_signed_only_under_the_evm_grammar(case: dict[str, object]) -> None:
    """eip3009_digest signs under exactly the networks eip155_chain_id reads, and every evm
    value of the table is one it signs under."""
    served = case["served"]
    asset = "0x" + "44" * 20
    if eip155_chain_id(served) is None:
        with pytest.raises(ValueError, match="not an eip155 network"):
            evmsig.eip3009_digest(AUTHORIZATION, served, asset, "USD Coin", "2")
    else:
        assert len(evmsig.eip3009_digest(AUTHORIZATION, served, asset, "USD Coin", "2")) == 32
    if case["evm"] is not None:
        assert eip155_chain_id(case["evm"]) is not None
        assert evmsig.eip3009_digest(AUTHORIZATION, case["evm"], asset, "USD Coin", "2")
