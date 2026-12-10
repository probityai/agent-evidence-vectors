"""Network identifiers: CAIP-2, the x402 v1 names, and the one EVM chain grammar.

Two readers name a network for two contracts. The x402 payment binding carries any CAIP-2
namespace (x402 settles on Solana and others), so :func:`network_id` lets every namespace name
itself and maps an x402 v1 name to its eip155 chain. An EIP-3009 authorization is signed under
an EIP-712 domain whose ``chainId`` is an EVM chain id, so a reader of an EIP-3009 record takes
:func:`evm_network`: an identifier that names an EVM chain in the one spelling
:func:`eip155_chain_id` reads, and nothing else. ``evmsig`` signs under the same grammar, so a
record whose network :func:`evm_network` refuses is one no EIP-3009 signature can be checked
under.

``corpusreaders/caip2.go`` is the Go twin, and ``corpusreaders/testdata/network-spellings.json``
holds the two to one table (its ``names`` column for :func:`network_id`, its ``evm`` column for
:func:`evm_network`).
"""

from __future__ import annotations

import re

__all__ = [
    "CAIP2",
    "EIP155_CHAIN",
    "EIP155_REFERENCE",
    "V1_CHAIN_IDS",
    "eip155_chain_id",
    "evm_network",
    "network_id",
]

CAIP2 = re.compile(r"[-a-z0-9]{3,8}:[-_a-zA-Z0-9]{1,32}")
#: The one spelling of an eip155 reference: the chain id in base 10, with no sign, prefix or
#: leading zero (ChainAgnostic namespaces, eip155/caip2.md: the chain id "should be converted
#: to base 10"). `eip155:08453` and `eip155:0x2105` match CAIP2 and name chain 8453 too; a
#: reader that kept them as served would hold three keys for one chain.
EIP155_REFERENCE = re.compile(r"0|[1-9][0-9]*")
#: The eip155 identifiers an EIP-712 domain can carry as its ``chainId``: a positive chain id of
#: at most 19 decimal digits, the grammar ``evmsig`` signs under.
EIP155_CHAIN = re.compile(r"eip155:([1-9][0-9]{0,18})")

#: x402 v1 network names and their EVM chain ids, at the x402 commit the x402 binding
#: manifest pins (python/x402/mechanisms/evm/v1/constants.py). The corpus profile carries the
#: same table, and a test holds the two equal.
V1_CHAIN_IDS = {
    "base": 8453,
    "base-sepolia": 84532,
    "ethereum": 1,
    "polygon": 137,
    "polygon-amoy": 80002,
    "avalanche": 43114,
    "avalanche-fuji": 43113,
    "abstract": 2741,
    "abstract-testnet": 11124,
    "iotex": 4689,
    "sei": 1329,
    "sei-testnet": 1328,
    "peaq": 3338,
    "story": 1514,
    "educhain": 41923,
    "skale-base-sepolia": 324705682,
    "megaeth": 4326,
    "monad": 143,
    "monad-testnet": 10143,
    "stable": 988,
    "stable-testnet": 2201,
    "celo": 42220,
    "flare": 14,
    "hemi": 43111,
    "hemi-testnet": 743111,
}


def network_id(value: object) -> str | None:
    """The chain a served network identifier names, in its one canonical spelling, or None.

    A CAIP-2 identifier names itself, except an eip155 reference spelled other than in base 10
    without a leading zero, which names no chain here: it is refused rather than rewritten, so
    a record that spells one chain two ways is never read as one record. An x402 v1 name maps
    to the canonical eip155 identifier of its chain.
    """
    if not isinstance(value, str):
        return None
    if CAIP2.fullmatch(value):
        namespace, reference = value.split(":", 1)
        if namespace == "eip155" and not EIP155_REFERENCE.fullmatch(reference):
            return None
        return value
    chain = V1_CHAIN_IDS.get(value)
    return None if chain is None else f"eip155:{chain}"


def eip155_chain_id(canonical: object) -> int | None:
    """The EVM chain id of a canonical ``eip155:<id>`` identifier, or None for any other."""
    if not isinstance(canonical, str):
        return None
    match = EIP155_CHAIN.fullmatch(canonical)
    return int(match.group(1)) if match else None


def evm_network(value: object) -> str | None:
    """The EVM chain a served network identifier names, in its one canonical spelling, or None.

    :func:`network_id` first, so an x402 v1 name maps (``base`` is ``eip155:8453``); then the
    result must be an identifier :func:`eip155_chain_id` reads. Any other namespace, chain 0
    and a chain id past 19 digits name no EVM chain.
    """
    found = network_id(value)
    return found if eip155_chain_id(found) is not None else None
