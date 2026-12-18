package corpusreaders

import (
	"regexp"
	"strconv"
	"strings"
)

// Network identifiers: CAIP-2, the x402 v1 names, and the one EVM chain
// grammar. The Python twin is packaging/agent_evidence_vectors/caip2.py, and
// testdata/network-spellings.json holds the two to one table: its names column
// for caip2Network, its evm column for evmNetwork.
//
// The x402 payment binding carries any CAIP-2 namespace (x402 settles on Solana
// and others), so caip2Network lets every namespace name itself. An EIP-3009
// authorization is signed under an EIP-712 domain whose chainId is an EVM chain
// id, so a reader of an EIP-3009 record takes evmNetwork: an identifier that
// names an EVM chain in the one spelling eip155ChainID reads, and nothing else.
// eip3009Digest signs under the same grammar.

var caip2Pattern = regexp.MustCompile(`^[-a-z0-9]{3,8}:[-_a-zA-Z0-9]{1,32}$`)

// eip155Reference is the one spelling of an eip155 reference: the chain id in
// base 10 with no sign, prefix or leading zero (ChainAgnostic namespaces,
// eip155/caip2.md). eip155:08453 and eip155:0x2105 match caip2Pattern and name
// chain 8453 too; a reader that kept them as served would hold three keys for
// one chain.
var eip155Reference = regexp.MustCompile(`^(0|[1-9][0-9]*)$`)

// eip155Chain is the eip155 identifier an EIP-712 domain can carry as its
// chainId: a positive chain id of at most 19 decimal digits.
var eip155Chain = regexp.MustCompile(`^eip155:([1-9][0-9]{0,18})$`)

// v1ChainIDs are the x402 v1 network names and their EVM chain ids, at the x402
// commit the x402 binding manifest pins.
var v1ChainIDs = map[string]int{
	"base": 8453, "base-sepolia": 84532, "ethereum": 1, "polygon": 137,
	"polygon-amoy": 80002, "avalanche": 43114, "avalanche-fuji": 43113,
	"abstract": 2741, "abstract-testnet": 11124, "iotex": 4689, "sei": 1329,
	"sei-testnet": 1328, "peaq": 3338, "story": 1514, "educhain": 41923,
	"skale-base-sepolia": 324705682, "megaeth": 4326, "monad": 143,
	"monad-testnet": 10143, "stable": 988, "stable-testnet": 2201, "celo": 42220,
	"flare": 14, "hemi": 43111, "hemi-testnet": 743111,
}

// caip2Network is the chain a served identifier names, in its one canonical
// spelling, or "" when it names none. A CAIP-2 identifier names itself, except an
// eip155 reference spelled other than in base 10 without a leading zero, which is
// refused rather than rewritten; an x402 v1 name maps to the canonical eip155
// identifier of its chain. The rule is network_id's in caip2.py.
func caip2Network(v any) string {
	s, ok := v.(string)
	if !ok {
		return ""
	}
	if caip2Pattern.MatchString(s) {
		namespace, reference, _ := strings.Cut(s, ":")
		if namespace == "eip155" && !eip155Reference.MatchString(reference) {
			return ""
		}
		return s
	}
	if chain, known := v1ChainIDs[s]; known {
		return "eip155:" + strconv.Itoa(chain)
	}
	return ""
}

// eip155ChainID is the chain id of a canonical eip155 identifier, as its
// decimal digits, which eip3009Digest hands to evmUint as the domain chainId; no
// integer type bounds the grammar (19 digits overflow an int64). It is
// eip155_chain_id in caip2.py.
func eip155ChainID(canonical string) (string, bool) {
	m := eip155Chain.FindStringSubmatch(canonical)
	if m == nil {
		return "", false
	}
	return m[1], true
}

// evmNetwork is the EVM chain a served identifier names, in its one canonical
// spelling, or "": caip2Network first, so an x402 v1 name maps, and then the
// result must be one eip155ChainID reads. It is evm_network in caip2.py.
func evmNetwork(v any) string {
	found := caip2Network(v)
	if _, ok := eip155ChainID(found); !ok {
		return ""
	}
	return found
}
