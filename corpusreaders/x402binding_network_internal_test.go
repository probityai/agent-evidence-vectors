package corpusreaders

import (
	"encoding/json"
	"math/rand/v2"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestXBNetworkSpellings holds caip2Network and evmNetwork to the table
// network_id and evm_network in caip2.py are held to by
// corpora/vectors-x402-payment-binding/tests/test_network_spellings.py.
func TestXBNetworkSpellings(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("testdata", "network-spellings.json"))
	if err != nil {
		t.Fatal(err)
	}
	var table struct {
		NonString []any `json:"nonString"`
		Cases     []struct {
			Served string  `json:"served"`
			Names  *string `json:"names"`
			EVM    *string `json:"evm"`
		} `json:"cases"`
	}
	if err := json.Unmarshal(raw, &table); err != nil {
		t.Fatal(err)
	}
	for _, c := range table.Cases {
		want := ""
		if c.Names != nil {
			want = *c.Names
		}
		if got := caip2Network(c.Served); got != want {
			t.Errorf("caip2Network(%q) = %q, the table says %q", c.Served, got, want)
		}
		wantEVM := ""
		if c.EVM != nil {
			wantEVM = *c.EVM
		}
		if got := evmNetwork(c.Served); got != wantEVM {
			t.Errorf("evmNetwork(%q) = %q, the table says %q", c.Served, got, wantEVM)
		}
		// eip3009Digest signs under exactly the identifiers eip155ChainID reads,
		// and every evm value of the table is one of them.
		_, readable := eip155ChainID(c.Served)
		if _, err := eip3009Digest(netTestAuthorization(), c.Served, "0x"+strings.Repeat("44", 20), "USD Coin", "2"); (err == nil) != readable {
			t.Errorf("eip3009Digest under %q: err %v, eip155ChainID reads it: %v", c.Served, err, readable)
		}
		if wantEVM != "" {
			if _, err := eip3009Digest(netTestAuthorization(), wantEVM, "0x"+strings.Repeat("44", 20), "USD Coin", "2"); err != nil {
				t.Errorf("the evm value %q is not one an authorization is signed under: %v", wantEVM, err)
			}
		}
	}
	for _, v := range table.NonString {
		if got := caip2Network(v); got != "" {
			t.Errorf("caip2Network(%v) = %q, want none", v, got)
		}
		if got := evmNetwork(v); got != "" {
			t.Errorf("evmNetwork(%v) = %q, want none", v, got)
		}
	}
}

func netTestAuthorization() map[string]any {
	return map[string]any{
		"from": "0x" + strings.Repeat("11", 20), "to": "0x" + strings.Repeat("22", 20),
		"value": "1", "validAfter": "0", "validBefore": "1", "nonce": "0x" + strings.Repeat("33", 32),
	}
}

// caip2Alphabet is the CAIP-2 alphabet and its near misses: the hex digits in
// both cases, the separators, the letters of eip155 and evm in both cases, an
// Arabic-Indic and a fullwidth digit, a space and a newline.
var caip2Alphabet = []rune("-_0123456789abcdefABCDEFxXz:eipvmEIPVM\u0661\uff11 \n")

// drawnNetworks draws count network identifiers from caip2Alphabet, every other
// one under the eip155: prefix. The draw is seeded so a failure names the same
// identifier on every run; it is test input and never key material, which is
// why the deterministic generator is the right one here.
func drawnNetworks(seed1, seed2 uint64, count int) []string {
	rng := rand.New(rand.NewPCG(seed1, seed2)) // #nosec G404 -- a seeded draw of test input, repeated on every run
	drawn := make([]string, 0, count)
	for i := 0; i < count; i++ {
		var b strings.Builder
		if i%2 == 0 {
			b.WriteString("eip155:")
		}
		for n := rng.IntN(24); n >= 0; n-- {
			b.WriteRune(caip2Alphabet[rng.IntN(len(caip2Alphabet))])
		}
		drawn = append(drawn, b.String())
	}
	return drawn
}

// TestEVMNetworkGrammar states the EVM grammar apart from the code over random
// identifiers drawn from the CAIP-2 alphabet and its near misses: an identifier
// names an EVM chain exactly when it is eip155: and a chain id of 1 to 19 ASCII
// digits with no leading zero.
func TestEVMNetworkGrammar(t *testing.T) {
	for _, served := range drawnNetworks(1, 2, 20000) {
		want := ""
		if ref, ok := strings.CutPrefix(served, "eip155:"); ok && len(ref) >= 1 && len(ref) <= 19 && ref[0] != '0' &&
			strings.Trim(ref, "0123456789") == "" {
			want = served
		}
		if got := evmNetwork(served); got != want {
			t.Fatalf("evmNetwork(%q) = %q, want %q", served, got, want)
		}
	}
}

// TestXBV1TableIsTheProfile holds the Go v1 table to the corpus profile, which a
// Python test holds to V1_CHAIN_IDS, so the two readers map the same names.
func TestXBV1TableIsTheProfile(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "corpora", "vectors-x402-payment-binding", "profile.json"))
	if err != nil {
		t.Fatal(err)
	}
	var profile struct {
		NetworkIdentifiers struct {
			V1 map[string]string `json:"v1"`
		} `json:"networkIdentifiers"`
	}
	if err := json.Unmarshal(raw, &profile); err != nil {
		t.Fatal(err)
	}
	if len(profile.NetworkIdentifiers.V1) != len(v1ChainIDs) {
		t.Fatalf("profile names %d v1 networks, v1ChainIDs %d", len(profile.NetworkIdentifiers.V1), len(v1ChainIDs))
	}
	for name, id := range profile.NetworkIdentifiers.V1 {
		if got := caip2Network(name); got != id {
			t.Errorf("v1 %q maps to %q, the profile says %q", name, got, id)
		}
	}
}
