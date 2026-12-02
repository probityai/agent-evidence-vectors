package corpusreaders

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

// TestXBNetworkSpellings holds xbNetwork to the table network_id in
// x402binding.py is held to by corpora/vectors-x402-payment-binding/tests/
// test_network_spellings.py.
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
		if got := xbNetwork(c.Served); got != want {
			t.Errorf("xbNetwork(%q) = %q, the table says %q", c.Served, got, want)
		}
	}
	for _, v := range table.NonString {
		if got := xbNetwork(v); got != "" {
			t.Errorf("xbNetwork(%v) = %q, want none", v, got)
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
	if len(profile.NetworkIdentifiers.V1) != len(xbV1ChainIDs) {
		t.Fatalf("profile names %d v1 networks, xbV1ChainIDs %d", len(profile.NetworkIdentifiers.V1), len(xbV1ChainIDs))
	}
	for name, id := range profile.NetworkIdentifiers.V1 {
		if got := xbNetwork(name); got != id {
			t.Errorf("v1 %q maps to %q, the profile says %q", name, got, id)
		}
	}
}
