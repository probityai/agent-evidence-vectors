package corpusreaders

// The Go reader's evidence-state codes are the vocabulary registry's values,
// in order, and every code has an entry condition. The Python reader's table of
// entry conditions is held to the registry by its corpus tests.

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func TestEvidenceStateCodesAreTheRegistryValues(t *testing.T) {
	path := filepath.Join("..", "packages", "vocabulary", "registry.json")
	body, err := os.ReadFile(path) // #nosec G304 -- a test reading the repository's own registry
	if err != nil {
		t.Fatal(err)
	}
	var index struct {
		Terms map[string]struct {
			Values          []string          `json:"values"`
			EntryConditions map[string]string `json:"entry_conditions"`
		} `json:"terms"`
	}
	if err := json.Unmarshal(body, &index); err != nil {
		t.Fatal(err)
	}
	term, ok := index.Terms["evidence_state"]
	if !ok {
		t.Fatal("registry.json has no evidence_state term")
	}
	if !slices.Equal(esStates, term.Values) {
		t.Fatalf("reader codes %v differ from the registry values %v", esStates, term.Values)
	}
	for _, code := range esStates {
		if term.EntryConditions[code] == "" {
			t.Fatalf("registry.json states no entry condition for %s", code)
		}
	}
}
