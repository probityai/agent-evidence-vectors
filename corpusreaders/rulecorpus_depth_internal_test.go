package corpusreaders

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestJSONDepth holds jsonDepth to the shared table the Python reader's
// _deepest is held to by corpora/vectors-verification-fee/tests/test_payloads.py.
func TestJSONDepth(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("testdata", "json-depth.json"))
	if err != nil {
		t.Fatal(err)
	}
	var table struct {
		Cases []struct {
			Text  string `json:"text"`
			Depth int    `json:"depth"`
		} `json:"cases"`
	}
	if err := json.Unmarshal(raw, &table); err != nil {
		t.Fatal(err)
	}
	if len(table.Cases) < 10 {
		t.Fatalf("the table holds %d cases", len(table.Cases))
	}
	for _, c := range table.Cases {
		if got := jsonDepth([]byte(c.Text)); got != c.Depth {
			t.Errorf("jsonDepth(%.40q) = %d, the table says %d", c.Text, got, c.Depth)
		}
	}
}

// TestRuleCorpusReadRefusesPastMaxDepth reads a text at the bound and one past
// it, and a corpus with no bound reads both.
func TestRuleCorpusReadRefusesPastMaxDepth(t *testing.T) {
	at := []byte(strings.Repeat("[", 512) + strings.Repeat("]", 512))
	past := []byte(strings.Repeat("[", 513) + strings.Repeat("]", 513))
	bounded := ruleCorpus{maxDepth: 512}
	if _, err := bounded.read(at); err != nil {
		t.Fatalf("512 levels refused: %v", err)
	}
	if _, err := bounded.read(past); err == nil {
		t.Fatal("513 levels read under a bound of 512")
	}
	var unbounded ruleCorpus
	if _, err := unbounded.read(past); err != nil {
		t.Fatalf("a corpus with no bound refused 513 levels: %v", err)
	}
}
