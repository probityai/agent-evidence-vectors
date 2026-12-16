package corpusreaders_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/probityai/agent-evidence-vectors/corpusreaders"
)

const ceDir = "vectors-claim-evidence"

func ceRecord(t *testing.T, member string) map[string]any {
	t.Helper()
	body, err := os.ReadFile(filepath.Join(corpusPath(ceDir), "cases", member, "record.json")) // #nosec G304 -- a test reading its own corpus
	if err != nil {
		t.Fatal(err)
	}
	var record map[string]any
	if err := json.Unmarshal(body, &record); err != nil {
		t.Fatal(err)
	}
	return record
}

// ceDerive puts a record in the place of a member whose declared answer differs from every
// answer under test, and returns the finding that names the answer the reader derived.
func ceDerive(t *testing.T, record map[string]any) string {
	t.Helper()
	const member = "record-member-unexpected"
	copied := filepath.Join(t.TempDir(), ceDir)
	copyTree(t, corpusPath(ceDir), copied)
	body, err := json.Marshal(record)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(copied, "cases", member, "record.json"), body, 0o600); err != nil {
		t.Fatal(err)
	}
	return scDerived(t, copied, member)
}

func TestClaimEvidenceCommittedCorpusIsClean(t *testing.T) {
	result, err := corpusreaders.Judge(corpusPath(ceDir))
	if err != nil {
		t.Fatalf("judge: %v", err)
	}
	counts := result.CountsByVerdict()
	if !result.OK() || counts["verified"] == 0 || counts["refused"] == 0 || counts["incomplete"] == 0 {
		t.Fatalf("findings: %v counts: %v", result.Findings, counts)
	}
}

func TestClaimEvidenceSwappingTheRepliesMovesOneClaim(t *testing.T) {
	record := ceRecord(t, "exchange-as-issued")
	attempts := record["attempts"].([]any)
	lookup, again := attempts[1].(map[string]any), attempts[2].(map[string]any)
	lookup["reply"], again["reply"] = again["reply"], lookup["reply"]
	want := "derived refused/reply_attribution_mismatch map[original_attribution:established " +
		"receipt:established reply_attribution:refused reply_signatures:established]"
	if got := ceDerive(t, record); !strings.Contains(got, want) {
		t.Fatalf("want %s, got %q", want, got)
	}
}

// The table is the one the Python reader's tests read: both readers give one answer to each edit.
func TestClaimEvidenceEditsMatchThePythonReader(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("testdata", "claim-evidence-edits.json")) // #nosec G304 -- a test reading its own table
	if err != nil {
		t.Fatal(err)
	}
	var rows []struct {
		Case   string `json:"case"`
		At     []any  `json:"at"`
		Value  any    `json:"value"`
		Reason string `json:"reason"`
		Why    string `json:"why"`
	}
	if err := json.Unmarshal(raw, &rows); err != nil || len(rows) == 0 {
		t.Fatalf("the edit table does not parse: %v", err)
	}
	for _, row := range rows {
		t.Run(row.Why, func(t *testing.T) {
			record := ceRecord(t, row.Case)
			var node any = record
			for _, step := range row.At[:len(row.At)-1] {
				if index, isIndex := step.(float64); isIndex {
					node = node.([]any)[int(index)]
				} else {
					node = node.(map[string]any)[step.(string)]
				}
			}
			switch last := row.At[len(row.At)-1].(type) {
			case float64:
				node.([]any)[int(last)] = row.Value
			case string:
				node.(map[string]any)[last] = row.Value
			}
			if row.Reason == "record_malformed" {
				if got := ceDerive(t, record); strings.Contains(got, "derived") {
					t.Fatalf("want record_malformed, got %q", got)
				}
				return
			}
			if got := ceDerive(t, record); !strings.Contains(got, "/"+row.Reason+" ") {
				t.Fatalf("want %s, got %q", row.Reason, got)
			}
		})
	}
}
