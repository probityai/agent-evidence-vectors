package corpusreaders_test

// The attestation-envelope reader decides every record from its own octets.
// Swapping a control's record for another member's must move the decision to the
// check that member forces, and the shared table holds both readers to one answer.

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/probityai/agent-evidence-vectors/corpusreaders"
)

const (
	aenvDir     = "vectors-attestation-envelope"
	aenvControl = "accept-published-vector"
	aenvOther   = "reject-standing-4"
)

func aenvStage(t *testing.T, member, body string) string {
	t.Helper()
	copied := filepath.Join(t.TempDir(), aenvDir)
	copyTree(t, corpusPath(aenvDir), copied)
	if err := os.WriteFile(filepath.Join(copied, "cases", member, "record.json"), []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return copied
}

func TestAttestationEnvelopeCommittedCorpusIsClean(t *testing.T) {
	result, err := corpusreaders.Judge(corpusPath(aenvDir))
	if err != nil {
		t.Fatalf("judge: %v", err)
	}
	if !result.OK() || len(result.Members) == 0 {
		t.Fatalf("findings: %v members: %d", result.Findings, len(result.Members))
	}
}

func TestAttestationEnvelopeSharedRecordTable(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("testdata", "attestation-envelope-records.json")) // #nosec G304 -- a test reading its own table
	if err != nil {
		t.Fatal(err)
	}
	var rows []struct{ Why, Record, Decision, Reason string }
	if err := json.Unmarshal(raw, &rows); err != nil || len(rows) == 0 {
		t.Fatalf("the record table does not parse: %v", err)
	}
	for _, row := range rows {
		t.Run(row.Why, func(t *testing.T) {
			// A finding names the derived decision only where it differs from the
			// member's own, so each row is read in a member that expects another.
			member := aenvControl
			if row.Decision == "accept" {
				member = aenvOther
			}
			want := "derived " + row.Decision + "/" + row.Reason + ","
			if got := scDerived(t, aenvStage(t, member, row.Record), member); !strings.Contains(got, want) {
				t.Fatalf("want %s got %q", want, got)
			}
		})
	}
}

func TestAttestationEnvelopeUnreadableRecordsAreFindings(t *testing.T) {
	for name, body := range map[string]string{
		"cut short":         "{",
		"not an object":     "[]",
		"a repeated member": `{"readAt": 1, "readAt": 2}`,
	} {
		t.Run(name, func(t *testing.T) {
			got := scDerived(t, aenvStage(t, aenvControl, body), aenvControl)
			if !strings.Contains(got, "record.json does not parse") {
				t.Fatalf("want a parse finding, got %q", got)
			}
		})
	}
}
