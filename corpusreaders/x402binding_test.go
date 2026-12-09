package corpusreaders_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/probityai/agent-evidence-vectors/corpusreaders"
)

func TestX402PaymentBindingCommittedCorpusIsClean(t *testing.T) {
	result, err := corpusreaders.Judge(corpusPath("vectors-x402-payment-binding"))
	if err != nil {
		t.Fatalf("judge: %v", err)
	}
	if !result.OK() {
		t.Fatalf("corpus findings: %v %v", result.Findings, result.Members)
	}
	counts := result.CountsByVerdict()
	if counts["verified/verified"] != 5 || len(result.Members) != 32 {
		t.Fatalf("counts: %v", counts)
	}
	if counts["verified/indeterminate"] == 0 || counts["indeterminate/indeterminate"] == 0 {
		t.Fatalf("case C and case A must both be present: %v", counts)
	}
}

func TestX402PaymentBindingReaderDerivesRatherThanEchoes(t *testing.T) {
	rlReaderDerivesRatherThanEchoes(t, "vectors-x402-payment-binding")
}

// xbLiterals is the table the Python test reads too
// (corpora/vectors-x402-payment-binding/tests/block-number-literals.json): each
// row puts literal JSON text for the claimed block and the head number into one
// record and names the settlement reason both readers must give.
type xbLiterals struct {
	Base string `json:"base"`
	Rows []struct {
		Block      string `json:"block"`
		Head       string `json:"head"`
		Settlement string `json:"settlement"`
	} `json:"rows"`
}

// TestX402PaymentBindingGoDerivesTheLagAndPairingMembers holds the Go reader to
// the lagging-read and pairing members by their derived answers, and to every
// block-number literal of the shared table, so the int64 parse here and
// Python's unbounded integers give one answer on each input.
func TestX402PaymentBindingGoDerivesTheLagAndPairingMembers(t *testing.T) {
	dir := corpusPath("vectors-x402-payment-binding")
	want := map[string][2]string{
		"c-read-at-claimed-block-settled":                 {"verified", "transfer_identified"},
		"c-read-behind-claimed-block":                     {"indeterminate", "chain_read_behind_settlement"},
		"c-read-at-claimed-block-not-found":               {"indeterminate", "authorization_not_yet_used"},
		"c-read-behind-claimed-block-expired":             {"contradicted", "authorization_expired_unused"},
		"c-read-behind-claimed-block-state-used":          {"indeterminate", "authorization_use_not_read"},
		"c-claimed-block-hex-string":                      {"indeterminate", "chain_read_behind_settlement"},
		"c-read-head-without-number":                      {"indeterminate", "chain_read_behind_settlement"},
		"c-claimed-block-past-int64":                      {"indeterminate", "chain_read_behind_settlement"},
		"c-second-token-transfer-in-settling-transaction": {"verified", "transfer_identified"},
		"c-log-index-names-second-token-transfer":         {"contradicted", "transfer_not_authorization_terms"},
		"c-authorization-used-on-other-token":             {"indeterminate", "authorization_use_not_read"},
	}
	got := xbSettlements(t, dir)
	if len(got) != 32 {
		t.Fatalf("%d members answered, want 32", len(got))
	}
	for id, w := range want {
		if got[id] != w {
			t.Errorf("%s: derived %v, want %v", id, got[id], w)
		}
	}

	staged, table := xbStageLiterals(t, dir)
	derived := xbSettlements(t, staged)
	if len(derived) != len(table.Rows) || len(table.Rows) < 20 {
		t.Fatalf("%d answers for %d rows", len(derived), len(table.Rows))
	}
	for i, row := range table.Rows {
		if got := derived[fmt.Sprintf("row-%03d", i)]; got[1] != row.Settlement {
			t.Errorf("block %s head %s: Go derived %v, the shared table says %s",
				row.Block, row.Head, got, row.Settlement)
		}
	}
}

// xbStageLiterals writes one case per row of the shared literal table into a
// fresh corpus directory with a manifest VerdictLines can read.
func xbStageLiterals(t *testing.T, dir string) (string, xbLiterals) {
	t.Helper()
	var table xbLiterals
	var record map[string]any
	body, err := os.ReadFile(filepath.Join(dir, "tests", "block-number-literals.json"))
	if err == nil {
		err = json.Unmarshal(body, &table)
	}
	if err == nil {
		body, err = os.ReadFile(filepath.Join(dir, table.Base))
	}
	if err == nil {
		err = json.Unmarshal(body, &record)
	}
	if err != nil {
		t.Fatal(err)
	}
	record["binding"].(map[string]any)["settlement"].(map[string]any)["block_number"] = "@BLOCK@"
	record["chain_read"].(map[string]any)["head"].(map[string]any)["number"] = "@HEAD@"
	template, err := json.Marshal(record)
	if err != nil {
		t.Fatal(err)
	}
	staged := t.TempDir()
	vectors := []map[string]string{}
	for i, row := range table.Rows {
		id := fmt.Sprintf("row-%03d", i)
		text := bytes.Replace(template, []byte(`"@BLOCK@"`), []byte(row.Block), 1)
		text = bytes.Replace(text, []byte(`"@HEAD@"`), []byte(row.Head), 1)
		if err := os.MkdirAll(filepath.Join(staged, "cases", id), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(staged, "cases", id, "case.json"), text, 0o600); err != nil {
			t.Fatal(err)
		}
		vectors = append(vectors, map[string]string{"id": id, "path": "cases/" + id})
	}
	manifest, err := json.Marshal(map[string]any{
		"suite":        "x402-payment-binding/v1",
		"corpusDigest": fmt.Sprintf("%064d", 0),
		"vectors":      vectors,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(staged, "MANIFEST.json"), manifest, 0o600); err != nil {
		t.Fatal(err)
	}
	return staged, table
}

// xbSettlements is the settlement finding the Go reader derives for every member
// of the corpus at dir, read from its verdict lines.
func xbSettlements(t *testing.T, dir string) map[string][2]string {
	t.Helper()
	lines, err := corpusreaders.VerdictLines(dir, corpusreaders.Verifier{Name: "test", Version: "0"})
	if err != nil {
		t.Fatal(err)
	}
	out := map[string][2]string{}
	for _, l := range lines {
		if l.Schema != corpusreaders.VerdictLineSchemaV2 || l.Outcome != "answered" {
			t.Fatalf("%s: schema %s outcome %q reason %v", l.Vector, l.Schema, l.Outcome, l.Reason)
		}
		s, ok := l.Findings["settlement"]
		if !ok || len(l.Findings) != 2 {
			t.Fatalf("%s: findings %+v", l.Vector, l.Findings)
		}
		out[l.Vector] = [2]string{s.State, s.Reason}
	}
	return out
}
