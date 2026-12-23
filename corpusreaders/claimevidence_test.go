package corpusreaders_test

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/probityai/agent-evidence-vectors/corpusreaders"
)

const cleDir = "vectors-claim-evidence"

func cleRecord(t *testing.T, member string) map[string]any {
	t.Helper()
	body, err := os.ReadFile(filepath.Join(corpusPath(cleDir), "cases", member, "record.json")) // #nosec G304 -- a test reading its own corpus
	if err != nil {
		t.Fatal(err)
	}
	var record map[string]any
	if err := json.Unmarshal(body, &record); err != nil {
		t.Fatal(err)
	}
	return record
}

// cleDerive puts a record in the place of a member whose declared answer differs from every
// answer under test, and returns the finding that names the answer the reader derived.
func cleDerive(t *testing.T, record map[string]any) string {
	t.Helper()
	const member = "record-member-unexpected"
	copied := filepath.Join(t.TempDir(), cleDir)
	copyTree(t, corpusPath(cleDir), copied)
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
	result, err := corpusreaders.Judge(corpusPath(cleDir))
	if err != nil {
		t.Fatalf("judge: %v", err)
	}
	counts := result.CountsByVerdict()
	if !result.OK() || counts["verified"] == 0 || counts["refused"] == 0 || counts["incomplete"] == 0 {
		t.Fatalf("findings: %v counts: %v", result.Findings, counts)
	}
}

func TestClaimEvidenceSwappingTheRepliesMovesOneClaim(t *testing.T) {
	record := cleRecord(t, "exchange-as-issued")
	attempts := record["attempts"].([]any)
	lookup, again := attempts[1].(map[string]any), attempts[2].(map[string]any)
	lookup["reply"], again["reply"] = again["reply"], lookup["reply"]
	want := "derived refused/reply_attribution_mismatch map[original_attribution:established " +
		"receipt:established reply_attribution:refused reply_signatures:established]"
	if got := cleDerive(t, record); !strings.Contains(got, want) {
		t.Fatalf("want %s, got %q", want, got)
	}
}

func TestClaimEvidenceARecordTheManifestDoesNotPinIsNamed(t *testing.T) {
	got := cleDerive(t, cleRecord(t, "read-complete"))
	for _, want := range []string{"record.json does not match its manifest digest", "retained fields: "} {
		if !strings.Contains(got, want) {
			t.Errorf("want %q, got %q", want, got)
		}
	}
}

// The owner signs a commit record that names the lookup, so only the rule that the original
// request submitted the order refuses it. The key comes from the generator's published label.
func TestClaimEvidenceACommitThatNamesTheLookupIsNoOriginalAttempt(t *testing.T) {
	record := cleRecord(t, "exchange-as-issued")
	// A map of ASCII strings: encoding/json sorts the members, which is the RFC 8785 form.
	encoded := func(v any) []byte {
		body, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return body
	}
	request := sha256.Sum256(encoded(record["attempts"].([]any)[1].(map[string]any)["request"]))
	commit := record["commit"].(map[string]any)
	commit["claims"].(map[string]any)["requestDigest"] = hex.EncodeToString(request[:])
	seed := sha256.Sum256([]byte("claim-evidence/v1/owner"))
	message := append([]byte("agent-evidence-vectors/predicate/v1/claim-evidence#commit\x00"), encoded(commit["claims"])...)
	commit["sig"] = base64.StdEncoding.EncodeToString(ed25519.Sign(ed25519.NewKeyFromSeed(seed[:]), message))
	if got := cleDerive(t, record); !strings.Contains(got, "derived refused/original_attribution_mismatch ") {
		t.Fatalf("want original_attribution_mismatch, got %q", got)
	}
}

// The pinned keys are exactly the roster's, so only the rule on rosters refuses it.
func TestClaimEvidenceARosterTheContractDoesNotAdmitIsMalformed(t *testing.T) {
	for _, roster := range [][]any{{"user"}, {"gateway", "planner", "worker"}, {"backend", "planner", "worker"}} {
		record := cleRecord(t, "read-complete")
		pinned := record["keys"].(map[string]any)
		keys := map[string]any{"gateway": pinned["gateway"], "backend": pinned["backend"]}
		for _, name := range roster {
			keys[name.(string)] = pinned[name.(string)]
		}
		record["participants"], record["keys"] = roster, keys
		if got := cleDerive(t, record); strings.Contains(got, "derived") {
			t.Errorf("roster %v: want record_malformed, got %q", roster, got)
		}
	}
}

// Three spellings of a point of order one or two that RFC 8032 section 5.1.3 does not decode: a
// y of p+1, and a zero x with its sign bit set for y = 1 and y = -1. A verifier that reads them
// takes a signature with a zero scalar over any claims, one of the two R values below at a time.
func TestClaimEvidenceAKeyRFC8032DoesNotDecodeSignsNothing(t *testing.T) {
	one := append([]byte{1}, make([]byte, 31)...)
	minusOne := append(append([]byte{0xec}, bytes.Repeat([]byte{0xff}, 30)...), 0x7f)
	pPlusOne := append(append([]byte{0xee}, bytes.Repeat([]byte{0xff}, 30)...), 0x7f)
	signed := func(point []byte) []byte {
		out := bytes.Clone(point)
		out[31] |= 0x80
		return out
	}
	for _, key := range [][]byte{pPlusOne, signed(one), signed(minusOne)} {
		for _, r := range [][]byte{one, minusOne} {
			record := cleRecord(t, "read-complete")
			record["keys"].(map[string]any)["backend"] = base64.StdEncoding.EncodeToString(key)
			record["readRecord"].(map[string]any)["sig"] = base64.StdEncoding.EncodeToString(append(bytes.Clone(r), make([]byte, 32)...))
			if got := cleDerive(t, record); !strings.Contains(got, "derived refused/read_invalid ") {
				t.Errorf("key %x, R %x: want read_invalid, got %q", key, r, got)
			}
		}
	}
}

// The table is the one the Python reader's tests read: both readers give one answer to each edit.
func TestClaimEvidenceEditsMatchThePythonReader(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join(corpusPath(cleDir), "tests", "edits.json")) // #nosec G304 -- a test reading its own table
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
			record := cleRecord(t, row.Case)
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
				if got := cleDerive(t, record); strings.Contains(got, "derived") {
					t.Fatalf("want record_malformed, got %q", got)
				}
				return
			}
			if got := cleDerive(t, record); !strings.Contains(got, "/"+row.Reason+" ") {
				t.Fatalf("want %s, got %q", row.Reason, got)
			}
		})
	}
}
