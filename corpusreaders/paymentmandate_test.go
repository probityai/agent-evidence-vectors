package corpusreaders_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/probityai/agent-evidence-vectors/corpusreaders"
)

const pmCorpus = "vectors-agent-payment-mandate"

func TestPaymentMandateCommittedCorpusIsClean(t *testing.T) {
	rlCommittedCorpusIsClean(t, pmCorpus, 12, 60)
}

// The cases whose fault is in a file beside case.json (a changed file, an absent file) keep their
// answer when only case.json is swapped, so each member takes its twin's whole directory.
func TestPaymentMandateReaderDerivesRatherThanEchoes(t *testing.T) {
	rlReaderDerivesFromTheWholeCase(t, pmCorpus)
}

// pmDerived stages the corpus, lets edit change one case, and returns what the reader derived
// for it ("rejected/record_malformed"), or "as declared" when it derived what the manifest declares.
func pmDerived(t *testing.T, member string, edit func(caseDir string, record map[string]any)) string {
	t.Helper()
	copied := filepath.Join(t.TempDir(), pmCorpus)
	copyTree(t, corpusPath(pmCorpus), copied)
	caseDir := filepath.Join(copied, "cases", member)
	path := filepath.Join(caseDir, "case.json")
	body, err := os.ReadFile(path) // #nosec G304 -- a test reading its own copy
	if err != nil {
		t.Fatal(err)
	}
	var record map[string]any
	if err := json.Unmarshal(body, &record); err != nil {
		t.Fatal(err)
	}
	edit(caseDir, record)
	body, err = json.Marshal(record)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, body, 0o600); err != nil {
		t.Fatal(err)
	}
	result, err := corpusreaders.Judge(copied)
	if err != nil {
		t.Fatalf("judge: %v", err)
	}
	for _, m := range result.Members {
		if m.ID != member {
			continue
		}
		for _, f := range m.Findings {
			if strings.HasPrefix(f, "derived ") {
				return strings.TrimPrefix(strings.SplitN(f, ", the manifest", 2)[0], "derived ")
			}
		}
		return "as declared"
	}
	t.Fatalf("%s missing from the result", member)
	return ""
}

func pmEvidenceFile(record map[string]any) map[string]any {
	post := record["post_checkout"].(map[string]any)
	entry := post["evidence"].([]any)[0].(map[string]any)
	return entry["file"].(map[string]any)
}

func TestPaymentMandateRefusesAFileThatIsNotRegular(t *testing.T) {
	got := pmDerived(t, "delivery-uploaded-file-unsigned", func(caseDir string, _ map[string]any) {
		file := filepath.Join(caseDir, "delivery-note.txt")
		if err := os.Remove(file); err != nil {
			t.Fatal(err)
		}
		if err := os.Mkdir(file, 0o750); err != nil {
			t.Fatal(err)
		}
	})
	if got != "rejected/delivery_evidence_missing" {
		t.Fatalf("a directory where the file should be: %s", got)
	}
}

func TestPaymentMandateHoldsTheEvidenceShape(t *testing.T) {
	cases := map[string]func(file map[string]any){
		"a size of zero":        func(f map[string]any) { f["size"] = 0 },
		"a negative size":       func(f map[string]any) { f["size"] = -1 },
		"a fractional size":     func(f map[string]any) { f["size"] = json.Number("139.0") },
		"a size as a string":    func(f map[string]any) { f["size"] = "139" },
		"a size as a boolean":   func(f map[string]any) { f["size"] = true },
		"a size above 2^53 - 1": func(f map[string]any) { f["size"] = json.Number("9007199254740992") },
		"a size beyond 64 bits": func(f map[string]any) { f["size"] = json.Number("1000000000000000000000000000000") },
		"a name in upper case":  func(f map[string]any) { f["name"] = "Delivery-note.txt" },
		"a name with a slash":   func(f map[string]any) { f["name"] = "sub/delivery-note.txt" },
		"a name with a backslash": func(f map[string]any) {
			f["name"] = "sub\\delivery-note.txt"
		},
		"a name that is dot dot":       func(f map[string]any) { f["name"] = ".." },
		"a name with a leading dot":    func(f map[string]any) { f["name"] = ".hidden" },
		"a name with a trailing space": func(f map[string]any) { f["name"] = "delivery-note.txt " },
		"a name with a NUL":            func(f map[string]any) { f["name"] = "delivery-note.txt\x00" },
		"the case file itself":         func(f map[string]any) { f["name"] = "case.json" },
		"a name past 100 characters":   func(f map[string]any) { f["name"] = strings.Repeat("a", 101) },
		"a digest in upper case": func(f map[string]any) {
			f["sha256"] = strings.ToUpper(f["sha256"].(string))
		},
		"a digest with a prefix": func(f map[string]any) { f["sha256"] = "sha256:" + f["sha256"].(string) },
		"a digest with a final newline": func(f map[string]any) {
			f["sha256"] = f["sha256"].(string) + "\n"
		},
		"a media type that is not a string": func(f map[string]any) { f["media_type"] = 7 },
		"a member the shape does not name":  func(f map[string]any) { f["url"] = "https://example.invalid/f" },
	}
	for name, change := range cases {
		t.Run(name, func(t *testing.T) {
			got := pmDerived(t, "delivery-uploaded-file-unsigned", func(_ string, record map[string]any) {
				change(pmEvidenceFile(record))
			})
			if got != "rejected/record_malformed" {
				t.Fatalf("%s: %s", name, got)
			}
		})
	}
}

func TestPaymentMandateRefusesTwoEntriesForOneAction(t *testing.T) {
	got := pmDerived(t, "delivery-uploaded-file-unsigned", func(_ string, record map[string]any) {
		post := record["post_checkout"].(map[string]any)
		entries := post["evidence"].([]any)
		post["evidence"] = append(entries, entries[0])
	})
	if got != "rejected/record_malformed" {
		t.Fatalf("two entries for one action: %s", got)
	}
}

func TestPaymentMandateRefusesAnActionThatWasNotRecorded(t *testing.T) {
	got := pmDerived(t, "delivery-uploaded-file-unsigned", func(_ string, record map[string]any) {
		post := record["post_checkout"].(map[string]any)
		post["evidence"].([]any)[0].(map[string]any)["action"] = "fulfilment​"
	})
	if got != "rejected/record_malformed" {
		t.Fatalf("an action the record does not show as recorded: %s", got)
	}
}

func TestPaymentMandateReadsNoGatewayMember(t *testing.T) {
	got := pmDerived(t, "delivery-uploaded-file-unsigned", func(_ string, record map[string]any) {
		post := record["post_checkout"].(map[string]any)
		post["gateway"] = "stripe"
		record["gateway"] = map[string]any{"name": "stripe", "reference": "ch_0001"}
	})
	if got != "as declared" {
		t.Fatalf("a gateway member changed the decision: %s", got)
	}
}

func TestPaymentMandateRefusesAnEntryMemberItDoesNotName(t *testing.T) {
	got := pmDerived(t, "delivery-uploaded-file-unsigned", func(_ string, record map[string]any) {
		post := record["post_checkout"].(map[string]any)
		post["evidence"].([]any)[0].(map[string]any)["gateway"] = "stripe"
	})
	if got != "rejected/record_malformed" {
		t.Fatalf("a member the entry shape does not name: %s", got)
	}
}
