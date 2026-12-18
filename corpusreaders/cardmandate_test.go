package corpusreaders_test

// The card mandate reader derives every decision from case.json. Putting one
// member's case into the accepted member's directory must move the derived
// decision to exactly that member's answer, so each check is shown to fire on
// its own case and on no other.

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/probityai/agent-evidence-vectors/corpusreaders"
)

const cmDir = "vectors-card-mandate"

func cmStage(t *testing.T, member string, body []byte) string {
	t.Helper()
	copied := filepath.Join(t.TempDir(), cmDir)
	copyTree(t, corpusPath(cmDir), copied)
	if err := os.WriteFile(filepath.Join(copied, "cases", member, "case.json"), body, 0o600); err != nil {
		t.Fatal(err)
	}
	return copied
}

func cmRead(t *testing.T, member string) []byte {
	t.Helper()
	body, err := os.ReadFile(filepath.Join(corpusPath(cmDir), "cases", member, "case.json")) // #nosec G304 -- a test reading its own corpus
	if err != nil {
		t.Fatal(err)
	}
	return body
}

type cmRow struct {
	ID       string `json:"id"`
	Expected struct {
		Decision string `json:"decision"`
		Reason   string `json:"reason"`
	} `json:"expected"`
}

func cmRows(t *testing.T) []cmRow {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(corpusPath(cmDir), corpusreaders.ManifestName)) // #nosec G304 -- a test reading its own corpus
	if err != nil {
		t.Fatal(err)
	}
	var manifest struct {
		Vectors []cmRow `json:"vectors"`
	}
	if err := json.Unmarshal(raw, &manifest); err != nil {
		t.Fatal(err)
	}
	return manifest.Vectors
}

func TestCardMandateCommittedCorpusIsClean(t *testing.T) {
	result, err := corpusreaders.Judge(corpusPath(cmDir))
	if err != nil {
		t.Fatalf("judge: %v", err)
	}
	if !result.OK() || len(result.Members) == 0 {
		t.Fatalf("findings: %v %v", result.Findings, result.Members)
	}
	counts := result.CountsByVerdict()
	for _, kind := range []string{"accept", "refuse", "retry", "unreadable"} {
		if counts[kind] == 0 {
			t.Fatalf("every decision must be present, %s is not: %v", kind, counts)
		}
	}
}

func TestCardMandateEveryCaseMovesTheAcceptedMember(t *testing.T) {
	reasons := map[string]bool{}
	for _, row := range cmRows(t) {
		reasons[row.Expected.Reason] = true
		if row.ID == "accept-within-limits" {
			continue
		}
		t.Run(row.ID, func(t *testing.T) {
			dir := cmStage(t, "accept-within-limits", cmRead(t, row.ID))
			got := scDerived(t, dir, "accept-within-limits")
			want := "derived " + row.Expected.Decision + "/" + row.Expected.Reason + ","
			if row.Expected.Decision == "accept" {
				if strings.Contains(got, "derived ") {
					t.Fatalf("an accepted case must derive accept, got %q", got)
				}
				return
			}
			if !strings.Contains(got, want) {
				t.Fatalf("want %q in %q", want, got)
			}
		})
	}
	for _, code := range []string{"card_mandate_unsupported", "card_mandate_unavailable", "card_mandate_invalid",
		"card_mandate_digest_mismatch", "card_mandate_merchant_mismatch", "card_mandate_exceeded",
		"card_mandate_expired", "capture_exceeds_authorization", "record_malformed"} {
		if !reasons[code] {
			t.Errorf("no member answers %s", code)
		}
	}
}

func TestCardMandateUnreadableInputsAreNeverAccepted(t *testing.T) {
	for _, body := range []string{"{", "\xff\xfe", "[]", `{"a":1,"a":2}`, "{} {}", "null"} {
		t.Run(body, func(t *testing.T) {
			dir := cmStage(t, "accept-within-limits", []byte(body))
			if got := scDerived(t, dir, "accept-within-limits"); !strings.Contains(got, "derived unreadable/record_malformed") {
				t.Fatalf("want unreadable, got %q", got)
			}
		})
	}
}

func TestCardMandateResolvedReferenceWithoutEvidenceIsRetry(t *testing.T) {
	body := strings.Replace(string(cmRead(t, "reference-unresolved")), `"status": "unavailable"`, `"status": "resolved"`, 1)
	dir := cmStage(t, "accept-within-limits", []byte(body))
	if got := scDerived(t, dir, "accept-within-limits"); !strings.Contains(got, "derived retry/card_mandate_unavailable") {
		t.Fatalf("a resolved entry carrying no evidence is still open, got %q", got)
	}
}

func TestCardMandateTwinRuleAndDamagedManifest(t *testing.T) {
	copied := filepath.Join(t.TempDir(), cmDir)
	copyTree(t, corpusPath(cmDir), copied)
	path := filepath.Join(copied, corpusreaders.ManifestName)
	raw, err := os.ReadFile(path) // #nosec G304 -- a test reading its own copy
	if err != nil {
		t.Fatal(err)
	}
	damaged := strings.Replace(string(raw), `"twin": "accept-last-nanosecond"`, `"twin": "authorized-at-expiry"`, 1)
	if err := os.WriteFile(path, []byte(damaged), 0o600); err != nil {
		t.Fatal(err)
	}
	result, err := corpusreaders.Judge(copied)
	if err != nil {
		t.Fatalf("judge: %v", err)
	}
	if len(result.Findings) == 0 || result.OK() {
		t.Fatal("want a corpusDigest finding and a twin finding")
	}
	if err := os.WriteFile(path, []byte(`{"suite":"card-mandate/v1","vectors":7}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := corpusreaders.Judge(copied); err == nil {
		t.Fatal("a manifest whose rows are not a list must be an error")
	}
}
