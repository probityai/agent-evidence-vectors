package corpusreaders_test

// The authority-at-dispatch reader derives every decision from the record and
// the dispatched bytes. Swapping one member's record or bytes for another's
// must move the derived decision, and the reader must report the move.

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/probityai/agent-evidence-vectors/corpusreaders"
)

const atdDir = "vectors-authority-at-dispatch"

func atdStage(t *testing.T, member, name string, body []byte) string {
	t.Helper()
	copied := filepath.Join(t.TempDir(), atdDir)
	copyTree(t, corpusPath(atdDir), copied)
	if err := os.WriteFile(filepath.Join(copied, "cases", member, name), body, 0o600); err != nil {
		t.Fatal(err)
	}
	return copied
}

// resealRecord writes the digest of body into the record.json entry of member's row
// in a staged manifest. A staged record without it is a finding on its own, so a
// test could not show that an edited record decides as the committed one does.
func resealRecord(t *testing.T, dir, member string, body []byte) {
	t.Helper()
	editManifest(t, dir, func(m map[string]any) {
		row := firstRowWhere(t, m, func(row map[string]any) bool { return row["id"] == member })
		files, ok := row["files"].(map[string]any)
		if !ok {
			t.Fatalf("the row of %s lists no files", member)
		}
		digest := sha256.Sum256(body)
		files["record.json"] = hex.EncodeToString(digest[:])
	})
}

// atdStageSealed stages body as member's record under a manifest row that names it.
func atdStageSealed(t *testing.T, member string, body []byte) string {
	t.Helper()
	dir := atdStage(t, member, "record.json", body)
	resealRecord(t, dir, member, body)
	return dir
}

func atdRead(t *testing.T, member, name string) []byte {
	t.Helper()
	body, err := os.ReadFile(filepath.Join(corpusPath(atdDir), "cases", member, name)) // #nosec G304 -- a test reading its own corpus
	if err != nil {
		t.Fatal(err)
	}
	return body
}

func TestAuthorityDispatchCommittedCorpusIsClean(t *testing.T) {
	result, err := corpusreaders.Judge(corpusPath(atdDir))
	if err != nil {
		t.Fatalf("judge: %v", err)
	}
	if !result.OK() || len(result.Members) == 0 {
		t.Fatalf("findings: %v %v", result.Findings, result.Members)
	}
	counts := result.CountsByVerdict()
	if counts["allow"] == 0 || counts["deny"] == 0 {
		t.Fatalf("both verdicts must be present: %v", counts)
	}
}

func TestAuthorityDispatchEachCheckMovesTheVerdict(t *testing.T) {
	reasons := []string{"contract-id-missing", "contract-id-unknown", "evidence-age-inconsistent",
		"stale-authority-evidence", "revoked-before-dispatch", "grant-expired",
		"scope-amplified-across-hops", "dispatched-object-differs", "dispatched-action-differs",
		"restore-suspend-resume-not-rechecked", "restore-queued-retry-not-rechecked",
		"restore-restored-on-other-worker-not-rechecked",
		"restore-checkpoint-fresh-tool-authority-not-rechecked"}
	for _, from := range reasons {
		t.Run("allow-direct with the record of "+from, func(t *testing.T) {
			dir := atdStage(t, "allow-direct", "record.json", atdRead(t, from, "record.json"))
			got := scDerived(t, dir, "allow-direct")
			if !strings.Contains(got, "derived deny/") {
				t.Fatalf("want a derived deny, got %q", got)
			}
		})
	}
	t.Run("allow-direct with changed bytes", func(t *testing.T) {
		dir := atdStage(t, "allow-direct", "dispatched.bin", atdRead(t, "dispatched-bytes-differ", "dispatched.bin"))
		got := scDerived(t, dir, "allow-direct")
		for _, want := range []string{"derived deny/dispatch_not_approved", "dispatch matches approval: false"} {
			if !strings.Contains(got, want) {
				t.Fatalf("want %q in %q", want, got)
			}
		}
	})
	t.Run("a denied record with the allowed record", func(t *testing.T) {
		dir := atdStage(t, "revoked-before-dispatch", "record.json", atdRead(t, "allow-direct", "record.json"))
		if got := scDerived(t, dir, "revoked-before-dispatch"); !strings.Contains(got, "derived allow/authorized") {
			t.Fatalf("want a derived allow, got %q", got)
		}
	})
}

func TestAuthorityDispatchUnreadableInputsAreFindings(t *testing.T) {
	cases := []struct{ body, want string }{
		{"{", "record.json does not parse"},
		{`{"dispatch":{"payloadFile":"absent.bin"}}`, "absent.bin cannot be read"},
		{`{"contractId":"https://probityai.github.io/agent-evidence-observer/contract/authority-at-dispatch/v1",` +
			`"decisionTime":"soon","dispatch":{"payloadFile":"dispatched.bin"},` +
			`"authorityEvidence":{"observedAt":"2026-10-03T11:59:30Z"}}`, "does not parse"},
	}
	for _, tc := range cases {
		t.Run(tc.want, func(t *testing.T) {
			dir := atdStage(t, "allow-direct", "record.json", []byte(tc.body))
			if got := scDerived(t, dir, "allow-direct"); !strings.Contains(got, tc.want) {
				t.Fatalf("want %q in %q", tc.want, got)
			}
		})
	}
}

func TestAuthorityDispatchDamagedManifestIsAFinding(t *testing.T) {
	copied := filepath.Join(t.TempDir(), atdDir)
	copyTree(t, corpusPath(atdDir), copied)
	path := filepath.Join(copied, corpusreaders.ManifestName)
	raw, err := os.ReadFile(path) // #nosec G304 -- a test reading its own copy
	if err != nil {
		t.Fatal(err)
	}
	damaged := strings.Replace(string(raw), `"authorized"`, `"authorized "`, 1)
	if err := os.WriteFile(path, []byte(damaged), 0o600); err != nil {
		t.Fatal(err)
	}
	result, err := corpusreaders.Judge(copied)
	if err != nil {
		t.Fatalf("judge: %v", err)
	}
	if len(result.Findings) == 0 {
		t.Fatal("want a corpusDigest finding")
	}
	if err := os.WriteFile(path, []byte(`{"suite":"authority-at-dispatch/v1","vectors":7}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := corpusreaders.Judge(copied); err == nil {
		t.Fatal("a manifest whose rows are not a list must be an error")
	}
}

func TestAuthorityDispatchARestoreMemberThatDoesNotSayWhenIsDenied(t *testing.T) {
	blocks := []string{"null", "false", "0", `""`, "[]", "{}", `{"restoredAt": null}`, `{"restoredAt": 5}`,
		`{"restoredAt": "soon"}`, `{"restoredAt": "2026-10-03 11:59:20Z"}`, `{"restoredAt": "2026-10-03T11:59:20,5Z"}`,
		`{"restoredAt": "2026-10-03T9:59:20Z"}`, `{"restoredAt": "2026-10-03T11:59:20.0000001Z"}`,
		`{"restoredAt": "0000-01-01T00:00:00Z"}`, `{"restoredAt": "2026-02-30T00:00:00Z"}`,
		`{"RestoredAt": "2026-10-03T11:59:20Z"}`}
	for _, block := range blocks {
		t.Run(block, func(t *testing.T) {
			body := strings.Replace(string(atdRead(t, "allow-direct", "record.json")), "{", `{"restore": `+block+",", 1)
			dir := atdStage(t, "allow-direct", "record.json", []byte(body))
			if got := scDerived(t, dir, "allow-direct"); !strings.Contains(got, "derived deny/restore_authority_not_rechecked") {
				t.Fatalf("want a restore denial, got %q", got)
			}
		})
	}
	// A member whose name differs in case is not the restore member.
	body := strings.Replace(string(atdRead(t, "allow-direct", "record.json")), "{", `{"Restore": null,`, 1)
	if got := scDerived(t, atdStageSealed(t, "allow-direct", []byte(body)), "allow-direct"); got != "" {
		t.Fatalf("Restore is not restore, got %q", got)
	}
}

// A record outside the record grammar both languages share holds no decision:
// the reader reports that it does not parse, whatever member the fault sits in.
func TestAuthorityDispatchARecordOutsideTheGrammarHoldsNoDecision(t *testing.T) {
	faults := map[string]string{
		"nesting past the bound":    strings.Repeat("[", 129) + strings.Repeat("]", 129),
		"a lone surrogate":          `"\ud800"`,
		"a lone surrogate name":     `{"\udc00": 1}`,
		"an escaped noncharacter":   `"\ufdd0"`,
		"a noncharacter in UTF-8":   "\"\uffff\"",
		"an astral noncharacter":    `"\ud83f\udffe"`,
		"a number past a double":    "1e400",
		"a long integer":            "1" + strings.Repeat("0", 5000),
		"an integer past a double":  "1" + strings.Repeat("0", 400),
		"a byte that is not UTF-8":  "\"\xff\"",
		"a surrogate in UTF-8":      "\"\xed\xa0\x80\"",
		"two names a decode merges": `{"\ud800": 1, "\udc00": 2}`,
		"a repeated unread member":  `{"a": 1, "a": 2}`,
	}
	for name, fault := range faults {
		for _, at := range []string{"extra", "restore"} {
			t.Run(name+" in "+at, func(t *testing.T) {
				body := strings.Replace(string(atdRead(t, "allow-direct", "record.json")), "{", `{"`+at+`": `+fault+",", 1)
				dir := atdStage(t, "allow-direct", "record.json", []byte(body))
				if got := scDerived(t, dir, "allow-direct"); !strings.Contains(got, "record.json does not parse") {
					t.Fatalf("want a parse finding, got %q", got)
				}
			})
		}
	}
	atBound := strings.Replace(string(atdRead(t, "allow-direct", "record.json")), "{",
		`{"extra": `+strings.Repeat("[", 127)+strings.Repeat("]", 127)+",", 1)
	if got := scDerived(t, atdStageSealed(t, "allow-direct", []byte(atBound)), "allow-direct"); got != "" {
		t.Fatalf("nesting at the bound is read and decides as before, got %q", got)
	}
}

// Year 0000 is outside a Python datetime, so neither reader reads it as an instant.
func TestAuthorityDispatchAYearOutsideADatetimeIsNotAnInstant(t *testing.T) {
	for _, instant := range []string{"0000-12-31T23:59:59Z", "0000-01-01T00:00:00+00:00"} {
		body := strings.Replace(string(atdRead(t, "allow-direct", "record.json")), "{",
			`{"restore": {"restoredAt": "`+instant+`"},`, 1)
		got := scDerived(t, atdStage(t, "allow-direct", "record.json", []byte(body)), "allow-direct")
		if !strings.Contains(got, "derived deny/restore_authority_not_rechecked") {
			t.Fatalf("%s: want a restore denial, got %q", instant, got)
		}
	}
}
