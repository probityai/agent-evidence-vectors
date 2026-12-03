package corpusreaders_test

// The owner-checks reader derives every decision from the case and the pinned
// owner block. The cases below move one member's block or case to another's, or
// damage one, and require the reader to report the move. A reader that echoed
// the declared decision passes the committed corpus and fails every case here.

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/probityai/agent-evidence-vectors/corpusreaders"
)

const ocDir = "vectors-owner-checks"

func ocRead(t *testing.T, member, name string) []byte {
	t.Helper()
	body, err := os.ReadFile(filepath.Join(corpusPath(ocDir), "cases", member, name)) // #nosec G304 -- a test reading its own corpus
	if err != nil {
		t.Fatal(err)
	}
	return body
}

// ocStage copies the corpus, writes block over the member's owner-block.json
// and pins its digest in the member's case.json, after edit has changed the
// case. A nil block leaves the committed block and pin; a nil edit leaves the
// case as committed apart from the pin.
func ocStage(t *testing.T, member string, block []byte, edit func(map[string]any)) string {
	t.Helper()
	copied := filepath.Join(t.TempDir(), ocDir)
	copyTree(t, corpusPath(ocDir), copied)
	caseDir := filepath.Join(copied, "cases", member)
	var c map[string]any
	if err := json.Unmarshal(ocRead(t, member, "case.json"), &c); err != nil {
		t.Fatal(err)
	}
	if block != nil {
		if err := os.WriteFile(filepath.Join(caseDir, "owner-block.json"), block, 0o600); err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256(block)
		c["ownerBlockSha256"] = hex.EncodeToString(sum[:])
	}
	if edit != nil {
		edit(c)
	}
	body, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(caseDir, "case.json"), body, 0o600); err != nil {
		t.Fatal(err)
	}
	return copied
}

func ocAssessment(c map[string]any) map[string]any {
	a, _ := c["assessment"].(map[string]any)
	return a
}

func TestOwnerChecksCommittedCorpusIsClean(t *testing.T) {
	result, err := corpusreaders.Judge(corpusPath(ocDir))
	if err != nil {
		t.Fatalf("judge: %v", err)
	}
	if !result.OK() || len(result.Members) == 0 {
		t.Fatalf("findings: %v %v", result.Findings, result.Members)
	}
	counts := result.CountsByVerdict()
	if counts["supported"] == 0 || counts["contradicted"] == 0 || counts["not_established"] == 0 {
		t.Fatalf("all three decisions must be present: %v", counts)
	}
}

func TestOwnerChecksEachRuleMovesTheVerdict(t *testing.T) {
	cases := []struct{ from, want string }{
		{"expired-one-second-before", "derived not_established/owner_check_expired_at_action"},
		{"expires-at-action", "derived not_established/owner_check_expired_at_action"},
		{"verified-after-action-read-before", "derived not_established/owner_check_not_yet_verified"},
		{"required-check-absent", "derived not_established/owner_check_absent"},
		{"block-subject-mismatch", "derived not_established/owner_block_subject_mismatch"},
		{"github-login-match-id-mismatch", "derived contradicted/owner_principal_mismatch"},
		{"github-other-host-same-id", "derived contradicted/owner_principal_mismatch"},
		{"email-local-part-differs", "derived contradicted/owner_principal_mismatch"},
		{"domain-mismatch", "derived contradicted/owner_principal_mismatch"},
		{"mismatch-beside-expired", "derived contradicted/owner_principal_mismatch"},
		{"expired-check-names-other-principal", "derived not_established/owner_check_expired_at_action"},
	}
	for _, tc := range cases {
		t.Run("all-in-force with the block of "+tc.from, func(t *testing.T) {
			dir := ocStage(t, "all-in-force", ocRead(t, tc.from, "owner-block.json"), nil)
			got := scDerived(t, dir, "all-in-force")
			if !strings.Contains(got, tc.want) || !strings.Contains(got, "derived kinds") {
				t.Fatalf("want findings containing %q and the kinds, got %q", tc.want, got)
			}
		})
	}
}

func TestOwnerChecksBindingRulesKeepTheVerdict(t *testing.T) {
	// A renamed login and an email domain in another case bind; the reader must
	// still answer supported, with only the moved file's digest as a finding.
	for _, from := range []string{"github-login-renamed", "email-domain-case-differs", "verified-at-action"} {
		t.Run(from, func(t *testing.T) {
			dir := ocStage(t, "all-in-force", ocRead(t, from, "owner-block.json"), nil)
			got := scDerived(t, dir, "all-in-force")
			if strings.Contains(got, "derived") || strings.Contains(got, "cannot read") {
				t.Fatalf("the binding moved the verdict: %q", got)
			}
		})
	}
}

func TestOwnerChecksPinMovesTheVerdict(t *testing.T) {
	cases := []struct {
		name string
		edit func(map[string]any)
		want string
	}{
		{"pin removed", func(c map[string]any) { delete(c, "ownerBlockSha256") }, "derived not_established/owner_block_not_pinned"},
		{"pin null", func(c map[string]any) { c["ownerBlockSha256"] = nil }, "derived not_established/owner_block_not_pinned"},
		{"pin of other bytes", func(c map[string]any) { c["ownerBlockSha256"] = strings.Repeat("0", 64) }, "derived not_established/owner_block_unavailable"},
		{"block not held", func(c map[string]any) { c["ownerBlock"] = "absent.json" }, "derived not_established/owner_block_unavailable"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := ocStage(t, "all-in-force", nil, tc.edit)
			if got := scDerived(t, dir, "all-in-force"); !strings.Contains(got, tc.want) {
				t.Fatalf("want a finding containing %q, got %q", tc.want, got)
			}
		})
	}
}

// ocBlock is the committed all-in-force block with old replaced by new once.
func ocBlock(t *testing.T, old, replacement string) []byte {
	t.Helper()
	body := string(ocRead(t, "all-in-force", "owner-block.json"))
	if strings.Count(body, old) != 1 {
		t.Fatalf("%q must occur once in the block", old)
	}
	return []byte(strings.Replace(body, old, replacement, 1))
}

func TestOwnerChecksUnreadableBlocksAreFindings(t *testing.T) {
	const id = `"id": 48213907`
	cases := []struct{ name, old, replacement, want string }{
		{"id as a fraction", id, `"id": 48213907.0`, "is not a positive integer below 2^53"},
		{"id in exponent form", id, `"id": 4.8213907e7`, "is not a positive integer below 2^53"},
		{"id of one thousand as 1e3", id, `"id": 1e3`, "is not a positive integer below 2^53"},
		{"id as a boolean", id, `"id": true`, "is not a positive integer below 2^53"},
		{"id as a string", id, `"id": "48213907"`, "is not a positive integer below 2^53"},
		{"id zero", id, `"id": 0`, "is not a positive integer below 2^53"},
		{"id minus zero", id, `"id": -0`, "is not a positive integer below 2^53"},
		{"id of 2^53", id, `"id": 9007199254740992`, "is not a positive integer below 2^53"},
		{"host uppercase", `"host": "github.com"`, `"host": "GitHub.com"`, "is not a lowercase ASCII domain"},
		{"domain uppercase", `"principal": "owner.example.org"`, `"principal": "Owner.example.org"`, "is not a lowercase ASCII domain"},
		{"email domain with a kelvin sign", `"principal": "Owner.Name@owner.example.org"`, `"principal": "Owner.Name@Key.example.org"`, "domain part that is not ASCII"},
		{"email domain with a dotted capital i", `"principal": "Owner.Name@owner.example.org"`, `"principal": "Owner.Name@İwner.example.org"`, "domain part that is not ASCII"},
		{"email without a local part", `"principal": "Owner.Name@owner.example.org"`, `"principal": "@owner.example.org"`, "is not an email address"},
		{"unknown kind", `"kind": "domain"`, `"kind": "phone"`, "kind phone is not one of"},
		{"lastReadAt not an instant", `"lastReadAt": "2026-09-01T00:00:00Z",
      "principal": "owner.example.org"`, `"lastReadAt": "2026-09-01 00:00:00Z",
      "principal": "owner.example.org"`, "lastReadAt"},
		{"repeated member", `"kind": "domain"`, `"kind": "domain", "kind": "domain"`, "repeated object member"},
		{"checks not a list", `"checks": [`, `"checks": "none", "unused": [`, "checks is not a list"},
		// Members the reader never reads still have to parse as the Python reader parses them.
		{"an unread member overflows", `"checks": [`, `"note": 1e999, "checks": [`, "overflows to a non-finite value"},
		{"an unread member is a 4301-digit integer", `"checks": [`, `"note": 1` + strings.Repeat("0", 4300) + `, "checks": [`, "exceeds the 4300"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := ocStage(t, "all-in-force", ocBlock(t, tc.old, tc.replacement), nil)
			got := scDerived(t, dir, "all-in-force")
			if !strings.Contains(got, "the reader cannot read the case") || !strings.Contains(got, tc.want) {
				t.Fatalf("want a refusal containing %q, got %q", tc.want, got)
			}
		})
	}
}

func TestOwnerChecksNumbersPythonReadsAreRead(t *testing.T) {
	// An underflowing float and a 4300-digit integer are read by CPython's json,
	// so they must not be refused here either.
	for _, note := range []string{"1e-999", "1" + strings.Repeat("0", 4299)} {
		dir := ocStage(t, "all-in-force", ocBlock(t, `"checks": [`, `"note": `+note+`, "checks": [`), nil)
		if got := scDerived(t, dir, "all-in-force"); strings.Contains(got, "cannot read") || strings.Contains(got, "derived") {
			t.Fatalf("note %.12s: got %q", note, got)
		}
	}
}

func TestOwnerChecksUnreadableCaseNumbersAreFindings(t *testing.T) {
	dir := ocStage(t, "all-in-force", nil, func(c map[string]any) { c["note"] = json.RawMessage("1e999") })
	if got := scDerived(t, dir, "all-in-force"); !strings.Contains(got, "overflows to a non-finite value") {
		t.Fatalf("got %q", got)
	}
}

func TestOwnerChecksLargestAccountIDIsRead(t *testing.T) {
	// 2^53 - 1 is an account id: read, and contradicted because it is not the pinned one.
	dir := ocStage(t, "all-in-force", ocBlock(t, `"id": 48213907`, `"id": 9007199254740991`), nil)
	if got := scDerived(t, dir, "all-in-force"); !strings.Contains(got, "derived contradicted/owner_principal_mismatch") {
		t.Fatalf("got %q", got)
	}
}

func TestOwnerChecksTwoPrincipalsOfOneKindAreRefused(t *testing.T) {
	block := ocBlock(t, `"checks": [`, `"checks": [
    {"expiresAt": "2027-03-01T00:00:00Z", "firstVerifiedAt": "2026-03-01T00:00:00Z", "kind": "domain",
     "lastReadAt": "2026-09-01T00:00:00Z", "principal": "other.example.org"},`)
	dir := ocStage(t, "all-in-force", block, nil)
	if got := scDerived(t, dir, "all-in-force"); !strings.Contains(got, "two domain checks name different principals") {
		t.Fatalf("got %q", got)
	}
}

func TestOwnerChecksUnreadableCasesAreFindings(t *testing.T) {
	cases := []struct {
		name string
		edit func(map[string]any)
		want string
	}{
		{"required holds a list", func(c map[string]any) { ocAssessment(c)["required"] = []any{[]any{"github"}} }, "is not a sorted, distinct list of kinds"},
		{"required holds an object", func(c map[string]any) { ocAssessment(c)["required"] = []any{map[string]any{}} }, "is not a sorted, distinct list of kinds"},
		{"required mixes a kind and a number", func(c map[string]any) { ocAssessment(c)["required"] = []any{"github", 1} }, "is not a sorted, distinct list of kinds"},
		{"required unsorted", func(c map[string]any) { ocAssessment(c)["required"] = []any{"github", "domain"} }, "is not a sorted, distinct list of kinds"},
		{"required repeated", func(c map[string]any) { ocAssessment(c)["required"] = []any{"github", "github"} }, "is not a sorted, distinct list of kinds"},
		{"required empty", func(c map[string]any) { ocAssessment(c)["required"] = []any{} }, "is not a sorted, distinct list of kinds"},
		{"time with a space", func(c map[string]any) { ocAssessment(c)["at"] = "2026-09-15 12:00:00Z" }, "assessment.at"},
		{"subject without issuer", func(c map[string]any) { ocAssessment(c)["subject"] = map[string]any{"subject": "agent-7f3a"} }, "assessment.subject.issuer"},
		{"expected not an object", func(c map[string]any) { ocAssessment(c)["expected"] = []any{} }, "assessment.expected is not a JSON object"},
		{"block named outside the case", func(c map[string]any) { c["ownerBlock"] = "../all-in-force/owner-block.json" }, "is not a file name inside the case directory"},
		{"pin in uppercase hex", func(c map[string]any) { c["ownerBlockSha256"] = strings.Repeat("A", 64) }, "is not 64 lowercase hex characters"},
		{"pin not a string", func(c map[string]any) { c["ownerBlockSha256"] = 5 }, "is not 64 lowercase hex characters"},
		// The digest's form is refused even when the block is not pinned to anything held.
		{"bad pin beside an absent block", func(c map[string]any) {
			c["ownerBlockSha256"] = "x"
			c["ownerBlock"] = "absent.json"
		}, "is not 64 lowercase hex characters"},
		// The file name is refused even when no pin is stated.
		{"bad name with no pin", func(c map[string]any) {
			delete(c, "ownerBlockSha256")
			c["ownerBlock"] = ".."
		}, "is not a file name inside the case directory"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := ocStage(t, "all-in-force", nil, tc.edit)
			got := scDerived(t, dir, "all-in-force")
			if !strings.Contains(got, "the reader cannot read the case") || !strings.Contains(got, tc.want) {
				t.Fatalf("want a refusal containing %q, got %q", tc.want, got)
			}
		})
	}
}

func TestOwnerChecksBadCheckIsRefusedBeforeTheSubjectIsCompared(t *testing.T) {
	// The Python reader parses the checks before it compares the subject, so a
	// block about another agent with an unreadable check is refused, not
	// answered owner_block_subject_mismatch.
	body := strings.Replace(string(ocRead(t, "block-subject-mismatch", "owner-block.json")),
		`"kind": "domain"`, `"kind": "phone"`, 1)
	dir := ocStage(t, "block-subject-mismatch", []byte(body), nil)
	if got := scDerived(t, dir, "block-subject-mismatch"); !strings.Contains(got, "the reader cannot read the case") {
		t.Fatalf("got %q", got)
	}
}

func TestOwnerChecksCorpusShapeIsChecked(t *testing.T) {
	t.Run("an undeclared file in a case", func(t *testing.T) {
		dir := ocStage(t, "all-in-force", nil, nil)
		if err := os.WriteFile(filepath.Join(dir, "cases", "all-in-force", "extra.json"), []byte("{}"), 0o600); err != nil {
			t.Fatal(err)
		}
		if got := scDerived(t, dir, "all-in-force"); !strings.Contains(got, "extra.json is present and not declared") {
			t.Fatalf("got %q", got)
		}
	})
	t.Run("a case directory the manifest does not list", func(t *testing.T) {
		dir := ocStage(t, "all-in-force", nil, nil)
		if err := os.MkdirAll(filepath.Join(dir, "cases", "unlisted"), 0o750); err != nil {
			t.Fatal(err)
		}
		result, err := corpusreaders.Judge(dir)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(strings.Join(result.Findings, "; "), "case directories do not match manifest") {
			t.Fatalf("got %v", result.Findings)
		}
	})
}

// TestVerifierContractIsTheVocabularyExitCodes holds both readers of this
// change to the exit codes of evaluation_claim.verification_decision: a
// manifest that states not_established exits 3 is a finding.
func TestVerifierContractIsTheVocabularyExitCodes(t *testing.T) {
	for _, dirName := range []string{ocDir, ibDir} {
		t.Run(dirName, func(t *testing.T) {
			copied := filepath.Join(t.TempDir(), dirName)
			copyTree(t, corpusPath(dirName), copied)
			path := filepath.Join(copied, corpusreaders.ManifestName)
			body, err := os.ReadFile(path) // #nosec G304 -- a test reading its own staged copy
			if err != nil {
				t.Fatal(err)
			}
			text := string(body)
			if strings.Count(text, "2 not_established") != 1 {
				t.Fatalf("the committed contract must state 2 not_established once")
			}
			if err := os.WriteFile(path, []byte(strings.Replace(text, "2 not_established", "3 not_established", 1)), 0o600); err != nil {
				t.Fatal(err)
			}
			result, err := corpusreaders.Judge(copied)
			if err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(strings.Join(result.Findings, "; "), "the manifest states the verifier contract") {
				t.Fatalf("a contract of exit 3 was not reported: %v", result.Findings)
			}
		})
	}
}
