package corpusreaders_test

// The tool-descriptor-digest reader derives every decision from the record
// alone. Swapping a control's record for another member's must move the decision.

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/probityai/agent-evidence-vectors/corpusreaders"
)

const tddDir = "vectors-tool-descriptor-digest"

func tddStage(t *testing.T, member, body string) string {
	t.Helper()
	copied := filepath.Join(t.TempDir(), tddDir)
	copyTree(t, corpusPath(tddDir), copied)
	if err := os.WriteFile(filepath.Join(copied, "cases", member, "record.json"), []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return copied
}

func tddRead(t *testing.T, member string) string {
	t.Helper()
	body, err := os.ReadFile(filepath.Join(corpusPath(tddDir), "cases", member, "record.json")) // #nosec G304 -- a test reading its own corpus
	if err != nil {
		t.Fatal(err)
	}
	return string(body)
}

func TestDescriptorDigestCommittedCorpusIsClean(t *testing.T) {
	result, err := corpusreaders.Judge(corpusPath(tddDir))
	if err != nil {
		t.Fatalf("judge: %v", err)
	}
	if !result.OK() || len(result.Members) == 0 {
		t.Fatalf("findings: %v %v", result.Findings, result.Members)
	}
	counts := result.CountsByVerdict()
	for _, verdict := range []string{"match", "contradicted", "gap", "refused"} {
		if counts[verdict] == 0 {
			t.Fatalf("every verdict must be present: %v", counts)
		}
	}
}

func TestDescriptorDigestEachCheckMovesTheVerdict(t *testing.T) {
	control := "match-descriptor-unchanged"
	moved := map[string]string{
		"refused-contract-id-missing":            "refused/contract_id_missing",
		"refused-contract-id-unknown":            "refused/contract_id_unknown",
		"refused-profile-unknown":                "refused/profile_unknown",
		"refused-descriptor-not-canonicalizable": "refused/descriptor_not_canonicalizable",
		"refused-digest-not-recomputed":          "refused/digest_not_recomputed",
		"gap-same-descriptor-two-profiles":       "gap/profiles_differ",
		"gap-profiles-differ-digests-coincide":   "gap/profiles_differ",
		"gap-pin-without-profile":                "gap/profile_absent",
		"contradicted-description-rewritten":     "contradicted/descriptor_changed",
	}
	for from, want := range moved {
		t.Run("the control with the record of "+from, func(t *testing.T) {
			dir := tddStage(t, control, tddRead(t, from))
			if got := scDerived(t, dir, control); !strings.Contains(got, "derived "+want) {
				t.Fatalf("want derived %s, got %q", want, got)
			}
		})
	}
	dir := tddStage(t, "refused-profile-unknown", tddRead(t, control))
	if got := scDerived(t, dir, "refused-profile-unknown"); !strings.Contains(got, "derived match/descriptor_unchanged") {
		t.Fatalf("want a derived match, got %q", got)
	}
}

func TestDescriptorDigestUnreadableInputsAreFindings(t *testing.T) {
	dir := tddStage(t, "match-descriptor-unchanged", "{")
	if got := scDerived(t, dir, "match-descriptor-unchanged"); !strings.Contains(got, "record.json does not parse") {
		t.Fatalf("want a parse finding, got %q", got)
	}
}

func TestDescriptorDigestRetainedRowTheRecordDoesNotGiveIsAFinding(t *testing.T) {
	member := "match-descriptor-unchanged"
	for _, field := range []string{`"digestsEqual": "true"`, `"observation": "`, `"pin": "`} {
		t.Run(field, func(t *testing.T) {
			dir := tddStage(t, member, tddRead(t, member))
			path := filepath.Join(dir, "MANIFEST.json")
			body, err := os.ReadFile(path) // #nosec G304 -- a test reading its own staged corpus
			if err != nil {
				t.Fatal(err)
			}
			text := string(body)
			row := strings.Index(text, `"id": "`+member+`"`)
			at := row + strings.Index(text[row:], `"retained": {`)
			at += strings.Index(text[at:], field)
			end := at + len(field)
			changed := strings.Replace(field, `"true"`, `"false"`, 1)
			if strings.HasSuffix(field, `"`) && !strings.HasSuffix(field, `"true"`) {
				changed = field + "other-"
			}
			if err := os.WriteFile(path, []byte(text[:at]+changed+text[end:]), 0o600); err != nil {
				t.Fatal(err)
			}
			if got := scDerived(t, dir, member); !strings.Contains(got, "retained fields") {
				t.Fatalf("want a retained-fields finding, got %q", got)
			}
		})
	}
}

func TestDescriptorDigestBytesThatHoldNoRecordAreFindings(t *testing.T) {
	cases := map[string]string{
		"trailing text":            `{} {}`,
		"a byte order mark":        "\ufeff{}",
		"bytes that are not UTF-8": "{\"contractId\": \"\xff\"}",
		"a repeated member":        `{"pin": 1, "pin": 2}`,
		"NaN":                      `{"pin": NaN}`,
		"a number past a double":   `{"pin": 1e400}`,
		"nesting past the bound":   strings.Repeat("[", 129) + strings.Repeat("]", 129),
	}
	member := "match-descriptor-unchanged"
	for name, body := range cases {
		t.Run(name, func(t *testing.T) {
			if got := scDerived(t, tddStage(t, member, body), member); !strings.Contains(got, "record.json does not parse") {
				t.Fatalf("want a parse finding, got %q", got)
			}
		})
	}
	atBound := strings.Replace(tddRead(t, member), "{", `{"extra": `+strings.Repeat("[", 127)+strings.Repeat("]", 127)+",", 1)
	sealed := tddStage(t, member, atBound)
	resealRecord(t, sealed, member, []byte(atBound))
	if got := scDerived(t, sealed, member); got != "" {
		t.Fatalf("nesting at the bound is read and decides as before, got %q", got)
	}
}

func TestDescriptorDigestStringRuleOutranksTheRepeatedMemberRule(t *testing.T) {
	member := "match-descriptor-unchanged"
	for name, body := range map[string]string{
		"two faulty names a decode would merge": `{"\ud800": 1, "\udc00": 2}`,
		"a faulty string a later member hides":  `{"a": "\ud800", "a": "x"}`,
		"one faulty name spelled twice":         `{"\ufdd0": 1, "\ufdd0": 2}`,
		"one lone surrogate name spelled twice": `{"\ud800": 1, "\ud800": 2}`,
		"a nested faulty name spelled twice":    `{"a": {"\uffff": 1, "\uffff": 1}}`,
	} {
		t.Run(name, func(t *testing.T) {
			if got := scDerived(t, tddStage(t, member, body), member); !strings.Contains(got, "derived refused/record_not_ijson") {
				t.Fatalf("want record_not_ijson, got %q", got)
			}
		})
	}
}
