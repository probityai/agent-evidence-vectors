package corpusreaders_test

// The definition-digest reader derives every decision from the case file
// alone. Swapping one member's case.json for another's must move the decision
// to that member's, so a reader that reads the manifest's answer instead of the
// case, drops the top-level _meta, or hashes a list of fields would show here.

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/probityai/agent-evidence-vectors/corpusreaders"
)

const ddDir = "vectors-definition-digest"

func ddStage(t *testing.T, member, body string) string {
	t.Helper()
	copied := filepath.Join(t.TempDir(), ddDir)
	copyTree(t, corpusPath(ddDir), copied)
	if err := os.WriteFile(filepath.Join(copied, "cases", member, "case.json"), []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return copied
}

func ddRead(t *testing.T, member string) string {
	t.Helper()
	body, err := os.ReadFile(filepath.Join(corpusPath(ddDir), "cases", member, "case.json")) // #nosec G304 -- a test reading its own corpus
	if err != nil {
		t.Fatal(err)
	}
	return string(body)
}

func TestDefinitionDigestCommittedCorpusIsClean(t *testing.T) {
	result, err := corpusreaders.Judge(corpusPath(ddDir))
	if err != nil {
		t.Fatalf("judge: %v", err)
	}
	if !result.OK() || len(result.Members) == 0 {
		t.Fatalf("findings: %v members: %d", result.Findings, len(result.Members))
	}
	counts := result.CountsByVerdict()
	for _, verdict := range []string{"digest", "no_digest", "match", "changed", "not_established", "absent"} {
		if counts[verdict] == 0 {
			t.Fatalf("every decision must be present: %v", counts)
		}
	}
}

func TestDefinitionDigestEachCaseMovesTheDecision(t *testing.T) {
	moved := []struct{ control, from, want string }{
		{"pair-control-identical", "pair-apps-visibility-widened-to-model", "derived changed/digests_differ"},
		{"pair-control-identical", "pair-description-invisible-tag-characters", "derived changed/digests_differ"},
		{"pair-control-identical", "pair-description-composed-vs-decomposed", "derived changed/digests_differ"},
		{"pair-control-identical", "pair-control-number-form", "does not match its manifest digest"},
		{"pair-description-changed", "pair-control-member-order", "derived match/digests_equal"},
		{"digest-tool", "digest-tool-number-at-limit", "derived no_digest/number_outside_domain"},
		{"digest-tool", "digest-tool-number-1e20", "derived no_digest/number_outside_domain"},
		{"digest-tool", "digest-tool-non-bmp-key-order", "derived digest/sha256:"},
		{"listing-complete-match", "listing-one-page-of-two", "derived not_established/listing_incomplete"},
		{"listing-complete-match", "listing-duplicate-name", "derived not_established/name_duplicated"},
		{"listing-complete-match", "listing-renamed", "derived absent/name_absent"},
		{"listing-renamed", "listing-complete-match", "derived match/digests_equal"},
		{"contested-gateway-adds-top-level-meta", "pair-control-identical", "derived match/digests_equal"},
	}
	for _, m := range moved {
		t.Run(m.control+" holding "+m.from, func(t *testing.T) {
			dir := ddStage(t, m.control, ddRead(t, m.from))
			got := scDerived(t, dir, m.control)
			if !strings.Contains(got, m.want) {
				t.Fatalf("want %q, got %q", m.want, got)
			}
			if m.from == "pair-control-number-form" && strings.Contains(got, "derived") {
				t.Fatalf("10000 and 10000.0 are one number, so the swap must not move the decision: %q", got)
			}
		})
	}
}

func TestDefinitionDigestUnreadableInputsAreFindings(t *testing.T) {
	cases := []struct{ name, body, want string }{
		{"a document that is not JSON", "{", "case.json does not parse"},
		{"a repeated member", `{"kind": "digest", "kind": "pair"}`, "case.json does not parse"},
		{"a case that is not an object", "[]", "case.json is not an object"},
		{"a digest object that is not an object", `{"kind": "digest", "object": []}`, "object is not an object"},
		{"a pair with no served side", `{"kind": "pair", "approved": {}}`, "served is not an object"},
		{"a pair with no approved side", `{"kind": "pair"}`, "approved is not an object"},
		{"a listing with no pin", `{"kind": "listing"}`, "pin is not an object"},
		{"a listing with no pages", `{"kind": "listing", "pin": {}}`, "pages is not a list"},
		{"a listing with a page that is not an object", `{"kind": "listing", "pin": {}, "pages": [1]}`, "the last page is not an object"},
		{"a listing with an earlier page that is not an object", `{"kind": "listing", "pin": {}, "pages": [1, {}]}`, "a page is not an object"},
		{"a listing with a tool that is not an object", `{"kind": "listing", "pin": {}, "pages": [{"tools": [1]}]}`, "a listed tool is not an object"},
		{"an empty listing", `{"kind": "listing", "pin": {}, "pages": []}`, "derived not_established/listing_incomplete"},
		{"a number too large for a double", `{"kind": "digest", "object": {"n": 1e999}}`, "derived no_digest/number_outside_domain"},
		{"a number nested in a list", `{"kind": "digest", "object": {"n": [0.5, 9007199254740993]}}`, "derived no_digest/number_outside_domain"},
		{"an unknown kind", `{"kind": "other"}`, `case kind "other"`},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			dir := ddStage(t, "digest-tool", c.body)
			if got := scDerived(t, dir, "digest-tool"); !strings.Contains(got, c.want) {
				t.Fatalf("want %q, got %q", c.want, got)
			}
		})
	}
}

func TestDefinitionDigestAMissingCaseFileIsAFinding(t *testing.T) {
	dir := ddStage(t, "digest-tool", "{}")
	if err := os.Remove(filepath.Join(dir, "cases", "digest-tool", "case.json")); err != nil {
		t.Fatal(err)
	}
	if got := scDerived(t, dir, "digest-tool"); !strings.Contains(got, "case.json cannot be read") {
		t.Fatalf("want a read finding, got %q", got)
	}
}
