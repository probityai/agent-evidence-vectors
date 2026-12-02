package corpusreaders_test

// The route-shard reader recomputes every address from the record alone with
// the standard library. Swapping a control's record for another member's, or
// editing one field of it, must move the decision to the check that field
// forces.

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/probityai/agent-evidence-vectors/corpusreaders"
)

const rshDir = "vectors-rttp-route-shard"

func rshStage(t *testing.T, member, body string) string {
	t.Helper()
	copied := filepath.Join(t.TempDir(), rshDir)
	copyTree(t, corpusPath(rshDir), copied)
	if err := os.WriteFile(filepath.Join(copied, "cases", member, "record.json"), []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return copied
}

func rshRead(t *testing.T, member string) string {
	t.Helper()
	body, err := os.ReadFile(filepath.Join(corpusPath(rshDir), "cases", member, "record.json")) // #nosec G304 -- a test reading its own corpus
	if err != nil {
		t.Fatal(err)
	}
	return string(body)
}

func TestRouteShardCommittedCorpusIsClean(t *testing.T) {
	result, err := corpusreaders.Judge(corpusPath(rshDir))
	if err != nil {
		t.Fatalf("judge: %v", err)
	}
	if !result.OK() || len(result.Members) != 22 {
		t.Fatalf("findings: %v members: %d", result.Findings, len(result.Members))
	}
	counts := result.CountsByVerdict()
	if counts["conformant"] != 11 || counts["nonconformant"] != 11 {
		t.Fatalf("the corpus declares 11 and 11: %v", counts)
	}
}

func TestRouteShardEveryRefusalIsForcedByItsOwnRecord(t *testing.T) {
	control := "conformant-bare-authority-derivation"
	for from, reason := range map[string]string{
		"nonconformant-contract-id-missing":                 "contract_id_missing",
		"nonconformant-contract-id-unknown":                 "contract_id_unknown",
		"nonconformant-unicode-label-mapped-to-a-label":     "unicode_label_mapped",
		"nonconformant-non-ascii-authority-coerced":         "noncanonical_authority_derived",
		"nonconformant-uppercase-lowercased-before-hashing": "noncanonical_authority_derived",
		"nonconformant-a-label-typed-directly-refused":      "canonical_authority_refused",
		"nonconformant-whole-uri-hashed":                    "derivation_input_not_authority",
		"nonconformant-shard-truncated-to-8-octets":         "route_shard_wrong",
		"nonconformant-display-form-sole-identifier":        "display_form_sole_identifier",
	} {
		t.Run(reason+" from "+from, func(t *testing.T) {
			dir := rshStage(t, control, rshRead(t, from))
			if got := scDerived(t, dir, control); !strings.Contains(got, "derived nonconformant/"+reason) {
				t.Fatalf("want derived nonconformant/%s, got %q", reason, got)
			}
		})
	}
	dir := rshStage(t, "nonconformant-whole-uri-hashed", rshRead(t, control))
	if got := scDerived(t, dir, "nonconformant-whole-uri-hashed"); !strings.Contains(got, "derived conformant/derivation_follows_source") {
		t.Fatalf("want a derived conformant, got %q", got)
	}
}

func TestRouteShardContractIdentifierEdges(t *testing.T) {
	control := "conformant-bare-authority-derivation"
	body := rshRead(t, control)
	line := `"contractId": "https://probityai.github.io/agent-evidence-vectors/predicate/v1/rttp-route-shard",`
	if !strings.Contains(body, line) {
		t.Fatalf("the control no longer carries the contract line, so the edge cases need a new anchor")
	}
	for name, want := range map[string]string{
		`"contractId": null,`: "contract_id_unknown",
		`"contractId": 7,`:    "contract_id_unknown",
		`"contractId": "",`:   "contract_id_unknown",
		``:                    "contract_id_missing",
	} {
		t.Run(name, func(t *testing.T) {
			dir := rshStage(t, control, strings.Replace(body, line, name, 1))
			if got := scDerived(t, dir, control); !strings.Contains(got, "derived nonconformant/"+want) {
				t.Fatalf("want derived nonconformant/%s, got %q", want, got)
			}
		})
	}
}

func TestRouteShardUnreadableInputsAreFindings(t *testing.T) {
	dir := rshStage(t, "conformant-bare-authority-derivation", "{")
	if got := scDerived(t, dir, "conformant-bare-authority-derivation"); !strings.Contains(got, "record.json does not parse") {
		t.Fatalf("want a parse finding, got %q", got)
	}
}

func TestRouteShardRepeatedMemberIsRefusedNotShadowed(t *testing.T) {
	control := "conformant-bare-authority-derivation"
	body := rshRead(t, control)
	line := `"recordId": "record-conformant-bare-authority-derivation"`
	if !strings.Contains(body, line) {
		t.Fatalf("the control no longer carries the record id line, so the repeated member needs a new anchor")
	}
	repeated := strings.Replace(body, line, line+",\n  "+`"recordId": "record-other"`, 1)
	dir := rshStage(t, control, repeated)
	if got := scDerived(t, dir, control); !strings.Contains(got, "record.json does not parse") {
		t.Fatalf("want a parse finding for the repeated member, got %q", got)
	}
}
