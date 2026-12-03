package corpusreaders

import (
	"errors"
	"path/filepath"
	"testing"
)

func TestCaseVerdict(t *testing.T) {
	ocCase := filepath.Join("..", "corpora", "vectors-owner-checks", "cases", "all-in-force", "case.json")
	if d, r, kinds, err := CaseVerdict("owner-checks/v1", ocCase); err != nil ||
		d != "supported" || r != "owner_checks_in_force" || kinds["email"] != "in_force" {
		t.Errorf("owner-checks: %s %s %v %v", d, r, kinds, err)
	}
	ibCase := filepath.Join("..", "corpora", "vectors-identity-binding", "cases", "web-verified", "case.json")
	if d, r, checks, err := CaseVerdict("agent-did-identity-binding/v1", ibCase); err != nil ||
		d != "verified" || r != "subject_bound" || len(checks) != len(ibChecks) {
		t.Errorf("identity-binding: %s %s %v %v", d, r, checks, err)
	}
	if _, _, _, err := CaseVerdict("no-such-suite/v1", ocCase); !errors.Is(err, ErrNoCaseReader) {
		t.Errorf("an unknown suite: %v", err)
	}
	if _, _, _, err := CaseVerdict("owner-checks/v1", filepath.Join(t.TempDir(), "other.json")); err == nil {
		t.Error("a file that is not case.json was judged")
	}
	if _, _, _, err := CaseVerdict("owner-checks/v1", filepath.Join(t.TempDir(), "case.json")); err == nil {
		t.Error("an absent case.json was judged")
	}
	if _, _, _, err := CaseVerdict("agent-did-identity-binding/v1", filepath.Join(t.TempDir(), "case.json")); err == nil {
		t.Error("an absent identity-binding case.json was judged")
	}
}
