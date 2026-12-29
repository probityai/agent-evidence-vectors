package corpusreaders

import (
	"os"
	"slices"
	"testing"
)

// A manifest root or a record path that leaves the directory the operator
// named lists nothing; the same walk over a record path inside it does.
func TestIntakeWalkStaysUnderTheRoot(t *testing.T) {
	root, err := os.OpenRoot("../corpora/vectors-w3c-intake")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = root.Close() }()
	if got, complete := intakeWalk(root, "vectors", ".json", true); len(got) == 0 || !complete {
		t.Fatal("control: the corpus's own vectors directory listed nothing")
	}
	for _, rel := range []string{"..", "../corpora", "vectors/..", "/etc", "", "."} {
		if got, _ := intakeWalk(root, rel, "", true); got != nil {
			t.Errorf("intakeWalk(%q) listed %d files outside the root", rel, len(got))
		}
	}
}

// A trace of a changed result names checks the record has, and only them.
func TestIntakeNamesChecks(t *testing.T) {
	record := map[string]any{"checks": []any{
		map[string]any{"check": "c1"}, map[string]any{"check": "c2"},
	}}
	for _, ok := range []any{[]any{"c1"}, []any{"c1", "c2"}} {
		if !intakeNamesChecks(ok, record) {
			t.Errorf("intakeNamesChecks(%v) refused a trace of checks of the record", ok)
		}
	}
	for _, bad := range []any{nil, "c1", []any{}, []any{"c9"}, []any{"c1", "c9"}, []any{1}, []any{"W3C-I-002"}} {
		if intakeNamesChecks(bad, record) {
			t.Errorf("intakeNamesChecks(%v) admitted a trace that is no list of checks", bad)
		}
	}
}

// A changed result is traced to checks, to findings about the corpus, or to
// both, and a malformed form is not saved by the other.
func TestIntakeTraced(t *testing.T) {
	record := map[string]any{"checks": []any{map[string]any{"check": "c1"}}}
	checks, findings := []any{"c1"}, []any{"r4 is no longer in the vendored text"}
	for _, ok := range []map[string]any{
		{"traced-to": checks},
		{"corpus-findings": findings},
		{"traced-to": checks, "corpus-findings": findings},
	} {
		if !intakeTraced(ok, record) {
			t.Errorf("intakeTraced(%v) refused a well-formed trace", ok)
		}
	}
	for _, bad := range []map[string]any{
		{},
		{"traced-to": nil},
		{"corpus-findings": []any{}},
		{"corpus-findings": []any{" "}},
		{"corpus-findings": []any{1}},
		{"corpus-findings": "r4 is no longer in the vendored text"},
		{"traced-to": checks, "corpus-findings": []any{}},
		{"traced-to": []any{}, "corpus-findings": findings},
	} {
		if intakeTraced(bad, record) {
			t.Errorf("intakeTraced(%v) admitted a missing or malformed trace", bad)
		}
	}
}

// tracedMember is the corpus's member whose one consumed artifact names check
// c2, read from its bytes as the reader reads them, with its evidence at hand.
func tracedMember(t *testing.T) (record, evidence map[string]any) {
	t.Helper()
	raw, err := os.ReadFile("../corpora/vectors-w3c-intake/vectors/v2be55e2996545dd5.json")
	if err != nil {
		t.Fatal(err)
	}
	value, err := decodeStrictJSON(raw)
	if err != nil {
		t.Fatal(err)
	}
	record, _ = iObj(iField(value, "record"))
	artifacts, _ := record["artifacts"].([]any)
	if len(artifacts) == 0 {
		t.Fatal("control: the member holds no artifact")
	}
	evidence, _ = iObj(iField(artifacts[0], "evidence"))
	if evidence == nil {
		t.Fatal("control: the consumed artifact carries no evidence")
	}
	return record, evidence
}

// The trace reaches the grounds of a whole record: the member is admitted as
// the corpus holds it, and refused under the last ground alone once its trace
// is taken away or names a check it does not have.
func TestIntakeTraceReachesTheGrounds(t *testing.T) {
	record, evidence := tracedMember(t)
	for _, c := range []struct {
		name  string
		trace any
		want  []string
	}{
		{"one check of the record", []any{"c2"}, nil},
		{"two checks of the record", []any{"c1", "c3"}, nil},
		{"a check the record does not have", []any{"c9"}, []string{"W3C-I-049"}},
		{"no check", []any{}, []string{"W3C-I-049"}},
		{"nothing", nil, []string{"W3C-I-049"}},
	} {
		evidence["traced-to"] = c.trace
		if got := intakeRejections(record, nil, false); !slices.Equal(got, c.want) {
			t.Errorf("a trace naming %s: refused under %v, want %v", c.name, got, c.want)
		}
	}
	delete(evidence, "traced-to")
	if got := intakeRejections(record, nil, false); !slices.Equal(got, []string{"W3C-I-049"}) {
		t.Errorf("no trace: refused under %v, want W3C-I-049", got)
	}
}
