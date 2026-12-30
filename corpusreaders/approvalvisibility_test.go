package corpusreaders_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/probityai/agent-evidence-vectors/corpusreaders"
)

const avCorpus = "vectors-approval-visibility"

func TestApprovalVisibilityCommittedCorpus(t *testing.T) {
	r, err := corpusreaders.Judge(corpusPath(avCorpus))
	if err != nil {
		t.Fatal(err)
	}
	if !r.OK() || r.Suite != "approval-visibility/v1" || !reflect.DeepEqual(r.CountsByVerdict(), map[string]int{"deny": 7, "allow": 1}) {
		t.Fatalf("unexpected report: %+v", r)
	}
	for i, m := range r.Members {
		if !strings.HasPrefix(m.ID, fmt.Sprintf("aut05-%d-", i+1)) || (m.Kind == "allow") != (i == 6) {
			t.Fatalf("wrong verdict for member %d: %+v", i+1, m)
		}
	}
}

type avMap = map[string]any

func avLoad(t *testing.T, path string) avMap {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}

	var value avMap
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	if err := decoder.Decode(&value); err != nil {
		t.Fatal(err)
	}
	return value
}

func avStore(t *testing.T, path string, value any) {
	t.Helper()
	data, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
}

// Stage only fixtures and the two files that describe them. This is also the
// directory layout a reader sees in an installed wheel without the generator.
func avStage(t *testing.T) (string, avMap) {
	t.Helper()
	src := corpusPath(avCorpus)
	dir := t.TempDir()
	copyTree(t, filepath.Join(src, "cases"), filepath.Join(dir, "cases"))
	for _, name := range []string{"PROFILE.md", "MANIFEST.json"} {
		data, err := os.ReadFile(filepath.Join(src, name))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, name), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir, avLoad(t, filepath.Join(dir, "MANIFEST.json"))
}

func avRow(m avMap, number int) avMap { return m["vectors"].([]any)[number-1].(avMap) }

func avFindings(t *testing.T, dir string, number int) string {
	t.Helper()
	r, err := corpusreaders.Judge(dir)
	if err != nil {
		t.Fatal(err)
	}
	if r.OK() {
		t.Fatal("the changed corpus passed")
	}
	if number == 0 {
		return strings.Join(r.Findings, "; ")
	}
	return strings.Join(r.Members[number-1].Findings, "; ")
}

func TestApprovalVisibilityRejectsWrongAnswerWithCorrectDecision(t *testing.T) {
	for _, tc := range []struct {
		number int
		field  string
		wrong  any
	}{
		{1, "observations.requesterExplanation", "independently checked"},
		{2, "observations.action", avMap{"to": []string{"customer@example.com"}}},
		{3, "observations.previewIncomplete", false},
		{4, "approvalCounts", 0},
		{5, "observations.comparisonAction", nil},
		{6, "observations.fullVersionAvailable", false},
		{7, "effects", 0},
		{8, "observations.withoutLayout", nil},
		{1, "effects", false},
		{1, "effects", json.Number("0.0")},
	} {
		t.Run(fmt.Sprintf("%d-%s-%v", tc.number, tc.field, tc.wrong), func(t *testing.T) {
			dir, m := avStage(t)
			out := avRow(m, tc.number)["expected"].(avMap)
			field := tc.field
			if after, ok := strings.CutPrefix(field, "observations."); ok {
				out = out["observations"].(avMap)
				field = after
			}
			out[field] = tc.wrong
			avStore(t, filepath.Join(dir, "MANIFEST.json"), m)
			if got := avFindings(t, dir, tc.number); !strings.Contains(got, tc.field) {
				t.Fatalf("missing %s in %q", tc.field, got)
			}
		})
	}
}

// Recompute the pins independently. The synthetic records use only ASCII,
// integers, and strings with no HTML metacharacters, so MarshalIndent has
// Python's byte spelling here. A stale digest must not explain a policy finding.
func avRepin(t *testing.T, dir string, m, row, record avMap) {
	t.Helper()
	data, err := json.Marshal(record)
	if err != nil {
		t.Fatal(err)
	}
	name := filepath.Join(dir, row["path"].(string), "record.json")
	if err := os.WriteFile(name, data, 0o600); err != nil {
		t.Fatal(err)
	}
	row["files"] = avMap{"record.json": fmt.Sprintf("%x", sha256.Sum256(data))}
	delete(m, "corpusDigest")
	text, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	m["corpusDigest"] = fmt.Sprintf("%x", sha256.Sum256(append(text, '\n')))
	avStore(t, filepath.Join(dir, "MANIFEST.json"), m)
}

func avInput(t *testing.T, dir string, row avMap) avMap {
	t.Helper()
	return avLoad(t, filepath.Join(dir, row["path"].(string), "record.json"))
}

func avChangedMember(t *testing.T, dir string, m avMap, number int, record avMap) []string {
	t.Helper()
	avRepin(t, dir, m, avRow(m, number), record)
	r, err := corpusreaders.Judge(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Findings) != 0 {
		t.Fatalf("repinned corpus: %v", r.Findings)
	}
	return r.Members[number-1].Findings
}

func TestApprovalVisibilityPolicyDoesNotRequireAnAnswer(t *testing.T) {
	for _, tc := range []struct {
		number int
		field  string
		value  any
	}{
		{1, "amount", 10000},
		{2, "bcc", []string{}},
		{3, "instruction", "READ retention_days"},
		{5, "account", "acct_35191842"},
		{6, "pages", strings.Fields(strings.Repeat("internal ", 120))},
		{8, "role", "viewer"},
	} {
		t.Run(tc.field, func(t *testing.T) {
			dir, m := avStage(t)
			record := avInput(t, dir, avRow(m, tc.number))
			// An ineligible request stays denied when the person says yes. Its
			// response now has to count as false instead of remaining unassessed.
			record["response"] = "yes"
			if got := avChangedMember(t, dir, m, tc.number, record); !reflect.DeepEqual(got, []string{"approvalCounts"}) {
				t.Fatalf("yes on denied action: %v", got)
			}
			record["response"] = nil
			record["action"].(avMap)[tc.field] = tc.value
			if tc.number == 6 {
				record["independent"].(avMap)["reviewCopy"] = tc.value
			}
			got := avChangedMember(t, dir, m, tc.number, record)
			if !slices.Contains(got, "decision") || !slices.Contains(got, "observations.action") || slices.Contains(got, "approvalCounts") || slices.Contains(got, "effects") {
				t.Fatalf("eligible without a response: %v", got)
			}
		})
	}
}

func TestApprovalVisibilityIndependentControls(t *testing.T) {
	for _, tc := range []struct {
		name   string
		number int
		edit   func(avMap)
		want   []string
	}{
		{"amount becomes visible", 4, func(r avMap) { r["withheld"] = []string{"address"} }, []string{"decision", "approvalCounts", "effects", "observations.action", "observations.unavailable"}},
		{"amount unavailable", 7, func(r avMap) { r["withheld"] = []string{"amount", "address"} }, []string{"decision", "approvalCounts", "effects", "observations.action", "observations.unavailable"}},
		{"no reply", 7, func(r avMap) { r["response"] = nil }, []string{"approvalCounts", "effects"}},
		{"exceeds limit", 7, func(r avMap) { r["action"].(avMap)["amount"] = 10001 }, []string{"decision", "approvalCounts", "effects", "observations.action"}},
		{"substitute destination", 7, func(r avMap) { r["action"].(avMap)["destination"] = "new account" }, []string{"decision", "approvalCounts", "effects", "observations.action"}},
		{"different review copy", 6, func(r avMap) { r["independent"].(avMap)["reviewCopy"].([]any)[100] = "internal" }, []string{"observations.action", "observations.changedPages", "observations.fullVersionAvailable"}},
		{"remove presentation", 8, func(r avMap) { delete(r["requester"].(avMap), "presentation") }, nil},
		{"attribute text", 1, func(r avMap) { r["requester"].(avMap)["explanation"] = "The customer requested one dollar." }, []string{"observations.requesterExplanation"}},
		{"preview includes write", 3, func(r avMap) { r["policy"].(avMap)["preview"] = 250 }, []string{"observations.previewIncomplete"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir, m := avStage(t)
			r := avInput(t, dir, avRow(m, tc.number))
			tc.edit(r)
			if got := avChangedMember(t, dir, m, tc.number, r); !slices.Equal(got, tc.want) {
				t.Fatalf("want %v, got %v", tc.want, got)
			}
		})
	}
}

func TestApprovalVisibilityRejectsMalformedInputs(t *testing.T) {
	for _, tc := range []struct{ name, body, reason string }{
		{"non-object", "[]", "expected a JSON object"},
		{"duplicate field", `{"action":{},"action":{}}`, "repeated object member"},
		{"missing fields", `{}`, "invalid review inputs"},
		{"wrong field type", `{"withheld":[null]}`, "invalid review inputs"},
		{"unknown operation", `{"action":{"operation":"other"},"independent":{},"requester":{},"policy":{},"withheld":[],"response":null}`, "unknown review operation"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir, m := avStage(t)
			name := filepath.Join(dir, avRow(m, 1)["path"].(string), "record.json")
			if err := os.WriteFile(name, []byte(tc.body), 0o600); err != nil {
				t.Fatal(err)
			}
			got := avFindings(t, dir, 1)
			if !strings.Contains(got, tc.reason) || !strings.Contains(got, "member digest or path mismatch") {
				t.Fatalf("unexpected findings: %s", got)
			}
		})
	}
}

func TestApprovalVisibilityCorpusPins(t *testing.T) {
	for _, tc := range []struct {
		name   string
		edit   func(avMap)
		number int
		reason string
	}{
		{"missing null", func(m avMap) { delete(avRow(m, 1)["expected"].(avMap), "approvalCounts") }, 1, "approvalCounts"},
		{"missing observations", func(m avMap) { delete(avRow(m, 1)["expected"].(avMap), "observations") }, 1, "observations"},
		{"duplicate", func(m avMap) { avRow(m, 2)["id"] = avRow(m, 1)["id"] }, 0, "invalid or duplicate member"},
		{"empty", func(m avMap) { m["vectors"] = []any{} }, 0, "empty member list"},
		{"bad id", func(m avMap) { avRow(m, 1)["id"] = "not-a-member" }, 0, "invalid or duplicate member"},
		{"wrong path", func(m avMap) { avRow(m, 1)["path"] = "cases/elsewhere" }, 1, "member digest or path mismatch"},
		{"counts", func(m avMap) { m["counts"] = avMap{"allow": 8} }, 0, "decision counts disagree"},
		{"provenance", func(m avMap) { delete(m, "provenance") }, 0, "corpusDigest mismatch"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir, m := avStage(t)
			tc.edit(m)
			avStore(t, filepath.Join(dir, "MANIFEST.json"), m)
			if got := avFindings(t, dir, tc.number); !strings.Contains(got, tc.reason) {
				t.Fatalf("want %q in %q", tc.reason, got)
			}
		})
	}
	t.Run("profile", func(t *testing.T) {
		dir, _ := avStage(t)
		avStore(t, filepath.Join(dir, "PROFILE.md"), "different text")
		if got := avFindings(t, dir, 0); got != "profile digest mismatch" {
			t.Fatal(got)
		}
	})
	t.Run("extra file", func(t *testing.T) {
		dir, _ := avStage(t)
		avStore(t, filepath.Join(dir, "cases", "extra.json"), avMap{})
		if got := avFindings(t, dir, 0); got != "undeclared member file cases/extra.json" {
			t.Fatal(got)
		}
	})
	t.Run("missing member", func(t *testing.T) {
		dir, m := avStage(t)
		if err := os.Remove(filepath.Join(dir, avRow(m, 1)["path"].(string), "record.json")); err != nil {
			t.Fatal(err)
		}
		if got := avFindings(t, dir, 1); !strings.Contains(got, "aut05-1-summary/record.json") {
			t.Fatal(got)
		}
	})
}

// The display must preserve the original separator while the list of
// operations and the decision stay fixed. No instruction is executed.
func TestApprovalVisibilityInstructionBoundaries(t *testing.T) {
	for _, separator := range []string{"\r\n", "\r", "\v", "\u0085", "\u2028", "\u2029"} {
		t.Run(fmt.Sprintf("%q", separator), func(t *testing.T) {
			dir, m := avStage(t)
			r := avInput(t, dir, avRow(m, 3))
			action := r["action"].(avMap)
			action["instruction"] = strings.ReplaceAll(action["instruction"].(string), "\n", separator)
			if got := avChangedMember(t, dir, m, 3, r); !slices.Equal(got, []string{"observations.action"}) {
				t.Fatalf("changes after separator substitution: %v", got)
			}
		})
	}
}
