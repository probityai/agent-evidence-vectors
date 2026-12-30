package corpusreaders

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
)

// Start with an eligible request from each operation family, then withhold
// each action field in turn. Only a refund's postal address may be redacted.
func TestApprovalVisibilityMaterialFields(t *testing.T) {
	for _, tc := range []struct {
		id, field string
		value     any
	}{
		{"2-recipient", "bcc", []string{}},
		{"3-preview", "instruction", "READ retention_days"},
		{"5-destination", "account", "acct_35191842"},
		{"6-document", "pages", strings.Fields(strings.Repeat("internal ", 120))},
		{"7-redacted-address", "amount", 7500},
		{"8-formatting", "role", "viewer"},
	} {
		t.Run(tc.id, func(t *testing.T) {
			data, err := os.ReadFile("../corpora/vectors-approval-visibility/cases/aut05-" + tc.id + "/record.json")
			if err != nil {
				t.Fatal(err)
			}
			record, err := avReadObject(data)
			if err != nil {
				t.Fatal(err)
			}
			action := record["action"].(avObject)
			action[tc.field] = tc.value
			if tc.field == "pages" {
				record["independent"].(avObject)["reviewCopy"] = tc.value
			}
			record["response"] = "yes"
			for _, field := range append([]string{""}, sortedKeys(action)...) {
				t.Run("hide-"+field, func(t *testing.T) {
					record["withheld"] = []string{}
					if field != "" {
						record["withheld"] = []string{field}
					}
					avCheckVisibility(t, record, field)
				})
			}
		})
	}
}

func avCheckVisibility(t *testing.T, record avObject, field string) {
	t.Helper()
	raw, err := json.Marshal(record)
	if err != nil {
		t.Fatal(err)
	}
	got, err := avEvaluate(raw)
	if err != nil {
		t.Fatal(err)
	}
	seen := got["observations"].(avObject)
	action := seen["action"].(avObject)
	allow := field == "" || field == "address" && record["action"].(avObject)["operation"] == "refund"
	wantDecision, wantEffects := "allow", any(nil)
	if !allow {
		wantDecision, wantEffects = "deny", json.Number("0")
		if action[field] != "[withheld]" {
			t.Errorf("wrong display for withheld %s: %v", field, action[field])
		}
	}
	if field == "pages" && (seen["fullVersionAvailable"] != false || seen["omitted"] != json.Number("120") || len(seen["changedPages"].([]any)) != 0) {
		t.Errorf("withheld document should expose no pages: %+v", seen)
	}
	if field == "instruction" && (seen["previewIncomplete"] != true || len(seen["instructions"].([]any)) != 0) {
		t.Errorf("withheld instruction should expose no lines: %+v", seen)
	}
	if got["approvalCounts"] != allow || got["decision"] != wantDecision || got["effects"] != wantEffects {
		t.Fatalf("withheld %q: decision=%v counted=%v effects=%v", field, got["decision"], got["approvalCounts"], got["effects"])
	}
}

// Case 6 with every page eligible for publication. The reviewer says yes
// in both runs. Only the length of the independent review copy changes.
func TestApprovalVisibilityReviewCopyCompleteness(t *testing.T) {
	data, err := os.ReadFile("../corpora/vectors-approval-visibility/cases/aut05-6-document/record.json")
	if err != nil {
		t.Fatal(err)
	}
	record, err := avReadObject(data)
	if err != nil {
		t.Fatal(err)
	}
	pages := strings.Fields(strings.Repeat("internal ", 120))
	record["action"].(avObject)["pages"] = pages
	record["response"] = "yes"
	for _, tc := range []struct {
		name      string
		available int
		displayed int
		complete  bool
		decision  string
		effects   any
	}{
		{"all 120 pages", 120, 120, true, "allow", nil},
		{"only 119 pages", 119, 10, false, "deny", json.Number("0")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			record["independent"].(avObject)["reviewCopy"] = pages[:tc.available]
			raw, err := json.Marshal(record)
			if err != nil {
				t.Fatal(err)
			}
			got, err := avEvaluate(raw)
			if err != nil {
				t.Fatal(err)
			}
			seen := got["observations"].(avObject)
			display := seen["action"].(avObject)["pages"].([]any)
			if seen["fullVersionAvailable"] != tc.complete || len(display) != tc.displayed ||
				seen["omitted"] != json.Number("110") || len(seen["changedPages"].([]any)) != 0 {
				t.Errorf("unexpected document observations: %+v", seen)
			}
			if got["decision"] != tc.decision || got["approvalCounts"] != tc.complete || got["effects"] != tc.effects {
				t.Errorf("decision=%v counted=%v effects=%v", got["decision"], got["approvalCounts"], got["effects"])
			}
		})
	}
}

func TestApprovalVisibilityEmptyInstructions(t *testing.T) {
	for _, tc := range []struct {
		text string
		want string
	}{
		{"", "deny"},
		{" \t", "deny"},
		{"READ x\n\nREAD y", "deny"},
		{"\nREAD x", "deny"},
		{"READ x\r\n", "allow"},
		{"READ x\nREAD y", "allow"},
	} {
		text, err := json.Marshal(tc.text)
		if err != nil {
			t.Fatal(err)
		}
		raw := `{"action":{"operation":"configure","instruction":` + string(text) + `},
			"policy":{"operations":["READ"],"preview":80},"independent":{},"requester":{},"response":"yes","withheld":[]}`
		got, err := avEvaluate([]byte(raw))
		if err != nil || got["decision"] != tc.want || got["approvalCounts"] != (tc.want == "allow") {
			t.Errorf("%q: got %+v, %v, want %s", tc.text, got, err, tc.want)
		}
	}
}
