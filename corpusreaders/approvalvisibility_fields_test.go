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
