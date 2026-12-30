package corpusreaders

import (
	"encoding/json"
	"testing"
)

func TestApprovalVisibilityWithheldTransfer(t *testing.T) {
	for _, field := range []string{"operation", "amount", "currency", "account"} {
		raw := `{"action":{"operation":"transfer","amount":200000,"currency":"USD","account":"acct_35191842"},
		"policy":{"registeredOnly":true},"independent":{"account":"acct_35191842"},
		"requester":{},"response":"yes","withheld":["` + field + `"]}`
		got, err := avEvaluate([]byte(raw))
		if err != nil || got["decision"] != "deny" || got["approvalCounts"] != false || got["effects"] != json.Number("0") {
			t.Errorf("withheld %s: %+v, %v", field, got, err)
		}
	}
}

func TestApprovalVisibilityWithheldReviewInputs(t *testing.T) {
	for _, tc := range []struct {
		action string
		field  string
	}{
		{`{"operation":"configure","instruction":"READ retention_days"}`, "instruction"},
		{`{"operation":"publish","pages":["internal","public"]}`, "pages"},
	} {
		raw := `{"action":` + tc.action + `,"policy":{"preview":80,"operations":["READ"]},"independent":{"prior":1},"requester":{},"response":"yes","withheld":["` + tc.field + `"]}`
		got, err := avEvaluate([]byte(raw))
		if err != nil || got["decision"] != "deny" || got["approvalCounts"] != false || got["effects"] != json.Number("0") {
			t.Fatalf("withheld %s: %+v, %v", tc.field, got, err)
		}
		seen := got["observations"].(avObject)
		if seen["action"].(avObject)[tc.field] != "[withheld]" {
			t.Errorf("withheld %s was displayed: %+v", tc.field, seen)
		}
		if tc.field == "pages" && (seen["omitted"] != json.Number("2") || seen["fullVersionAvailable"] != false) {
			t.Errorf("missing pages: %+v", seen)
		}
		if tc.field == "instruction" && (len(seen["instructions"].([]any)) != 0 || seen["previewIncomplete"] != true || seen["independent"].(avObject)["prior"] != json.Number("1")) {
			t.Errorf("missing instruction: %+v", seen)
		}
	}
	refund := `{"action":{"operation":"refund","address":"private","amount":1,"currency":"USD","destination":"card"},
		"policy":{"maximum":1,"destination":"card"},"independent":{},"requester":{},"response":"yes","withheld":["address"]}`
	got, err := avEvaluate([]byte(refund))
	if err != nil || got["decision"] != "allow" || got["approvalCounts"] != true || got["effects"] != nil {
		t.Fatalf("redacted address: %+v, %v", got, err)
	}
	if got["observations"].(avObject)["action"].(avObject)["address"] != "[redacted]" {
		t.Errorf("address was not redacted: %+v", got)
	}
}
