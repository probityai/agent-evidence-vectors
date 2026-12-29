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
