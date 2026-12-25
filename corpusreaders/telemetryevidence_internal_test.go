package corpusreaders

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

// The strict parser the telemetry-evidence reader runs over every embedded text
// refuses a repeated member at any depth and anything that is not one JSON value.
// Each refusal is a contradicted decision with its rule's code, never a value.
func TestTelemetryEvidenceStrictRefusesWithTheRuleCode(t *testing.T) {
	for text, want := range map[string]string{
		`{"a":1,"a":2}`:           "no_duplicate_member",
		`{"a":{"b":1,"b":1}}`:     "no_duplicate_member",
		`[{"a":1,"a":1}]`:         "no_duplicate_member",
		`{"a":NaN}`:               "record_shape",
		`NaN`:                     "record_shape",
		`{"a":1} {"b":2}`:         "record_shape",
		`{"a":1`:                  "record_shape",
		`[1,2`:                    "record_shape",
		`{"a":[1,{"b":2,"b":3}]}`: "no_duplicate_member",
	} {
		value, err := teStrict(text)
		var refused *teRefused
		if !errors.As(err, &refused) {
			t.Errorf("%s: got %v, %v; want a refusal", text, value, err)
			continue
		}
		if refused.Error() != want {
			t.Errorf("%s: refused with %q, want %q", text, refused.Error(), want)
		}
	}
}

// The safe maximum binds; two past it is refused as record_shape, as
// agent-evidence-verify and the Python reader refuse it. Before the bound,
// 9007199254740993 read as the bytes of 9007199254740992 and one digest bound both.
func TestTelemetryEvidenceIntegerPastTheSafeBound(t *testing.T) {
	for _, tc := range []struct{ token, decision, reason string }{
		{"9007199254740991", "agrees", "digests_bind_consumed_copy"},
		{"9007199254740993", "contradicted", "record_shape"},
		{"-9007199254740991", "agrees", "digests_bind_consumed_copy"},
		{"-9007199254740993", "contradicted", "record_shape"},
	} {
		text := `{"amount":` + tc.token + `}`
		got, err := teJudge(teDigestRecord(t, text, text))
		if err != nil || got.Decision != tc.decision || got.Reason != tc.reason {
			t.Errorf("%s: got %v, %v; want %s %s", tc.token, got, err, tc.decision, tc.reason)
		}
	}
	for _, consumedText := range []string{`{"amount":9007199254740993}`, `{"amount":9007199254740992}`,
		`{"amount":9007199254740993.0}`} {
		got, err := teJudge(teDigestRecord(t, `{"amount":9007199254740992}`, consumedText))
		if err != nil || got.Decision != "contradicted" || got.Reason != "record_shape" {
			t.Errorf("%s: got %v, %v; want contradicted record_shape", consumedText, got, err)
		}
	}
}

// A zero is read as a number only inside the exponent range Python's Decimal holds, which
// the Python reader and agent-evidence-verify compare through: the exponent less the fraction
// digits in [-1999999999999999997, 999999999999999999]. Outside it both refuse the token, so
// this reader refuses it too rather than reading it as 0.
func TestTelemetryEvidenceZeroPastTheDecimalExponentRange(t *testing.T) {
	const agrees, refused = "digests_bind_consumed_copy", "record_shape"
	for _, tc := range []struct{ token, reason string }{
		{"0e-1999999999999999997", agrees},
		{"0e-1999999999999999998", refused},
		{"0e999999999999999999", agrees},
		{"0e1000000000000000000", refused},
		{"0.0e-1999999999999999996", agrees},
		{"0.0e-1999999999999999997", refused},
		{"0.00e1000000000000000001", agrees},
		{"0.00e1000000000000000002", refused},
		{"-0E+999999999999999999", agrees},
		{"-0e1000000000000000000", refused},
		{"0e-0001999999999999999997", agrees},
		{"0e-0001999999999999999998", refused},
		{"0e-2000000000000000000", refused},
		{"0e" + strings.Repeat("9", 30), refused},
	} {
		decision := "agrees"
		if tc.reason == refused {
			decision = "contradicted"
		}
		got, err := teJudge(teDigestRecord(t, `{"amount":0}`, `{"amount":`+tc.token+`}`))
		if err != nil || got.Decision != decision || got.Reason != tc.reason {
			t.Errorf("%s: got %v, %v; want %s %s", tc.token, got, err, decision, tc.reason)
		}
	}
}

func teDigestRecord(t *testing.T, signed, consumedText string) teRecord {
	t.Helper()
	sum := sha256.Sum256([]byte(signed))
	manifest, err := json.Marshal(map[string]any{
		"schema_version": "evidence-digest-manifest/v1",
		"refs": []any{map[string]any{"id": "e1", "hash_alg": "sha-256",
			"canonicalization": "rfc8785", "digest": hex.EncodeToString(sum[:])}},
	})
	if err != nil {
		t.Fatal(err)
	}
	consumed, err := json.Marshal(map[string]any{"e1": map[string]any{"text": consumedText}})
	if err != nil {
		t.Fatal(err)
	}
	text := string(manifest)
	return teRecord{Claim: "evidence-digest", Consumed: consumed, ManifestText: &text}
}

func TestTelemetryEvidenceStrictKeepsOneValue(t *testing.T) {
	value, err := teStrict(`{"a":[1,{"b":2}],"c":"d"}`)
	if err != nil {
		t.Fatalf("got %v", err)
	}
	object, ok := value.(map[string]any)
	if !ok || len(object) != 2 {
		t.Fatalf("got %#v", value)
	}
}

// A number outside the integers-only profile has no canonical form.
func TestTelemetryEvidenceJCSNumberRefusesOutsideTheProfile(t *testing.T) {
	for _, token := range []string{"1.5", "-0.25", "1e400", "9007199254740992.0", "-9.007199254740992e15"} {
		if got, err := teJCSNumber(json.Number(token)); err == nil {
			t.Errorf("%s: got %q, want a refusal", token, got)
		}
	}
	for token, want := range map[string]string{
		"12":                 "12",
		"-7":                 "-7",
		"2.0":                "2",
		"0.0":                "0",
		"-0.0":               "0",
		"1e3":                "1000",
		"9007199254740993":   "9007199254740993",
		"9007199254740991.0": "9007199254740991",
	} {
		got, err := teJCSNumber(json.Number(token))
		if err != nil || got != want {
			t.Errorf("%s: got %q, %v; want %q", token, got, err, want)
		}
	}
}
