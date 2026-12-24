package corpusreaders

import (
	"math"
	"testing"
)

// The digest a citation carries is over CPython's json.dumps of the record, so
// a float inside a cited record must be spelled as CPython's repr() spells it.
// Each spelling here is what CPython 3.13 prints for repr() of the same double.
func TestPaymentChainJoinFloatsAreSpelledAsCPythonReprSpellsThem(t *testing.T) {
	cases := map[float64]string{
		1.5: "1.5", 1e16: "1e+16", 1e15: "1000000000000000.0", 0.0001: "0.0001",
		1e-05: "1e-05", math.Copysign(0, -1): "-0.0", 0: "0.0", 123456789.123: "123456789.123",
		1e300: "1e+300", 5e-324: "5e-324", 2.5e-7: "2.5e-07", 100: "100.0", 1e22: "1e+22",
		0.1: "0.1", 1.0 / 3: "0.3333333333333333", -12.5e-10: "-1.25e-09",
	}
	for value, want := range cases {
		if got := pcjFloatRepr(value); got != want {
			t.Errorf("repr(%v): got %s, want %s", value, got, want)
		}
	}
}

// The times are read as CPython's datetime.fromisoformat reads them after the
// Python reader's own pattern admits them.
func TestPaymentChainJoinTimesAreReadAsThePythonReaderReadsThem(t *testing.T) {
	cases := map[string]bool{
		"2026-12-01T09:00:00Z": true, "2026-12-01T09:00:00.1234567Z": true,
		"2024-02-29T09:00:00Z": true, "2026-02-29T09:00:00Z": false,
		"0000-01-01T00:00:00Z": false, "2026-12-01T24:00:00Z": false,
		"2026-12-01T09:00:60Z": false, "2026-12-01T09:00Z": false,
		"2026-12-01T09:00:00+00:00": false, "2026-12-01T09:00:00z": false,
		"2026-12-01T09:00:00.Z": false, "2026-12-01T09:00:00Z\n": false,
	}
	for stamp, want := range cases {
		if _, got := pcjAt(stamp); got != want {
			t.Errorf("%q: read %v, want %v", stamp, got, want)
		}
	}
	a, _ := pcjAt("2026-12-01T09:00:00.0000001Z")
	b, _ := pcjAt("2026-12-01T09:00:00Z")
	if !a.Equal(b) {
		t.Errorf("a fraction below a microsecond is truncated, as fromisoformat truncates it")
	}
}

func TestPaymentChainJoinAmountsAreExact(t *testing.T) {
	read := func(doc string) (pcjAmount, bool) {
		value, err := decodeStrictJSON([]byte(doc))
		if err != nil {
			t.Fatal(err)
		}
		return pcjReadAmount(value)
	}
	a, okA := read(`{"value": "12000", "assetCode": "EUR", "assetScale": 2}`)
	b, okB := read(`{"value": "120", "assetCode": "EUR", "assetScale": 0}`)
	if !okA || !okB || !a.equal(b) {
		t.Fatalf("12000 at scale 2 is 120 at scale 0")
	}
	for _, doc := range []string{
		`{"value": "01", "assetCode": "EUR", "assetScale": 2}`,
		`{"value": "-1", "assetCode": "EUR", "assetScale": 2}`,
		`{"value": 12000, "assetCode": "EUR", "assetScale": 2}`,
		`{"value": "1", "assetCode": "", "assetScale": 2}`,
		`{"value": "1", "assetCode": "EUR", "assetScale": 2.0}`,
		`{"value": "1", "assetCode": "EUR", "assetScale": true}`,
		`{"value": "1", "assetCode": "EUR", "assetScale": 256}`,
		`{"value": "1", "assetCode": "EUR", "assetScale": -1}`,
		`{"value": "1", "assetCode": "EUR", "assetScale": 2, "note": "x"}`,
		`{"value": "1", "assetCode": "EUR"}`,
	} {
		if _, ok := read(doc); ok {
			t.Errorf("%s: read as an amount", doc)
		}
	}
}

// A record that is not an object is contract_id_missing, as the Python reader
// answers it, and bytes the strict front end refuses are no decision.
func TestPaymentChainJoinReadsRecordsThroughTheStrictFrontEnd(t *testing.T) {
	if got, err := pcjDecideBytes([]byte(`[]`)); err != nil || got != (scDecision{"deny", "contract_id_missing"}) {
		t.Errorf("a list: got %v %v", got, err)
	}
	for _, doc := range []string{`{"contractId": 1, "contractId": 2}`, `{"a": 1e400}`, "{\"a\": \"\xff\"}"} {
		if _, err := pcjDecideBytes([]byte(doc)); err == nil {
			t.Errorf("%q: decided, want a refusal", doc)
		}
	}
}
