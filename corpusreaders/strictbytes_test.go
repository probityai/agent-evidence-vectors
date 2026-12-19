package corpusreaders

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The Python readers' strictjson refuses these bytes before any field is read, and
// decodeStrictJSON, its Go twin, has to answer the same, or two readers judge one
// record two ways.
func TestDecodeStrictJSONRefusesWhatStrictjsonRefuses(t *testing.T) {
	refused := []string{
		`{"a":1e999}`, `{"a":-1e999}`, `{"a":[1,{"b":1E400}]}`,
		`{"\ud800":1,"\ud801":2}`, `{"a":"\ud800"}`, `{"a":"\udc00"}`,
		`{"a":"\ud800x"}`, `{"a":"\ud800\ud800"}`, `{"a":"\udbff"}`,
		"{\"a\":\"\xff\"}", "{\"a\":\"\xed\xa0\x80\"}",
		`{"a":1,"a":2}`, `{"a":1} x`, `{"a":NaN}`, `{"a":` + strings.Repeat("9", 4301) + `}`,
	}
	for _, text := range refused {
		if _, err := decodeStrictJSON([]byte(text)); err == nil {
			t.Errorf("accepted %.60q", text)
		}
	}
	read := []string{
		`{"a":"😀"}`, `{"a":1e-999}`, `{"a":"\\ud800"}`, `{"a":123456789012345678901234567890}`,
		`{"a":1.5e300}`, `{"a":"\\\\","b":"😀"}`, `{"a":"1e999"}`,
		`{"a":` + strings.Repeat("9", 4300) + `}`,
	}
	for _, text := range read {
		if _, err := decodeStrictJSON([]byte(text)); err != nil {
			t.Errorf("refused %.60q: %v", text, err)
		}
	}
}

// The three identity readers read the double profile where they read a record,
// and not only in a helper a test calls: a record holding 1e400 is
// record_malformed in each, as the Python reader of each answers. A reader left
// on the token profile reads the object and answers contract_id_missing instead.
func TestTheIdentityReadersReadRecordsUnderTheDoubleProfile(t *testing.T) {
	dir := t.TempDir()
	record := []byte(`{"a":1e400}`)
	if err := os.WriteFile(filepath.Join(dir, "record.json"), record, 0o600); err != nil {
		t.Fatal(err)
	}
	malformed := scDecision{Decision: "reject", Reason: "record_malformed"}
	derived := func(findings []string) string {
		for _, finding := range findings {
			if strings.Contains(finding, "derived ") || strings.Contains(finding, "does not parse") {
				return finding
			}
		}
		return ""
	}
	if got := derived(hbJudgeMember(dir, hbVector{Expected: malformed})); got != "" {
		t.Errorf("holder-bound-credential: %s", got)
	}
	if got := derived(iaJudgeMember(dir, iaVector{Expected: malformed})); got != "" {
		t.Errorf("identity-assurance-levels: %s", got)
	}
	if got := derived(deJudgeMember(dir, deVector{Expected: malformed}, nil)); !strings.Contains(got, "number-not-finite") {
		t.Errorf("destination-narrowed-exchange: want the record refused as not finite, got %q", got)
	}
}

func TestHolderBoundAlgNamesFoldOverASCIIOnly(t *testing.T) {
	for alg, mac := range map[string]bool{
		"hß": false, "Hß256": false, "hſ256": false, "HS256": true, "hs512": true, "None": false,
	} {
		folded := hbASCIIFold(alg)
		if got := len(folded) >= 2 && folded[:2] == "hs"; got != mac {
			t.Errorf("%q folds to %q, MAC=%v want %v", alg, folded, got, mac)
		}
	}
}
