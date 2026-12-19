package corpusreaders

// A case input the revocation-fence reader cannot read whole is refused as malformed, never
// accepted, read as closed or allowed to panic. Each case below edits one member of a committed
// case, or writes a case from nothing, and requires the answer the format states. The cases are
// the ones a fresh read found the reader accepting: a retry of a revoked subject's request still
// in flight, a lease time that is negative or not a canonical decimal string, an epoch-update
// case with no update, a commit under an undefined shape or state, a clock that is not a
// canonical decimal string, and a held epoch that is not an integer.

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const (
	rfTestCases     = "../corpora/vectors-revocation-fence/cases"
	rfTestMalformed = `{"decision":"refused","reason":"malformed","revocation_status":"unknown"}`
)

func rfTestParse(t *testing.T, text string) rfObj {
	t.Helper()
	decoded, err := decodeJSONNumbers([]byte(text))
	c, ok := decoded.(rfObj)
	if err != nil || !ok {
		t.Fatalf("test case does not parse: %v", err)
	}
	return c
}

// rfTestCase reads the case.json of a committed case and applies one edit to it.
func rfTestCase(t *testing.T, id string, edit func(rfObj)) (string, rfObj) {
	t.Helper()
	dir := filepath.Join(rfTestCases, id)
	body, err := os.ReadFile(filepath.Join(dir, "case.json")) // #nosec G304 -- a test reading the committed corpus
	if err != nil {
		t.Fatal(err)
	}
	c := rfTestParse(t, string(body))
	edit(c)
	return dir, c
}

// rfTestAnswer is the reader's answer as JSON; a panic or an error is the answer's text.
func rfTestAnswer(dir string, c rfObj) (answer string) {
	defer func() {
		if r := recover(); r != nil {
			answer = fmt.Sprintf("panic: %v", r)
		}
	}()
	got, err := rfDecide(dir, c)
	if err != nil {
		return "error: " + err.Error()
	}
	encoded, _ := json.Marshal(got)
	return string(encoded)
}

func TestRevocationFenceLedgerRetryOfAnInFlightRequestAfterRevokeIsRefused(t *testing.T) {
	c := rfTestParse(t, `{"kind":"ledger","v":1,"steps":[
		{"op":"submit","permit_id":"p1","reservation":100,"subject":"agent:alpha"},
		{"op":"revoke","subject":"agent:alpha"},
		{"op":"retry","permit_id":"p1","read_only":false}]}`)
	got := rfTestAnswer(t.TempDir(), c)
	for _, want := range []string{`"decision":"refused"`, `"reason":"retry_after_revoke"`, `"revocation_status":"unknown"`} {
		if !strings.Contains(got, want) {
			t.Fatalf("want %s, got %s", want, got)
		}
	}
}

func TestRevocationFenceLedgerUnreadableStepsAreMalformed(t *testing.T) {
	for name, steps := range map[string]string{
		"no steps":              `[]`,
		"unknown request":       `[{"op":"retry","permit_id":"p9","read_only":false}]`,
		"read_only not boolean": `[{"op":"submit","permit_id":"p1","reservation":100,"subject":"agent:alpha"},{"op":"retry","permit_id":"p1","read_only":"no"}]`,
		"reservation string":    `[{"op":"submit","permit_id":"p1","reservation":"100","subject":"agent:alpha"}]`,
		"undefined op":          `[{"op":"submit","permit_id":"p1","reservation":100,"subject":"agent:alpha"},{"op":"cancel","permit_id":"p1"}]`,
	} {
		t.Run(name, func(t *testing.T) {
			c := rfTestParse(t, `{"kind":"ledger","v":1,"steps":`+steps+`}`)
			if got := rfTestAnswer(t.TempDir(), c); got != rfTestMalformed {
				t.Fatalf("want %s, got %s", rfTestMalformed, got)
			}
		})
	}
}

func TestRevocationFencePropagationUnreadableTimesAreMalformed(t *testing.T) {
	const lease = `"granted_ns":"1767225700000000000","length_ns":"30000000000","skew_ns":"2000000000"`
	base := `{"kind":"propagation","v":1,"acks":[],"commit_ns":"1767225720000000000","now_ns":"1767225721000000000","leases":{"gw-west":{%s}}}`
	if got := rfTestAnswer(t.TempDir(), rfTestParse(t, fmt.Sprintf(base, lease))); !strings.Contains(got, `"decision":"pending"`) {
		t.Fatalf("the control case is not pending: %s", got)
	}
	for name, edited := range map[string]string{
		"negative skew":       strings.Replace(lease, `"skew_ns":"2000000000"`, `"skew_ns":"-30000000000"`, 1),
		"granted json number": strings.Replace(lease, `"granted_ns":"1767225700000000000"`, `"granted_ns":1767225700000000000`, 1),
		"length leading zero": strings.Replace(lease, `"length_ns":"30000000000"`, `"length_ns":"030000000000"`, 1),
		"skew missing":        strings.Replace(lease, `,"skew_ns":"2000000000"`, ``, 1),
	} {
		t.Run(name, func(t *testing.T) {
			if got := rfTestAnswer(t.TempDir(), rfTestParse(t, fmt.Sprintf(base, edited))); got != rfTestMalformed {
				t.Fatalf("want %s, got %s", rfTestMalformed, got)
			}
		})
	}
	for _, member := range []string{"commit_ns", "now_ns"} {
		t.Run(member+" negative", func(t *testing.T) {
			c := rfTestParse(t, fmt.Sprintf(base, lease))
			c[member] = "-1"
			if got := rfTestAnswer(t.TempDir(), c); got != rfTestMalformed {
				t.Fatalf("want %s, got %s", rfTestMalformed, got)
			}
		})
	}
}

func TestRevocationFenceEpochUpdateUnreadableInputsAreMalformed(t *testing.T) {
	for name, edit := range map[string]func(rfObj){
		"no updates":      func(c rfObj) { c["updates"] = []any{} },
		"updates missing": func(c rfObj) { delete(c, "updates") },
		"held string":     func(c rfObj) { c["held"] = rfObj{"agent:alpha": "3"} },
		"held float":      func(c rfObj) { c["held"] = rfObj{"agent:alpha": json.Number("3.0")} },
		"held negative":   func(c rfObj) { c["held"] = rfObj{"agent:alpha": json.Number("-1")} },
		"held boolean":    func(c rfObj) { c["held"] = rfObj{"agent:alpha": true} },
	} {
		t.Run(name, func(t *testing.T) {
			dir, c := rfTestCase(t, "update-installs-next-epoch", edit)
			if got := rfTestAnswer(dir, c); got != rfTestMalformed {
				t.Fatalf("want %s, got %s", rfTestMalformed, got)
			}
		})
	}
}

func TestRevocationFenceCommitUndefinedShapeStateOrClockIsMalformed(t *testing.T) {
	for name, edit := range map[string]func(rfObj){
		"shape d": func(c rfObj) {
			c["shape"] = "d"
			c["state"] = rfObj{"effects": rfObj{}, "epoch": json.Number("3"), "hold": "voided"}
		},
		"hold undefined": func(c rfObj) { c["state"].(rfObj)["hold"] = "released" },
		"hold missing":   func(c rfObj) { delete(c["state"].(rfObj), "hold") },
		"epoch string":   func(c rfObj) { c["state"].(rfObj)["epoch"] = "3" },
		"effects missing": func(c rfObj) {
			delete(c["state"].(rfObj), "effects")
		},
		"unavailable outside shape a": func(c rfObj) { c["state"].(rfObj)["epoch"] = "unavailable" },
		"stage undefined":             func(c rfObj) { c["stage"] = "done" },
		"clock negative":              func(c rfObj) { c["now_ns"] = "-1" },
		"clock json number":           func(c rfObj) { c["now_ns"] = json.Number("1767225660000000000") },
		"clock missing":               func(c rfObj) { delete(c, "now_ns") },
	} {
		t.Run(name, func(t *testing.T) {
			dir, c := rfTestCase(t, "commit-c-committed", edit)
			if got := rfTestAnswer(dir, c); got != rfTestMalformed {
				t.Fatalf("want %s, got %s", rfTestMalformed, got)
			}
		})
	}
	t.Run("shape b without revocation_pending", func(t *testing.T) {
		dir, c := rfTestCase(t, "commit-b-committed", func(c rfObj) { delete(c["state"].(rfObj), "revocation_pending") })
		if got := rfTestAnswer(dir, c); got != rfTestMalformed {
			t.Fatalf("want %s, got %s", rfTestMalformed, got)
		}
	})
}

func TestRevocationFencePermitUnreadableClockIsMalformed(t *testing.T) {
	const want = `{"decision":"refused","reason":"malformed"}`
	for name, now := range map[string]any{
		"negative":     "-1",
		"json number":  json.Number("1767225660000000000"),
		"leading zero": "01767225660000000000",
		"null":         nil,
	} {
		t.Run(name, func(t *testing.T) {
			dir, c := rfTestCase(t, "permit-valid", func(c rfObj) { c["now_ns"] = now })
			if got := rfTestAnswer(dir, c); got != want {
				t.Fatalf("want %s, got %s", want, got)
			}
		})
	}
}
