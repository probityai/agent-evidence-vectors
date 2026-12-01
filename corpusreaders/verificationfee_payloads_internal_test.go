package corpusreaders

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

// TestVerificationFeePayloads judges every payload of the shared table the way
// judgeMember judges a member and holds the decision to the table the Python
// reader is held to by corpora/vectors-verification-fee/tests/test_payloads.py.
func TestVerificationFeePayloads(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("testdata", "verification-fee-payloads.json"))
	if err != nil {
		t.Fatal(err)
	}
	var table struct {
		Expected map[string]string `json:"expected"`
	}
	if err := json.Unmarshal(raw, &table); err != nil {
		t.Fatal(err)
	}
	if len(table.Expected) < 50 {
		t.Fatalf("the table holds %d payloads", len(table.Expected))
	}
	c := verificationFee()
	for name, want := range table.Expected {
		body, err := os.ReadFile(filepath.Join("testdata", "verification-fee-payloads", name+".json"))
		if err != nil {
			t.Fatal(err)
		}
		got := rlExpected{Decision: "rejected", Reason: c.malformed}
		if record, err := decodeJSONNumbers(body); err == nil {
			got = c.decide(record)
		}
		if got.Decision+"/"+got.Reason != want {
			t.Errorf("%s: Go reads %s/%s, the table says %s", name, got.Decision, got.Reason, want)
		}
	}
}

// TestVFInstantCalendar holds vfInstant to the calendar written here apart from
// time.Parse: year 0001 to 9999, month 01 to 12, the month's own days with the
// Gregorian leap rule, hour 00 to 23, minute and second 00 to 59. Every year is
// tried with edge months, days and times, so year 0000 and the leap days are
// all reached; the Python reader is held to the same calendar by
// test_payloads.py.
func TestVFInstantCalendar(t *testing.T) {
	days := []int{0, 31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31}
	leap := func(y int) bool { return y%4 == 0 && (y%100 != 0 || y%400 == 0) }
	valid := func(y, mo, d, h, mi, s int) bool {
		if y < 1 || mo < 1 || mo > 12 || d < 1 || h > 23 || mi > 59 || s > 59 {
			return false
		}
		limit := days[mo]
		if mo == 2 && leap(y) {
			limit = 29
		}
		return d <= limit
	}
	for y := 0; y <= 9999; y++ {
		for _, mo := range []int{0, 1, 2, 12, 13} {
			for _, d := range []int{0, 1, 28, 29, 30, 31, 32} {
				for _, hms := range [][3]int{{0, 0, 0}, {23, 59, 59}, {24, 0, 0}, {0, 60, 0}, {0, 0, 60}} {
					text := fmt.Sprintf("%04d-%02d-%02dT%02d:%02d:%02dZ", y, mo, d, hms[0], hms[1], hms[2])
					_, ok := vfInstant(text)
					if ok != valid(y, mo, d, hms[0], hms[1], hms[2]) {
						t.Fatalf("vfInstant(%q) = %v", text, ok)
					}
				}
			}
		}
	}
}
