package corpusreaders

import (
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"os"
	"path/filepath"
	"strings"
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
		var record any
		if err := strictDecode(body, &record); err == nil {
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

// vfFeeIsMerchantOn is C0 with the fee authorization made the merchant
// authorization, the fee requirement and its quote naming the merchant's
// requirement on network; the Python twin is _fee_is_merchant_on in
// corpora/vectors-verification-fee/tests/test_payloads.py.
func vfFeeIsMerchantOn(t *testing.T, network any) any {
	body, err := os.ReadFile(filepath.Join("testdata", "verification-fee-payloads", "C0-one-attempt-accepted.json"))
	if err != nil {
		t.Fatal(err)
	}
	var record any
	err = strictDecode(body, &record)
	if err != nil {
		t.Fatal(err)
	}
	copyOf := func(v any) any {
		raw, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		var out any
		err = strictDecode(raw, &out)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	merchant := rlMap(rlMap(record)["merchant"])
	fee := rlMap(rlMap(rlList(rlMap(record)["attempts"])[0])["fee"])
	fee["authorization"] = copyOf(merchant["authorization"])
	for _, leg := range []map[string]any{rlMap(fee["requirement"]), rlMap(rlMap(fee["quote"])["requirement"])} {
		for k, v := range rlMap(copyOf(merchant["requirement"])) {
			leg[k] = v
		}
		leg["network"] = network
	}
	return record
}

func vfJudgeNetwork(t *testing.T, network any) {
	t.Helper()
	record := vfFeeIsMerchantOn(t, network)
	got := verificationFee().decide(record)
	reading := got.Decision + "/" + got.Reason
	merchant := evmNetwork(rlGet(record, "merchant.requirement.network"))
	switch evm := evmNetwork(network); {
	case evm == "":
		if reading != "rejected/record_malformed" {
			t.Fatalf("fee network %q names no EVM chain and reads %s", network, reading)
		}
	case evm == merchant:
		if reading != "rejected/fee_authorization_is_merchant_authorization" {
			t.Fatalf("fee network %q names the merchant's chain and reads %s", network, reading)
		}
	default:
		if reading == "rejected/record_malformed" {
			t.Fatalf("fee network %q names EVM chain %q and reads %s", network, evm, reading)
		}
	}
}

// TestVFFeeNetworkIsAnEVMChainOrMalformed holds the Go reader to the property
// test_payloads.py holds the Python reader to: over every spelling of the
// network table and 2000 drawn strings, a fee authorization made the merchant
// authorization is refused as malformed when its network names no EVM chain,
// and as the merchant authorization when it names the merchant's chain.
func TestVFFeeNetworkIsAnEVMChainOrMalformed(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("testdata", "network-spellings.json"))
	if err != nil {
		t.Fatal(err)
	}
	var table any
	err = strictDecode(raw, &table)
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range rlList(rlMap(table)["nonString"]) {
		vfJudgeNetwork(t, v)
	}
	for _, row := range rlList(rlMap(table)["cases"]) {
		vfJudgeNetwork(t, rlMap(row)["served"])
	}
	alphabet := []rune("-_0123456789abcdefABCDEFxXz:eipvmEIPVM١１ \n")
	rng := rand.New(rand.NewPCG(3, 4))
	for i := 0; i < 2000; i++ {
		var b strings.Builder
		if i%2 == 0 {
			b.WriteString("eip155:")
		}
		for n := rng.IntN(24); n >= 0; n-- {
			b.WriteRune(alphabet[rng.IntN(len(alphabet))])
		}
		vfJudgeNetwork(t, b.String())
	}
}
