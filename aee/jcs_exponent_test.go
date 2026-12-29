package aee

import (
	"errors"
	"strings"
	"testing"
)

// A number whose decimal exponent (the exponent written less the digits after
// the point) is past a million has no value the profile reads. It is refused,
// zero included: the float path reads the negative ones as zero, big.Rat reads a
// zero at any exponent an int64 holds, and the Python readers refuse a zero past
// about 1e18 while they read a long integer-valued one big.Rat refuses.
func TestCanonicalizeRefusesAnExponentItCannotCheck(t *testing.T) {
	zeros := strings.Repeat("0", 1_000_001)
	for _, token := range []string{
		"1e-2000000", "-5e-2000000", "1.5e-1000001", "1e-99999999999999999999", "1e99999999999999999999",
		"0e1000001", "0e-1000001", "-0e1000001", "0.0e-1000000", "0e1000000000000000000", "0e-1000000000000000000",
		"0e9223372036854775807", "0e-9223372036854775808", "0.5e-9223372036854775808", "1" + zeros + "e-1000001", "1." + zeros, "0." + zeros,
	} {
		for _, raw := range []string{token, `{"a":` + token + `}`, `[1,` + token + `]`} {
			if got, err := Canonicalize([]byte(raw)); !errors.Is(err, ErrNonIntegerNumber) {
				t.Errorf("Canonicalize(%s) = %q, %v; want ErrNonIntegerNumber", raw, got, err)
			}
			if err := CheckIJSON([]byte(raw)); err == nil {
				t.Errorf("CheckIJSON(%s) admitted it", raw)
			}
		}
	}
	for token, want := range map[string]string{
		"0e5": "0", "100.0": "100", "1e2": "100", "-0.0": "0", "0e1000000": "0", "0e-1000000": "0",
		"0.0e1000001": "0", "1" + zeros[1:] + "e-1000000": "1", "1." + zeros[1:]: "1",
		// A long mantissa a float64 reading gets wrong: strconv stops accumulating
		// the written exponent once it reaches 10000, so a six-digit one is misread.
		"1" + zeros[:100000] + "e-100000": "1", "-25" + zeros[:250000] + "e-250000": "-25",
		"9007199254740991" + zeros[:120000] + "e-120000": "9007199254740991", "12.5e1": "125", "-0e0": "0",
	} {
		if got, err := Canonicalize([]byte(token)); err != nil || string(got) != want {
			t.Errorf("Canonicalize(%s) = %q, %v; want %s", token, got, err, want)
		}
	}
}
