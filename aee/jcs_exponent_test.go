package aee

import (
	"errors"
	"testing"
)

// A number whose exponent big.Rat will not hold has no value the profile can
// check. It is refused: the float path reads the negative ones as zero.
func TestCanonicalizeRefusesAnExponentItCannotCheck(t *testing.T) {
	for _, token := range []string{
		"1e-2000000", "-5e-2000000", "1.5e-1000001", "1e-99999999999999999999", "1e99999999999999999999",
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
	for token, want := range map[string]string{"0e5": "0", "100.0": "100", "1e2": "100", "-0.0": "0"} {
		if got, err := Canonicalize([]byte(token)); err != nil || string(got) != want {
			t.Errorf("Canonicalize(%s) = %q, %v; want %s", token, got, err, want)
		}
	}
}
