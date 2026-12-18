package corpusreaders

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"math/big"
	"strconv"
	"strings"
	"unicode/utf8"
)

// JSON-NUMBERS.md in this directory is the one number grammar the readers of
// this repository are written against. It names two profiles, and a reader
// reads exactly one of them:
//
//   - the token profile keeps every number as the text it was written with and
//     refuses none; the reader's own encoder decides what a token means. That
//     is decodeJSONNumbers, and in Python strictjson.loads with a number hook.
//   - the double profile reads an integer token exactly and any other number
//     as the nearest double, and refuses a document holding a number that has
//     no such reading. That is decodeStrictJSON below, and in Python
//     strictjson.loads with no hook.
//
// The two were one function once: the double profile's refusal of 1e400 was
// added to decodeJSONNumbers, and the readers of the token profile, which must
// name 1e400 with their own refusal (testdata/json-encodings.json), stopped
// decoding the document at all. A rule of one profile has no place in the
// other's decoder, so each profile has its own entry and the vectors in
// testdata/json-number-vectors.json hold both.

// maxIntegerDigits is rule D2 of JSON-NUMBERS.md: the longest integer token
// the double profile reads. It is MAX_INTEGER_DIGITS in strictjson.py.
const maxIntegerDigits = 4300

// maxNestingDepth is the rule of JSON-NESTING.md: the deepest a record's arrays
// and objects may nest. It is MAX_NESTING_DEPTH in strictjson.py.
const maxNestingDepth = 128

// A value whose first digit stands at the place 10^doubleDecadesUp or higher
// is past every double, and one whose first digit stands below
// 10^-doubleDecadesDown rounds to zero, so those tokens are decided from the
// place of their first digit and no power of ten is written out for them. The
// same two figures are DECADES_UP and DECADES_DOWN in the grammar's reference.
const (
	doubleDecadesUp   = 310
	doubleDecadesDown = 330
)

var (
	// errNumberNotFinite is rule D4: a token with a fraction or an exponent
	// whose nearest double is not finite.
	errNumberNotFinite = errors.New("number-not-finite")
	// errIntegerTooLong is rule D2.
	errIntegerTooLong = errors.New("integer-too-long")
	// errNestingTooDeep is the rule of JSON-NESTING.md: a document whose
	// arrays and objects nest more than maxNestingDepth deep.
	errNestingTooDeep = errors.New("nesting-too-deep")
	// errLoneSurrogate refuses a string or member name holding a surrogate
	// escape that is not half of a pair.
	errLoneSurrogate = errors.New("corpora: a string holds a lone surrogate escape")
)

// decodeStrictJSON reads bytes a reader did not write under the double profile.
// It is the Go twin of the Python readers' strictjson.loads called with no
// number hook, and refuses, before any field is read, everything that refuses:
// bytes that are not UTF-8, arrays and objects nested past maxNestingDepth, a string or member name holding a lone surrogate
// escape (encoding/json folds each to U+FFFD, so two distinct names would read
// as one), a repeated member, and a number the double profile has no reading
// for. A number it admits stays a json.Number, so a reader still tells the
// integer token 1 from the float token 1.0, as the Python reader tells an int
// from a float.
func decodeStrictJSON(raw []byte) (any, error) {
	if !utf8.Valid(raw) {
		return nil, errors.New("corpora: the document is not valid UTF-8")
	}
	if nestingDepth(raw) > maxNestingDepth {
		return nil, fmt.Errorf("%w: more than %d levels", errNestingTooDeep, maxNestingDepth)
	}
	if err := refuseLoneSurrogates(raw); err != nil {
		return nil, err
	}
	value, err := decodeJSONNumbers(raw)
	if err != nil {
		return nil, err
	}
	if err := refuseOutsideDoubleProfile(value); err != nil {
		return nil, err
	}
	return value, nil
}

// doubleProfileRefusal is rules D2 and D4 for one number token the JSON
// grammar has already admitted: nil when the double profile reads it.
func doubleProfileRefusal(n json.Number) error {
	token := n.String()
	if !strings.ContainsAny(token, ".eE") {
		digits := len(strings.TrimPrefix(token, "-"))
		if digits > maxIntegerDigits {
			return fmt.Errorf("%w: %d digits", errIntegerTooLong, digits)
		}
		return nil
	}
	if _, finite := doubleOfToken(token); !finite {
		return fmt.Errorf("%w: %.40s", errNumberNotFinite, token)
	}
	return nil
}

// doubleOfToken is rule D3 for one float token the JSON grammar has admitted:
// the double nearest the value the token writes, ties to even, and whether it
// is finite. It works on the token's digits by exact arithmetic.
//
// strconv.ParseFloat is not used. Its slow path keeps 800 digits and, for a
// token with more digits than that before the point, places the point after
// the 800th, so "1" followed by 800 zeros and "e-800" reads as 0.1 and a token
// of 4300 digits and "e-3900" reads as zero where the value is past every
// double (Go 1.26.8). The Python reader's float() has no such limit, so the
// two readers parted on exactly the tokens a hostile producer would write.
func doubleOfToken(token string) (float64, bool) {
	negative := strings.HasPrefix(token, "-")
	mantissa, exponent := strings.TrimPrefix(token, "-"), ""
	if at := strings.IndexAny(mantissa, "eE"); at >= 0 {
		mantissa, exponent = mantissa[:at], mantissa[at+1:]
	}
	whole, fraction, _ := strings.Cut(mantissa, ".")
	digits := strings.TrimLeft(whole+fraction, "0")
	signed := func(magnitude float64) float64 {
		if negative {
			return -magnitude
		}
		return magnitude
	}
	if digits == "" {
		return signed(0), true
	}
	shift := tokenExponent(exponent) - len(fraction)
	firstPlace := len(digits) - 1 + shift
	if firstPlace >= doubleDecadesUp {
		return signed(math.Inf(1)), false
	}
	if firstPlace < -doubleDecadesDown {
		return signed(0), true
	}
	numerator, _ := new(big.Int).SetString(digits, 10)
	denominator := big.NewInt(1)
	power := new(big.Int).Exp(big.NewInt(10), big.NewInt(int64(max(shift, -shift))), nil)
	if shift >= 0 {
		numerator.Mul(numerator, power)
	} else {
		denominator = power
	}
	magnitude, _ := new(big.Rat).SetFrac(numerator, denominator).Float64()
	return signed(magnitude), !math.IsInf(magnitude, 0)
}

// tokenExponent is the exponent part of a number token as an integer. One too
// long to matter is read as a figure far past both of the decade bounds above,
// so an exponent of thirty digits costs nothing and decides the same way.
func tokenExponent(exponent string) int {
	if exponent == "" {
		return 0
	}
	sign := 1
	switch exponent[0] {
	case '-':
		sign, exponent = -1, exponent[1:]
	case '+':
		exponent = exponent[1:]
	}
	exponent = strings.TrimLeft(exponent, "0")
	if len(exponent) > 12 {
		return sign * 1_000_000_000_000_000
	}
	value, _ := strconv.Atoi("0" + exponent)
	return sign * value
}

// refuseOutsideDoubleProfile walks a decoded value and returns the refusal of
// the first number the double profile does not read.
func refuseOutsideDoubleProfile(value any) error {
	switch v := value.(type) {
	case json.Number:
		return doubleProfileRefusal(v)
	case []any:
		for _, item := range v {
			if err := refuseOutsideDoubleProfile(item); err != nil {
				return err
			}
		}
	case map[string]any:
		for _, item := range v {
			if err := refuseOutsideDoubleProfile(item); err != nil {
				return err
			}
		}
	}
	return nil
}

// nestingDepth is the depth of JSON-NESTING.md, counted on the text before any
// parser runs: the largest number of arrays and objects open at one point.
// Outside a string a '[' or '{' opens a level and a ']' or '}' closes one; a
// closer with no level open counts nothing, so no prefix of closers can hide
// the levels after it. A string runs from a '"' outside a string to the next
// '"' no backslash takes, and a backslash takes the byte after it. The scan
// stops one level past maxNestingDepth, so text of any depth costs one pass and
// never reaches encoding/json, whose own limit is 10000 levels.
// strictjson.nesting_depth is the Python twin, step for step.
func nestingDepth(raw []byte) int {
	depth, deepest, inString := 0, 0, false
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if inString {
			switch c {
			case '\\':
				i++
			case '"':
				inString = false
			}
			continue
		}
		switch c {
		case '"':
			inString = true
		case '[', '{':
			depth++
			if depth > deepest {
				deepest = depth
				if deepest > maxNestingDepth {
					return deepest
				}
			}
		case ']', '}':
			if depth > 0 {
				depth--
			}
		}
	}
	return deepest
}

// refuseLoneSurrogates scans the string tokens of raw JSON for a \uD800-\uDFFF
// escape that is not half of a valid high-then-low pair. A backslash pair such
// as \\ud800 is a literal backslash followed by text, never an escape.
func refuseLoneSurrogates(raw []byte) error {
	inString := false
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if !inString {
			inString = c == '"'
			continue
		}
		switch c {
		case '"':
			inString = false
		case '\\':
			skip, err := escapeWidth(raw, i)
			if err != nil {
				return err
			}
			i += skip
		}
	}
	return nil
}

// escapeWidth reads the escape whose backslash is at raw[i] and returns how many
// bytes after the backslash it covers, so the scan resumes past it. A \u escape
// of a low surrogate, or of a high surrogate with no low surrogate right after
// it, is refused. Any other escape covers one byte: the escaped character is
// never a closing quote.
func escapeWidth(raw []byte, i int) (int, error) {
	if i+1 >= len(raw) || raw[i+1] != 'u' {
		return 1, nil
	}
	unit, ok := hexUnit(raw, i+2)
	switch {
	case ok && unit >= 0xDC00 && unit <= 0xDFFF:
		return 0, errLoneSurrogate
	case ok && unit >= 0xD800 && unit <= 0xDBFF:
		if !lowSurrogateFollows(raw, i) {
			return 0, errLoneSurrogate
		}
		return 11, nil
	}
	return 1, nil
}

// lowSurrogateFollows reports whether the high-surrogate escape at raw[i] is
// followed at once by a \uDC00-\uDFFF escape.
func lowSurrogateFollows(raw []byte, i int) bool {
	if i+11 >= len(raw) || raw[i+6] != '\\' || raw[i+7] != 'u' {
		return false
	}
	low, ok := hexUnit(raw, i+8)
	return ok && low >= 0xDC00 && low <= 0xDFFF
}

func hexUnit(raw []byte, at int) (uint16, bool) {
	if at+4 > len(raw) {
		return 0, false
	}
	n, err := strconv.ParseUint(string(raw[at:at+4]), 16, 16)
	return uint16(n), err == nil
}
