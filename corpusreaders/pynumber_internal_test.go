package corpusreaders

import (
	"encoding/hex"
	"encoding/json"
	"math"
	"os"
	"path/filepath"
	"testing"
)

// numberSemantics is testdata/number-semantics.json, CPython's answers written
// by scripts/gen_strict_profile_table.py from the interpreter that ran it.
type numberSemantics struct {
	Values []struct {
		Literal string  `json:"literal"`
		Kind    string  `json:"kind"`
		Float   *string `json:"float"`
	} `json:"values"`
	Pairs []struct {
		A  string `json:"a"`
		B  string `json:"b"`
		Eq bool   `json:"eq"`
		Lt *bool  `json:"lt"`
	} `json:"pairs"`
}

func loadNumberSemantics(t *testing.T) numberSemantics {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", "number-semantics.json"))
	if err != nil {
		t.Fatal(err)
	}
	var table numberSemantics
	if err := strictDecode(raw, &table); err != nil {
		t.Fatal(err)
	}
	if len(table.Values) < 30 || len(table.Pairs) != len(table.Values)*len(table.Values) {
		t.Fatalf("table holds %d values and %d pairs", len(table.Values), len(table.Pairs))
	}
	return table
}

// decodeLiteral is the value a Go reader holds for one JSON literal.
func decodeLiteral(t *testing.T, literal string) any {
	t.Helper()
	var v any
	if err := strictDecode([]byte(literal), &v); err != nil {
		t.Fatalf("%s: %v", literal, err)
	}
	return v
}

// TestPyNumberHoldsCPythonValues holds pyIsInt, pyIsNumber and pyFloat to
// CPython's isinstance(v, int) and float(v) for every literal in the table.
func TestPyNumberHoldsCPythonValues(t *testing.T) {
	for _, row := range loadNumberSemantics(t).Values {
		v := decodeLiteral(t, row.Literal)
		short := row.Literal
		if len(short) > 40 {
			short = short[:40] + "..."
		}
		if got := pyIsInt(v); got != (row.Kind == "int") {
			t.Errorf("%s: pyIsInt %v, CPython kind %s", short, got, row.Kind)
		}
		if got := pyIsNumber(v); got != (row.Kind != "bool") {
			t.Errorf("%s: pyIsNumber %v, CPython kind %s", short, got, row.Kind)
		}
		if row.Kind == "bool" {
			if _, ok := pyFloat(v); ok {
				t.Errorf("%s: pyFloat reads a bool as a number", short)
			}
			continue
		}
		f, ok := pyFloat(v)
		if row.Float == nil {
			if ok {
				t.Errorf("%s: pyFloat %v, CPython raises OverflowError", short, f)
			}
			continue
		}
		want, err := hex.DecodeString(*row.Float)
		if err != nil || len(want) != 8 {
			t.Fatalf("%s: bad bits %q", short, *row.Float)
		}
		var bits uint64
		for _, b := range want {
			bits = bits<<8 | uint64(b)
		}
		if !ok || math.Float64bits(f) != bits {
			t.Errorf("%s: pyFloat %016x ok=%v, CPython %s", short, math.Float64bits(f), ok, *row.Float)
		}
	}
}

// TestPyNumberHoldsCPythonComparisons holds pyEqual to CPython's == for every
// pair, and pyLess and pyCompare to CPython's < for every pair of numbers.
func TestPyNumberHoldsCPythonComparisons(t *testing.T) {
	table := loadNumberSemantics(t)
	values := map[string]any{}
	for _, row := range table.Values {
		values[row.Literal] = decodeLiteral(t, row.Literal)
	}
	for _, p := range table.Pairs {
		a, b := values[p.A], values[p.B]
		name := shortPair(p.A, p.B)
		if got := pyEqual(a, b); got != p.Eq {
			t.Errorf("%s: pyEqual %v, CPython == %v", name, got, p.Eq)
		}
		if p.Lt == nil {
			continue
		}
		na, okA := pyNumber(a)
		nb, okB := pyNumber(b)
		if !okA || !okB {
			t.Fatalf("%s: a pair with < is not two numbers", name)
		}
		if got := pyLess(na, nb); got != *p.Lt {
			t.Errorf("%s: pyLess %v, CPython < %v", name, got, *p.Lt)
		}
		c, ok := pyCompare(na, nb)
		if !ok || (c == 0) != p.Eq || (c < 0) != *p.Lt {
			t.Errorf("%s: pyCompare %d ok=%v, CPython == %v < %v", name, c, ok, p.Eq, *p.Lt)
		}
	}
}

func shortPair(a, b string) string {
	if len(a) > 24 {
		a = a[:24] + "..."
	}
	if len(b) > 24 {
		b = b[:24] + "..."
	}
	return a + " vs " + b
}

// TestPyNumberRefusesWhatIsNotANumber: a string, null, list or object is not a
// number to pyNumber, and a json.Number that is not a JSON number is refused.
func TestPyNumberRefusesWhatIsNotANumber(t *testing.T) {
	for _, v := range []any{"1", nil, []any{}, map[string]any{}, json.Number("1x"), json.Number(""), true} {
		if _, ok := pyNumber(v); ok {
			t.Errorf("pyNumber(%#v) reads a number", v)
		}
		if pyIsZero(v) {
			t.Errorf("pyIsZero(%#v) is true", v)
		}
	}
	if !pyIsZero(json.Number("-0")) || !pyIsZero(json.Number("0.0")) || !pyIsZero(json.Number("1e-400")) || pyIsZero(json.Number("1e400")) {
		t.Error("pyIsZero disagrees with bool() on a zero spelling")
	}
	if s, ok := pyNumberText(json.Number("-0")); !ok || s != "0" {
		t.Errorf("pyNumberText(-0) = %q %v, str(-0) is 0", s, ok)
	}
	if _, ok := pyNumberText(json.Number("1.0")); ok {
		t.Error("pyNumberText reads a float as an int")
	}
	if _, ok := pyInt64(json.Number("9223372036854775808")); ok {
		t.Error("pyInt64 admits 2^63")
	}
	if i, ok := pyInt64(json.Number("-9223372036854775808")); !ok || i != math.MinInt64 {
		t.Error("pyInt64 refuses -2^63")
	}
}
