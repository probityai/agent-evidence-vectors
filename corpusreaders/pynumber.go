package corpusreaders

import (
	"encoding/json"
	"errors"
	"math"
	"math/big"
	"strconv"
	"strings"
)

// Python's number model over a decoded value. strictDecode keeps every number
// held by an interface value as json.Number, which is the token as written;
// this file is the one place that reads one as a number, with the semantics
// CPython's json gives the Python readers: an integer literal is an exact int
// of any size, any other number literal is the double float() gives, and
// == and < compare an int with a float exactly. testdata/number-semantics.json,
// written from CPython by scripts/gen_strict_profile_table.py, holds every
// function here to CPython's answers.

// pyNum is one decoded number: an exact int, or a double.
type pyNum struct {
	isInt bool
	i     *big.Int
	f     float64
}

// pyNumber reads a decoded number. Only a json.Number is a number here: a bool
// is not, although CPython's bool is an int, because every Python reader that
// reads a number refuses a bool first (isinstance(v, bool)); pyEqual is the one
// place that follows CPython's True == 1.
func pyNumber(v any) (pyNum, bool) {
	n, ok := v.(json.Number)
	if !ok {
		return pyNum{}, false
	}
	s := string(n)
	if !strings.ContainsAny(s, ".eE") {
		i, ok := new(big.Int).SetString(s, 10)
		if !ok {
			return pyNum{}, false
		}
		return pyNum{isInt: true, i: i}, true
	}
	f, err := strconv.ParseFloat(s, 64)
	if err != nil && !errors.Is(err, strconv.ErrRange) {
		return pyNum{}, false
	}
	// strconv.ErrRange: an overflow reads as an infinity, as float() reads it
	// (the strict profile refuses such a literal before any reader sees it),
	// and an underflow as zero or a subnormal, as float() reads it.
	return pyNum{f: f}, true
}

// pyIsInt is isinstance(v, int) and not isinstance(v, bool).
func pyIsInt(v any) bool {
	n, ok := pyNumber(v)
	return ok && n.isInt
}

// pyIsNumber is isinstance(v, (int, float)) and not isinstance(v, bool).
func pyIsNumber(v any) bool {
	_, ok := pyNumber(v)
	return ok
}

// pyInt is the int a decoded integer is, or false for anything else.
func pyInt(v any) (*big.Int, bool) {
	n, ok := pyNumber(v)
	if !ok || !n.isInt {
		return nil, false
	}
	return n.i, true
}

// pyAdd is CPython's a + b for two numbers: two ints add exactly; otherwise each
// is read as float() reads it and the two doubles add, rounded once. False when
// an int is past the largest double, where CPython raises OverflowError.
func pyAdd(a, b pyNum) (pyNum, bool) {
	if a.isInt && b.isInt {
		return pyNum{isInt: true, i: new(big.Int).Add(a.i, b.i)}, true
	}
	x, ok := a.float()
	if !ok {
		return pyNum{}, false
	}
	y, ok := b.float()
	if !ok {
		return pyNum{}, false
	}
	return pyNum{f: x + y}, true
}

// pyIntValue is the decoded value CPython's int n is: the integer token
// strictDecode would hold for it, so pyEqual(v, pyIntValue(n)) is v == n.
func pyIntValue(n int64) any {
	return json.Number(strconv.FormatInt(n, 10))
}

// pyIntOrBool is isinstance(v, int) with no bool exclusion: an integer of any
// size, or a bool as the 0 or 1 CPython's bool is; false for anything else. It
// serves the Python readers that do not refuse a bool before reading an int.
func pyIntOrBool(v any) (*big.Int, bool) {
	n, ok := pyNumberOrBool(v)
	if !ok || !n.isInt {
		return nil, false
	}
	return n.i, true
}

// pyTimedeltaMicroseconds is timedelta(seconds=v) for a decoded value, as whole
// microseconds: an int, or a bool as the int it is, times 10**6 exactly; a float
// rounded to the nearest microsecond, half to even, as CPython's delta_new
// rounds it. It is false where timedelta() raises: v not a number or bool
// (TypeError), a non-finite float, or more than 999999999 days in magnitude
// (OverflowError).
func pyTimedeltaMicroseconds(v any) (*big.Int, bool) {
	n, ok := pyNumberOrBool(v)
	if !ok {
		return nil, false
	}
	million := big.NewInt(1_000_000)
	us := new(big.Int)
	if n.isInt {
		us.Mul(n.i, million)
	} else {
		if math.IsInf(n.f, 0) || math.IsNaN(n.f) {
			return nil, false
		}
		exact := new(big.Rat).Mul(new(big.Rat).SetFloat64(n.f), new(big.Rat).SetInt(million))
		q, r := new(big.Int).QuoRem(exact.Num(), exact.Denom(), new(big.Int))
		// q truncates toward zero; round the remainder half to even.
		twice := new(big.Int).Mul(new(big.Int).Abs(r), big.NewInt(2))
		if c := twice.Cmp(exact.Denom()); c > 0 || (c == 0 && q.Bit(0) == 1) {
			if exact.Sign() < 0 {
				q.Sub(q, big.NewInt(1))
			} else {
				q.Add(q, big.NewInt(1))
			}
		}
		us = q
	}
	// big.Int.Div is Euclidean: with a positive divisor it is Python's floor division.
	if new(big.Int).Div(us, big.NewInt(86_400_000_000)).CmpAbs(big.NewInt(999_999_999)) > 0 {
		return nil, false
	}
	return us, true
}

// pyInt64 is the int a decoded integer is when it fits an int64, the bound a Go
// reader with an int64 domain states for itself; an int past it is false.
func pyInt64(v any) (int64, bool) {
	i, ok := pyInt(v)
	if !ok || !i.IsInt64() {
		return 0, false
	}
	return i.Int64(), true
}

// pyFloat is float(v) for a decoded number: a float as it is, an int rounded
// to the nearest double, half to even. An int whose rounded value is past the
// largest double is false, as float() raises OverflowError for it.
func pyFloat(v any) (float64, bool) {
	n, ok := pyNumber(v)
	if !ok {
		return 0, false
	}
	return n.float()
}

func (n pyNum) float() (float64, bool) {
	if !n.isInt {
		return n.f, true
	}
	f, _ := new(big.Float).SetInt(n.i).Float64()
	if math.IsInf(f, 0) {
		return 0, false
	}
	return f, true
}

// pyCompare is CPython's comparison of two numbers: -1, 0 or 1, and false when
// they are unordered (a NaN, which no JSON text yields). An int and a float
// compare exactly, as float_richcompare compares them: the float as the exact
// rational it is, an infinity past every int.
func pyCompare(a, b pyNum) (int, bool) {
	switch {
	case a.isInt && b.isInt:
		return a.i.Cmp(b.i), true
	case !a.isInt && !b.isInt:
		switch {
		case math.IsNaN(a.f) || math.IsNaN(b.f):
			return 0, false
		case a.f < b.f:
			return -1, true
		case a.f > b.f:
			return 1, true
		}
		return 0, true
	case a.isInt:
		c, ok := pyCompare(b, a)
		return -c, ok
	}
	// a is a float, b an int.
	switch {
	case math.IsNaN(a.f):
		return 0, false
	case math.IsInf(a.f, 1):
		return 1, true
	case math.IsInf(a.f, -1):
		return -1, true
	}
	return new(big.Rat).SetFloat64(a.f).Cmp(new(big.Rat).SetInt(b.i)), true
}

// pyLess is CPython's a < b for two numbers.
func pyLess(a, b pyNum) bool {
	c, ok := pyCompare(a, b)
	return ok && c < 0
}

// pyEqual is CPython's == over two decoded values: numbers by value (1 == 1.0,
// an int and a float exactly), a bool equal to the int it is (True == 1),
// strings by their code points, lists element by element and objects member by
// member. Values of other kinds are unequal.
func pyEqual(a, b any) bool {
	an, aNum := pyNumberOrBool(a)
	bn, bNum := pyNumberOrBool(b)
	if aNum || bNum {
		if !aNum || !bNum {
			return false
		}
		c, ok := pyCompare(an, bn)
		return ok && c == 0
	}
	switch x := a.(type) {
	case nil:
		return b == nil
	case string:
		y, ok := b.(string)
		return ok && x == y
	case []any:
		y, ok := b.([]any)
		if !ok || len(x) != len(y) {
			return false
		}
		for i := range x {
			if !pyEqual(x[i], y[i]) {
				return false
			}
		}
		return true
	case map[string]any:
		y, ok := b.(map[string]any)
		if !ok || len(x) != len(y) {
			return false
		}
		for k, xv := range x {
			yv, ok := y[k]
			if !ok || !pyEqual(xv, yv) {
				return false
			}
		}
		return true
	}
	return false
}

func pyNumberOrBool(v any) (pyNum, bool) {
	if b, ok := v.(bool); ok {
		i := big.NewInt(0)
		if b {
			i.SetInt64(1)
		}
		return pyNum{isInt: true, i: i}, true
	}
	return pyNumber(v)
}

// pyTruthy is bool(v) for a decoded number: zero, of either kind, is false.
func pyTruthy(n pyNum) bool {
	if n.isInt {
		return n.i.Sign() != 0
	}
	return n.f != 0
}

// pyNumberText is the decimal text of a decoded integer, as str(v) writes it in
// CPython (-0 is 0), or false for anything else.
func pyNumberText(v any) (string, bool) {
	i, ok := pyInt(v)
	if !ok {
		return "", false
	}
	return i.String(), true
}

// pyIsZero reports whether a Python reader's truth test reads a decoded number
// as false: an integer exactly, so -0 is zero; any other number as the double
// float() reads, so 0.0, -0.0 and a literal too small for a double are zero, and
// one too large for a double is an infinity, which is not. A value that is not
// a number is not zero here.
func pyIsZero(v any) bool {
	n, ok := pyNumber(v)
	return ok && !pyTruthy(n)
}
