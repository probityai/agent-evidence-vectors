package corpusreaders

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"math/rand"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

type profileTable struct {
	Cases []struct {
		Name     string `json:"name"`
		Hex      string `json:"hex"`
		Accepted bool   `json:"accepted"`
		Waived   *bool  `json:"depth_waived_accepted"`
	} `json:"cases"`
}

// TestStrictProfileTable holds every Go strict entry point to the table the
// Python profile (strictjson.loads) is held to in tests/test_strict_json_readers.py.
func TestStrictProfileTable(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("testdata", "strict-json-profile.json"))
	if err != nil {
		t.Fatal(err)
	}
	var table profileTable
	if err := json.Unmarshal(raw, &table); err != nil {
		t.Fatal(err)
	}
	if len(table.Cases) < 50 {
		t.Fatalf("the table holds %d cases", len(table.Cases))
	}
	for _, c := range table.Cases {
		data, err := hex.DecodeString(c.Hex)
		if err != nil {
			t.Fatalf("%s: %v", c.Name, err)
		}
		// json.RawMessage, so only the profile and the syntax decide: a reader's own
		// target type (a float64 for a 640-digit integer) refuses for its own reasons.
		var v json.RawMessage
		numErr := strictDecode(data, new(any))
		entry := map[string]error{
			"strictDecode(RawMessage)": strictDecode(data, &v),
			"strictCheck":              strictCheck(data),
			"strictDecode(any)":        numErr,
		}
		if len(data) > 0 && data[0] == '{' {
			var top json.RawMessage
			entry["strictDecodeExcept"] = strictDecodeExcept(data, &top, "none")
		}
		for name, err := range entry {
			if (err == nil) != c.Accepted {
				t.Errorf("%s: %s admitted=%v, the table says %v (%v)", c.Name, name, err == nil, c.Accepted, err)
			}
		}
		if c.Waived == nil {
			t.Fatalf("%s: no depth_waived_accepted", c.Name)
		}
		waived := map[string]error{
			"strictDecodeDepth(any)":        strictDecodeDepth(data, new(any), strictWaivedMaxDepth),
			"strictDecodeDepth(RawMessage)": strictDecodeDepth(data, new(json.RawMessage), strictWaivedMaxDepth),
			"strictCheckDepth":              strictCheckDepth(data, strictWaivedMaxDepth),
		}
		for name, err := range waived {
			if (err == nil) != *c.Waived {
				t.Errorf("%s: %s admitted=%v, the table says %v (%v)", c.Name, name, err == nil, *c.Waived, err)
			}
		}
		if !c.Accepted && *c.Waived && !errors.Is(strictCheck(data), errTooDeep) {
			t.Errorf("%s: admitted under the waived bound alone yet refused at 128 for another reason", c.Name)
		}
	}
}

// TestStrictProfileProperty generates JSON texts from the profile's grammar and
// holds strictCheck to the predicate written here, independently of the scanner:
// admitted exactly when nesting is at most strictMaxDepth, every integer has at
// most strictMaxIntegerDigits digits, every float is finite, and no string
// escape names a lone surrogate.
func TestStrictProfileProperty(t *testing.T) {
	rng := rand.New(rand.NewSource(20261201))
	for i := 0; i < 4000; i++ {
		g := &profileGen{rng: rng}
		text := g.value(0)
		err := strictCheck([]byte(text))
		if (err == nil) != g.ok() {
			t.Fatalf("case %d: strictCheck admitted=%v, the grammar says %v (depth %d, long int %v, overflow %v, lone %v): %.200s",
				i, err == nil, g.ok(), g.maxDepth, g.longInt, g.overflow, g.lone, text)
		}
	}
}

type profileGen struct {
	rng                     *rand.Rand
	maxDepth                int
	longInt, overflow, lone bool
	names                   int
}

func (g *profileGen) ok() bool {
	return g.maxDepth <= strictMaxDepth && !g.longInt && !g.overflow && !g.lone
}

func (g *profileGen) value(depth int) string {
	switch k := g.rng.Intn(10); {
	case k < 2 && depth < 200:
		return g.container(depth, g.rng.Intn(4) == 0)
	case k < 4:
		return g.container(depth, false)
	case k < 6:
		return g.str()
	case k < 8:
		return g.number()
	default:
		return [...]string{"true", "false", "null"}[g.rng.Intn(3)]
	}
}

func (g *profileGen) container(depth int, deep bool) string {
	if depth+1 > g.maxDepth {
		g.maxDepth = depth + 1
	}
	if deep {
		n := 100 + g.rng.Intn(60)
		if depth+n > g.maxDepth {
			g.maxDepth = depth + n
		}
		return strings.Repeat("[", n) + strings.Repeat("]", n)
	}
	var parts []string
	object := g.rng.Intn(2) == 0
	for i := 0; i < g.rng.Intn(3); i++ {
		if object {
			g.names++
			parts = append(parts, `"k`+strconv.Itoa(g.names)+`":`+g.value(depth+1))
		} else {
			parts = append(parts, g.value(depth+1))
		}
	}
	if object {
		return "{" + strings.Join(parts, ",") + "}"
	}
	return "[" + strings.Join(parts, ",") + "]"
}

func (g *profileGen) str() string {
	units := []string{"a", `\n`, `\\`, `\"`, `\u00e9`, "\u00e9", `\ud83d\ude00`, `\\ud800`, "[", "{", "1e400"}
	var b strings.Builder
	b.WriteByte('"')
	for i := 0; i < g.rng.Intn(5); i++ {
		if g.rng.Intn(12) == 0 {
			// Each lone form is lone whatever follows it, so two in a row never pair.
			b.WriteString([...]string{`\ud800a`, `\udfff`, `\udc00\ud800a`, `\ud800\u0041`}[g.rng.Intn(4)])
			g.lone = true
			continue
		}
		b.WriteString(units[g.rng.Intn(len(units))])
	}
	b.WriteByte('"')
	return b.String()
}

func (g *profileGen) number() string {
	switch g.rng.Intn(6) {
	case 0:
		n := 600 + g.rng.Intn(80)
		if n > strictMaxIntegerDigits {
			g.longInt = true
		}
		return "-" + strings.Repeat("7", n)
	case 1:
		n := 600 + g.rng.Intn(80)
		if n > strictMaxIntegerDigits {
			g.longInt = true
		}
		return strings.Repeat("3", n)
	case 2:
		exp := 300 + g.rng.Intn(20)
		if exp > 308 {
			g.overflow = true
		}
		return "1e" + strconv.Itoa(exp)
	case 3:
		return "-2.5e-" + strconv.Itoa(300+g.rng.Intn(200))
	default:
		return strconv.Itoa(g.rng.Intn(1000) - 500)
	}
}

// TestStrictDecodeDepthAdmitsTwoBounds: a third depth bound is a programming
// error, so it panics rather than read.
func TestStrictDecodeDepthAdmitsTwoBounds(t *testing.T) {
	for _, bound := range []int{0, 127, 129, 511, 513, 10000} {
		func() {
			defer func() {
				if recover() == nil {
					t.Errorf("strictDecodeDepth with bound %d does not panic", bound)
				}
			}()
			_ = strictDecodeDepth([]byte("[]"), new(any), bound)
		}()
	}
}
