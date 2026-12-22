package corpusreaders

// Both number profiles of JSON-NUMBERS.md against the vectors written from it.
//
// testdata/json-number-vectors.json holds number tokens and, for each, what the
// double profile makes of it and whether the token profile keeps it.
// scripts/json-number-grammar-test.py writes every row from the grammar by
// exact arithmetic and holds the Python reader to it; this holds the Go
// readers to the same rows, so the two languages are compared over one file.
//
// The same script draws documents nobody listed (--fuzz) and writes them with
// the grammar's answers. AEV_NUMBER_FUZZ names such a file, and the documents
// in it are compared as well, so a proof run covers a fresh draw every time.

import (
	"bufio"
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"math/big"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"
)

// strictDump spells a decoded value the way the Python script's dump does:
// integers exact, doubles as their bits, text and member names as the hex of
// their UTF-8.
func strictDump(value any) string {
	switch v := value.(type) {
	case nil:
		return "null"
	case bool:
		return strconv.FormatBool(v)
	case string:
		return "s" + hex.EncodeToString([]byte(v))
	case json.Number:
		token := v.String()
		if !strings.ContainsAny(token, ".eE") {
			n, ok := new(big.Int).SetString(token, 10)
			if !ok {
				return "not an integer: " + token
			}
			return "i" + n.String()
		}
		f, _ := doubleOfToken(token)
		return fmt.Sprintf("f%016x", math.Float64bits(f))
	case []any:
		parts := make([]string, len(v))
		for i, item := range v {
			parts[i] = strictDump(item)
		}
		return "[" + strings.Join(parts, ",") + "]"
	case map[string]any:
		names := make([]string, 0, len(v))
		for name := range v {
			names = append(names, name)
		}
		sort.Strings(names)
		parts := make([]string, len(names))
		for i, name := range names {
			parts[i] = hex.EncodeToString([]byte(name)) + ":" + strictDump(v[name])
		}
		return "{" + strings.Join(parts, ",") + "}"
	}
	return fmt.Sprintf("unexpected %T", value)
}

// strictAnswer is what the double profile makes of a document, in the words of
// the vectors: the dump, or refused and the reason.
func strictAnswer(doc string) string {
	value, err := decodeStrictJSON([]byte(doc))
	switch {
	case err == nil:
		return strictDump(value)
	case errors.Is(err, errNumberNotFinite):
		return "refused:number-not-finite"
	case errors.Is(err, errIntegerTooLong):
		return "refused:integer-too-long"
	}
	return "refused:not-a-number"
}

func shownToken(token string) string {
	if len(token) <= 60 {
		return token
	}
	return fmt.Sprintf("%s... (%d bytes)", token[:40], len(token))
}

type numberVector struct {
	Token  string `json:"lexeme"`
	Class  string `json:"class"`
	Double string `json:"double"`
	Kept   bool   `json:"kept"`
}

func loadNumberVectors(t *testing.T) []numberVector {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", "json-number-vectors.json"))
	if err != nil {
		t.Fatal(err)
	}
	var table struct {
		MaxIntegerDigits int            `json:"max-integer-digits"`
		Vectors          []numberVector `json:"vectors"`
	}
	if err := json.Unmarshal(raw, &table); err != nil {
		t.Fatal(err)
	}
	if table.MaxIntegerDigits != maxIntegerDigits {
		t.Fatalf("the vectors read integers of up to %d digits and this package %d",
			table.MaxIntegerDigits, maxIntegerDigits)
	}
	if len(table.Vectors) < 500 {
		t.Fatalf("the vectors hold %d tokens, fewer than the script writes", len(table.Vectors))
	}
	return table.Vectors
}

func TestDoubleProfileAgreesWithTheNumberVectors(t *testing.T) {
	seen := map[string]int{}
	for _, v := range loadNumberVectors(t) {
		got := strictAnswer(v.Token)
		// A token that is no number is refused, and that is all the grammar
		// says of it; see the same note in the script.
		if v.Class == "not-a-number" && strings.HasPrefix(got, "refused:") {
			got = "refused:not-a-number"
		}
		if got != v.Double {
			t.Errorf("%s: the grammar says %.80s, decodeStrictJSON says %.80s", shownToken(v.Token), v.Double, got)
		}
		refused := strings.HasPrefix(v.Double, "refused:")
		for _, doc := range []string{"[" + v.Token + "]", `{"v":` + v.Token + "}", " \t\r\n[ " + v.Token + " ]\n"} {
			_, err := decodeStrictJSON([]byte(doc))
			if (err != nil) != refused {
				t.Errorf("%s inside %.20s: refused=%t, and alone the grammar says refused=%t",
					shownToken(v.Token), doc, err != nil, refused)
			}
		}
		seen[strings.SplitN(v.Double, ":", 2)[0]+":"+v.Class]++
	}
	// The file must still hold every kind of answer, or a rule could be
	// dropped from it and from this test together.
	for _, kind := range []string{"refused:float", "refused:integer", "refused:not-a-number"} {
		if seen[kind] == 0 {
			t.Errorf("the vectors hold no %s row", kind)
		}
	}
}

func TestTokenProfileKeepsEveryTokenOfTheGrammar(t *testing.T) {
	kept := 0
	for _, v := range loadNumberVectors(t) {
		value, err := decodeJSONNumbers([]byte("[" + v.Token + "]"))
		list, _ := value.([]any)
		got := err == nil && len(list) == 1 && list[0] == json.Number(v.Token)
		if got != v.Kept {
			t.Errorf("%s: the grammar says kept=%t, decodeJSONNumbers kept=%t (%v)", shownToken(v.Token), v.Kept, got, err)
		}
		if got {
			kept++
		}
	}
	if kept == 0 {
		t.Fatal("no token was kept, so this test held nothing")
	}
}

// TestOneAnswerFor1e400 pins the sentence the grammar's section 4 writes: the
// token profile keeps 1e400 for its encoder to refuse by name, the double
// profile refuses the document, and neither does the other's work.
func TestOneAnswerFor1e400(t *testing.T) {
	for _, doc := range []string{`{"v": 1e400}`, `{"v": -1e400}`, `[1E400]`} {
		if _, err := decodeJSONNumbers([]byte(doc)); err != nil {
			t.Errorf("the token profile must keep %s: %v", doc, err)
		}
		if _, err := decodeStrictJSON([]byte(doc)); !errors.Is(err, errNumberNotFinite) {
			t.Errorf("the double profile must refuse %s as not finite, got %v", doc, err)
		}
	}
}

// TestDoubleOfTokenDoesNotInheritTheLibraryParsersDigitLimit pins the tokens
// strconv.ParseFloat misreads (see doubleOfToken): each has more than 800
// digits before the point.
func TestDoubleOfTokenDoesNotInheritTheLibraryParsersDigitLimit(t *testing.T) {
	for _, tc := range []struct {
		token  string
		want   float64
		finite bool
	}{
		{"1" + strings.Repeat("0", 800) + "e-800", 1, true},
		{"1" + strings.Repeat("0", 4300) + "e-4300", 1, true},
		{"-1" + strings.Repeat("0", 1000) + "e-1000", -1, true},
		{"5" + strings.Repeat("0", 4299) + "e-4300", 0.5, true},
		{"1" + strings.Repeat("0", 4299) + ".0e-3900", math.Inf(1), false},
		{"1" + strings.Repeat("0", 4299) + ".0e-5000", 0, true},
	} {
		got, finite := doubleOfToken(tc.token)
		if got != tc.want || finite != tc.finite {
			t.Errorf("%s: read as %v finite=%t, want %v finite=%t", shownToken(tc.token), got, finite, tc.want, tc.finite)
		}
	}
}

func TestDoubleProfileAgreesWithTheFuzzDraw(t *testing.T) {
	path := os.Getenv("AEV_NUMBER_FUZZ")
	if path == "" {
		// The committed vectors above are the draw every run compares; a proof
		// run names a fresh one here.
		path = filepath.Join("testdata", "json-number-fuzz.jsonl")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	lines := bufio.NewScanner(bytes.NewReader(raw))
	lines.Buffer(make([]byte, 1<<20), 1<<26)
	compared, refused, differ := 0, 0, 0
	for lines.Scan() {
		var row struct {
			Doc  string `json:"doc"`
			Want string `json:"want"`
		}
		if err := json.Unmarshal(lines.Bytes(), &row); err != nil {
			t.Fatalf("line %d of %s: %v", compared+1, path, err)
		}
		got := strictAnswer(row.Doc)
		if strings.HasPrefix(got, "refused:") {
			got = "refused"
			refused++
		}
		if got != row.Want {
			differ++
			if differ <= 20 {
				t.Errorf("%.120q: the grammar says %.80s, decodeStrictJSON says %.80s", row.Doc, row.Want, got)
			}
		}
		compared++
	}
	if err := lines.Err(); err != nil {
		t.Fatal(err)
	}
	if compared == 0 || refused == 0 || refused == compared {
		t.Fatalf("%d documents, %d refused: the draw does not exercise both answers", compared, refused)
	}
	t.Logf("number fuzz documents compared: %d, refused: %d, differences: %d", compared, refused, differ)
}

// TestRefuseLoneSurrogatesReadsEachEscape holds the surrogate scan to every
// escape shape: a pair is admitted, each half alone is refused, and text that
// only looks like an escape is not one.
func TestRefuseLoneSurrogatesReadsEachEscape(t *testing.T) {
	for _, c := range []struct {
		raw  string
		lone bool
	}{
		{`"\ud83d\ude00"`, false},
		{`{"\ud83d\ude00": 1}`, false},
		{`"\udc00"`, true},
		{`{"\udc00": 1}`, true},
		{`"\ud800"`, true},
		{`"\ud800\u0041"`, true},
		{`"\ud800x\ude00"`, true},
		{`"\ud800\ud800"`, true},
		{`"\\ud800"`, false},
		{`"a\"\ud83d\ude00"`, false},
		{`"\n\t\/"`, false},
		{`"\u00e9"`, false},
		{`"\uZZZZ"`, false},
		{`"\u12`, false},
		{`"\ud800\u`, true},
		{`\ud800`, false},
	} {
		err := refuseLoneSurrogates([]byte(c.raw))
		if got := errors.Is(err, errLoneSurrogate); got != c.lone {
			t.Errorf("%s: lone surrogate %v, want %v (err %v)", c.raw, got, c.lone, err)
		}
	}
}

func TestDecodeStrictJSONRefusesBeforeReading(t *testing.T) {
	for name, raw := range map[string][]byte{
		"not UTF-8":      {'"', 0xff, '"'},
		"too deep":       []byte(strings.Repeat("[", maxNestingDepth+1) + strings.Repeat("]", maxNestingDepth+1)),
		"lone surrogate": []byte(`{"a": "\udc00"}`),
		"not JSON":       []byte(`{`),
	} {
		if _, err := decodeStrictJSON(raw); err == nil {
			t.Errorf("%s: read", name)
		}
	}
	if _, err := decodeStrictJSON([]byte(`{"a": "\ud83d\ude00", "b": [1, 1.0]}`)); err != nil {
		t.Fatalf("a well-formed record refused: %v", err)
	}
}
