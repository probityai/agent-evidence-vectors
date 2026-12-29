package corpusreaders

// The nesting rule of JSON-NESTING.md against the vectors written from it, and
// the three identity readers held to it at the limit and one level past.
//
// testdata/json-nesting-vectors.json holds documents with the depth the rule
// gives each and the answer of a record reader. scripts/json-nesting-test.py
// writes every row from documents of known depth and holds the Python reader
// (strictjson.loads_record) to it; this holds decodeStrictJSON to the same rows,
// so the two languages are compared over one file. AEV_NESTING_FUZZ names a
// fresh draw of the same script, and testdata/json-nesting-fuzz.jsonl is the
// committed one.
//
// The records the reader tests build are built byte for byte the same way in
// tests/test_json_nesting.py, and both files expect the same answers.

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf16"
	"unicode/utf8"
)

type nestingRepeat struct {
	Open  string `json:"open"`
	Count int    `json:"count"`
	Core  string `json:"core"`
	Close string `json:"close"`
}

type nestingVector struct {
	Hex    string         `json:"hex"`
	Repeat *nestingRepeat `json:"repeat"`
	Depth  int            `json:"depth"`
	Answer string         `json:"answer"`
	Note   string         `json:"note"`
}

func (v nestingVector) document(t *testing.T) []byte {
	t.Helper()
	unhex := func(s string) []byte {
		b, err := hex.DecodeString(s)
		if err != nil {
			t.Fatalf("%s: %v", v.Note, err)
		}
		return b
	}
	if v.Repeat == nil {
		return unhex(v.Hex)
	}
	r := v.Repeat
	return []byte(strings.Repeat(string(unhex(r.Open)), r.Count) + string(unhex(r.Core)) +
		strings.Repeat(string(unhex(r.Close)), r.Count))
}

// nestingAnswer is what decodeStrictJSON makes of a document, in the words of
// the vectors.
func nestingAnswer(doc []byte) string {
	_, err := decodeStrictJSON(doc)
	switch {
	case err == nil:
		return "read"
	case errors.Is(err, errNestingTooDeep):
		return "refused:nesting-too-deep"
	}
	return "refused:not-json"
}

func nest(depth int, core string) string {
	return strings.Repeat("[", depth) + core + strings.Repeat("]", depth)
}

func nestObjects(depth int, core string) string {
	return strings.Repeat(`{"k":`, depth) + core + strings.Repeat("}", depth)
}

// expectNesting fails the test for each document whose depth or answer is not
// the one given.
func expectNesting(t *testing.T, cases map[string][2]any) {
	t.Helper()
	for doc, want := range cases {
		depth, answer := want[0].(int), want[1].(string)
		if got := nestingDepth([]byte(doc)); got != depth {
			t.Errorf("%.50q...: depth %d, want %d", doc, got, depth)
		}
		if got := nestingAnswer([]byte(doc)); got != answer {
			t.Errorf("%.50q...: %s, want %s", doc, got, answer)
		}
	}
}

const (
	nestRead    = "read"
	nestTooDeep = "refused:nesting-too-deep"
	nestNotJSON = "refused:not-json"
)

func TestNestingDepthStepsOverStringsAndEscapes(t *testing.T) {
	expectNesting(t, map[string][2]any{
		`"[[[["`:                                      {0, nestRead},
		nest(128, `"[[[[[[[[]]]]]]]]"`):               {128, nestRead},
		nest(128, `"\\"`):                             {128, nestRead},
		nest(128, `"\"]]]]"`):                         {128, nestRead},
		nest(128, `"\u005b\u007b\u0022"`):             {128, nestRead},
		nest(128, `"é😀["`):                            {128, nestRead},
		nest(129, `"]]]]]]]]]]"`):                     {129, nestTooDeep},
		nest(129, `"\\"`):                             {129, nestTooDeep},
		`["\"` + strings.Repeat("[", 200) + `"]`:      {1, nestRead},
		`["\\"` + strings.Repeat("[", 200):            {129, nestTooDeep},
		"\ufeff" + nest(129, "0"):                     {129, nestTooDeep},
		"\ufeff[]":                                    {1, nestNotJSON},
		"[\"\xff" + strings.Repeat("[", 200):          {1, nestNotJSON},
		"\"\xed\xa0\x80\"" + strings.Repeat("[", 200): {129, nestNotJSON},
	})
}

func TestNestingDepthCountsAcrossWhitespaceAndSeparators(t *testing.T) {
	spaced := func(depth int, ws string) string {
		return strings.Repeat("["+ws, depth) + "0" + strings.Repeat(ws+"]", depth)
	}
	cases := map[string][2]any{" [\t[\r\n[ ] ]\n] ": {3, nestRead}}
	for _, ws := range []string{" ", "\t", "\r", "\n", " \n\t\r"} {
		cases[spaced(128, ws)] = [2]any{128, nestRead}
		cases[spaced(129, ws)] = [2]any{129, nestTooDeep}
	}
	cases[strings.Repeat(`{"k" : `, 128)+"0"+strings.Repeat(" } ", 128)] = [2]any{128, nestRead}
	cases[strings.Repeat(`[0 , `, 129)+"0"+strings.Repeat(" ]", 129)] = [2]any{129, nestTooDeep}
	expectNesting(t, cases)
}

func TestNestingDepthIsTheDeepestPointNotTheNumberOfOpens(t *testing.T) {
	expectNesting(t, map[string][2]any{
		"[[],[],[]]":                                       {2, nestRead},
		"[" + strings.Repeat("[],", 299) + "[]]":           {2, nestRead},
		"[" + strings.Repeat(nest(127, "0")+",", 3) + "0]": {128, nestRead},
		nest(128, "") + nest(128, ""):                      {128, nestNotJSON},
		strings.Repeat("]", 200) + nest(129, "0"):          {129, nestTooDeep},
		strings.Repeat("}", 5) + nest(128, "0"):            {128, nestNotJSON},
		"[]" + strings.Repeat("[", 129):                    {129, nestTooDeep},
		`[1,{"a":1,"a":2}]`:                                {2, nestNotJSON},
		nestObjects(129, `{"a":1,"a":2}`):                  {129, nestTooDeep},
	})
}

func TestNestingDepthAtTheLimitAndOnePast(t *testing.T) {
	if maxNestingDepth != 128 {
		t.Fatalf("maxNestingDepth is %d; JSON-NESTING.md says 128", maxNestingDepth)
	}
	expectNesting(t, map[string][2]any{
		"0":                          {0, nestRead},
		nest(127, "0"):               {127, nestRead},
		nest(128, "0"):               {128, nestRead},
		nestObjects(128, "0"):        {128, nestRead},
		nest(129, "0"):               {129, nestTooDeep},
		nestObjects(129, "0"):        {129, nestTooDeep},
		nest(129, "1e400"):           {129, nestTooDeep},
		nest(128, "1e400"):           {128, nestNotJSON},
		nest(10000, "0"):             {129, nestTooDeep},
		nest(10001, "0"):             {129, nestTooDeep},
		nestObjects(100000, "0"):     {129, nestTooDeep},
		strings.Repeat("[", 1000000): {129, nestTooDeep},
	})
}

func loadNestingRows(t *testing.T, path string) []nestingVector {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.HasSuffix(path, ".jsonl") {
		var rows []nestingVector
		s := bufio.NewScanner(strings.NewReader(string(raw)))
		s.Buffer(make([]byte, 1<<20), 1<<26)
		for s.Scan() {
			var row nestingVector
			if err := json.Unmarshal(s.Bytes(), &row); err != nil {
				t.Fatal(err)
			}
			rows = append(rows, row)
		}
		return rows
	}
	var table struct {
		MaxNestingDepth int             `json:"max-nesting-depth"`
		Vectors         []nestingVector `json:"vectors"`
	}
	if err := json.Unmarshal(raw, &table); err != nil {
		t.Fatal(err)
	}
	if table.MaxNestingDepth != maxNestingDepth {
		t.Fatalf("the vectors nest %d deep and this package %d", table.MaxNestingDepth, maxNestingDepth)
	}
	return table.Vectors
}

// The Go reader against every row the reference wrote and every drawn
// document: the Python reader is held to the same rows by the script.
func TestNestingDepthAgreesWithTheVectorsAndTheDraw(t *testing.T) {
	files := []string{filepath.Join("testdata", "json-nesting-vectors.json"), filepath.Join("testdata", "json-nesting-fuzz.jsonl")}
	if extra := os.Getenv("AEV_NESTING_FUZZ"); extra != "" {
		files = append(files, extra)
	}
	compared, refused, differences := 0, 0, 0
	for _, path := range files {
		rows := loadNestingRows(t, path)
		if len(rows) < 30 {
			t.Fatalf("%s holds %d documents, fewer than the script writes", path, len(rows))
		}
		for i, row := range rows {
			doc := row.document(t)
			compared++
			got := nestingAnswer(doc)
			if got != nestRead {
				refused++
			}
			if got != row.Answer {
				differences++
				t.Errorf("%s row %d (%s): %s, want %s", path, i, row.Note, got, row.Answer)
			}
			if utf8.Valid(doc) {
				if d := nestingDepth(doc); d != row.Depth {
					differences++
					t.Errorf("%s row %d (%s): depth %d, want %d", path, i, row.Note, d, row.Depth)
				}
			}
		}
	}
	t.Logf("nesting documents compared: %d, refused: %d, differences: %d", compared, refused, differences)
}

// Records built the same way in tests/test_json_nesting.py, with the answers
// both readers must give.
func nestingRecordCases(t *testing.T) (map[string]map[string]string, map[string]any) {
	t.Helper()
	root := filepath.Join("..", "corpora")
	read := func(parts ...string) string {
		b, err := os.ReadFile(filepath.Join(append([]string{root}, parts...)...))
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	plain := func(d int) string { return `{"a":` + nest(d-1, "0") + "}" }
	hbText := read("vectors-holder-bound-credential", "cases", "accept-single-presentation", "record.json")
	var hbRecord struct {
		Presentations []struct {
			Proof struct {
				Protected string `json:"protected"`
			} `json:"proof"`
		} `json:"presentations"`
	}
	if err := json.Unmarshal([]byte(hbText), &hbRecord); err != nil {
		t.Fatal(err)
	}
	protected := hbRecord.Presentations[0].Proof.Protected
	header, ok := hbUnB64(protected)
	if !ok {
		t.Fatal("the control's protected header does not decode")
	}
	deepHeader := func(d int) string {
		h := string(header[:len(header)-1]) + `,"zz":` + nest(d-1, "0") + "}"
		return strings.Replace(hbText, `"`+protected+`"`, `"`+hbB64([]byte(h))+`"`, 1)
	}
	deText := read("vectors-destination-narrowed-exchange", "cases", "accept-single-destination", "record.json")
	at := strings.Index(deText, `"entitlements"`)
	deepStatement := func(d int) string { return deText[:at] + `"zz":` + nest(d-4, "0") + "," + deText[at:] }
	cases := map[string]map[string]string{
		"hbc": {plain(128): "contract_id_missing", plain(129): "record_malformed",
			deepHeader(128): "proof_signature_invalid", deepHeader(129): "proof_malformed"},
		"ial": {plain(128): "contract_id_missing", plain(129): "record_malformed"},
		"dne": {plain(128): "contract_id_missing", plain(129): "record_malformed",
			deepStatement(128): "statement_signature_invalid", deepStatement(129): "record_malformed"},
	}
	trust, err := deLoadTrust([]byte(read("vectors-destination-narrowed-exchange", "TRUST.json")))
	if err != nil {
		t.Fatalf("TRUST.json: %v", err)
	}
	return cases, trust
}

func decideAs(suite string, text []byte, trust map[string]any) scDecision {
	switch suite {
	case "hbc":
		return hbDecideBytes(text)
	case "ial":
		return iaDecideBytes(text)
	}
	return deDecideBytes(text, trust)
}

func TestTheIdentityReadersReadTheLimitAndRefuseOnePast(t *testing.T) {
	cases, trust := nestingRecordCases(t)
	for suite, records := range cases {
		for text, reason := range records {
			if got := decideAs(suite, []byte(text), trust); got.Decision != "reject" || got.Reason != reason {
				t.Errorf("%s, a record of %d levels: %s/%s, want reject/%s",
					suite, nestingDepth([]byte(text)), got.Decision, got.Reason, reason)
			}
		}
	}
}

func TestTheIdentityReadersAnswerAFarTooDeepRecordWithoutCrashing(t *testing.T) {
	_, trust := nestingRecordCases(t)
	deText, err := os.ReadFile(filepath.Join("..", "corpora", "vectors-destination-narrowed-exchange", "cases", "accept-single-destination", "record.json"))
	if err != nil {
		t.Fatal(err)
	}
	at := strings.Index(string(deText), `"entitlements"`)
	records := []string{
		`{"a":` + nest(100000, "0") + "}",
		`{"a":` + strings.Repeat("[", 1000000),
		string(deText[:at]) + `"zz":` + nest(700, "0") + "," + string(deText[at:]),
	}
	for _, suite := range []string{"hbc", "ial", "dne"} {
		for _, text := range records {
			func() {
				defer func() {
					if r := recover(); r != nil {
						t.Errorf("%s panicked on a record of %d bytes: %v", suite, len(text), r)
					}
				}()
				if got := decideAs(suite, []byte(text), trust); got.Reason != "record_malformed" {
					t.Errorf("%s: %s/%s for a record past the limit, want reject/record_malformed", suite, got.Decision, got.Reason)
				}
			}()
		}
	}
}

// identityControls are one corpus member of each identity reader, the same members
// tests/test_json_nesting.py builds its encoding cases from.
func identityControls(t *testing.T) map[string][]byte {
	t.Helper()
	members := map[string][]string{
		"hbc": {"vectors-holder-bound-credential", "accept-single-presentation"},
		"ial": {"vectors-identity-assurance", "bearer-credential"},
		"dne": {"vectors-destination-narrowed-exchange", "accept-single-destination"},
	}
	out := map[string][]byte{}
	for suite, m := range members {
		b, err := os.ReadFile(filepath.Join("..", "corpora", m[0], "cases", m[1], "record.json"))
		if err != nil {
			t.Fatal(err)
		}
		out[suite] = b
	}
	return out
}

func utf16Bytes(text []byte, bigEndian bool) []byte {
	var out []byte
	for _, unit := range utf16.Encode([]rune(string(text))) {
		if bigEndian {
			out = binary.BigEndian.AppendUint16(out, unit)
		} else {
			out = binary.LittleEndian.AppendUint16(out, unit)
		}
	}
	return out
}

func utf32LEBytes(text []byte) []byte {
	var out []byte
	for _, r := range string(text) {
		out = binary.LittleEndian.AppendUint32(out, uint32(r)) // #nosec G115 -- a rune read from a string is never negative
	}
	return out
}

func utf32BEBytes(text []byte) []byte {
	var out []byte
	for _, r := range string(text) {
		out = binary.BigEndian.AppendUint32(out, uint32(r)) // #nosec G115 -- a rune read from a string is never negative
	}
	return out
}

// otherEncodings mirrors _encodings in tests/test_json_nesting.py: the member's bytes
// in encodings a reader must refuse, since only UTF-8 is a record.
func otherEncodings(t *testing.T, body []byte) map[string][]byte {
	t.Helper()
	// just inside the first string after a colon, as in the Python test
	colon := bytes.IndexByte(body, ':')
	quote := -1
	if colon >= 0 {
		quote = bytes.IndexByte(body[colon:], '"')
	}
	if quote < 0 {
		t.Fatal("the control has no string after a colon")
	}
	at := colon + quote + 1
	insert := func(extra string) []byte {
		return append(append(append([]byte{}, body[:at]...), extra...), body[at:]...)
	}
	return map[string][]byte{
		"a 0xFF byte inside a string":   insert("\xff"),
		"the UTF-8 form of a surrogate": insert("\xed\xa0\x80"),
		"UTF-16-LE with its BOM":        append([]byte{0xff, 0xfe}, utf16Bytes(body, false)...),
		"UTF-16-LE without a BOM":       utf16Bytes(body, false),
		"UTF-16-BE without a BOM":       utf16Bytes(body, true),
		"UTF-16-BE with its BOM":        append([]byte{0xfe, 0xff}, utf16Bytes(body, true)...),
		"UTF-32-BE with its BOM":        append([]byte{0, 0, 0xfe, 0xff}, utf32BEBytes(body)...),
		"UTF-32-LE without a BOM":       utf32LEBytes(body),
	}
}

func TestTheIdentityReadersRefuseEveryEncodingButUTF8(t *testing.T) {
	_, trust := nestingRecordCases(t)
	for suite, body := range identityControls(t) {
		for label, encoded := range otherEncodings(t, body) {
			if got := decideAs(suite, encoded, trust); got.Decision != "reject" || got.Reason != "record_malformed" {
				t.Errorf("%s, %s: %s/%s, want reject/record_malformed", suite, label, got.Decision, got.Reason)
			}
		}
	}
}

func TestTheIdentityReadersRefuseARecordThatIsNotAnObject(t *testing.T) {
	_, trust := nestingRecordCases(t)
	for suite, body := range identityControls(t) {
		for _, doc := range [][]byte{append(append([]byte("["), body...), ']'), []byte("1"), []byte(`"x"`), []byte("null")} {
			if got := decideAs(suite, doc, trust); got.Decision != "reject" || got.Reason != "record_malformed" {
				t.Errorf("%s, %.20q: %s/%s, want reject/record_malformed", suite, doc, got.Decision, got.Reason)
			}
		}
	}
}

func TestTheTrustBundleMustBeAnObject(t *testing.T) {
	for _, body := range []string{"[]", "1", "not json", "\xff\xfe[\x00]\x00"} {
		if trust, err := deLoadTrust([]byte(body)); err == nil {
			t.Errorf("deLoadTrust(%q) = %v, want an error", body, trust)
		}
	}
}
