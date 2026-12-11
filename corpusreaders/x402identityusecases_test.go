package corpusreaders_test

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/probityai/agent-evidence-vectors/corpusreaders"
)

const x402IdentityCorpus = "vectors-x402-identity-wg-use-cases"

func TestX402IdentityUseCasesCommittedCorpusIsClean(t *testing.T) {
	result, err := corpusreaders.Judge(corpusPath(x402IdentityCorpus))
	if err != nil {
		t.Fatalf("judge: %v", err)
	}
	if !result.OK() {
		t.Fatalf("corpus findings: %v %v", result.Findings, result.Members)
	}
	counts := result.CountsByVerdict()
	if counts["accepted"] != 4 || counts["rejected"] != 17 || counts["indeterminate"] != 8 {
		t.Fatalf("counts: %v", counts)
	}
}

// An order member's decision lives in authority.json and dispatched.bin as well as
// case.json, so the twin swap copies every file of the twin, not only case.json.
func x402IdentityStageWithFiles(t *testing.T, member, from string) string {
	t.Helper()
	copied := filepath.Join(t.TempDir(), x402IdentityCorpus)
	copyTree(t, corpusPath(x402IdentityCorpus), copied)
	source := filepath.Join(copied, "cases", from)
	target := filepath.Join(copied, "cases", member)
	entries, err := os.ReadDir(source)
	if err != nil {
		t.Fatal(err)
	}
	old, err := os.ReadDir(target)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range old {
		if err := os.Remove(filepath.Join(target, entry.Name())); err != nil {
			t.Fatal(err)
		}
	}
	for _, entry := range entries {
		body, err := os.ReadFile(filepath.Join(source, entry.Name())) // #nosec G304 -- a test reading its own copy
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(target, entry.Name()), body, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return copied
}

func TestX402IdentityUseCasesReaderDerivesRatherThanEchoes(t *testing.T) {
	for rejected, accepted := range rlTwins(t, x402IdentityCorpus) {
		for _, pair := range [][2]string{{rejected, accepted}, {accepted, rejected}} {
			member, from := pair[0], pair[1]
			t.Run(member+"<-"+from, func(t *testing.T) {
				result, err := corpusreaders.Judge(x402IdentityStageWithFiles(t, member, from))
				if err != nil {
					t.Fatalf("judge: %v", err)
				}
				for _, m := range result.Members {
					if m.ID != member {
						continue
					}
					for _, f := range m.Findings {
						if strings.HasPrefix(f, "derived ") {
							return
						}
					}
					t.Fatalf("%s carries %s's files and the reader reported no moved decision: %v",
						member, from, m.Findings)
				}
				t.Fatalf("%s missing from the result", member)
			})
		}
	}
}

// xiRow is one row of corpora/vectors-x402-identity-wg-use-cases/tests/perturbations.json,
// the table the Python reader's tests read too: a committed member's files, a list of edits
// and the verdict the specification gives the result.
type xiRow struct {
	ID       string            `json:"id"`
	Group    string            `json:"group"`
	Base     string            `json:"base"`
	Edits    []json.RawMessage `json:"edits"`
	Expected struct {
		Decision string `json:"decision"`
		Reason   string `json:"reason"`
	} `json:"expected"`
}

type xiEdit struct {
	File   string          `json:"file"`
	Set    []any           `json:"set"`
	Value  json.RawMessage `json:"value"`
	Delete []any           `json:"delete"`
	Text   *string         `json:"text"`
	Base64 *string         `json:"base64"`
	Remove bool            `json:"remove"`
}

func xiRows(t *testing.T, groups ...string) []xiRow {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(corpusPath(x402IdentityCorpus), "tests", "perturbations.json")) // #nosec G304 -- the committed table
	if err != nil {
		t.Fatal(err)
	}
	var table struct {
		Rows []xiRow `json:"rows"`
	}
	if err := json.Unmarshal(raw, &table); err != nil {
		t.Fatal(err)
	}
	var rows []xiRow
	for _, row := range table.Rows {
		for _, g := range groups {
			if g == "" || g == row.Group {
				rows = append(rows, row)
				break
			}
		}
	}
	if len(rows) == 0 {
		t.Fatalf("the table has no row of %v", groups)
	}
	return rows
}

func xiDecode(t *testing.T, raw []byte) any {
	t.Helper()
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var value any
	if err := dec.Decode(&value); err != nil {
		t.Fatalf("a table edit applies to a file that is not JSON: %v", err)
	}
	return value
}

func xiStep(t *testing.T, step any) (string, int) {
	t.Helper()
	switch s := step.(type) {
	case string:
		return s, -1
	case json.Number:
		i, err := strconv.Atoi(s.String())
		if err != nil {
			t.Fatal(err)
		}
		return "", i
	}
	t.Fatalf("a path step %v is neither a name nor an index", step)
	return "", 0
}

// xiEditJSON applies one set (value non-nil) or delete to document at path.
func xiEditJSON(t *testing.T, document any, path []any, value any, set bool) any {
	t.Helper()
	if len(path) == 0 {
		return value
	}
	name, index := xiStep(t, path[0])
	switch node := document.(type) {
	case map[string]any:
		switch {
		case len(path) > 1:
			node[name] = xiEditJSON(t, node[name], path[1:], value, set)
		case set:
			node[name] = value
		default:
			delete(node, name)
		}
		return node
	case []any:
		switch {
		case len(path) > 1:
			node[index] = xiEditJSON(t, node[index], path[1:], value, set)
		case set && index == len(node):
			node = append(node, value)
		case set:
			node[index] = value
		default:
			node = append(node[:index], node[index+1:]...)
		}
		return node
	}
	t.Fatalf("a table path runs through a value that is neither an object nor a list")
	return nil
}

// xiMaterialise writes the row's member into dir: the base member's files with every edit
// applied, read the way perturbations.py's apply reads them.
func xiMaterialise(t *testing.T, row xiRow, dir string) {
	t.Helper()
	source := filepath.Join(corpusPath(x402IdentityCorpus), "cases", row.Base)
	entries, err := os.ReadDir(source)
	if err != nil {
		t.Fatal(err)
	}
	files := map[string][]byte{}
	for _, entry := range entries {
		body, err := os.ReadFile(filepath.Join(source, entry.Name())) // #nosec G304 -- the committed fixture
		if err != nil {
			t.Fatal(err)
		}
		files[entry.Name()] = body
	}
	for _, raw := range row.Edits {
		var edit xiEdit
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.UseNumber()
		if err := dec.Decode(&edit); err != nil {
			t.Fatal(err)
		}
		switch {
		case edit.Text != nil:
			files[edit.File] = []byte(*edit.Text)
		case edit.Base64 != nil:
			body, err := base64.StdEncoding.DecodeString(*edit.Base64)
			if err != nil {
				t.Fatal(err)
			}
			files[edit.File] = body
		case edit.Remove:
			delete(files, edit.File)
		default:
			document := xiDecode(t, files[edit.File])
			if edit.Set != nil {
				document = xiEditJSON(t, document, edit.Set, xiDecode(t, edit.Value), true)
			} else {
				document = xiEditJSON(t, document, edit.Delete, nil, false)
			}
			body, err := json.MarshalIndent(document, "", "  ")
			if err != nil {
				t.Fatal(err)
			}
			files[edit.File] = append(body, '\n')
		}
	}
	if err := os.MkdirAll(dir, 0o750); err != nil {
		t.Fatal(err)
	}
	for name, body := range files {
		if err := os.WriteFile(filepath.Join(dir, name), body, 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

// xiJudgeRows stages every row as a member of one corpus whose manifest declares the tabled
// verdict, judges it through the public Judge, and returns each member's findings. A member
// whose derived verdict differs from the table carries a "derived ..." finding. Every
// non-accepted row names the committed accepted control staged beside it as its twin.
func xiJudgeRows(t *testing.T, rows []xiRow) map[string][]string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), x402IdentityCorpus)
	const control = "pair-one-attestation"
	vectors := []map[string]any{{
		"id": control, "path": "cases/" + control, "files": map[string]string{},
		"expected": map[string]string{"decision": "accepted", "reason": "pair_joins"},
	}}
	copyTree(t, filepath.Join(corpusPath(x402IdentityCorpus), "cases", control), filepath.Join(dir, "cases", control))
	for _, row := range rows {
		xiMaterialise(t, row, filepath.Join(dir, "cases", row.ID))
		vectors = append(vectors, map[string]any{
			"id": row.ID, "path": "cases/" + row.ID, "files": map[string]string{}, "twin": control,
			"expected": map[string]string{"decision": row.Expected.Decision, "reason": row.Expected.Reason},
		})
	}
	manifest, err := json.Marshal(map[string]any{"suite": "x402-identity-wg-use-cases/v1", "corpusDigest": "", "vectors": vectors})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "MANIFEST.json"), manifest, 0o600); err != nil {
		t.Fatal(err)
	}
	result, err := corpusreaders.Judge(dir)
	if err != nil {
		t.Fatalf("Judge returned an error for a corpus of single members: %v", err)
	}
	out := map[string][]string{}
	for _, m := range result.Members {
		out[m.ID] = m.Findings
	}
	return out
}

func xiAssertTabled(t *testing.T, groups ...string) {
	t.Helper()
	rows := xiRows(t, groups...)
	findings := xiJudgeRows(t, rows)
	for _, row := range rows {
		got, ok := findings[row.ID]
		if !ok {
			t.Errorf("%s: missing from the result", row.ID)
			continue
		}
		for _, f := range got {
			if row.Expected.Reason == "kind_unknown" && f == "case.json names a kind this reader does not know" {
				continue
			}
			t.Errorf("%s (tabled %s/%s): %s", row.ID, row.Expected.Decision, row.Expected.Reason, f)
		}
	}
}

func TestX402IdentityUseCasesEveryPerturbationGetsTheTabledVerdict(t *testing.T) {
	xiAssertTabled(t, "")
}

func TestX402IdentityUseCasesChainPrefixesCompareExactly(t *testing.T) {
	xiAssertTabled(t, "chain-prefix")
}

func TestX402IdentityUseCasesMalformedShapesAreVerdictsNeverPanics(t *testing.T) {
	xiAssertTabled(t, "malformed-shape", "repeated-member", "authority-unreadable")
}

// xiPythonDigests are the digests packaging/agent_evidence_vectors/x402identityusecases.py's
// digest_of gives the decision records of the table's digest rows, written here as literals.
var xiPythonDigests = map[string]string{
	"digest--escapes-and-non-ascii": "810723dbbd75f39bcc12dcfd5e5f0c6b59c86bb4a5011e027a27293db67dbf24",
}

func TestX402IdentityUseCasesDigestMatchesThePythonReader(t *testing.T) {
	rows := xiRows(t, "digest")
	for name, digest := range xiPythonDigests {
		found := false
		for _, row := range rows {
			if row.ID != name {
				continue
			}
			found = true
			var edit xiEdit
			if err := json.Unmarshal(row.Edits[0], &edit); err != nil || edit.Text == nil {
				t.Fatalf("%s: the row carries no text edit", name)
			}
			if !strings.Contains(*edit.Text, `"digest":"`+digest+`"`) {
				t.Fatalf("%s: the row's decision record does not carry the Python digest %s", name, digest)
			}
			if !strings.Contains(*edit.Text, `\/`) || !strings.Contains(*edit.Text, ` `) {
				t.Fatalf("%s: the row lost its escaped solidus or U+2028", name)
			}
		}
		if !found {
			t.Fatalf("%s is not a row of the table", name)
		}
	}
	xiAssertTabled(t, "digest")
}

// xiPythonAgeVerdicts are the verdicts the Python reader gives the R3-A rows, as literals:
// the time pair is bounded in whole seconds at the range of a time.Duration in both readers.
var xiPythonAgeVerdicts = map[string]string{
	"r3-a--observed-at-the-bound-is-read":           "accepted/authority_held_at_transaction",
	"r3-a--observed-one-second-past-the-bound":      "rejected/record_unreadable",
	"r3-a--observed-past-the-bound-after-the-order": "rejected/status_read_after_transaction",
	"r3-a--evidence-age-observed-1700":              "rejected/record_unreadable",
	"r3-a--evidence-age-observed-0001":              "rejected/record_unreadable",
	"r3-a--evidence-age-observed-1900":              "accepted/authority_held_at_transaction",
}

func TestX402IdentityUseCasesEvidenceAgePastTheDurationRangeIsUnreadable(t *testing.T) {
	rows := xiRows(t, "r3-a")
	if len(rows) != len(xiPythonAgeVerdicts) {
		t.Fatalf("the table has %d rows of r3-a, the test carries %d", len(rows), len(xiPythonAgeVerdicts))
	}
	for _, row := range rows {
		if want := xiPythonAgeVerdicts[row.ID]; want != row.Expected.Decision+"/"+row.Expected.Reason {
			t.Errorf("%s: tabled %s/%s, the Python reader gives %s", row.ID, row.Expected.Decision, row.Expected.Reason, want)
		}
	}
	xiAssertTabled(t, "r3-a")
}

// xiIgnorableLiteral is the Default_Ignorable_Code_Point list of Unicode 15.1 the
// specification names (rule R3-I), one range per pair of hex numbers.
const xiIgnorableLiteral = "00AD-00AD 034F-034F 061C-061C 115F-1160 17B4-17B5 180B-180F 200B-200F " +
	"202A-202E 2060-206F 3164-3164 FE00-FE0F FEFF-FEFF FFA0-FFA0 FFF0-FFF8 1BCA0-1BCA3 " +
	"1D173-1D17A E0000-E0FFF"

var xiHexPair = regexp.MustCompile(`0x([0-9A-Fa-f]+), *0x([0-9A-Fa-f]+)`)

// xiRangesIn reads the hex range table that follows marker in a source file, as "LOW-HIGH" words.
func xiRangesIn(t *testing.T, path, marker, closer string) string {
	t.Helper()
	body, err := os.ReadFile(path) // #nosec G304 -- a source file of this repository
	if err != nil {
		t.Fatal(err)
	}
	text := string(body)
	start := strings.Index(text, marker)
	if start < 0 {
		t.Fatalf("%s holds no %q", path, marker)
	}
	end := strings.Index(text[start:], closer)
	if end < 0 {
		t.Fatalf("%s: the table after %q does not close", path, marker)
	}
	var words []string
	for _, pair := range xiHexPair.FindAllStringSubmatch(text[start:start+end], -1) {
		words = append(words, strings.ToUpper(pair[1])+"-"+strings.ToUpper(pair[2]))
	}
	return strings.Join(words, " ")
}

func TestX402IdentityUseCasesIgnorableTableMatchesThePythonReader(t *testing.T) {
	goTable := xiRangesIn(t, "x402identityusecases.go", "var xiIgnorableRanges", "\n}\n")
	pyTable := xiRangesIn(t, filepath.Join("..", "packaging", "agent_evidence_vectors", "x402identityusecases.py"),
		"IGNORABLE_RANGES = (", "\n)\n")
	if goTable != xiIgnorableLiteral {
		t.Fatalf("the Go table is\n%s\nthe specification's list is\n%s", goTable, xiIgnorableLiteral)
	}
	if pyTable != xiIgnorableLiteral {
		t.Fatalf("the Python table is\n%s\nthe specification's list is\n%s", pyTable, xiIgnorableLiteral)
	}
	xiAssertTabled(t, "r3-i")
}
