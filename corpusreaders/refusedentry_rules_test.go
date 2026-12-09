package corpusreaders

// The rules that hold the refused-entry tables and censuses to their own claims:
// the published-case census refuses what it cannot judge, every audited reader
// meets every input family or says why not, an encoding-case edit wants the
// reader's exact code, and the other word of a closed state vocabulary is a state
// read.

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

// reCorpusProblems judges every corpus directory under root (a directory of
// corpus directories, each with a MANIFEST.json) and returns one problem per
// thing that keeps a corpus from being judged as declared, each naming its
// corpus first, with one line per member as a record of the run. A corpus this
// binary knows and judges elsewhere (JudgedElsewhereError) passes only when the
// check it names is a file of the corpus and workflow, the CI workflow's text,
// runs that check as corpora/<corpus>/<check>; anything else is a problem.
func reCorpusProblems(root, workflow string) (problems, lines []string, corpora int) {
	manifests, err := filepath.Glob(filepath.Join(root, "*", ManifestName))
	if err != nil {
		return []string{fmt.Sprintf("%s: the corpora cannot be listed: %v", root, err)}, nil, 0
	}
	for _, manifest := range manifests {
		dir := filepath.Dir(manifest)
		name := filepath.Base(dir)
		result, err := Judge(dir)
		var elsewhere *JudgedElsewhereError
		if errors.As(err, &elsewhere) {
			run := "corpora/" + name + "/" + elsewhere.Check
			info, statErr := os.Stat(filepath.Join(dir, elsewhere.Check))
			switch {
			case elsewhere.Check == "" || statErr != nil || info.IsDir():
				problems = append(problems, fmt.Sprintf("%s: judged elsewhere by %q, which is not a file of the corpus", name, elsewhere.Check))
			case !strings.Contains(workflow, run):
				problems = append(problems, fmt.Sprintf("%s: judged elsewhere by %s, which no step of the CI workflow runs", name, run))
			default:
				lines = append(lines, fmt.Sprintf("%s judged elsewhere by %s", name, run))
			}
			continue
		}
		if err != nil {
			lines = append(lines, fmt.Sprintf("%s ! %v", name, err))
			problems = append(problems, fmt.Sprintf("%s: the corpus cannot be judged: %v", name, err))
			continue
		}
		for _, f := range result.Findings {
			problems = append(problems, fmt.Sprintf("%s: a corpus-level finding: %s", name, f))
		}
		if len(result.Members) == 0 {
			problems = append(problems, fmt.Sprintf("%s: the corpus judges no member", name))
		}
		for _, m := range result.Members {
			lines = append(lines, fmt.Sprintf("%s %s %s %v", name, m.ID, m.Kind, m.OK()))
			if !m.OK() {
				problems = append(problems, fmt.Sprintf("%s: %s does not behave as declared: %v", name, m.ID, m.Findings))
			}
		}
	}
	return problems, lines, len(manifests)
}

// reRewriteManifest decodes a staged corpus's manifest, changes it and writes it.
func reRewriteManifest(t *testing.T, dir string, change func(map[string]any)) {
	t.Helper()
	path := filepath.Join(dir, ManifestName)
	body, err := os.ReadFile(path) // #nosec G304 -- a staged copy
	if err != nil {
		t.Fatal(err)
	}
	manifest, ok := reDecode(t, body).(map[string]any)
	if !ok {
		t.Fatalf("%s is not an object", path)
	}
	change(manifest)
	if err := os.WriteFile(path, reEncode(t, manifest), 0o600); err != nil {
		t.Fatal(err)
	}
}

// TestThePublishedCaseCensusRefusesAnUnjudgedCorpusACorpusFindingAndAnEmptyCorpus
// plants three broken copies of one small real corpus beside an intact one: a
// suite no reader judges, a case file removed, and no members. The census must
// name each broken copy and never the intact one.
func TestThePublishedCaseCensusRefusesAnUnjudgedCorpusACorpusFindingAndAnEmptyCorpus(t *testing.T) {
	root := filepath.Join(t.TempDir(), "corpora")
	source := filepath.Join("..", "corpora", "vectors-rsa-digestinfo")
	broken := []string{"unknown-suite", "case-removed", "no-members", "elsewhere-check-gone", "elsewhere-not-run"}
	for _, name := range append([]string{"intact"}, broken[:3]...) {
		reCopyTree(t, source, filepath.Join(root, name))
	}
	// A corpus judged elsewhere is held to its check: removed, or run by no CI
	// step, it is a problem; present and run, it is not.
	for _, name := range []string{"elsewhere-intact", "elsewhere-check-gone", "elsewhere-not-run"} {
		reCopyTree(t, filepath.Join("..", "corpora", "vectors-scitt-cose"), filepath.Join(root, name))
	}
	if err := os.Remove(filepath.Join(root, "elsewhere-check-gone", "check_vectors.py")); err != nil {
		t.Fatal(err)
	}
	workflow := "run: python corpora/elsewhere-intact/check_vectors.py\nrun: python corpora/elsewhere-check-gone/check_vectors.py\n"
	reRewriteManifest(t, filepath.Join(root, "unknown-suite"), func(m map[string]any) {
		m["suite"] = "no-reader-judges-this-suite/v0"
	})
	if err := os.Remove(filepath.Join(root, "case-removed", "cases", "short-padding", "record.json")); err != nil {
		t.Fatal(err)
	}
	reRewriteManifest(t, filepath.Join(root, "no-members"), func(m map[string]any) {
		m["vectors"] = []any{}
	})
	problems, _, corpora := reCorpusProblems(root, workflow)
	if corpora != 7 {
		t.Fatalf("the census saw %d corpora, want 7", corpora)
	}
	named := func(name string) bool {
		for _, p := range problems {
			if strings.HasPrefix(p, name+": ") {
				return true
			}
		}
		return false
	}
	for _, name := range broken {
		if !named(name) {
			t.Errorf("the census names no problem of the broken corpus %s: %v", name, problems)
		}
	}
	for _, name := range []string{"intact", "elsewhere-intact"} {
		if named(name) {
			t.Errorf("the census names a problem of the intact corpus %s: %v", name, problems)
		}
	}
}

// reAuditFamilyNA is the audit table's family_na map: "<language> <file>" ->
// family -> why no edit of that family can reach the reader.
func reAuditFamilyNA(t *testing.T) map[string]map[string]string {
	t.Helper()
	body, err := os.ReadFile(filepath.Join("testdata", "refused-entry-audit.json"))
	if err != nil {
		t.Fatalf("the audit table cannot be read: %v", err)
	}
	var audit struct {
		FamilyNA map[string]map[string]string `json:"family_na"`
	}
	if err := json.Unmarshal(body, &audit); err != nil {
		t.Fatal(err)
	}
	return audit.FamilyNA
}

func reSorted(set map[string]bool) []string {
	out := make([]string, 0, len(set))
	for k := range set {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// TestEveryAuditedReaderHasAnEditOfEveryFamilyOrSaysWhyNot holds every reader
// with a checked or effect-only row to an edit of each input family that names
// one of its rows, or a reason in family_na. A state word's spelling can always
// be changed, so encoding-case and whitespace-separators are never n/a; an n/a
// beside an edit of the same family and reader is stale.
func TestEveryAuditedReaderHasAnEditOfEveryFamilyOrSaysWhyNot(t *testing.T) {
	rows := reAuditRows(t)
	readers := map[string]bool{}
	for _, row := range rows {
		if row.Disposition == "checked" || row.Disposition == "effect-only" {
			readers[row.Language+" "+row.File] = true
		}
	}
	covered := map[string]bool{}
	for _, e := range reReadEdits(t) {
		for _, key := range e.Rows {
			if row, ok := rows[key]; ok && e.Family != "" {
				covered[row.Language+" "+row.File+" | "+e.Family] = true
			}
		}
	}
	na := reAuditFamilyNA(t)
	for reader, families := range na {
		if !readers[reader] {
			t.Errorf("family_na names %q, which is no reader with a checked or effect-only row", reader)
		}
		for family, reason := range families {
			switch {
			case !reFamilies[family]:
				t.Errorf("family_na of %s names the unknown family %q", reader, family)
			case family == "encoding-case" || family == "whitespace-separators":
				t.Errorf("family_na of %s says %s cannot reach it; a state word's spelling always can", reader, family)
			case len(strings.TrimSpace(reason)) < 15:
				t.Errorf("family_na of %s gives %s no reason of 15 or more characters", reader, family)
			case covered[reader+" | "+family]:
				t.Errorf("family_na of %s says %s cannot reach it, beside an edit of that family", reader, family)
			}
		}
	}
	for _, reader := range reSorted(readers) {
		for _, family := range reSorted(reFamilies) {
			if !covered[reader+" | "+family] && na[reader][family] == "" {
				t.Errorf("%s has no %s edit and no family_na reason", reader, family)
			}
		}
	}
}

// reDeclaredAnswer is the answer a corpus declares for an edit's member: the
// decision and reason (or kind) of its manifest entry, or the axis word of a
// package corpus's case.
func reDeclaredAnswer(t *testing.T, e reEdit) string {
	t.Helper()
	dir := filepath.Join("..", filepath.FromSlash(e.Corpus))
	type entry struct {
		ID       string          `json:"id"`
		Kind     string          `json:"kind"`
		Expected json.RawMessage `json:"expected"`
	}
	var doc struct {
		Vectors []entry `json:"vectors"`
		Cases   []entry `json:"cases"`
	}
	read := func(name string) {
		body, err := os.ReadFile(filepath.Join(dir, filepath.FromSlash(name))) // #nosec G304 -- the repository's corpus
		if err != nil {
			t.Fatalf("edit %s: %v", e.ID, err)
		}
		doc.Vectors, doc.Cases = nil, nil
		if err := json.Unmarshal(body, &doc); err != nil {
			t.Fatalf("edit %s: %s: %v", e.ID, name, err)
		}
	}
	if _, err := os.Stat(filepath.Join(dir, ManifestName)); err == nil {
		read(ManifestName)
	} else {
		read(e.File)
	}
	for _, v := range append(doc.Vectors, doc.Cases...) {
		if v.ID != e.Member {
			continue
		}
		var pair struct{ Decision, Reason string }
		if json.Unmarshal(v.Expected, &pair) == nil && pair.Decision != "" {
			return pair.Decision + "/" + pair.Reason
		}
		var axes map[string]json.RawMessage
		if e.Axis != "" && json.Unmarshal(v.Expected, &axes) == nil {
			var word string
			if json.Unmarshal(axes[e.Axis], &word) == nil {
				return word
			}
		}
		return v.Kind + "/"
	}
	t.Fatalf("edit %s: member %s is declared nowhere in %s", e.ID, e.Member, e.Corpus)
	return ""
}

// TestNoEncodingCaseEditWantsTheDeclaredAnswer holds an encoding-case edit to the
// reader's exact code, distinct from the member's declared answer: an edit that
// wants what the member already declares, or any reason of a decision, passes
// whether or not the reader reads the respelled word.
func TestNoEncodingCaseEditWantsTheDeclaredAnswer(t *testing.T) {
	n := 0
	for _, e := range reReadEdits(t) {
		if e.Family != "encoding-case" {
			continue
		}
		n++
		if strings.HasSuffix(e.Want, "/*") || !strings.Contains(e.Want, "/") {
			t.Errorf("encoding-case edit %s wants %q, not the reader's exact code", e.ID, e.Want)
			continue
		}
		if declared := reDeclaredAnswer(t, e); e.Want == declared || strings.TrimSuffix(e.Want, "/") == declared {
			t.Errorf("encoding-case edit %s wants %s, the member's declared answer", e.ID, e.Want)
		}
	}
	if n == 0 {
		t.Fatal("the edits table holds no encoding-case edit")
	}
}

// TestEveryClassificationRuleChoosesItsCode holds the classification-rule rows of
// w3creport.go: the row state is the fact judged, and w3cRowCause picks its code
// from it (a void row whose cause is never examined, a not-exercised row whose
// cause is an integrity failure, a cause outside the closed list) and skips no
// check of a member the row states.
func TestEveryClassificationRuleChoosesItsCode(t *testing.T) {
	cases := []struct {
		code, state string
		rule        int
		want        bool
	}{
		{"withheld", "void", 2, true},
		{"withheld", "not-exercised", 2, false},
		{"integrity-failure", "not-exercised", 3, true},
		{"integrity-failure", "void", 3, false},
		{"no-such-cause", "void", 19, true},
		{"withheld", "void", 19, false},
	}
	for _, c := range cases {
		out := w3cRejects{}
		w3cRowCause(map[string]any{"cause": map[string]any{"code": c.code}}, c.state, out)
		if out[w3cR(c.rule)] != c.want {
			t.Errorf("w3cRowCause(%s, %s): %s is %v, want %v", c.code, c.state, w3cR(c.rule), out[w3cR(c.rule)], c.want)
		}
	}
}

// reVocabularySource plants the other word of a closed vocabulary that holds a
// state word, read three ways, beside two that are not state reads: the same
// word compared with a member whose vocabulary holds no state word, and the
// state vocabulary's member of another file.
const reVocabularySource = `package p

type charge struct{ decision, status string }

func shapeOK(c charge) bool {
	return (c.decision == "admitted" || c.decision == "refused") && (c.status == "admitted" || c.status == "open")
}

func plantedField(c charge) string {
	if c.decision != "admitted" {
		return ""
	}
	return "checked"
}

func plantedIndex(m map[string]any) string {
	if m["decision"] != "admitted" {
		return ""
	}
	return "checked"
}

func plantedLocal(m map[string]any) string {
	decision, _ := m["decision"].(string)
	switch decision {
	case "admitted":
		return "checked"
	}
	return ""
}

func notOtherVocabulary(c charge) string {
	if c.status != "admitted" {
		return ""
	}
	return "checked"
}
`

const reVocabularyOtherFile = `package p

func notAnotherFile(c charge) string {
	if c.decision != "admitted" {
		return ""
	}
	return "checked"
}
`

// TestAComparisonWithTheOtherWordOfAStateVocabularyIsAStateRead holds the Go
// census to the rule, requires the Python census test to plant the same form,
// and requires the audit rows of budgetlineage's three such skips.
func TestAComparisonWithTheOtherWordOfAStateVocabularyIsAStateRead(t *testing.T) {
	fset := token.NewFileSet()
	var files []*ast.File
	for name, src := range map[string]string{"p.go": reVocabularySource, "q.go": reVocabularyOtherFile} {
		f, err := parser.ParseFile(fset, name, src, parser.SkipObjectResolution)
		if err != nil {
			t.Fatal(err)
		}
		files = append(files, f)
	}
	names := make([]string, len(files))
	for i, f := range files {
		names[i] = fset.Position(f.Package).Filename
	}
	got := map[string]bool{}
	for _, b := range rsCensus(fset, files, names) {
		got[b.Function] = true
	}
	for _, fn := range []string{"plantedField", "plantedIndex", "plantedLocal"} {
		if !got[fn] {
			t.Errorf("the Go census does not read the other word of the state vocabulary in %s", fn)
		}
	}
	for _, fn := range []string{"notOtherVocabulary", "notAnotherFile"} {
		if got[fn] {
			t.Errorf("the Go census reads %s as a state read", fn)
		}
	}
	body, err := os.ReadFile(filepath.Join("..", "tests", "test_refused_entry_rules.py"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(body, []byte("\ndef planted_other_word_of_a_state_vocabulary(")) {
		t.Error("the Python census test plants no other word of a state vocabulary")
	}
	// The three skips: a refused charge is passed over by the depth rule and by
	// the ledger sum, and the helper blCharged answers no for it where it is
	// called.
	rows := reAuditRows(t)
	for _, function := range []string{"blTooDeep", "blChargedEntry", "blCharged"} {
		found := false
		for _, row := range rows {
			found = found || (row.File == "budgetlineage.go" &&
				(row.Function == function || strings.Contains(row.Condition, function+"(")))
		}
		if !found {
			t.Errorf("budgetlineage.go has no audit row of the skip in or through %s", function)
		}
	}
}

// TestEveryPublishedCaseKeepsItsDerivedOutcomeAfterTheStatedMemberChecks judges
// every published corpus through reCorpusProblems (refusedentry_rules_test.go)
// and requires each member to behave as its manifest declares. It logs the
// sha256 over every member's id, derived kind and result (one line each,
// sorted) as a record of the run. It pins no digest: a digest of the whole
// published corpus would turn red on every later corpus change on main, which
// is not a change this item makes.
func TestEveryPublishedCaseKeepsItsDerivedOutcomeAfterTheStatedMemberChecks(t *testing.T) {
	workflow, err := os.ReadFile(filepath.Join("..", ".github", "workflows", "ci.yml"))
	if err != nil {
		t.Fatalf("the CI workflow cannot be read: %v", err)
	}
	problems, lines, corpora := reCorpusProblems(filepath.Join("..", "corpora"), string(workflow))
	if corpora < 20 {
		t.Fatalf("corpora not found (%d)", corpora)
	}
	for _, p := range problems {
		t.Error(p)
	}
	sort.Strings(lines)
	sum := sha256.Sum256([]byte(strings.Join(lines, "\n")))
	t.Logf("OUTCOMES %d members, sha256 %s", len(lines), hex.EncodeToString(sum[:]))
}
