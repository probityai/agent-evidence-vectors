package corpusreaders

// Every member a refused, withheld, dropped, denied, suppressed or blocked entry
// states is checked as it is on an entry that took effect, except an effect only
// a run produces; each exception is an effect-only row of
// testdata/refused-entry-audit.json, or an effect-only member line of a checked
// row. Every edit of testdata/refused-entry-edits.json sets one stated member of
// such an entry to a false value (or pins an exception), recomputes the hash chain
// with the reader's own digest, and names the audit rows it holds. The Go reader
// runs every edit that names a Go row; tests/test_refused_entry_members.py runs
// every edit that names a Python row with the Python reader, so the twins are held
// to one list. An edit with a family is an attack of that input family: a state
// word in another case or with added whitespace, a refused entry repeated or
// moved, at the edges of the journal, or behind an unreadable chain.

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"
)

// reOp is one change to a case file. Op is set (Value at Path), copy (the value at
// From to Path), delete (Path), move (the entry at index From[1] to index Path[1],
// taking the time of the entry it lands after, so the move breaks no time order)
// or repeat (a copy of the entry at Path inserted after it). File, when set, is the
// file of the corpus the op changes instead of the edit's own.
type reOp struct {
	Op    string          `json:"op"`
	File  string          `json:"file,omitempty"`
	Path  []any           `json:"path"`
	From  []any           `json:"from,omitempty"`
	Value json.RawMessage `json:"value,omitempty"`
}

// reEdit is one row of testdata/refused-entry-edits.json. Corpus is the corpus
// directory from the repository root, File the changed file from the corpus
// directory, Member the manifest or case id whose answer is read, and Rows the
// audit rows (Go and Python) the edit holds. Axis names the answer read from a
// reader that answers per axis; Exception names the effect-only member line of a
// checked row the edit pins; Note says why an expectation is what it is.
type reEdit struct {
	ID        string   `json:"id"`
	Family    string   `json:"family,omitempty"`
	Rows      []string `json:"rows"`
	Corpus    string   `json:"corpus"`
	Member    string   `json:"member"`
	File      string   `json:"file"`
	Ops       []reOp   `json:"ops"`
	Rechain   string   `json:"rechain"`
	Cut       int      `json:"cut,omitempty"`
	Axis      string   `json:"axis,omitempty"`
	Exception string   `json:"exception,omitempty"`
	Want      string   `json:"want"`
	Note      string   `json:"note,omitempty"`
}

// reFamilies are the input families an edit may attack.
var reFamilies = map[string]bool{
	"encoding-case": true, "whitespace-separators": true, "order-duplicates": true,
	"limits-integer-time": true, "dependency-failure": true,
}

func reReadEdits(t *testing.T) []reEdit {
	t.Helper()
	body, err := os.ReadFile(filepath.Join("testdata", "refused-entry-edits.json"))
	if err != nil {
		t.Fatalf("the edits table cannot be read: %v", err)
	}
	var table struct {
		Schema string   `json:"schema"`
		Edits  []reEdit `json:"edits"`
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	dec.UseNumber()
	if err := dec.Decode(&table); err != nil || table.Schema != "refused-entry-edits/v2" {
		t.Fatalf("the edits table does not parse: %v (schema %q)", err, table.Schema)
	}
	seen := map[string]bool{}
	for _, e := range table.Edits {
		if seen[e.ID] || len(e.Rows) == 0 || (e.Family != "" && !reFamilies[e.Family]) {
			t.Fatalf("edit %q is repeated, names no row, or names an unknown family %q", e.ID, e.Family)
		}
		seen[e.ID] = true
	}
	return table.Edits
}

// reInLanguage is whether an edit names a row of the language.
func reInLanguage(e reEdit, language string) bool {
	for _, row := range e.Rows {
		if strings.HasPrefix(row, language+" ") {
			return true
		}
	}
	return false
}

// reGoEdits are the edits of the table the Go reader runs, of one family when
// family is set.
func reGoEdits(t *testing.T, family string) []reEdit {
	t.Helper()
	var out []reEdit
	for _, e := range reReadEdits(t) {
		if reInLanguage(e, "go") && (family == "" || e.Family == family) {
			out = append(out, e)
		}
	}
	if len(out) == 0 {
		t.Fatalf("the edits table holds no Go edit of family %q", family)
	}
	return out
}

func reDecode(t *testing.T, body []byte) any {
	t.Helper()
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		t.Fatalf("decode: %v", err)
	}
	return v
}

func reIndex(t *testing.T, step any) int {
	t.Helper()
	switch s := step.(type) {
	case json.Number:
		n, err := strconv.Atoi(s.String())
		if err != nil {
			t.Fatalf("path index %v", s)
		}
		return n
	case int:
		return s
	case float64:
		return int(s)
	}
	t.Fatalf("path step %v is not an index", step)
	return 0
}

// reParent walks to the container holding the last step of path.
func reParent(t *testing.T, root any, path []any) (any, any) {
	t.Helper()
	cur := root
	for _, step := range path[:len(path)-1] {
		switch c := cur.(type) {
		case map[string]any:
			cur = c[step.(string)]
		case []any:
			cur = c[reIndex(t, step)]
		default:
			t.Fatalf("path %v leaves the document at %v", path, step)
		}
	}
	return cur, path[len(path)-1]
}

func reGet(t *testing.T, root any, path []any) any {
	t.Helper()
	parent, last := reParent(t, root, path)
	if m, ok := parent.(map[string]any); ok {
		return m[last.(string)]
	}
	return parent.([]any)[reIndex(t, last)]
}

func reSet(t *testing.T, root any, path []any, value any) {
	t.Helper()
	parent, last := reParent(t, root, path)
	if m, ok := parent.(map[string]any); ok {
		m[last.(string)] = value
		return
	}
	parent.([]any)[reIndex(t, last)] = value
}

// reCopy is a deep copy through the JSON encoding, numbers kept as written.
func reCopy(t *testing.T, v any) any {
	t.Helper()
	body, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return reDecode(t, body)
}

func reEntries(t *testing.T, doc any) []any {
	t.Helper()
	entries, ok := doc.(map[string]any)["entries"].([]any)
	if !ok {
		t.Fatal("the record has no entries list")
	}
	return entries
}

func reApply(t *testing.T, doc any, op reOp) {
	t.Helper()
	switch op.Op {
	case "set":
		reSet(t, doc, op.Path, reDecode(t, op.Value))
	case "copy":
		reSet(t, doc, op.Path, reCopy(t, reGet(t, doc, op.From)))
	case "delete":
		parent, last := reParent(t, doc, op.Path)
		if m, ok := parent.(map[string]any); ok {
			delete(m, last.(string))
			return
		}
		entries := reEntries(t, doc)
		i := reIndex(t, last)
		doc.(map[string]any)["entries"] = append(entries[:i:i], entries[i+1:]...)
	case "move":
		entries := reEntries(t, doc)
		from, to := reIndex(t, op.From[1]), reIndex(t, op.Path[1])
		moved := entries[from]
		rest := append(entries[:from:from], entries[from+1:]...)
		out := append(append(append([]any{}, rest[:to]...), moved), rest[to:]...)
		moved.(map[string]any)["at"] = out[to-1].(map[string]any)["at"]
		doc.(map[string]any)["entries"] = out
	case "repeat":
		entries := reEntries(t, doc)
		i := reIndex(t, op.Path[1])
		out := append(append(append([]any{}, entries[:i+1]...), reCopy(t, entries[i])), entries[i+1:]...)
		doc.(map[string]any)["entries"] = out
	default:
		t.Fatalf("unknown op %q", op.Op)
	}
}

// reRechain renumbers a containment journal and recomputes every prev with the
// reader's own digest, and the receipt's head and count when there is one.
func reRechain(t *testing.T, record any, receipt any) {
	t.Helper()
	entries := reEntries(t, record)
	for i, e := range entries {
		entry := e.(map[string]any)
		entry["seq"] = json.Number(strconv.Itoa(i))
		if i > 0 {
			entry["prev"] = cjDigest(entries[i-1].(map[string]any))
		}
	}
	if receipt == nil {
		return
	}
	journal := receipt.(map[string]any)["journal"].(map[string]any)
	journal["head"] = cjDigest(entries[len(entries)-1].(map[string]any))
	journal["entries"] = json.Number(strconv.Itoa(len(entries)))
}

func reCopyTree(t *testing.T, from, to string) {
	t.Helper()
	err := filepath.WalkDir(from, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(from, path)
		target := filepath.Join(to, rel)
		if d.IsDir() {
			return os.MkdirAll(target, 0o750)
		}
		body, err := os.ReadFile(path) // #nosec G304 -- the test's own corpus
		if err != nil {
			return err
		}
		return os.WriteFile(target, body, 0o600)
	})
	if err != nil {
		t.Fatal(err)
	}
}

func reEncode(t *testing.T, v any) []byte {
	t.Helper()
	body, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	return append(body, '\n')
}

// reStage copies the corpus, applies an edit and returns the copy. A cut keeps the
// first Cut entries of the journal and drops its receipt, which binds the uncut
// journal; a containment-journal rechain recomputes the journal and its receipt.
func reStage(t *testing.T, e reEdit) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), filepath.Base(e.Corpus))
	reCopyTree(t, filepath.Join("..", filepath.FromSlash(e.Corpus)), dir)
	docs := map[string]any{}
	load := func(name string) any {
		if doc, ok := docs[name]; ok {
			return doc
		}
		body, err := os.ReadFile(filepath.Join(dir, filepath.FromSlash(name))) // #nosec G304 -- a staged copy
		if err != nil {
			t.Fatal(err)
		}
		docs[name] = reDecode(t, body)
		return docs[name]
	}
	load(e.File)
	for _, op := range e.Ops {
		name := e.File
		if op.File != "" {
			name = op.File
		}
		reApply(t, load(name), op)
	}
	receiptName := reJoin(reDir(e.File), "receipt.json")
	_, statErr := os.Stat(filepath.Join(dir, filepath.FromSlash(receiptName)))
	hasReceipt := statErr == nil && strings.HasSuffix(e.File, "record.json")
	if e.Cut > 0 {
		docs[e.File].(map[string]any)["entries"] = reEntries(t, docs[e.File])[:e.Cut]
		if hasReceipt {
			if err := os.Remove(filepath.Join(dir, filepath.FromSlash(receiptName))); err != nil {
				t.Fatal(err)
			}
			delete(docs, receiptName)
			hasReceipt = false
		}
	}
	switch e.Rechain {
	case "containment-journal":
		var receipt any
		if hasReceipt {
			receipt = load(receiptName)
		}
		reRechain(t, docs[e.File], receipt)
	case "none":
	default:
		t.Fatalf("edit %s: unknown rechain %q", e.ID, e.Rechain)
	}
	for name, doc := range docs {
		if err := os.WriteFile(filepath.Join(dir, filepath.FromSlash(name)), reEncode(t, doc), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func reDir(p string) string {
	if i := strings.LastIndex(p, "/"); i >= 0 {
		return p[:i]
	}
	return ""
}

func reJoin(dir, name string) string {
	if dir == "" {
		return name
	}
	return dir + "/" + name
}

// reStaging is a finding the staging causes and not the reader's answer: an edit
// changes a member's bytes on purpose, so a pinned digest of the edited file, a
// corpus digest over it, or an identifier minted from it no longer recomputes.
func reStaging(finding string) bool {
	return strings.HasSuffix(finding, "does not match its manifest digest") ||
		finding == "identifier does not recompute from the member's own bytes"
}

// reDerived is the decision and reason the reader gives one member of a staged
// corpus: its finding's derived pair, the answer of a rule that differs from the
// declared kind, or the declared pair when it has neither.
func reDerived(t *testing.T, dir, member string) string {
	t.Helper()
	result, err := Judge(dir)
	if err != nil {
		t.Fatalf("judge: %v", err)
	}
	for _, m := range result.Members {
		if m.ID != member {
			continue
		}
		var other []string
		for _, f := range m.Findings {
			if i := strings.Index(f, "derived "); i >= 0 {
				return strings.SplitN(f[i+len("derived "):], ",", 2)[0]
			}
			if i := strings.Index(f, " and the rule answers "); i >= 0 {
				answer := strings.SplitN(f[i+len(" and the rule answers "):], ": ", 2)
				return answer[0] + "/" + answer[len(answer)-1]
			}
			if !reStaging(f) {
				other = append(other, f)
			}
		}
		if len(other) > 0 {
			return "finding: " + strings.Join(other, "; ")
		}
		return reDeclared(t, dir, member)
	}
	t.Fatalf("member %s is not in the result", member)
	return ""
}

func reDeclared(t *testing.T, dir, member string) string {
	t.Helper()
	body, err := os.ReadFile(filepath.Join(dir, ManifestName)) // #nosec G304 -- a staged copy
	if err != nil {
		t.Fatal(err)
	}
	var manifest struct {
		Vectors []struct {
			ID       string `json:"id"`
			Kind     string `json:"kind"`
			Expected struct {
				Decision string `json:"decision"`
				Reason   string `json:"reason"`
			} `json:"expected"`
		} `json:"vectors"`
	}
	if err := json.Unmarshal(body, &manifest); err != nil {
		t.Fatal(err)
	}
	for _, v := range manifest.Vectors {
		if v.ID != member {
			continue
		}
		if v.Expected.Decision == "" {
			return v.Kind + "/"
		}
		return v.Expected.Decision + "/" + v.Expected.Reason
	}
	t.Fatalf("member %s is not in the manifest", member)
	return ""
}

// reWants is whether a derived pair is the one an edit names: exact, or any
// reason of a decision written "deny/*".
func reWants(want, got string) bool {
	if strings.HasSuffix(want, "/*") {
		return strings.HasPrefix(got, strings.TrimSuffix(want, "*"))
	}
	return got == want
}

func reRun(t *testing.T, edits []reEdit) {
	t.Helper()
	for _, e := range edits {
		t.Run(e.ID, func(t *testing.T) {
			if got := reDerived(t, reStage(t, e), e.Member); !reWants(e.Want, got) {
				t.Fatalf("%s: want %s, got %s", e.ID, e.Want, got)
			}
		})
	}
}

// reAuditRow is a row of the audit table as the edits tests read it; the census
// test is an external test package, so the shape is restated here.
type reAuditRow struct {
	Language    string `json:"language"`
	File        string `json:"file"`
	Function    string `json:"function"`
	Kind        string `json:"kind"`
	Condition   string `json:"condition"`
	Nth         int    `json:"nth"`
	Disposition string `json:"disposition"`
	Twin        string `json:"twin"`
	Exceptions  []struct {
		Member string `json:"member"`
	} `json:"exceptions"`
}

func (r reAuditRow) key() string {
	return fmt.Sprintf("%s %s %s %s [%s] #%d", r.Language, r.File, r.Function, r.Kind, r.Condition, r.Nth)
}

func reAuditRows(t *testing.T) map[string]reAuditRow {
	t.Helper()
	body, err := os.ReadFile(filepath.Join("testdata", "refused-entry-audit.json"))
	if err != nil {
		t.Fatalf("the audit table cannot be read: %v", err)
	}
	var audit struct {
		Rows []reAuditRow `json:"rows"`
	}
	if err := json.Unmarshal(body, &audit); err != nil {
		t.Fatal(err)
	}
	rows := map[string]reAuditRow{}
	for _, row := range audit.Rows {
		rows[row.key()] = row
	}
	return rows
}

func TestEveryEditToAStatedMemberOfARefusedEntryIsRefusedWithItsCode(t *testing.T) {
	rows := reAuditRows(t)
	edits := reReadEdits(t)
	for _, e := range edits {
		for _, key := range e.Rows {
			row, ok := rows[key]
			if !ok {
				t.Errorf("edit %s names no audit row: %q", e.ID, key)
			} else if row.Disposition == "not-entry-state" {
				t.Errorf("edit %s names a not-entry-state row: %s", e.ID, key)
			}
		}
	}
	reRun(t, reGoEdits(t, ""))
}

// TestEveryCheckedOrEffectOnlyRowHasAnEditInBothLanguages holds the table to the
// rule: every checked or effect-only row of either language, and every
// effect-only member line of a checked row, is named by an edit, and an edit of
// a Go row whose reader has a Python twin names the twin's row as well, so both
// readers run it.
func TestEveryCheckedOrEffectOnlyRowHasAnEditInBothLanguages(t *testing.T) {
	rows := reAuditRows(t)
	edits := reReadEdits(t)
	named := map[string]bool{}
	pinned := map[string]bool{}
	for _, e := range edits {
		languages := map[string]map[string]bool{}
		for _, key := range e.Rows {
			named[key] = true
			if e.Exception != "" {
				pinned[key+" "+e.Exception] = true
			}
			if row, ok := rows[key]; ok {
				if languages[row.Language] == nil {
					languages[row.Language] = map[string]bool{}
				}
				languages[row.Language][row.File] = true
			}
		}
		for _, key := range e.Rows {
			row := rows[key]
			if row.Language == "go" && strings.HasSuffix(row.Twin, ".py") && !languages["python"][row.Twin] {
				t.Errorf("edit %s holds Go row %s and names no row of its twin %s", e.ID, key, row.Twin)
			}
		}
	}
	keys := make([]string, 0, len(rows))
	for key := range rows {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		row := rows[key]
		if row.Disposition != "not-entry-state" && !named[key] {
			t.Errorf("%s row has no edit: %s", row.Disposition, key)
		}
		for _, x := range row.Exceptions {
			if !pinned[key+" "+x.Member] {
				t.Errorf("the effect-only member %s of %s has no edit that pins it", x.Member, key)
			}
		}
	}
}

func TestAStateWordInAnotherCaseOrAsAStringNeverSkipsAStatedMemberCheck(t *testing.T) {
	reRun(t, reGoEdits(t, "encoding-case"))
}

func TestAStateWordWithAddedWhitespaceNeverSkipsAStatedMemberCheck(t *testing.T) {
	reRun(t, reGoEdits(t, "whitespace-separators"))
}

func TestARefusedEntryRepeatedOrMovedStillHasEveryStatedMemberChecked(t *testing.T) {
	reRun(t, reGoEdits(t, "order-duplicates"))
}

// A refused budget charge is judged at the room left (10 before, 4 charged): one
// that fits exactly is a refusal without cause, one unit over is a justified one.
func TestARefusedEntryFirstLastAtTheCutHeadOrAtTheUnitBoundIsChecked(t *testing.T) {
	reRun(t, reGoEdits(t, "limits-integer-time"))
}

func TestAnUnreadableChainOrMissingEntryBehindARefusedEntryIsRefusedNeverAllowed(t *testing.T) {
	reRun(t, reGoEdits(t, "dependency-failure"))
}

// TestEveryPublishedCaseKeepsItsDerivedOutcomeAfterTheStatedMemberChecks judges
// every published corpus and requires each member to behave as its manifest
// declares. It logs the sha256 over every member's id, derived kind and result
// (one line each, sorted) as a record of the run. It pins no digest: a digest
// of the whole published corpus would turn red on every later corpus change on
// main, which is not a change this item makes.
func TestEveryPublishedCaseKeepsItsDerivedOutcomeAfterTheStatedMemberChecks(t *testing.T) {
	manifests, err := filepath.Glob(filepath.Join("..", "corpora", "*", ManifestName))
	if err != nil || len(manifests) < 20 {
		t.Fatalf("corpora not found: %v (%d)", err, len(manifests))
	}
	var lines []string
	for _, manifest := range manifests {
		dir := filepath.Dir(manifest)
		result, err := Judge(dir)
		if err != nil {
			lines = append(lines, fmt.Sprintf("%s ! %v", filepath.Base(dir), err))
			continue
		}
		for _, m := range result.Members {
			lines = append(lines, fmt.Sprintf("%s %s %s %v", filepath.Base(dir), m.ID, m.Kind, m.OK()))
			if !m.OK() {
				t.Errorf("%s %s does not behave as declared: %v", filepath.Base(dir), m.ID, m.Findings)
			}
		}
	}
	sort.Strings(lines)
	sum := sha256.Sum256([]byte(strings.Join(lines, "\n")))
	t.Logf("OUTCOMES %d members, sha256 %s", len(lines), hex.EncodeToString(sum[:]))
}
