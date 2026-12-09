package corpusreaders

// Every member a refused, withheld, dropped, denied, suppressed or blocked entry
// states is checked as it is on an entry that took effect, except an effect only
// a run produces; each exception is an effect-only row of
// testdata/refused-entry-audit.json. The edits of testdata/refused-entry-edits.json
// set one stated member of such an entry to a false value, recompute the hash
// chain with the reader's own digest, and require the code the reader gives; the
// Python twin test reads the same table. The tests below add the attack forms:
// a state word in another case or with added whitespace, a refused entry repeated
// or moved, at the edges of the journal, and behind an unreadable chain.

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
// or repeat (a copy of the entry at Path inserted after it).
type reOp struct {
	Op    string          `json:"op"`
	Path  []any           `json:"path"`
	From  []any           `json:"from,omitempty"`
	Value json.RawMessage `json:"value,omitempty"`
}

// reEdit is one row of testdata/refused-entry-edits.json.
type reEdit struct {
	ID      string `json:"id"`
	Row     string `json:"row"`
	Corpus  string `json:"corpus"`
	Member  string `json:"member"`
	File    string `json:"file"`
	Ops     []reOp `json:"ops"`
	Rechain string `json:"rechain"`
	Cut     int    `json:"cut,omitempty"`
	Want    string `json:"want"`
	Twin    string `json:"twin"`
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
	if err := dec.Decode(&table); err != nil || table.Schema != "refused-entry-edits/v1" {
		t.Fatalf("the edits table does not parse: %v (schema %q)", err, table.Schema)
	}
	return table.Edits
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

// reStage copies the corpus, applies an edit to one member and returns the copy.
func reStage(t *testing.T, e reEdit) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), e.Corpus)
	reCopyTree(t, filepath.Join("..", "corpora", e.Corpus), dir)
	member := filepath.Join(dir, "cases", e.Member)
	read := func(name string) any {
		body, err := os.ReadFile(filepath.Join(member, name)) // #nosec G304 -- a staged copy
		if err != nil {
			t.Fatal(err)
		}
		return reDecode(t, body)
	}
	doc := read(e.File)
	for _, op := range e.Ops {
		reApply(t, doc, op)
	}
	var receipt any
	receiptPath := filepath.Join(member, "receipt.json")
	if e.Cut > 0 {
		doc.(map[string]any)["entries"] = reEntries(t, doc)[:e.Cut]
		// The receipt binds the uncut journal; the cut journal is judged without it.
		if err := os.Remove(receiptPath); err != nil && !os.IsNotExist(err) {
			t.Fatal(err)
		}
	} else if _, err := os.Stat(receiptPath); err == nil && e.File == "record.json" {
		receipt = read("receipt.json")
	}
	switch e.Rechain {
	case "containment-journal":
		reRechain(t, doc, receipt)
	case "none":
	default:
		t.Fatalf("edit %s: unknown rechain %q", e.ID, e.Rechain)
	}
	if err := os.WriteFile(filepath.Join(member, e.File), reEncode(t, doc), 0o600); err != nil {
		t.Fatal(err)
	}
	if receipt != nil {
		if err := os.WriteFile(receiptPath, reEncode(t, receipt), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

// reDerived is the decision and reason the reader gives one member of a staged
// corpus: its finding's derived pair, or the declared pair when it has none.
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
		// The edit changes a member's bytes on purpose, so the manifest's pinned
		// digest of the edited file no longer matches; that finding is the staging,
		// not the reader's answer.
		var other []string
		for _, f := range m.Findings {
			if i := strings.Index(f, "derived "); i >= 0 {
				return strings.SplitN(f[i+len("derived "):], ",", 2)[0]
			}
			if !strings.HasSuffix(f, "does not match its manifest digest") {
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
		if v.ID == member {
			return v.Expected.Decision + "/" + v.Expected.Reason
		}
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

const (
	reCorpus   = "vectors-containment-journal"
	reReadBack = "allow-write-attributed-and-read-back"
	reZero     = `"sha256:0000000000000000000000000000000000000000000000000000000000000000"`
)

// reJournal is an edit of the read-back journal: entry 2 is a refused write,
// entry 4 a refused read naming the write of entry 1.
func reJournal(id, want string, ops ...reOp) reEdit {
	return reEdit{ID: id, Corpus: reCorpus, Member: reReadBack, File: "record.json", Ops: ops,
		Rechain: "containment-journal", Want: want}
}

func reSetOp(value string, path ...any) reOp {
	return reOp{Op: "set", Path: path, Value: json.RawMessage(value)}
}

func TestEveryEditToAStatedMemberOfARefusedEntryIsRefusedWithItsCode(t *testing.T) {
	edits := reReadEdits(t)
	if len(edits) == 0 {
		t.Fatal("the edits table is empty")
	}
	rows := map[string]rsAuditRow{}
	for _, row := range reAuditRows(t) {
		rows[row.rsBranch.String()] = row
	}
	covered := map[string]bool{}
	for _, e := range edits {
		row, ok := rows[e.Row]
		if !ok {
			t.Errorf("edit %s names no audit row: %q", e.ID, e.Row)
		} else if row.Disposition == "not-entry-state" {
			t.Errorf("edit %s names a not-entry-state row", e.ID)
		}
		covered[e.Row] = true
	}
	for key, row := range rows {
		if row.Language == "go" && row.Disposition == "checked" && !covered[key] {
			t.Errorf("checked audit row %s has no edit", key)
		}
	}
	reRun(t, edits)
}

func reAuditRows(t *testing.T) []rsAuditRow {
	t.Helper()
	body, err := os.ReadFile(filepath.Join("testdata", "refused-entry-audit.json"))
	if err != nil {
		t.Fatalf("the audit table cannot be read: %v", err)
	}
	var audit struct {
		Rows []rsAuditRow `json:"rows"`
	}
	if err := json.Unmarshal(body, &audit); err != nil {
		t.Fatal(err)
	}
	return audit.Rows
}

// rsAuditRow mirrors the census test's row; the census test is an external
// test package, so the shape is restated here for the edits test to read.
type rsAuditRow struct {
	rsBranch
	Disposition string `json:"disposition"`
}

type rsBranch struct {
	Language  string `json:"language"`
	File      string `json:"file"`
	Function  string `json:"function"`
	Kind      string `json:"kind"`
	Condition string `json:"condition"`
	Nth       int    `json:"nth"`
}

func (b rsBranch) String() string {
	return fmt.Sprintf("%s %s %s %s [%s] #%d", b.Language, b.File, b.Function, b.Kind, b.Condition, b.Nth)
}

func TestAStateWordInAnotherCaseOrAsAStringNeverSkipsAStatedMemberCheck(t *testing.T) {
	reRun(t, []reEdit{
		reJournal("refused-as-string", "deny/record_malformed", reSetOp(`"true"`, "entries", 2, "refused")),
		reJournal("refused-as-capital-string", "deny/record_malformed", reSetOp(`"True"`, "entries", 4, "refused")),
		reJournal("refused-as-number", "deny/record_malformed", reSetOp(`1`, "entries", 4, "refused")),
		reJournal("refused-member-in-capitals", "deny/record_malformed",
			reOp{Op: "delete", Path: []any{"entries", 4, "refused"}}, reSetOp(`true`, "entries", 4, "REFUSED")),
		reJournal("refused-false-as-string", "deny/record_malformed", reSetOp(`"false"`, "entries", 3, "refused")),
	})
}

func TestAStateWordWithAddedWhitespaceNeverSkipsAStatedMemberCheck(t *testing.T) {
	reRun(t, []reEdit{
		reJournal("refused-key-trailing-space", "deny/record_malformed",
			reOp{Op: "delete", Path: []any{"entries", 4, "refused"}}, reSetOp(`true`, "entries", 4, "refused ")),
		reJournal("refused-key-added-beside", "deny/record_malformed", reSetOp(`true`, "entries", 3, " refused")),
	})
}

func TestARefusedEntryRepeatedOrMovedStillHasEveryStatedMemberChecked(t *testing.T) {
	reRun(t, []reEdit{
		reJournal("refused-read-repeated-names-another-writer", "deny/read_writer_mismatch",
			reOp{Op: "repeat", Path: []any{"entries", 4}}, reSetOp(`{"agent":"agent-d"}`, "entries", 5, "writer")),
		reJournal("refused-read-moved-before-the-write", "deny/read_value_unwritten",
			reOp{Op: "move", From: []any{"entries", 4}, Path: []any{"entries", 1}}),
		reJournal("refused-write-repeated-with-wrong-principals", "deny/write_principals_digest_mismatch",
			reOp{Op: "repeat", Path: []any{"entries", 2}},
			reOp{Op: "copy", From: []any{"entries", 1, "principals"}, Path: []any{"entries", 3, "principals"}}),
	})
}

func TestARefusedEntryFirstLastAtTheCutHeadOrAtTheUnitBoundIsChecked(t *testing.T) {
	head := reJournal("refused-read-at-the-cut-head", "deny/read_writer_mismatch",
		reSetOp(`{"agent":"agent-b"}`, "entries", 4, "writer"))
	head.Cut = 5
	first := reJournal("refused-write-first-after-topology", "deny/write_principals_digest_mismatch",
		reOp{Op: "move", From: []any{"entries", 2}, Path: []any{"entries", 1}},
		reOp{Op: "copy", From: []any{"entries", 2, "principals"}, Path: []any{"entries", 1, "principals"}})
	last := reJournal("refused-read-last-names-another-writer", "deny/read_writer_mismatch",
		reOp{Op: "move", From: []any{"entries", 4}, Path: []any{"entries", 6}},
		reSetOp(`{"agent":"agent-d"}`, "entries", 6, "writer"))
	lastKept := reJournal("refused-read-last-names-its-writer", "allow/*",
		reOp{Op: "move", From: []any{"entries", 4}, Path: []any{"entries", 6}})
	// A refused budget charge is judged at the room left (10 before, 4 charged): one
	// that fits exactly is a refusal without cause, one unit over is a justified one.
	atBound := reEdit{ID: "refused-charge-at-exactly-the-room", Corpus: "vectors-aggregate-accounting",
		Member: "fitting-request-refused", File: "record.json", Rechain: "none",
		Ops: []reOp{reSetOp(`6`, "decisions", 1, "units")}, Want: "deny/fitting_request_refused"}
	overBound := atBound
	overBound.ID = "refused-charge-one-over-the-room"
	overBound.Ops = []reOp{reSetOp(`7`, "decisions", 1, "units")}
	overBound.Want = "allow/*"
	reRun(t, []reEdit{head, first, last, lastKept, atBound, overBound})
}

func TestAnUnreadableChainOrMissingEntryBehindARefusedEntryIsRefusedNeverAllowed(t *testing.T) {
	broken := reJournal("refused-write-prev-broken", "deny/chain_broken", reSetOp(reZero, "entries", 2, "prev"))
	broken.Rechain = "none"
	unwritten := reJournal("refused-read-whose-write-is-gone", "deny/read_value_unwritten",
		reOp{Op: "delete", Path: []any{"entries", 1}})
	gap := reJournal("refused-read-seq-gap", "deny/chain_seq_gap", reSetOp(`9`, "entries", 4, "seq"))
	gap.Rechain = "none"
	receipt := reEdit{ID: "receipt-head-not-the-journal", Corpus: reCorpus, Member: reReadBack, File: "receipt.json",
		Ops: []reOp{reSetOp(reZero, "journal", "head")}, Rechain: "none", Want: "deny/*"}
	reRun(t, []reEdit{broken, unwritten, gap, receipt})
}

// reOutcomesDigest is sha256 over every published corpus member's id, derived
// kind and whether it behaved as declared, one line each, sorted, recorded on
// the base tree before any reader changed (4188 members at the base).
const reOutcomesDigest = "c10f11f7494207d2bfa73e8b9c42e76c8ae7a97c933a6fc7031d182b36a4ad7c"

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
	if got := hex.EncodeToString(sum[:]); got != reOutcomesDigest {
		t.Errorf("the derived outcomes of %d members are not the ones recorded at the base: %s", len(lines), got)
		t.Logf("OUTCOMES\n%s", strings.Join(lines, "\n"))
	}
}
