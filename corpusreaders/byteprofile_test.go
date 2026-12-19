package corpusreaders

// The Go rail of testdata/reader-byte-probes.json: the parser profile accepts
// or refuses each document, and the owner-checks and identity-binding readers
// give each probe the outcome the table states. tests/test_reader_byte_profile.py
// holds the Python rail to the same table.

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"unicode/utf16"
)

type bpSegments []json.RawMessage

type bpEdit struct {
	Op   string     `json:"op"`
	File string     `json:"file"`
	Old  string     `json:"old"`
	New  bpSegments `json:"new"`
	BOM  bool       `json:"bom"`
}

type bpProbe struct {
	Name   string   `json:"name"`
	Suite  string   `json:"suite"`
	Base   string   `json:"base"`
	Edits  []bpEdit `json:"edits"`
	Expect string   `json:"expect"`
}

type bpTable struct {
	About   string `json:"about"`
	Profile struct {
		MaxDepth         int `json:"maxDepth"`
		MaxIntegerDigits int `json:"maxIntegerDigits"`
	} `json:"profile"`
	Documents []struct {
		Name   string     `json:"name"`
		Bytes  bpSegments `json:"bytes"`
		Accept bool       `json:"accept"`
	} `json:"documents"`
	Probes         []bpProbe `json:"probes"`
	InstantPattern string    `json:"instantPattern"`
	Instants       []struct {
		Text      string `json:"text"`
		Accept    bool   `json:"accept"`
		UTCMicros *int64 `json:"utcMicros"`
	} `json:"instants"`
	Ed25519Keys []struct {
		Name   string `json:"name"`
		Hex    string `json:"hex"`
		Accept bool   `json:"accept"`
	} `json:"ed25519Keys"`
	JWKKeys []struct {
		Name   string         `json:"name"`
		Method map[string]any `json:"method"`
		Accept bool           `json:"accept"`
	} `json:"jwkKeys"`
}

func bpLoad(t *testing.T) bpTable {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", "reader-byte-probes.json"))
	if err != nil {
		t.Fatal(err)
	}
	var table bpTable
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&table); err != nil {
		t.Fatal(err)
	}
	if len(table.Documents) == 0 || len(table.Probes) == 0 || len(table.Instants) == 0 ||
		len(table.Ed25519Keys) == 0 || len(table.JWKKeys) == 0 || table.InstantPattern == "" {
		t.Fatal("a section of the table is empty, so the rail would hold the readers to nothing")
	}
	return table
}

// bpBytes builds the bytes a list of segments names.
func bpBytes(t *testing.T, segments bpSegments) []byte {
	t.Helper()
	var out bytes.Buffer
	for _, raw := range segments {
		var text string
		if json.Unmarshal(raw, &text) == nil {
			out.WriteString(text)
			continue
		}
		var seg struct {
			Hex    *string `json:"hex"`
			Repeat *string `json:"repeat"`
			Times  int     `json:"times"`
			Nest   *int    `json:"nest"`
		}
		if err := json.Unmarshal(raw, &seg); err != nil {
			t.Fatalf("segment %s: %v", raw, err)
		}
		switch {
		case seg.Hex != nil:
			b, err := hex.DecodeString(*seg.Hex)
			if err != nil {
				t.Fatal(err)
			}
			out.Write(b)
		case seg.Repeat != nil:
			out.WriteString(strings.Repeat(*seg.Repeat, seg.Times))
		case seg.Nest != nil:
			out.WriteString(strings.Repeat("[", *seg.Nest) + strings.Repeat("]", *seg.Nest))
		default:
			t.Fatalf("segment %s names no kind", raw)
		}
	}
	return out.Bytes()
}

func bpUTF16LE(body []byte, bom bool) []byte {
	var out []byte
	if bom {
		out = append(out, 0xff, 0xfe)
	}
	for _, unit := range utf16.Encode([]rune(string(body))) {
		out = append(out, byte(unit), byte(unit>>8))
	}
	return out
}

// bpApply copies the base case into a new directory and applies the edits.
func bpApply(t *testing.T, p bpProbe) string {
	t.Helper()
	corpus := map[string]string{
		"owner-checks/v1":               "vectors-owner-checks",
		"agent-did-identity-binding/v1": "vectors-identity-binding",
	}[p.Suite]
	if corpus == "" {
		t.Fatalf("%s: unknown suite %q", p.Name, p.Suite)
	}
	src := filepath.Join("..", "corpora", corpus, "cases", p.Base)
	dir := t.TempDir()
	entries, err := os.ReadDir(src)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		body, err := os.ReadFile(filepath.Join(src, e.Name()))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, e.Name()), body, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	read := func(name string) []byte {
		body, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		return body
	}
	write := func(name string, body []byte) {
		if err := os.WriteFile(filepath.Join(dir, name), body, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for _, e := range p.Edits {
		switch e.Op {
		case "replace":
			body := read(e.File)
			if !bytes.Contains(body, []byte(e.Old)) {
				t.Fatalf("%s: %q is not in %s", p.Name, e.Old, e.File)
			}
			write(e.File, bytes.Replace(body, []byte(e.Old), bpBytes(t, e.New), 1))
		case "prepend":
			write(e.File, append(bpBytes(t, e.New), read(e.File)...))
		case "append":
			write(e.File, append(read(e.File), bpBytes(t, e.New)...))
		case "member":
			body := read(e.File)
			at := bytes.IndexByte(body, '{') + 1
			out := append(append([]byte{}, body[:at]...), bpBytes(t, e.New)...)
			write(e.File, append(append(out, ','), body[at:]...))
		case "utf16le":
			write(e.File, bpUTF16LE(read(e.File), e.BOM))
		case "payload-member":
			body := read(e.File)
			const key = `"payload": "`
			start := bytes.Index(body, []byte(key)) + len(key)
			end := start + bytes.IndexByte(body[start:], '"')
			payload, err := base64.StdEncoding.DecodeString(string(body[start:end]))
			if err != nil {
				t.Fatal(err)
			}
			at := bytes.IndexByte(payload, '{') + 1
			edited := append(append([]byte{}, payload[:at]...), bpBytes(t, e.New)...)
			edited = append(append(edited, ','), payload[at:]...)
			encoded := base64.StdEncoding.EncodeToString(edited)
			write(e.File, append(append(append([]byte{}, body[:start]...), encoded...), body[end:]...))
		case "repin":
			base, err := os.ReadFile(filepath.Join(src, "owner-block.json"))
			if err != nil {
				t.Fatal(err)
			}
			write("case.json", bytes.Replace(read("case.json"), []byte(sha(base)),
				[]byte(sha(read("owner-block.json"))), 1))
		default:
			t.Fatalf("%s: unknown op %q", p.Name, e.Op)
		}
	}
	return dir
}

// bpOutcome is the Go reader's answer for one probe directory: decision/reason
// and every per-kind or per-check status, or "invalid".
func bpOutcome(suite, dir string) (string, map[string]string) {
	if suite == "owner-checks/v1" {
		d, kinds, err := ocJudge(dir)
		if err != nil {
			return "invalid", nil
		}
		return d.Decision + "/" + d.Reason, kinds
	}
	c, err := ibLoad(dir)
	if err != nil {
		return "invalid", nil
	}
	statuses := c.statuses()
	d := ibDecide(statuses)
	return d.Decision + "/" + d.Reason, statuses
}

func TestReaderByteProfileConstants(t *testing.T) {
	table := bpLoad(t)
	if table.Profile.MaxDepth != profileMaxDepth || table.Profile.MaxIntegerDigits != profileMaxIntegerDigits {
		t.Fatalf("the table states depth %d and %d digits, the parser holds %d and %d",
			table.Profile.MaxDepth, table.Profile.MaxIntegerDigits, profileMaxDepth, profileMaxIntegerDigits)
	}
}

func TestReaderByteProfileDocuments(t *testing.T) {
	for _, doc := range bpLoad(t).Documents {
		_, err := decodeProfiled(bpBytes(t, doc.Bytes))
		if accepted := err == nil; accepted != doc.Accept {
			t.Errorf("%s: accepted %t, the table states %t (%v)", doc.Name, accepted, doc.Accept, err)
		}
	}
}

func TestReaderByteProfileProbes(t *testing.T) {
	for _, p := range bpLoad(t).Probes {
		got, _ := bpOutcome(p.Suite, bpApply(t, p))
		if got != p.Expect {
			t.Errorf("%s (%s): got %s, the table states %s", p.Name, p.Suite, got, p.Expect)
		}
	}
}

// The instant profile is one string on both rails: the Go reader compiles the
// pattern the table states, and the Python test asserts the same of
// identitybinding.INSTANT_PATTERN.
func TestReaderByteProfileInstantPattern(t *testing.T) {
	if got, want := ibInstant.String(), bpLoad(t).InstantPattern; got != want {
		t.Fatalf("ibInstant is %q, the table states %q", got, want)
	}
}

// Each instant row is accepted or refused as the table states, and an accepted
// one parses to the UTC instant the table states, so the two rails cannot read
// one text as two times.
func TestReaderByteProfileInstants(t *testing.T) {
	for _, row := range bpLoad(t).Instants {
		parsed, err := ibParseInstant(row.Text, "instant")
		if accepted := err == nil; accepted != row.Accept {
			t.Errorf("%q: accepted %t, the table states %t (%v)", row.Text, accepted, row.Accept, err)
			continue
		}
		if row.Accept && (row.UTCMicros == nil || parsed.UnixMicro() != *row.UTCMicros) {
			t.Errorf("%q: parsed to %d microseconds, the table states %v", row.Text, parsed.UnixMicro(), row.UTCMicros)
		}
	}
}

// Each key row is accepted or refused by the encoding rule as the table states.
func TestReaderByteProfileEd25519Keys(t *testing.T) {
	for _, row := range bpLoad(t).Ed25519Keys {
		key, err := hex.DecodeString(row.Hex)
		if err != nil {
			t.Fatalf("%s: %v", row.Name, err)
		}
		if got := ed25519KeyAcceptable(key); got != row.Accept {
			t.Errorf("%s: accepted %t, the table states %t", row.Name, got, row.Accept)
		}
	}
}

// A JWK x is a JSON string: any other value names no key, as the table states.
func TestReaderByteProfileJWKKeys(t *testing.T) {
	for _, row := range bpLoad(t).JWKKeys {
		if got := ibPublicKey(row.Method) != nil; got != row.Accept {
			t.Errorf("%s: names a key %t, the table states %t", row.Name, got, row.Accept)
		}
	}
}

// The permutation property: listing a committed history in another order moves
// no outcome and no check status.
func TestIdentityBindingHistoryOrderDecidesNothing(t *testing.T) {
	root := filepath.Join("..", "corpora", "vectors-identity-binding", "cases")
	members, err := os.ReadDir(root)
	if err != nil {
		t.Fatal(err)
	}
	permuted := 0
	for _, member := range members {
		probe := bpProbe{Name: member.Name(), Suite: "agent-did-identity-binding/v1", Base: member.Name()}
		dir := bpApply(t, probe)
		want, wantStatuses := bpOutcome(probe.Suite, dir)
		files, err := filepath.Glob(filepath.Join(dir, "did-*.json"))
		if err != nil {
			t.Fatal(err)
		}
		changed := false
		for _, file := range files {
			body, err := os.ReadFile(file) // #nosec G304 -- a test reading its own copy
			if err != nil {
				t.Fatal(err)
			}
			var fixture map[string]any
			if err := json.Unmarshal(body, &fixture); err != nil {
				t.Fatal(err)
			}
			versions, _ := fixture["versions"].([]any)
			if len(versions) < 2 {
				continue
			}
			slices.Reverse(versions)
			out, err := json.Marshal(fixture)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(file, out, 0o600); err != nil {
				t.Fatal(err)
			}
			changed = true
		}
		if !changed {
			continue
		}
		permuted++
		got, gotStatuses := bpOutcome(probe.Suite, dir)
		if got != want || !maps.Equal(gotStatuses, wantStatuses) {
			t.Errorf("%s: listed in reverse it gives %s %v, in order %s %v", member.Name(), got, gotStatuses, want, wantStatuses)
		}
	}
	if permuted < 5 {
		t.Fatalf("only %d members carry a history of two or more versions", permuted)
	}
}
