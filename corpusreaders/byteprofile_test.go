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
	"os"
	"path/filepath"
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
	Profile struct {
		MaxDepth         int `json:"maxDepth"`
		MaxIntegerDigits int `json:"maxIntegerDigits"`
	} `json:"profile"`
	Documents []struct {
		Name   string     `json:"name"`
		Bytes  bpSegments `json:"bytes"`
		Accept bool       `json:"accept"`
	} `json:"documents"`
	Probes []bpProbe `json:"probes"`
}

func bpLoad(t *testing.T) bpTable {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", "reader-byte-probes.json"))
	if err != nil {
		t.Fatal(err)
	}
	var table bpTable
	if err := json.Unmarshal(raw, &table); err != nil {
		t.Fatal(err)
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
