//go:build w42attack

package corpusreaders

// Attack tests of the W4-2 verifier: the Go readers against the Python readers as a
// differential over every corpus member and thousands of mutated members. The Python side
// (scripts/verify-w42-attack-gen.py) writes keys.jsonl, sigs.jsonl and records.jsonl into
// the directory named by AEV_W42_ATTACK; this test fails when that variable is unset, so a
// run that did not build the fixtures cannot pass. The file is built only under the tag
// w42attack, which the go job's attack step passes after it generates the fixtures, so the
// plain go test run neither needs the fixtures nor reads them. Records travel as hex, so the Go readers
// see exactly the bytes the Python readers judged, invalid UTF-8 and UTF-16 included, and
// each side judges them through its reader's own bytes-to-decision entry: hbDecideBytes,
// iaDecideBytes and deDecideBytes here, decide_bytes in Python. Neither side decodes a
// record itself, so a change to a reader's front end reaches both halves of the harness.

import (
	"bufio"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

// attackDir is the fixture directory; an unset variable fails the test, so no read
// ever falls back to the working directory.
func attackDir(t *testing.T) string {
	t.Helper()
	dir := os.Getenv("AEV_W42_ATTACK")
	if dir == "" {
		t.Fatal("AEV_W42_ATTACK is not set: the fixtures were not generated")
	}
	return dir
}

// attackLines calls each for every line of the fixture file name and fails the test
// when the file cannot be read to its end: a read error or an over-long line ends a
// scan early, and a comparison that silently stopped would read as agreement.
func attackLines(t *testing.T, name string, each func(line []byte)) {
	t.Helper()
	dir := attackDir(t)
	f, err := os.Open(filepath.Join(dir, name)) // #nosec G304 -- a test reading its own fixtures
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.Close() })
	s := bufio.NewScanner(f)
	s.Buffer(make([]byte, 1<<20), 1<<26)
	for s.Scan() {
		each(s.Bytes())
	}
	if err := s.Err(); err != nil {
		t.Fatalf("%s was not read to its end: %v", name, err)
	}
}

// attackHex is the bytes of a hex fixture field; a field that is not hex fails the test.
func attackHex(t *testing.T, field, value string) []byte {
	t.Helper()
	raw, err := hex.DecodeString(value)
	if err != nil {
		t.Fatalf("fixture field %s is not hex: %v", field, err)
	}
	return raw
}

func TestAttackPrimeOrderAgreesWithPython(t *testing.T) {
	n, bad := 0, 0
	attackLines(t, "keys.jsonl", func(line []byte) {
		var c struct {
			Hex *string `json:"hex"`
			Tag *string `json:"tag"`
			Ok  *bool   `json:"ok"`
		}
		if err := json.Unmarshal(line, &c); err != nil {
			t.Fatal(err)
		}
		if c.Hex == nil || c.Tag == nil || c.Ok == nil || *c.Tag == "" {
			t.Fatalf("a keys.jsonl line lacks a field: %.200s", line)
		}
		raw := attackHex(t, "hex", *c.Hex)
		n++
		if got := hbPrimeOrder(raw); got != *c.Ok {
			bad++
			if bad <= 20 {
				t.Errorf("key %s (%s): go %v, python %v", *c.Hex, *c.Tag, got, *c.Ok)
			}
		}
	})
	t.Logf("keys compared: %d, differences: %d", n, bad)
	if n < 500 || bad > 0 {
		t.Fatalf("compared %d keys, %d differ", n, bad)
	}
}

func TestAttackSignatureAgreesWithPython(t *testing.T) {
	n, bad := 0, 0
	attackLines(t, "sigs.jsonl", func(line []byte) {
		var c struct {
			Tag *string `json:"tag"`
			Key *string `json:"key"`
			Msg *string `json:"msg"`
			Sig *string `json:"sig"`
			Ok  *bool   `json:"ok"`
		}
		if err := json.Unmarshal(line, &c); err != nil {
			t.Fatal(err)
		}
		if c.Tag == nil || c.Key == nil || c.Msg == nil || c.Sig == nil || c.Ok == nil || *c.Tag == "" {
			t.Fatalf("a sigs.jsonl line lacks a field: %.200s", line)
		}
		key := attackHex(t, "key", *c.Key)
		msg := attackHex(t, "msg", *c.Msg)
		sig := attackHex(t, "sig", *c.Sig)
		n++
		got := len(key) == 32 && len(sig) == 64 && ed25519.Verify(ed25519.PublicKey(key), msg, sig)
		if got != *c.Ok {
			bad++
			t.Errorf("signature case %s: go %v, python %v", *c.Tag, got, *c.Ok)
		}
	})
	t.Logf("signatures compared: %d, differences: %d", n, bad)
	if n < 30 || bad > 0 {
		t.Fatalf("compared %d, %d differ", n, bad)
	}
}

// attackCase is one line of records.jsonl: a record's bytes as hex and Python's answer.
type attackCase struct{ Suite, Tag, Hex, Decision, Reason string }

// attackRecord decodes one line. Every field must be present and the suite, tag, hex
// body and decision must be non-empty: a damaged line that decoded to empty strings
// would otherwise compare an empty body against record_malformed and agree.
func attackRecord(t *testing.T, line []byte) attackCase {
	t.Helper()
	var raw struct {
		Suite    *string `json:"suite"`
		Tag      *string `json:"tag"`
		Hex      *string `json:"hex"`
		Decision *string `json:"decision"`
		Reason   *string `json:"reason"`
	}
	if err := json.Unmarshal(line, &raw); err != nil {
		t.Fatal(err)
	}
	if raw.Suite == nil || raw.Tag == nil || raw.Hex == nil || raw.Decision == nil || raw.Reason == nil {
		t.Fatalf("a records.jsonl line lacks a field: %.200s", line)
	}
	c := attackCase{*raw.Suite, *raw.Tag, *raw.Hex, *raw.Decision, *raw.Reason}
	if c.Suite == "" || c.Tag == "" || c.Hex == "" || c.Decision == "" || c.Reason == "" {
		t.Fatalf("a records.jsonl line has an empty field: %.200s", line)
	}
	if c.Suite != "hbc" && c.Suite != "ial" && c.Suite != "dne" {
		t.Fatalf("a records.jsonl line names an unknown suite: %.200s", line)
	}
	return c
}

// attackRecordCounts is records-count.json, the number of lines the generator wrote
// for each suite; the comparison must reach every one of them.
func attackRecordCounts(t *testing.T) map[string]int {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(attackDir(t), "records-count.json")) // #nosec G304 -- the test's own fixture
	if err != nil {
		t.Fatal(err)
	}
	var counts map[string]int
	if err := json.Unmarshal(b, &counts); err != nil {
		t.Fatal(err)
	}
	for _, suite := range []string{"hbc", "ial", "dne"} {
		if counts[suite] <= 0 {
			t.Fatalf("records-count.json gives no count for %s: %s", suite, b)
		}
	}
	return counts
}

// attackGo is the Go reader's answer for the bytes of one record: the reader's own
// bytes-to-decision entry, and a panic is itself an answer Python must not match.
func attackGo(suite string, body []byte, trust map[string]any) (got scDecision) {
	defer func() {
		if r := recover(); r != nil {
			got = scDecision{Decision: "GOPANIC", Reason: fmt.Sprint(r)}
		}
	}()
	switch suite {
	case "hbc":
		return hbDecideBytes(body)
	case "ial":
		return iaDecideBytes(body)
	case "dne":
		return deDecideBytes(body, trust)
	}
	return scDecision{Decision: "UNKNOWN-SUITE", Reason: suite}
}

func TestAttackReadersAgreeWithPythonOnEveryMutant(t *testing.T) {
	trustBytes, err := os.ReadFile(filepath.Join("..", "corpora", "vectors-destination-narrowed-exchange", "TRUST.json"))
	if err != nil {
		t.Fatal(err)
	}
	trust, err := deLoadTrust(trustBytes)
	if err != nil {
		t.Fatalf("TRUST.json: %v", err)
	}
	written := attackRecordCounts(t)
	counts := map[string][2]int{}
	shown := map[string]int{}
	attackLines(t, "records.jsonl", func(line []byte) {
		c := attackRecord(t, line)
		body := attackHex(t, "hex", c.Hex)
		got := attackGo(c.Suite, body, trust)
		cnt := counts[c.Suite]
		cnt[0]++
		if got.Decision != c.Decision || got.Reason != c.Reason {
			cnt[1]++
			if shown[c.Suite] < 200 {
				shown[c.Suite]++
				t.Errorf("%s %s: go %s/%s, python %s/%s\n  bytes: %q", c.Suite, c.Tag, got.Decision, got.Reason,
					c.Decision, c.Reason, body[:min(len(body), 300)])
			}
		}
		counts[c.Suite] = cnt
	})
	for _, suite := range []string{"hbc", "ial", "dne"} {
		cnt := counts[suite]
		t.Logf("%s: %d compared, %d differ", suite, cnt[0], cnt[1])
		if cnt[0] == 0 || cnt[1] > 0 {
			t.Fail()
		}
		if cnt[0] != written[suite] {
			t.Errorf("%s: %d records compared, the generator wrote %d", suite, cnt[0], written[suite])
		}
	}
	if len(counts) != 3 {
		t.Fatalf("suites compared: %v", counts)
	}
}
