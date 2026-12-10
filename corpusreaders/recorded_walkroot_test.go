//go:build unix

package corpusreaders

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// rwCorpus writes a corpus of one recorded member whose set directory is setDir and whose
// files are files, and returns the corpus directory. The member declares the identifier id
// and the verdict failed with the code sums-missing, which is what a set with no SHA256SUMS
// draws; a test that adds the list passes its own expectation.
func rwCorpus(t *testing.T, setDir, id string, files map[string][]byte, sums *string, verdict string, codes []string) string {
	t.Helper()
	dir := t.TempDir()
	for rel, body := range files {
		path := filepath.Join(dir, filepath.FromSlash(setDir), filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, body, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	manifest := map[string]any{
		"suite":        "recorded-set-conformance/v1",
		"corpusDigest": "0",
		"vectors": []any{map[string]any{
			"id": id, "kind": "synthetic", "dir": setDir, "sumsSha256": sums, "bindings": []any{},
			"expected": map[string]any{"verdict": verdict, "codes": codes},
		}},
	}
	raw, err := json.Marshal(manifest)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "MANIFEST.json"), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	return dir
}

// rwID is the identifier a recorded set has: derived here from the file bytes alone.
func rwID(t *testing.T, files map[string][]byte) string {
	t.Helper()
	listing := map[string]any{}
	for rel, body := range files {
		listing[rel] = pwSum(body)
	}
	encoded, err := pythonCompactJSON(listing)
	if err != nil {
		t.Fatal(err)
	}
	return "v" + sha(encoded)[:16]
}

// rwMember judges the corpus and returns its one member.
func rwMember(t *testing.T, dir string) Member {
	t.Helper()
	result := pwJudge(t, dir)
	if len(result.Members) != 1 {
		t.Fatalf("%d members, want 1", len(result.Members))
	}
	return result.Members[0]
}

// A set whose files differ only in case, carry non-ASCII names, leading and trailing
// spaces, a leading dot and a backslash gets the identifier the reader before the change
// gave it (pinned from CPython's json.dumps over the same listing), each name as spelled.
func TestRecordedTreeIDKeepsEveryNameAsSpelled(t *testing.T) {
	names := []string{"A.json", "a.json", "B.JSON", "café.json", "日本.txt", `back\slash.json`, "sub/Mixed/Case.json", " lead", "trail ", ".hidden"}
	files := map[string][]byte{}
	for i, name := range names {
		files[name] = []byte{byte('a' + i)}
	}
	const pinned = "vecf83f42b654752c"
	if got := rwID(t, files); got != pinned {
		t.Fatalf("the test's own derivation gives %s, not the pinned %s", got, pinned)
	}
	dir := rwCorpus(t, "sets/m/bytes", pinned, files, nil, "failed", []string{"sums-missing"})
	if member := rwMember(t, dir); !member.OK() {
		t.Fatalf("the member with every name as spelled drew findings: %v", member.Findings)
	}
	// A reader that folded a case or an encoding would no longer match the pinned
	// identifier: dropping one of the two case-variants must move it.
	delete(files, "a.json")
	if got := rwID(t, files); got == pinned {
		t.Fatal("the identifier did not depend on the lower-case name")
	}
}

// A 64-level set, an empty file and a file past 8 MiB get the identifier the file bytes
// give; a 4096-byte manifest path is a named finding and never a panic.
func TestRecordedReaderHandlesDeepEmptyLargeAndLongPaths(t *testing.T) {
	deep := strings.Repeat("d/", 64) + "leaf.json"
	files := map[string][]byte{
		deep:        []byte("deep"),
		"empty.bin": {},
		"large.bin": bytes.Repeat([]byte("0123456789abcdef"), 9*1024*1024/16),
	}
	dir := rwCorpus(t, "sets/m/bytes", rwID(t, files), files, nil, "failed", []string{"sums-missing"})
	if member := rwMember(t, dir); !member.OK() {
		t.Errorf("the deep, empty and large set drew findings: %v", member.Findings)
	}
	long := "sets/" + strings.Repeat("a", 4096) + "/bytes"
	dir = rwCorpus(t, long, "v0000000000000000", nil, nil, "failed", nil)
	member := rwMember(t, dir)
	if len(member.Findings) != 1 || !strings.Contains(member.Findings[0], "cannot be read") {
		t.Errorf("a 4096-byte set path gave %v, want one finding that says cannot be read", member.Findings)
	}
}

// A file rewritten between the identifier and the code check cannot make a member
// verify: the codes are judged on the bytes the identifier was cut from. The set lists a
// digest the file does not have, so it must draw digest-mismatch, and the rewrite makes
// the file match the list.
func TestRecordedCodesAreJudgedOnTheBytesTheIdentifierWasCutFrom(t *testing.T) {
	files := map[string][]byte{"f.json": []byte("old bytes")}
	files[recordedSums] = []byte(pwSum([]byte("new bytes")) + "  f.json\n")
	dir := rwCorpus(t, "sets/m/bytes", rwID(t, files), files, nil, "failed", []string{"digest-mismatch"})
	if member := rwMember(t, dir); !member.OK() {
		t.Fatalf("control: without the rewrite the member draws %v", member.Findings)
	}
	rewrote := false
	recordedAfterIdentifier = func(memberDir string) {
		rewrote = true
		if err := os.WriteFile(filepath.Join(memberDir, "f.json"), []byte("new bytes"), 0o600); err != nil {
			t.Error(err)
		}
	}
	t.Cleanup(func() { recordedAfterIdentifier = nil })
	member := rwMember(t, dir)
	if !rewrote {
		t.Fatal("the hook never ran, so the rewrite was not tested")
	}
	if !member.OK() {
		t.Errorf("a file rewritten after the identifier moved the codes: %v", member.Findings)
	}
}
