//go:build unix

package corpusreaders

// The census and the cross-reader attack tests of the root-scoped tree readers: the
// recorded-set reader, the refund-connected reader and the W3C intake reader. They
// stage a copy of a shipped corpus, damage it the way a caller or a racing process
// could, and judge it through the public Judge, so they hold on both sides of the change.

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/probityai/agent-evidence-vectors/internal/treecopy"
)

const (
	pwRecorded = "vectors-recorded"
	pwRefund   = "vectors-refund-connected"
	pwIntake   = "vectors-w3c-intake"

	// pwRecordEnv makes the census test write the baseline instead of comparing with it.
	pwRecordEnv = "AEV_PRODWALK_RECORD"
)

var pwCorpora = []string{pwRecorded, pwRefund, pwIntake}

// pwStage copies a shipped corpus into a fresh directory and returns it, with a
// sibling directory for files that must lie outside the corpus.
func pwStage(t *testing.T, name string) (dir, outside string) {
	t.Helper()
	base := t.TempDir()
	dir = filepath.Join(base, name)
	if err := treecopy.Copy(filepath.Join("..", "corpora", name), dir); err != nil {
		t.Fatal(err)
	}
	outside = filepath.Join(base, "outside")
	if err := os.MkdirAll(outside, 0o750); err != nil {
		t.Fatal(err)
	}
	return dir, outside
}

func pwJudge(t *testing.T, dir string) *Result {
	t.Helper()
	result, err := Judge(dir)
	if err != nil {
		t.Fatalf("Judge(%s): %v", dir, err)
	}
	return result
}

// pwJudgeWithin judges dir and fails the test when the judgement does not end in ten
// seconds; release is run on a timeout so a reader blocked on a FIFO does not leak.
func pwJudgeWithin(t *testing.T, dir string, release func()) *Result {
	t.Helper()
	type outcome struct {
		result *Result
		err    error
	}
	done := make(chan outcome, 1)
	go func() {
		result, err := Judge(dir)
		done <- outcome{result, err}
	}()
	select {
	case got := <-done:
		if got.err != nil {
			t.Fatalf("Judge(%s): %v", dir, got.err)
		}
		return got.result
	case <-time.After(10 * time.Second):
		release()
		t.Fatal("the reader blocked on a FIFO")
		return nil
	}
}

// pwLink replaces path (a file, or nothing) with a symlink to target.
func pwLink(t *testing.T, path, target string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	if err := os.Symlink(target, path); err != nil {
		t.Fatal(err)
	}
}

// pwFindings is every finding of a result, member findings prefixed by the member id.
func pwFindings(r *Result) []string {
	var out []string
	for _, m := range r.Members {
		for _, f := range m.Findings {
			out = append(out, m.ID+": "+f)
		}
	}
	return append(out, r.Findings...)
}

func pwHas(r *Result, parts ...string) bool {
	for _, f := range pwFindings(r) {
		ok := true
		for _, p := range parts {
			ok = ok && strings.Contains(f, p)
		}
		if ok {
			return true
		}
	}
	return false
}

func pwSum(body []byte) string {
	sum := sha256.Sum256(body)
	return hex.EncodeToString(sum[:])
}

// pwIndependent is the second reader: fs.WalkDir over os.DirFS of the directory, hashing
// each regular file and failing on any other entry.
func pwIndependent(t *testing.T, dir string) map[string]string {
	t.Helper()
	tree := os.DirFS(dir)
	out := map[string]string{}
	err := fs.WalkDir(tree, ".", func(rel string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		if !d.Type().IsRegular() {
			t.Errorf("%s/%s is %s, not a regular file", dir, rel, d.Type())
			return nil
		}
		body, err := fs.ReadFile(tree, rel)
		out[rel] = pwSum(body)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func pwReadJSON(t *testing.T, path string, into any) {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, into); err != nil {
		t.Fatalf("%s: %v", path, err)
	}
}

// The recorded verdicts of the three shipped corpora, as aee-verify -json writes them,
// are the bytes the reader before the change wrote (testdata/prodwalk-before), and no
// tree they read holds an entry that is not a regular file. With AEV_PRODWALK_RECORD=1
// the same test writes the files from the reader that is checked out, which is how the
// baseline was cut from the base commit; nothing edits those files by hand.
func TestShippedVerdictsAreByteIdenticalAfterRooting(t *testing.T) {
	for _, name := range pwCorpora {
		t.Run(name, func(t *testing.T) {
			dir := filepath.Join("..", "corpora", name)
			result := pwJudge(t, dir)
			got, err := json.Marshal(result)
			if err != nil {
				t.Fatal(err)
			}
			got = append(got, '\n')
			path := filepath.Join("testdata", "prodwalk-before", name+".json")
			if os.Getenv(pwRecordEnv) == "1" {
				if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, got, 0o600); err != nil {
					t.Fatal(err)
				}
				return
			}
			want, err := os.ReadFile(path)
			if err != nil {
				t.Fatalf("no recorded baseline: %v", err)
			}
			if !bytes.Equal(got, want) {
				t.Errorf("the verdict of %s moved: now %d bytes, recorded %d bytes", name, len(got), len(want))
			}
			if !result.OK() {
				t.Errorf("the shipped corpus %s is not clean: %v", name, pwFindings(result))
			}
			files, others := 0, 0
			tree := os.DirFS(dir)
			walkErr := fs.WalkDir(tree, ".", func(rel string, d fs.DirEntry, err error) error {
				if err != nil || d.IsDir() {
					return err
				}
				files++
				if !d.Type().IsRegular() {
					others++
					t.Errorf("%s holds %s, which is not a regular file", rel, d.Type())
				}
				return nil
			})
			if walkErr != nil {
				t.Fatal(walkErr)
			}
			if files == 0 || others != 0 {
				t.Errorf("the census of %s found %d files and %d that are not regular", name, files, others)
			}
		})
	}
}

// Every tree the three readers judge hashes, under an independent reader, to the
// identifier or digest the corpus publishes for it, and the corpus judges clean.
func TestRootedReadersAgreeWithAnIndependentReaderOnEveryTree(t *testing.T) {
	trees := 0
	var recorded struct {
		Vectors []struct{ ID, Dir string } `json:"vectors"`
	}
	pwReadJSON(t, filepath.Join("..", "corpora", pwRecorded, "MANIFEST.json"), &recorded)
	for _, v := range recorded.Vectors {
		listing := map[string]any{}
		for rel, digest := range pwIndependent(t, filepath.Join("..", "corpora", pwRecorded, filepath.FromSlash(v.Dir))) {
			listing[rel] = digest
		}
		encoded, err := pythonCompactJSON(listing)
		if err != nil {
			t.Fatal(err)
		}
		if want := "v" + sha(encoded)[:16]; v.ID != want {
			t.Errorf("recorded %s: the independent reader derives %s", v.ID, want)
		}
		trees++
	}
	var refund struct {
		Runs map[string]struct {
			Path  string            `json:"path"`
			Files map[string]string `json:"files"`
		} `json:"runs"`
	}
	pwReadJSON(t, filepath.Join("..", "corpora", pwRefund, "MANIFEST.json"), &refund)
	for key, run := range refund.Runs {
		got := pwIndependent(t, filepath.Join("..", "corpora", pwRefund, filepath.FromSlash(run.Path)))
		if len(got) != len(run.Files) {
			t.Errorf("refund-connected %s: %d files, the manifest declares %d", key, len(got), len(run.Files))
		}
		for rel, digest := range run.Files {
			if got[rel] != digest {
				t.Errorf("refund-connected %s: %s has digest %q, the manifest declares %q", key, rel, got[rel], digest)
			}
		}
		trees++
	}
	var intake struct {
		Vectors []struct{ File, Root string } `json:"vectors"`
	}
	pwReadJSON(t, filepath.Join("..", "corpora", pwIntake, "MANIFEST.json"), &intake)
	for _, v := range intake.Vectors {
		if v.Root == "" {
			continue
		}
		var member struct {
			Tree string `json:"tree"`
		}
		pwReadJSON(t, filepath.Join("..", "corpora", pwIntake, filepath.FromSlash(v.File)), &member)
		var entries []listingEntry
		for rel, digest := range pwIndependent(t, filepath.Join("..", "corpora", pwIntake, filepath.FromSlash(v.Root))) {
			entries = append(entries, listingEntry{rel, digest})
		}
		if want := intakeListing(entries); member.Tree != want {
			t.Errorf("w3c-intake %s: the independent reader derives %s, the member pins %s", v.File, want, member.Tree)
		}
		trees++
	}
	if trees < 150 {
		t.Fatalf("only %d trees were compared, so this test asserted too little", trees)
	}
	for _, name := range pwCorpora {
		if result := pwJudge(t, filepath.Join("..", "corpora", name)); !result.OK() {
			t.Errorf("%s does not judge clean: %v", name, pwFindings(result))
		}
	}
}

// pwWithoutDir blanks the directory a result names, so two judgements of one corpus
// named through different paths compare equal.
func pwWithoutDir(t *testing.T, r *Result) string {
	t.Helper()
	copied := *r
	copied.Dir = ""
	out, err := json.Marshal(copied)
	if err != nil {
		t.Fatal(err)
	}
	return string(out)
}

// A corpus that is missing, a run tree that is missing, a set file the process cannot
// read and a member root that is a regular file each draw the named finding or error,
// and a corpus directory named through a symlink (how scripts/forcing-gate.py and
// scripts/gen-intake-records.py stage a corpus) is judged exactly as the real one.
func TestReadersReportMissingUnreadableAndLinkedCorpusDirectories(t *testing.T) {
	if _, err := Judge(filepath.Join(t.TempDir(), "absent")); err == nil {
		t.Error("a missing corpus directory was judged")
	}
	t.Run("a missing run tree", func(t *testing.T) {
		dir, _ := pwStage(t, pwRefund)
		if err := os.RemoveAll(filepath.Join(dir, "source", "j01-connected-20261028-r2")); err != nil {
			t.Fatal(err)
		}
		if result := pwJudge(t, dir); !pwHas(result, "run r2: the tree source/j01-connected-20261028-r2 cannot be read") {
			t.Errorf("no finding names the missing run tree: %v", pwFindings(result))
		}
	})
	t.Run("a set file at mode 0", func(t *testing.T) {
		dir, _ := pwStage(t, pwRecorded)
		var manifest struct {
			Vectors []struct{ ID, Dir string } `json:"vectors"`
		}
		pwReadJSON(t, filepath.Join(dir, "MANIFEST.json"), &manifest)
		set := filepath.Join(dir, filepath.FromSlash(manifest.Vectors[0].Dir))
		victim := filepath.Join(set, recordedSums)
		if err := os.Chmod(victim, 0); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(victim, 0o600) })
		if f, err := os.Open(victim); err == nil {
			_ = f.Close()
			t.Log("this process reads a mode 0 file (it is privileged), so only the judgement is checked")
			return
		}
		if result := pwJudge(t, dir); !pwHas(result, manifest.Vectors[0].Dir+" cannot be read") {
			t.Errorf("no finding names the unreadable set: %v", pwFindings(result))
		}
	})
	t.Run("a member root that is a regular file", func(t *testing.T) {
		dir, _ := pwStage(t, pwIntake)
		if err := os.RemoveAll(filepath.Join(dir, "trees", "base")); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "trees", "base"), []byte("not a directory"), 0o600); err != nil {
			t.Fatal(err)
		}
		if result := pwJudge(t, dir); !pwHas(result, "vd195e97000963f8b", "that is not a directory here") {
			t.Errorf("no finding names the member root: %v", pwFindings(result))
		}
	})
	for _, name := range pwCorpora {
		t.Run("named through a symlink: "+name, func(t *testing.T) {
			dir, _ := pwStage(t, name)
			link := filepath.Join(filepath.Dir(dir), "linked")
			if err := os.Symlink(dir, link); err != nil {
				t.Fatal(err)
			}
			if got, want := pwWithoutDir(t, pwJudge(t, link)), pwWithoutDir(t, pwJudge(t, dir)); got != want {
				t.Errorf("the corpus named through a symlink is judged differently from the real directory")
			}
		})
	}
}

// pwKinds are the five links a tree can hold that no reader may follow or skip. The
// outside file holds the bytes of the entry it replaces, so a reader that follows the
// link finds nothing amiss; other holds different bytes, whose digest must appear nowhere.
type pwKind struct {
	name   string
	target func(t *testing.T, outside string, original []byte) string
}

var pwOutsideSecret = []byte("OUTSIDE-SECRET-BYTES-9f2c")

func pwLinkKinds() []pwKind {
	return []pwKind{
		{"a file outside the corpus", func(t *testing.T, outside string, original []byte) string {
			target := filepath.Join(outside, "copy.bin")
			if err := os.WriteFile(target, original, 0o600); err != nil {
				t.Fatal(err)
			}
			return target
		}},
		{"a file outside the corpus with other bytes", func(t *testing.T, outside string, _ []byte) string {
			target := filepath.Join(outside, "secret.bin")
			if err := os.WriteFile(target, pwOutsideSecret, 0o600); err != nil {
				t.Fatal(err)
			}
			return target
		}},
		{"a sibling inside the tree", func(*testing.T, string, []byte) string { return "sibling-target.bin" }},
		{"a directory", func(t *testing.T, outside string, _ []byte) string {
			if err := os.MkdirAll(filepath.Join(outside, "dir"), 0o750); err != nil {
				t.Fatal(err)
			}
			return filepath.Join(outside, "dir")
		}},
		{"a dangling link", func(*testing.T, string, []byte) string { return "nowhere/at/all" }},
		{"a link loop", func(*testing.T, string, []byte) string { return "loop-entry" }},
	}
}

// pwEntry is the place a reader's attack tests damage: rel is a path inside the corpus,
// kind is "replace" for a file that exists and "add" for a new entry beside the files.
type pwEntry struct {
	corpus string
	rel    string
	add    bool
	// judged returns the proof the reader named the entry: the finding parts.
	want func(link string) [][]string
}

// pwEntries finds the tree each reader judges, in a staged copy of its corpus.
func pwEntries(t *testing.T, dir, corpus string) pwEntry {
	t.Helper()
	switch corpus {
	case pwRecorded:
		var manifest struct {
			Vectors []struct{ Dir string } `json:"vectors"`
		}
		pwReadJSON(t, filepath.Join(dir, "MANIFEST.json"), &manifest)
		set := manifest.Vectors[0].Dir
		return pwEntry{corpus: corpus, rel: set + "/zz-link.bin", add: true, want: func(link string) [][]string {
			return [][]string{{set + " cannot be read", "zz-link.bin is a symlink, not a regular file"}}
		}}
	case pwRefund:
		var manifest struct {
			Runs map[string]struct {
				Path  string            `json:"path"`
				Files map[string]string `json:"files"`
			} `json:"runs"`
		}
		pwReadJSON(t, filepath.Join(dir, "MANIFEST.json"), &manifest)
		run := manifest.Runs["r1"]
		first := ""
		for rel := range run.Files {
			if first == "" || rel < first {
				first = rel
			}
		}
		return pwEntry{corpus: corpus, rel: run.Path + "/" + first, want: func(link string) [][]string {
			return [][]string{{"run r1: the tree " + run.Path + " cannot be read", first + " is a symlink, not a regular file"}}
		}}
	}
	return pwEntry{corpus: corpus, rel: "trees/base/checker/check.sh", want: func(string) [][]string {
		return [][]string{
			{"vd195e97000963f8b", "the tree under the member's root does not match its tree digest"},
			{"vd195e97000963f8b", "the checker refuses under"},
		}
	}}
}

// Every reader refuses a tree that holds a link of any of the five kinds, in a finding
// that names the link, and never hashes the file the link names.
func TestEveryReaderRefusesASymlinkAndNeverHashesItsTarget(t *testing.T) {
	for _, corpus := range pwCorpora {
		for _, kind := range pwLinkKinds() {
			t.Run(corpus+"/"+kind.name, func(t *testing.T) {
				dir, outside := pwStage(t, corpus)
				entry := pwEntries(t, dir, corpus)
				path := filepath.Join(dir, filepath.FromSlash(entry.rel))
				var original []byte
				if !entry.add {
					var err error
					if original, err = os.ReadFile(path); err != nil {
						t.Fatal(err)
					}
				}
				target := kind.target(t, outside, original)
				if kind.name == "a link loop" {
					target = filepath.Base(path)
				}
				if kind.name == "a sibling inside the tree" {
					sibling := filepath.Join(filepath.Dir(path), target)
					if err := os.WriteFile(sibling, []byte("SIBLING-BYTES"), 0o600); err != nil {
						t.Fatal(err)
					}
				}
				pwLink(t, path, target)
				result := pwJudge(t, dir)
				for _, parts := range entry.want(path) {
					if !pwHas(result, parts...) {
						t.Errorf("no finding holds %q; findings: %v", parts, pwFindings(result))
					}
				}
				encoded, err := json.Marshal(result)
				if err != nil {
					t.Fatal(err)
				}
				if bytes.Contains(encoded, []byte(pwSum(pwOutsideSecret))) {
					t.Error("the digest of the file outside the corpus appears in the result")
				}
			})
		}
	}
}

// pwNonRegular makes a FIFO or a unix socket at path.
func pwNonRegular(t *testing.T, kind, path string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		t.Fatal(err)
	}
	if kind == "fifo" {
		if err := syscall.Mkfifo(path, 0o600); err != nil {
			t.Fatal(err)
		}
		return
	}
	// A unix socket path is limited to about 100 bytes, so bind in a short directory
	// and rename: the rename keeps the entry a socket.
	short, err := os.MkdirTemp("", "s")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(short) })
	listener, err := net.Listen("unix", filepath.Join(short, "k"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	if err := os.Rename(filepath.Join(short, "k"), path); err != nil {
		t.Fatal(err)
	}
}

// A FIFO or a socket in a set, a run tree or a member root is refused with its kind,
// and no reader blocks on it.
func TestEveryReaderRefusesAFifoOrSocketWithoutBlocking(t *testing.T) {
	for _, corpus := range pwCorpora {
		for _, kind := range []string{"fifo", "socket"} {
			t.Run(corpus+"/"+kind, func(t *testing.T) {
				dir, _ := pwStage(t, corpus)
				entry := pwEntries(t, dir, corpus)
				path := filepath.Join(dir, filepath.FromSlash(entry.rel))
				if !entry.add {
					path += ".extra"
				}
				pwNonRegular(t, kind, path)
				release := func() {
					if f, err := os.OpenFile(path, os.O_WRONLY|syscall.O_NONBLOCK, 0); err == nil {
						_ = f.Close()
					}
				}
				result := pwJudgeWithin(t, dir, release)
				switch corpus {
				case pwIntake:
					if !pwHas(result, "vd195e97000963f8b", "the tree under the member's root does not match its tree digest") {
						t.Errorf("the member root with a %s drew no tree finding: %v", kind, pwFindings(result))
					}
				default:
					name := filepath.Base(path)
					if !pwHas(result, "cannot be read", name+" is a "+kind+", not a regular file") {
						t.Errorf("no finding names the %s: %v", kind, pwFindings(result))
					}
				}
			})
		}
	}
}
