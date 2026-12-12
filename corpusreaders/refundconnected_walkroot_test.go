//go:build unix

package corpusreaders

import (
	"bytes"
	"encoding/json"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/probityai/agent-evidence-vectors/internal/treecopy"
)

const rwRunPath = "source/j01-connected-20261028-r1"

// rwSetRunPath rewrites the path the manifest of a staged refund-connected corpus gives a run.
func rwSetRunPath(t *testing.T, dir, run, path string) {
	t.Helper()
	manifestPath := filepath.Join(dir, "MANIFEST.json")
	raw, err := os.ReadFile(manifestPath)
	if err != nil {
		t.Fatal(err)
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	var manifest map[string]any
	if err := decoder.Decode(&manifest); err != nil {
		t.Fatal(err)
	}
	runs, _ := manifest["runs"].(map[string]any)
	entry, _ := runs[run].(map[string]any)
	if entry == nil {
		t.Fatalf("the corpus declares no run %s", run)
	}
	entry["path"] = path
	out, err := json.Marshal(manifest)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(manifestPath, out, 0o600); err != nil {
		t.Fatal(err)
	}
}

// rwRunFindings are the findings of one run's tree.
func rwRunFindings(r *Result, run string) []string {
	var out []string
	for _, f := range r.Findings {
		if strings.HasPrefix(f, "run "+run+":") {
			out = append(out, f)
		}
	}
	return out
}

// rwFirstFile is the first file the manifest declares for a run, in sorted order.
func rwFirstFile(t *testing.T, dir, run string) string {
	t.Helper()
	var manifest struct {
		Runs map[string]struct {
			Files map[string]string `json:"files"`
		} `json:"runs"`
	}
	pwReadJSON(t, filepath.Join(dir, "MANIFEST.json"), &manifest)
	var names []string
	for name := range manifest.Runs[run].Files {
		names = append(names, name)
	}
	sort.Strings(names)
	if len(names) == 0 {
		t.Fatalf("run %s declares no file", run)
	}
	return names[0]
}

// Run paths with a trailing slash, a doubled slash, a dot component or a space at either
// end are each the same tree or a named finding, never a tree outside the corpus; names
// with spaces and a leading dot inside a run tree are hashed under their exact names.
func TestRunPathSeparatorsAndSpacesNeverLeaveTheCorpus(t *testing.T) {
	variants := []string{rwRunPath + "/", strings.Replace(rwRunPath, "source/", "source//", 1),
		strings.Replace(rwRunPath, "source/", "source/./", 1), " " + rwRunPath, rwRunPath + " "}
	for _, variant := range variants {
		t.Run(variant, func(t *testing.T) {
			dir, _ := pwStage(t, pwRefund)
			rwSetRunPath(t, dir, "r1", variant)
			for _, finding := range rwRunFindings(pwJudge(t, dir), "r1") {
				if !strings.Contains(finding, "the tree "+variant+" cannot be read") {
					t.Errorf("the path %q gave %q, which is neither the same tree nor a named refusal", variant, finding)
				}
			}
		})
	}
	dir, _ := pwStage(t, pwRefund)
	for _, name := range []string{" a b.txt", ".hidden", "dir with space/.dot"} {
		path := filepath.Join(dir, filepath.FromSlash(rwRunPath), filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte("body of "+name), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if got := rwRunFindings(pwJudge(t, dir), "r1"); len(got) != 1 || !strings.Contains(got[0], "3 extra ( a b.txt, .hidden, dir with space/.dot)") {
		t.Errorf("the names with spaces and a leading dot were not reported as spelled: %v", got)
	}
}

// pwCopyInOrder writes the files of the tree at from under to in the order given by less.
func pwCopyInOrder(t *testing.T, from, to string, less func(a, b string) bool) {
	t.Helper()
	tree := os.DirFS(from)
	var names []string
	err := fs.WalkDir(tree, ".", func(rel string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			names = append(names, rel)
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	sort.Slice(names, func(i, j int) bool { return less(names[i], names[j]) })
	for _, rel := range names {
		body, err := fs.ReadFile(tree, rel)
		if err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(to, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, body, 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

// Two runs naming one tree read it twice to the same map, and a tree created in two
// different orders gets the same findings and the same corpus digest.
func TestRunTreeIsTheSameMapWhateverTheCreationOrder(t *testing.T) {
	forward, _ := pwStage(t, pwRefund)
	backward := filepath.Join(t.TempDir(), pwRefund)
	pwCopyInOrder(t, forward, backward, func(a, b string) bool { return a > b })
	for _, dir := range []string{forward, backward} {
		if result := pwJudge(t, dir); !result.OK() {
			t.Fatalf("%s: %v", dir, pwFindings(result))
		}
		rwSetRunPath(t, dir, "r2", rwRunPath)
	}
	got, want := pwWithoutDir(t, pwJudge(t, backward)), pwWithoutDir(t, pwJudge(t, forward))
	if got != want {
		t.Errorf("the same tree created in another order was judged differently:\n%s\n%s", got, want)
	}
	if findings := rwRunFindings(pwJudge(t, forward), "r1"); len(findings) != 0 {
		t.Errorf("run r1 drew findings when run r2 named its tree too: %v", findings)
	}
}

// A regular file swapped, between the listing and the read, for a symlink to a file
// outside the corpus is refused with the kind swapped, and the outside bytes' digest
// appears nowhere in the result.
func TestRunTreeRefusesAFileSwappedForAnOutsideSymlink(t *testing.T) {
	dir, outside := pwStage(t, pwRefund)
	secret := filepath.Join(outside, "secret.bin")
	if err := os.WriteFile(secret, pwOutsideSecret, 0o600); err != nil {
		t.Fatal(err)
	}
	first := rwFirstFile(t, dir, "r1")
	victim := filepath.Join(dir, filepath.FromSlash(rwRunPath), filepath.FromSlash(first))
	ran := false
	restore := treecopy.SetAfterLstat(func(rel string) {
		if rel != first {
			return
		}
		ran = true
		pwLink(t, victim, secret)
	})
	t.Cleanup(restore)
	result := pwJudge(t, dir)
	if !ran {
		t.Fatal("the hook never ran: the reader does not read a run tree through treecopy.ReadRegular")
	}
	if !pwHas(result, "run r1: the tree "+rwRunPath+" cannot be read", first, "swapped") {
		t.Errorf("no finding names the swapped entry: %v", pwFindings(result))
	}
	encoded, err := json.Marshal(result)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(encoded, []byte(pwSum(pwOutsideSecret))) {
		t.Error("the digest of the outside file appears in the result")
	}
}

// A manifest path or a record path that would leave the corpus, or that crosses a
// symlinked directory (out of the corpus or inside it), is a named finding and no byte is
// read through the link.
func TestManifestPathsCannotLeaveTheCorpusRoot(t *testing.T) {
	refused := func(t *testing.T, dir, path string) {
		t.Helper()
		rwSetRunPath(t, dir, "r1", path)
		if !pwHas(pwJudge(t, dir), "run r1: the tree "+path+" cannot be read") {
			t.Errorf("the run path %q was not refused by name", path)
		}
	}
	for _, path := range []string{"../outside", "source/../../outside", "/etc"} {
		t.Run("run path "+path, func(t *testing.T) {
			dir, outside := pwStage(t, pwRefund)
			if err := treecopy.Copy(filepath.Join(dir, filepath.FromSlash(rwRunPath)), filepath.Join(outside, "..", "outside")); err != nil {
				t.Fatal(err)
			}
			refused(t, dir, path)
		})
	}
	t.Run("run path through an absolute path to a copy outside", func(t *testing.T) {
		dir, outside := pwStage(t, pwRefund)
		copied := filepath.Join(outside, "copy")
		if err := treecopy.Copy(filepath.Join(dir, filepath.FromSlash(rwRunPath)), copied); err != nil {
			t.Fatal(err)
		}
		refused(t, dir, copied)
	})
	t.Run("run path whose middle component is a symlink inside the corpus", func(t *testing.T) {
		dir, _ := pwStage(t, pwRefund)
		if err := os.Rename(filepath.Join(dir, "source"), filepath.Join(dir, "source-real")); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("source-real", filepath.Join(dir, "source")); err != nil {
			t.Fatal(err)
		}
		if !pwHas(pwJudge(t, dir), "run r1: the tree "+rwRunPath+" cannot be read", "source is a symlink") {
			t.Error("a run path through a symlinked directory was read")
		}
	})
	for _, where := range []string{"inside the corpus", "outside the corpus"} {
		t.Run("w3c member root below a directory symlinked "+where, func(t *testing.T) {
			dir, outside := pwStage(t, pwIntake)
			target := "trees-real"
			if where == "outside the corpus" {
				target = filepath.Join(outside, "trees")
			} else {
				target = filepath.Join(dir, target)
			}
			if err := os.Rename(filepath.Join(dir, "trees"), target); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(target, filepath.Join(dir, "trees")); err != nil {
				t.Fatal(err)
			}
			if !pwHas(pwJudge(t, dir), "vd195e97000963f8b", "that is not a directory here") {
				t.Error("a member root below a symlinked directory was read")
			}
		})
	}
	t.Run("w3c record path below a directory symlinked inside the root", func(t *testing.T) {
		dir, _ := pwStage(t, pwIntake)
		checker := filepath.Join(dir, "trees", "base", "checker")
		if err := os.Rename(checker, checker+"-real"); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("checker-real", checker); err != nil {
			t.Fatal(err)
		}
		if !pwHas(pwJudge(t, dir), "vd195e97000963f8b", "does not match its tree digest") {
			t.Error("a record path below a symlinked directory was read")
		}
	})
}
