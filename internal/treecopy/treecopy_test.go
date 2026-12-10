package treecopy

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

// write puts body at rel under dir, creating the directories above it.
func write(t *testing.T, dir, rel string, body []byte) {
	t.Helper()
	path := filepath.Join(dir, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, body, 0o600); err != nil {
		t.Fatal(err)
	}
}

// independent reads a tree the way the helper does not: fs.WalkDir over os.DirFS,
// hashing each regular file. It returns slash-separated names mapped to SHA-256.
func independent(t *testing.T, dir string) map[string]string {
	t.Helper()
	out := map[string]string{}
	fsys := os.DirFS(dir)
	err := fs.WalkDir(fsys, ".", func(rel string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		body, err := fs.ReadFile(fsys, rel)
		if err != nil {
			return err
		}
		sum := sha256.Sum256(body)
		out[rel] = hex.EncodeToString(sum[:])
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func sameTree(t *testing.T, what string, got, want map[string]string) {
	t.Helper()
	if len(got) != len(want) {
		t.Errorf("%s: %d files, want %d", what, len(got), len(want))
	}
	for name, sum := range want {
		if got[name] != sum {
			t.Errorf("%s: %q has digest %q, want %q", what, name, got[name], sum)
		}
	}
	for name := range got {
		if _, ok := want[name]; !ok {
			t.Errorf("%s: %q is in the copy and not in the source", what, name)
		}
	}
}

func TestCopyKeepsEveryNameAsSpelled(t *testing.T) {
	src, dst := t.TempDir(), t.TempDir()
	names := []string{"A.json", "a.json", "B.JSON", "café.json", "café.json", "日本.txt", `back\slash.json`, "dir/Mixed/Case.json"}
	for i, name := range names {
		write(t, src, name, []byte{byte('a' + i)})
	}
	if err := Copy(src, dst); err != nil {
		t.Fatal(err)
	}
	for i, name := range names {
		body, err := os.ReadFile(filepath.Join(dst, filepath.FromSlash(name)))
		if err != nil {
			t.Fatalf("%q is not in the copy: %v", name, err)
		}
		if !bytes.Equal(body, []byte{byte('a' + i)}) {
			t.Errorf("%q holds %q, want %q", name, body, []byte{byte('a' + i)})
		}
	}
	sameTree(t, "case and encoding", independent(t, dst), independent(t, src))
	all, err := ReadAll(src)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range names {
		if _, ok := all[name]; !ok {
			t.Errorf("ReadAll has no key %q", name)
		}
	}
}

func TestCopyKeepsNamesWithSpacesAndLeadingDots(t *testing.T) {
	src, dst := t.TempDir(), t.TempDir()
	names := []string{"with space.json", ".hidden", ".dir/.inner", "trailing ", " leading", "tab\there", "a  b/c  d.json"}
	for _, name := range names {
		write(t, src, name, []byte("body of "+name))
	}
	if err := Copy(src, dst); err != nil {
		t.Fatal(err)
	}
	for _, name := range names {
		body, err := os.ReadFile(filepath.Join(dst, filepath.FromSlash(name)))
		if err != nil {
			t.Fatalf("%q is not in the copy: %v", name, err)
		}
		if string(body) != "body of "+name {
			t.Errorf("%q holds %q", name, body)
		}
	}
	sameTree(t, "spaces and dots", independent(t, dst), independent(t, src))
}

func TestCopyIntoAnExistingTreeOverwritesAndNeverDuplicates(t *testing.T) {
	src, dst := t.TempDir(), t.TempDir()
	write(t, src, "sub/a.json", []byte("new"))
	write(t, src, "b.json", []byte("fresh"))
	write(t, dst, "sub/a.json", []byte("old and longer than the new body"))
	write(t, dst, "sub/keep.json", []byte("kept"))
	if err := Copy(src, dst); err != nil {
		t.Fatal(err)
	}
	for rel, want := range map[string]string{"sub/a.json": "new", "b.json": "fresh", "sub/keep.json": "kept"} {
		body, err := os.ReadFile(filepath.Join(dst, filepath.FromSlash(rel)))
		if err != nil || string(body) != want {
			t.Errorf("%s holds %q (%v), want %q", rel, body, err, want)
		}
	}
	if err := Copy(src, dst); err != nil {
		t.Fatalf("a second copy over the first: %v", err)
	}
	all, err := ReadAll(dst)
	if err != nil {
		t.Fatal(err)
	}
	var keys []string
	for k := range all {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	if got, want := strings.Join(keys, ","), "b.json,sub/a.json,sub/keep.json"; got != want {
		t.Errorf("ReadAll keys %s, want %s", got, want)
	}
}

func TestCopyHandlesDeepTreesEmptyAndLargeFilesWithTheOldModes(t *testing.T) {
	src, dst := t.TempDir(), t.TempDir()
	deep := strings.Repeat("d/", 64) + "leaf.json"
	write(t, src, deep, []byte("leaf"))
	write(t, src, "empty.json", nil)
	large := make([]byte, 8<<20+17)
	for i := range large {
		large[i] = byte(i*31 + i>>8)
	}
	write(t, src, "large.bin", large)
	if err := Copy(src, dst); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(filepath.Join(dst, "large.bin"))
	if err != nil || !bytes.Equal(got, large) {
		t.Errorf("the large file differs after the copy (%v)", err)
	}
	info, err := os.Stat(filepath.Join(dst, "empty.json"))
	if err != nil || info.Size() != 0 {
		t.Errorf("the empty file: %v, %v", info, err)
	}
	leaf, err := os.ReadFile(filepath.Join(dst, filepath.FromSlash(deep)))
	if err != nil || string(leaf) != "leaf" {
		t.Errorf("the 64-level file: %q, %v", leaf, err)
	}
	// The modes are the old ones: directories 0o750 and files 0o600, less what the
	// process umask takes away, and never anything the old modes did not grant.
	err = filepath.WalkDir(dst, func(path string, d fs.DirEntry, err error) error {
		if err != nil || path == dst {
			// dst itself is the test's own temporary directory, not the copy's.
			return err
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		perm, own, most := info.Mode().Perm(), fs.FileMode(0o600), fs.FileMode(0o600)
		if d.IsDir() {
			own, most = 0o700, 0o750
		}
		if perm&own != own || perm&^most != 0 {
			t.Errorf("%s has mode %o, want %o less the umask", path, perm, most)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestCopyRefusesAFileSwappedForAnOutsideSymlinkBetweenListAndRead(t *testing.T) {
	outside := t.TempDir()
	secret := filepath.Join(outside, "secret.txt")
	if err := os.WriteFile(secret, []byte("OUTSIDE-BYTES"), 0o600); err != nil {
		t.Fatal(err)
	}
	swaps := map[string]func(path string) error{
		"file for a symlink to an outside file":      func(p string) error { return os.Symlink(secret, p) },
		"file for a symlink to an outside directory": func(p string) error { return os.Symlink(outside, p) },
		"file for a symlink with a parent traversal": func(p string) error {
			return os.Symlink(filepath.Join("..", "..", "..", "..", "..", "..", "..", "..", "etc", "hostname"), p)
		},
	}
	for name, swap := range swaps {
		t.Run(name, func(t *testing.T) {
			src, dst := t.TempDir(), t.TempDir()
			write(t, src, "inner/victim.json", []byte("inside"))
			swapped := false
			beforeRead = func(rel string) {
				if rel != "inner/victim.json" {
					return
				}
				path := filepath.Join(src, "inner", "victim.json")
				if err := os.Remove(path); err != nil {
					t.Fatal(err)
				}
				if err := swap(path); err != nil {
					t.Fatal(err)
				}
				swapped = true
			}
			t.Cleanup(func() { beforeRead = nil })
			err := Copy(src, dst)
			if !swapped {
				t.Fatal("the hook never ran, so the swap was not tested")
			}
			if err == nil {
				t.Fatal("a file swapped for an outside symlink was copied without an error")
			}
			if body, rerr := os.ReadFile(filepath.Join(dst, "inner", "victim.json")); rerr == nil && !bytes.Equal(body, []byte("inside")) {
				t.Errorf("the copy holds bytes that were never in the tree: %q", body)
			}
		})
	}
}

func TestCopyAndReadAllRefuseEntriesThatAreNeitherDirectoriesNorFiles(t *testing.T) {
	outside := t.TempDir()
	write(t, outside, "out.txt", []byte("OUTSIDE-BYTES"))
	cases := map[string]func(src string) error{
		"symlink to an outside file": func(src string) error {
			return os.Symlink(filepath.Join(outside, "out.txt"), filepath.Join(src, "link"))
		},
		"symlink to an outside directory": func(src string) error { return os.Symlink(outside, filepath.Join(src, "dirlink")) },
		"symlink with a parent traversal": func(src string) error {
			return os.Symlink(filepath.Join("..", "..", "..", "..", "etc"), filepath.Join(src, "up"))
		},
		"symlink to a file inside the tree": func(src string) error { return os.Symlink("real.json", filepath.Join(src, "alias.json")) },
		"symlink inside a real directory":   func(src string) error { return os.Symlink(outside, filepath.Join(src, "sub", "deep")) },
		"dangling symlink":                  func(src string) error { return os.Symlink("nowhere", filepath.Join(src, "dangling")) },
	}
	for name, mk := range cases {
		t.Run(name, func(t *testing.T) {
			src, dst := t.TempDir(), t.TempDir()
			write(t, src, "real.json", []byte("real"))
			write(t, src, "sub/x.json", []byte("x"))
			if err := mk(src); err != nil {
				t.Fatalf("the test could not make its symlink: %v", err)
			}
			err := Copy(src, dst)
			if err == nil {
				t.Fatal("Copy accepted a tree with a symlink")
			}
			if !strings.Contains(err.Error(), "regular") {
				t.Errorf("the refusal does not say what is wrong: %v", err)
			}
			if _, rerr := ReadAll(src); rerr == nil {
				t.Fatal("ReadAll accepted a tree with a symlink")
			}
			for rel, sum := range independent(t, dst) {
				if outsideSum := sha256.Sum256([]byte("OUTSIDE-BYTES")); sum == hex.EncodeToString(outsideSum[:]) {
					t.Errorf("%s holds the outside bytes", rel)
				}
			}
		})
	}
}

func TestCopyAgreesWithAnIndependentReaderOfTheTree(t *testing.T) {
	src, dst := t.TempDir(), t.TempDir()
	for i, rel := range []string{"MANIFEST.json", "a/b/c.json", "a/b/d.json", "z/e.bin", "empty"} {
		write(t, src, rel, bytes.Repeat([]byte{byte(i + 1)}, i*1000))
	}
	if err := Copy(src, dst); err != nil {
		t.Fatal(err)
	}
	want := independent(t, src)
	sameTree(t, "copy", independent(t, dst), want)
	all, err := ReadAll(src)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for rel, body := range all {
		sum := sha256.Sum256(body)
		got[rel] = hex.EncodeToString(sum[:])
	}
	sameTree(t, "ReadAll", got, want)
}

func TestCopyReturnsTheErrorWhenSourceIsMissingOrDestinationIsBlocked(t *testing.T) {
	base := t.TempDir()
	missing := filepath.Join(base, "no-such-source")
	if err := Copy(missing, filepath.Join(base, "out")); err == nil || !strings.Contains(err.Error(), "no-such-source") {
		t.Errorf("a missing source: %v, want an error naming it", err)
	}
	if _, err := ReadAll(missing); err == nil || !strings.Contains(err.Error(), "no-such-source") {
		t.Errorf("ReadAll of a missing source: %v, want an error naming it", err)
	}
	src := t.TempDir()
	write(t, src, "sub/a.json", []byte("a"))
	file := filepath.Join(base, "plain-file")
	if err := os.WriteFile(file, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := Copy(src, filepath.Join(file, "child")); err == nil || !strings.Contains(err.Error(), "plain-file") {
		t.Errorf("a destination under a regular file: %v, want an error naming it", err)
	}
	// A directory sits where the copy must write a file: blocked whatever the user.
	blocked := t.TempDir()
	if err := os.MkdirAll(filepath.Join(blocked, "sub", "a.json"), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := Copy(src, blocked); err == nil || !strings.Contains(err.Error(), "a.json") {
		t.Errorf("a blocked destination file: %v, want an error naming it", err)
	}
	// A source that is a regular file is not a tree.
	if err := Copy(file, filepath.Join(base, "out2")); err == nil {
		t.Error("a regular file was copied as a tree")
	}
}

func TestEveryCommittedCorpusCopiesByteForByte(t *testing.T) {
	dirs, err := filepath.Glob(filepath.Join("..", "..", "corpora", "vectors-*"))
	if err != nil {
		t.Fatal(err)
	}
	if len(dirs) < 50 {
		t.Fatalf("only %d corpus directories were found, so this test asserted too little", len(dirs))
	}
	for _, dir := range dirs {
		info, err := os.Stat(dir)
		if err != nil || !info.IsDir() {
			continue
		}
		dst := filepath.Join(t.TempDir(), "copy")
		if err := Copy(dir, dst); err != nil {
			t.Errorf("%s: %v", dir, err)
			continue
		}
		sameTree(t, filepath.Base(dir), independent(t, dst), independent(t, dir))
	}
}
