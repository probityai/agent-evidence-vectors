//go:build unix

package corpusreaders

import (
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

// readInWithin runs readIn on another goroutine and fails the test when it has
// not returned within the limit: a blocking open on a FIFO must fail the test,
// not hang it.
func readInWithin(t *testing.T, dir, name string) ([]byte, error) {
	t.Helper()
	type answer struct {
		body []byte
		err  error
	}
	done := make(chan answer, 1)
	go func() {
		body, err := readIn(dir, name)
		done <- answer{body, err}
	}()
	select {
	case got := <-done:
		return got.body, got.err
	case <-time.After(5 * time.Second):
		t.Fatalf("readIn(%s) blocked for 5 s", name)
		return nil, nil
	}
}

// Every name a reader reads is a regular file or it is not there: a FIFO, a
// device and a directory are refused without blocking, and a link to a regular
// file is followed, as Python's Path.is_file follows it.
func TestReadInReadsRegularFilesOnly(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "regular"), []byte("{}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for name, target := range map[string]string{
		"link-regular": "regular", "link-devnull": "/dev/null", "link-devzero": "/dev/zero",
		"link-dangling": "missing",
	} {
		if err := os.Symlink(target, filepath.Join(dir, name)); err != nil {
			t.Fatal(err)
		}
	}
	if err := syscall.Mkfifo(filepath.Join(dir, "fifo"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(dir, "directory"), 0o700); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"regular", "link-regular"} {
		body, err := readInWithin(t, dir, name)
		if err != nil || string(body) != "{}\n" || !existsIn(dir, name) {
			t.Errorf("%s: read %q, %v, exists %t; want the file", name, body, err, existsIn(dir, name))
		}
	}
	// A link to /dev/zero is only asked of existsIn here: readIn on it, were the
	// rule ever lost, would read until memory ran out instead of failing. The
	// differential (scripts/identity-owner-rails-test.py) reads it under a cap.
	if existsIn(dir, "link-devzero") {
		t.Error("link-devzero: existsIn reports a file")
	}
	for _, name := range []string{"link-devnull", "fifo", "directory"} {
		if existsIn(dir, name) {
			t.Errorf("%s: existsIn reports a file", name)
		}
		if _, err := readInWithin(t, dir, name); !errors.Is(err, errNotRegular) {
			t.Errorf("%s: readIn gave %v, want the not-regular refusal", name, err)
		}
	}
	for _, name := range []string{"link-dangling", "absent"} {
		if existsIn(dir, name) {
			t.Errorf("%s: existsIn reports a file", name)
		}
		if _, err := readInWithin(t, dir, name); !os.IsNotExist(err) {
			t.Errorf("%s: readIn gave %v, want not-exist", name, err)
		}
	}
}

// A corpus whose MANIFEST.json is a FIFO is refused, not waited on.
func TestJudgeRefusesAManifestThatIsNotARegularFile(t *testing.T) {
	dir := t.TempDir()
	if err := syscall.Mkfifo(filepath.Join(dir, ManifestName), 0o600); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		_, err := Judge(dir)
		done <- err
	}()
	select {
	case err := <-done:
		if !errors.Is(err, errNotRegular) {
			t.Fatalf("Judge gave %v, want the not-regular refusal", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Judge blocked on a FIFO manifest for 5 s")
	}
}
