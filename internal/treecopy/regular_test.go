//go:build unix

package treecopy

import (
	"bytes"
	"errors"
	"net"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

// openTree opens dir as a root for one test.
func openTree(t *testing.T, dir string) *os.Root {
	t.Helper()
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = root.Close() })
	return root
}

// kindOfErr returns the Kind of a NotRegularError in err, "" when err is not one.
func kindOfErr(err error) string {
	var nr *NotRegularError
	if errors.As(err, &nr) {
		return nr.Kind
	}
	return ""
}

// readWithin runs read and fails the test when it does not return in ten seconds, which
// is how a FIFO opened for reading would show.
func readWithin(t *testing.T, read func() ([]byte, error)) ([]byte, error) {
	t.Helper()
	type outcome struct {
		body []byte
		err  error
	}
	done := make(chan outcome, 1)
	go func() {
		body, err := read()
		done <- outcome{body, err}
	}()
	select {
	case got := <-done:
		return got.body, got.err
	case <-time.After(10 * time.Second):
		t.Fatal("the read blocked, so a FIFO was opened for reading")
		return nil, nil
	}
}

// A regular file swapped for another entry after ReadRegular's lstat is refused with
// the kind swapped, whatever it was swapped for, and the read never blocks and never
// returns the bytes of the entry swapped in.
func TestReadRegularRefusesEveryEntrySwappedBetweenLstatAndRead(t *testing.T) {
	swaps := map[string]func(t *testing.T, dir, victim string){
		"a symlink to a sibling inside the tree": func(t *testing.T, dir, victim string) {
			if err := os.Symlink("sibling.json", victim); err != nil {
				t.Fatal(err)
			}
		},
		"a symlink to a file outside the tree": func(t *testing.T, dir, victim string) {
			outside := filepath.Join(t.TempDir(), "outside.json")
			write(t, filepath.Dir(outside), filepath.Base(outside), []byte("SIBLING-BYTES"))
			if err := os.Symlink(outside, victim); err != nil {
				t.Fatal(err)
			}
		},
		"a FIFO": func(t *testing.T, dir, victim string) {
			if err := syscall.Mkfifo(victim, 0o600); err != nil {
				t.Fatal(err)
			}
		},
		"a directory": func(t *testing.T, dir, victim string) {
			if err := os.Mkdir(victim, 0o750); err != nil {
				t.Fatal(err)
			}
		},
		"a different regular file renamed over it": func(t *testing.T, dir, victim string) {
			// other.tmp was created before the victim was removed, so it cannot reuse
			// the victim's inode number, which a file made after the removal could.
			if err := os.Rename(filepath.Join(dir, "other.tmp"), victim); err != nil {
				t.Fatal(err)
			}
		},
	}
	for name, swap := range swaps {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			write(t, dir, "victim.json", []byte("ORIGINAL"))
			write(t, dir, "sibling.json", []byte("SIBLING-BYTES"))
			write(t, dir, "other.tmp", []byte("SIBLING-BYTES"))
			root := openTree(t, dir)
			ran := false
			restore := SetAfterLstat(func(rel string) {
				if rel != "victim.json" {
					return
				}
				ran = true
				if err := os.Remove(filepath.Join(dir, rel)); err != nil {
					t.Error(err)
				}
				swap(t, dir, filepath.Join(dir, rel))
			})
			t.Cleanup(restore)
			body, err := readWithin(t, func() ([]byte, error) { return ReadRegular(root, "victim.json") })
			if !ran {
				t.Fatal("the hook never ran, so the swap was not tested")
			}
			if got := kindOfErr(err); got != "swapped" {
				t.Fatalf("a swapped entry gave kind %q and error %v, want kind swapped", got, err)
			}
			if bytes.Contains(body, []byte("SIBLING-BYTES")) || len(body) != 0 {
				t.Errorf("a refused read returned bytes: %q", body)
			}
		})
	}
}

// A file renamed away and its old name made a link to it is the one swap whose target
// is the very file that was listed: the read refuses it as swapped or returns exactly
// the listed file's bytes, and never anything else.
func TestReadRegularOfTheListedFileRenamedAwayReadsOnlyThatFile(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, "victim.json", []byte("ORIGINAL"))
	root := openTree(t, dir)
	restore := SetAfterLstat(func(rel string) {
		victim := filepath.Join(dir, rel)
		if err := os.Rename(victim, filepath.Join(dir, "moved.json")); err != nil {
			t.Error(err)
		}
		if err := os.Symlink("moved.json", victim); err != nil {
			t.Error(err)
		}
	})
	t.Cleanup(restore)
	body, err := ReadRegular(root, "victim.json")
	if err != nil && kindOfErr(err) != "swapped" {
		t.Fatalf("unexpected error %v", err)
	}
	if err == nil && string(body) != "ORIGINAL" {
		t.Fatalf("read %q, want the listed file's bytes", body)
	}
}

func TestReadRegularNamesTheKindOfEveryEntryThatIsNotARegularFile(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, "plain.json", []byte("plain"))
	write(t, dir, "target.json", []byte("target"))
	if err := os.Symlink("target.json", filepath.Join(dir, "link")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("nowhere", filepath.Join(dir, "dangling")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("loop", filepath.Join(dir, "loop")); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(filepath.Join(dir, "pipe"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(dir, "folder"), 0o750); err != nil {
		t.Fatal(err)
	}
	short, err := os.MkdirTemp("", "s")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(short) })
	listener, err := net.Listen("unix", filepath.Join(short, "sock"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	if err := os.Rename(filepath.Join(short, "sock"), filepath.Join(dir, "socket")); err != nil {
		t.Fatal(err)
	}
	root := openTree(t, dir)
	want := map[string]string{
		"link": "symlink", "dangling": "symlink", "loop": "symlink",
		"pipe": "fifo", "socket": "socket", "folder": "irregular",
	}
	for name, kind := range want {
		body, err := readWithin(t, func() ([]byte, error) { return ReadRegular(root, name) })
		if got := kindOfErr(err); got != kind || body != nil {
			t.Errorf("%s: kind %q and %d bytes (%v), want kind %q and no bytes", name, got, len(body), err, kind)
		}
		var nr *NotRegularError
		if errors.As(err, &nr) && nr.Path != name {
			t.Errorf("%s: the error names %q", name, nr.Path)
		}
	}
	body, err := ReadRegular(root, "plain.json")
	if err != nil || string(body) != "plain" {
		t.Errorf("a regular file: %q %v", body, err)
	}
	if _, err := ReadRegular(root, "absent.json"); !errors.Is(err, os.ErrNotExist) || kindOfErr(err) != "" {
		t.Errorf("a missing file: %v, want a not-exist error and no kind", err)
	}
}

// Every component of a sub-path must be a real directory: a link is refused whether it
// leaves the tree or stays inside it, and an unsafe spelling never reaches the disk.
func TestOpenSubRefusesLinksAndUnsafeSpellings(t *testing.T) {
	outside := t.TempDir()
	write(t, outside, "out.json", []byte("OUTSIDE"))
	dir := t.TempDir()
	write(t, dir, "real/inner/f.json", []byte("inner"))
	write(t, dir, "plain.txt", []byte("file"))
	if err := os.Symlink(outside, filepath.Join(dir, "out-link")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("real", filepath.Join(dir, "in-link")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("../real", filepath.Join(dir, "real", "up-link")); err != nil {
		t.Fatal(err)
	}
	root := openTree(t, dir)
	for _, rel := range []string{"out-link", "in-link", "in-link/inner", "real/up-link", "real/up-link/inner", "out-link/x"} {
		if _, err := OpenSub(root, rel); kindOfErr(err) != "symlink" {
			t.Errorf("OpenSub(%q) = %v, want a symlink refusal", rel, err)
		}
	}
	for _, rel := range []string{"", ".", "..", "../x", "/etc", "real//inner", "real/./inner", "real/inner/", "real/../real", "/"} {
		if _, err := OpenSub(root, rel); !errors.Is(err, ErrUnsafePath) {
			t.Errorf("OpenSub(%q) = %v, want ErrUnsafePath", rel, err)
		}
	}
	if _, err := OpenSub(root, "absent/inner"); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("a missing directory: %v", err)
	}
	if _, err := OpenSub(root, "plain.txt"); err == nil {
		t.Error("a regular file was opened as a directory")
	}
	sub, err := OpenSub(root, "real/inner")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = sub.Close() }()
	if body, err := ReadRegular(sub, "f.json"); err != nil || string(body) != "inner" {
		t.Errorf("a file below a sub-root: %q %v", body, err)
	}
}

// A directory component swapped for a link after its lstat is refused as swapped.
func TestOpenSubRefusesAComponentSwappedForALinkAfterItsLstat(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, "real/f.json", []byte("real"))
	write(t, dir, "decoy/f.json", []byte("decoy"))
	root := openTree(t, dir)
	restore := SetAfterLstat(func(rel string) {
		if rel != "real" {
			return
		}
		if err := os.RemoveAll(filepath.Join(dir, "real")); err != nil {
			t.Error(err)
		}
		if err := os.Symlink("decoy", filepath.Join(dir, "real")); err != nil {
			t.Error(err)
		}
	})
	t.Cleanup(restore)
	_, err := OpenSub(root, "real")
	if got := kindOfErr(err); got != "swapped" {
		t.Fatalf("OpenSub gave kind %q and error %v, want swapped", got, err)
	}
}

// ReadPath reads a file below directories that are all real, and LstatPath reports a
// link as a link; both refuse a link in the directory part.
func TestReadPathAndLstatPathGuardTheDirectoryPart(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, "a/b/c.json", []byte("deep"))
	write(t, dir, "top.json", []byte("top"))
	if err := os.Symlink("a", filepath.Join(dir, "alias")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("top.json", filepath.Join(dir, "a", "file-link")); err != nil {
		t.Fatal(err)
	}
	root := openTree(t, dir)
	for rel, want := range map[string]string{"a/b/c.json": "deep", "top.json": "top"} {
		if body, err := ReadPath(root, rel); err != nil || string(body) != want {
			t.Errorf("ReadPath(%q) = %q %v", rel, body, err)
		}
	}
	if _, err := ReadPath(root, "alias/b/c.json"); kindOfErr(err) != "symlink" {
		t.Errorf("a file below a linked directory: %v", err)
	}
	if _, err := ReadPath(root, "a/file-link"); kindOfErr(err) != "symlink" {
		t.Errorf("a linked file: %v", err)
	}
	if _, err := ReadPath(root, "a/../top.json"); !errors.Is(err, ErrUnsafePath) {
		t.Errorf("a parent traversal: %v", err)
	}
	if _, err := ReadPath(root, "a/missing/c.json"); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("a missing directory: %v", err)
	}
	info, err := LstatPath(root, "a/file-link")
	if err != nil || info.Mode()&os.ModeSymlink == 0 {
		t.Errorf("LstatPath of a link: %v %v", info, err)
	}
	info, err = LstatPath(root, "a")
	if err != nil || !info.IsDir() {
		t.Errorf("LstatPath of a directory: %v %v", info, err)
	}
	if _, err := LstatPath(root, "alias/b"); kindOfErr(err) != "symlink" {
		t.Errorf("LstatPath below a linked directory: %v", err)
	}
}

// ReadTree returns the first refusal in walk order, names it, and returns no files.
func TestReadTreeNamesTheFirstEntryThatIsNotARegularFileInWalkOrder(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, "set/a.json", []byte("a"))
	write(t, dir, "set/b/c.json", []byte("c"))
	write(t, dir, "set/z.json", []byte("z"))
	root := openTree(t, dir)
	files, err := ReadTree(root, "set")
	if err != nil || len(files) != 3 || string(files["b/c.json"]) != "c" {
		t.Fatalf("a clean tree: %v %v", files, err)
	}
	if err := os.Symlink("a.json", filepath.Join(dir, "set", "b", "m-link")); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(filepath.Join(dir, "set", "y-pipe"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err = readWithin(t, func() ([]byte, error) {
		var readErr error
		files, readErr = ReadTree(root, "set")
		return nil, readErr
	})
	var nr *NotRegularError
	if !errors.As(err, &nr) || nr.Kind != "symlink" || nr.Path != "b/m-link" || files != nil {
		t.Fatalf("got %v %v, want the symlink b/m-link first", files, err)
	}
	if _, err := ReadTree(root, "../set"); !errors.Is(err, ErrUnsafePath) {
		t.Errorf("a tree named with a parent traversal: %v", err)
	}
}

// A directory swapped for a link to another directory of the tree after the walk listed
// it is refused, so one tree never holds the same bytes under two names.
func TestReadTreeRefusesADirectorySwappedForALinkAfterItWasListed(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, "set/a/x.json", []byte("a"))
	write(t, dir, "set/b/y.json", []byte("b"))
	root := openTree(t, dir)
	restore := SetAfterLstat(func(rel string) {
		if rel != "a" {
			return
		}
		if err := os.RemoveAll(filepath.Join(dir, "set", "a")); err != nil {
			t.Error(err)
		}
		if err := os.Symlink("b", filepath.Join(dir, "set", "a")); err != nil {
			t.Error(err)
		}
	})
	t.Cleanup(restore)
	files, err := ReadTree(root, "set")
	if files != nil || kindOfErr(err) != "swapped" {
		t.Fatalf("got %v %v, want kind swapped and no files", files, err)
	}
}
