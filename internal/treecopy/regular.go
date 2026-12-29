package treecopy

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"strings"
	"sync/atomic"
)

// The kinds of a NotRegularError. Swapped is an entry that was a regular file (or a
// directory) when it was listed and was something else, or another file, by the time it
// was read.
const (
	KindSymlink   = "symlink"
	KindFIFO      = "fifo"
	KindSocket    = "socket"
	KindDevice    = "device"
	KindIrregular = "irregular"
	KindSwapped   = "swapped"
)

// NotRegularError is the refusal of an entry that is not a regular file, or that was
// swapped while it was read. Path is relative to the tree being read, with slashes.
type NotRegularError struct {
	Path string
	Kind string
}

func (e *NotRegularError) Error() string {
	if e.Kind == KindSwapped {
		return fmt.Sprintf("%s was swapped for another entry while it was read, so it is not a regular file", e.Path)
	}
	article := "a"
	if strings.ContainsRune("aeiou", rune(e.Kind[0])) {
		article = "an"
	}
	return fmt.Sprintf("%s is %s %s, not a regular file", e.Path, article, e.Kind)
}

// ErrUnsafePath is the refusal of a sub-path that is empty, absolute or holds an empty,
// "." or ".." component: such a path names no directory entry of the tree.
var ErrUnsafePath = errors.New("treecopy: not a path inside the tree")

// afterLstat is the swap hook of the tests: it runs with the tree-relative path of an
// entry between the lstat that found it regular (or a directory) and the open that
// reads it, so a test swaps the entry there with no sleep and no second goroutine.
var afterLstat atomic.Pointer[func(rel string)]

// SetAfterLstat installs fn as the swap hook and returns the function that removes it.
// It exists for tests of the race this package closes; a production call never sets it.
func SetAfterLstat(fn func(rel string)) (restore func()) {
	afterLstat.Store(&fn)
	return func() { afterLstat.Store(nil) }
}

func runAfterLstat(full string) {
	if h := afterLstat.Load(); h != nil {
		(*h)(full)
	}
}

// kindOf names a mode that is neither a regular file nor a directory.
func kindOf(m fs.FileMode) string {
	switch {
	case m&fs.ModeSymlink != 0:
		return KindSymlink
	case m&fs.ModeNamedPipe != 0:
		return KindFIFO
	case m&fs.ModeSocket != 0:
		return KindSocket
	case m&fs.ModeDevice != 0:
		return KindDevice
	}
	return KindIrregular
}

// splitRel checks a slash-separated sub-path and returns its components.
func splitRel(rel string) ([]string, error) {
	parts := strings.Split(rel, "/")
	for _, part := range parts {
		if part == "" || part == "." || part == ".." || strings.ContainsRune(part, 0) {
			return nil, fmt.Errorf("%w: %q", ErrUnsafePath, rel)
		}
	}
	return parts, nil
}

// swappedOrErr turns a failed open into the swapped refusal when the entry is no longer
// what the lstat found, and otherwise returns the open's own error.
func swappedOrErr(parent *os.Root, name string, before fs.FileInfo, full string, wantDir bool, openErr error) error {
	now, err := parent.Lstat(name)
	if err != nil {
		return openErr
	}
	wrongKind := (wantDir && !now.IsDir()) || (!wantDir && !now.Mode().IsRegular())
	if wrongKind || !os.SameFile(before, now) {
		return &NotRegularError{Path: full, Kind: KindSwapped}
	}
	return openErr
}

// readRegular reads the regular file name of root. full is the path the caller reports.
// The lstat must find a regular file; the open is O_NONBLOCK and O_NOFOLLOW where the
// platform has them, so a FIFO swapped in never blocks it; and the handle's own stat
// must be a regular file that os.SameFile as the lstat, so an entry swapped at any point
// between the two, an in-tree link included, is refused whatever the open followed.
func readRegular(root *os.Root, name, full string) ([]byte, error) {
	before, err := root.Lstat(name)
	if err != nil {
		return nil, err
	}
	if !before.Mode().IsRegular() {
		return nil, &NotRegularError{Path: full, Kind: kindOf(before.Mode())}
	}
	runAfterLstat(full)
	f, err := root.OpenFile(name, os.O_RDONLY|openFlags, 0)
	if err != nil {
		return nil, swappedOrErr(root, name, before, full, false, err)
	}
	defer func() { _ = f.Close() }()
	after, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !after.Mode().IsRegular() || !os.SameFile(before, after) {
		return nil, &NotRegularError{Path: full, Kind: KindSwapped}
	}
	return io.ReadAll(f)
}

// ReadRegular reads the regular file rel of root. Only the last component is guarded: a
// rel with a directory part follows an in-tree link in it, so a caller with such a path
// reads it with ReadPath.
func ReadRegular(root *os.Root, rel string) ([]byte, error) {
	return readRegular(root, rel, rel)
}

// openChild opens the directory name of parent as a root of its own. The lstat must find
// a directory, and the opened root must be that same directory, so a component swapped
// for a link after the lstat is refused even when the open followed it inside the tree.
func openChild(parent *os.Root, name, full string) (*os.Root, error) {
	before, err := parent.Lstat(name)
	if err != nil {
		return nil, err
	}
	if !before.IsDir() {
		if kind := kindOf(before.Mode()); !before.Mode().IsRegular() {
			return nil, &NotRegularError{Path: full, Kind: kind}
		}
		return nil, &fs.PathError{Op: "opensub", Path: full, Err: errors.New("not a directory")}
	}
	runAfterLstat(full)
	next, err := parent.OpenRoot(name)
	if err != nil {
		return nil, swappedOrErr(parent, name, before, full, true, err)
	}
	after, err := next.Stat(".")
	if err != nil || !os.SameFile(before, after) {
		_ = next.Close()
		if err != nil {
			return nil, err
		}
		return nil, &NotRegularError{Path: full, Kind: KindSwapped}
	}
	return next, nil
}

// OpenSub opens the directory rel below root, one component at a time: every component
// must be a real directory, so a symlink is refused wherever it points (os.Root itself
// refuses only a link that leaves the root), and an empty, "." or ".." component or an
// absolute rel is ErrUnsafePath. The caller closes the result.
func OpenSub(root *os.Root, rel string) (*os.Root, error) {
	parts, err := splitRel(rel)
	if err != nil {
		return nil, err
	}
	cur, prefix := root, ""
	for i, part := range parts {
		if i > 0 {
			prefix += "/"
		}
		prefix += part
		next, err := openChild(cur, part, prefix)
		if cur != root {
			_ = cur.Close()
		}
		if err != nil {
			return nil, err
		}
		cur = next
	}
	return cur, nil
}

// split opens the directory part of rel and returns it with the last component, and a
// function that closes what it opened.
func split(root *os.Root, rel string) (dir *os.Root, base string, closeDir func(), err error) {
	parts, err := splitRel(rel)
	if err != nil {
		return nil, "", nil, err
	}
	base = parts[len(parts)-1]
	if len(parts) == 1 {
		return root, base, func() {}, nil
	}
	dir, err = OpenSub(root, strings.Join(parts[:len(parts)-1], "/"))
	if err != nil {
		return nil, "", nil, err
	}
	return dir, base, func() { _ = dir.Close() }, nil
}

// ReadPath reads the regular file rel below root: ReadRegular of the last component
// below a directory part opened with OpenSub.
func ReadPath(root *os.Root, rel string) ([]byte, error) {
	dir, base, closeDir, err := split(root, rel)
	if err != nil {
		return nil, err
	}
	defer closeDir()
	return readRegular(dir, base, rel)
}

// LstatPath is the lstat of rel below root, with the directory part opened with OpenSub.
func LstatPath(root *os.Root, rel string) (fs.FileInfo, error) {
	dir, base, closeDir, err := split(root, rel)
	if err != nil {
		return nil, err
	}
	defer closeDir()
	return dir.Lstat(base)
}

// ReadTree reads every regular file of the tree rel below root. The first entry in walk
// order that is not a directory or a regular file is returned as a *NotRegularError
// naming it, and no file is returned with an error. The keys are slash-separated paths
// relative to rel.
func ReadTree(root *os.Root, rel string) (map[string][]byte, error) {
	sub, err := OpenSub(root, rel)
	if err != nil {
		return nil, err
	}
	defer func() { _ = sub.Close() }()
	return collect(sub)
}

// collect reads every regular file below dir.
func collect(dir *os.Root) (map[string][]byte, error) {
	files := map[string][]byte{}
	err := walkTree(dir, "", func(rel string, d fs.DirEntry, read func() ([]byte, error)) error {
		if d.IsDir() {
			return nil
		}
		body, err := read()
		if err != nil {
			return err
		}
		files[rel] = body
		return nil
	})
	if err != nil {
		return nil, err
	}
	return files, nil
}

// walkTree visits the entries below dir in lexical order, depth first: each directory
// before its contents, each regular file with a read function that reads it through the
// directory's own root, and it returns a *NotRegularError for the first entry that is
// neither. A subdirectory is entered through openChild, so one swapped for a link after
// it was listed is refused instead of followed. prefix is the slash-terminated path of
// dir below the tree being walked.
func walkTree(dir *os.Root, prefix string, visit func(rel string, d fs.DirEntry, read func() ([]byte, error)) error) error {
	entries, err := fs.ReadDir(dir.FS(), ".")
	if err != nil {
		return err
	}
	for _, d := range entries {
		name := d.Name()
		full := prefix + name
		switch {
		case d.IsDir():
			if err := visit(full, d, nil); err != nil {
				return err
			}
			next, err := openChild(dir, name, full)
			if err != nil {
				return err
			}
			err = walkTree(next, full+"/", visit)
			_ = next.Close()
			if err != nil {
				return err
			}
		case d.Type().IsRegular():
			read := func() ([]byte, error) {
				if beforeRead != nil {
					beforeRead(full)
				}
				return readRegular(dir, name, full)
			}
			if err := visit(full, d, read); err != nil {
				return err
			}
		default:
			return &NotRegularError{Path: full, Kind: kindOf(d.Type())}
		}
	}
	return nil
}
