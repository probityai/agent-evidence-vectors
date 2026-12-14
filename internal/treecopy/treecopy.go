// Package treecopy copies and reads a directory tree through one os.Root.
//
// A walk that lists a path and then opens it by name can be raced: between the
// listing and the open, a directory entry can be swapped for a symlink that
// leaves the tree, and the open follows it (gosec G122). Here the tree is opened
// once with os.OpenRoot and walked as an fs.FS over that root, so every read is
// resolved inside the root and a path that would leave it is an error. An entry
// that is neither a directory nor a regular file, a symlink included, is an error
// that names it: the trees this package is used on are committed fixtures, which
// hold none, so a symlink there is a defect to see and never one to follow.
//
// The package is standard library only and is meant for tests and tools that
// stage a corpus before editing it.
package treecopy

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
)

const (
	// dirMode and fileMode are the modes the copiers this package replaced wrote.
	dirMode  fs.FileMode = 0o750
	fileMode fs.FileMode = 0o600
)

// beforeRead is a test hook called with the slash-separated relative path of a
// file after the walk has listed it as a regular file and before it is read. A
// test swaps the file there, so the race the root closes is exercised without a
// sleep or a goroutine. It is nil outside tests.
var beforeRead func(rel string)

// Copy copies the tree at from into to. Directories are created with mode 0o750
// and files written with mode 0o600; a destination file that exists is
// overwritten and a destination directory that exists is kept. It returns the
// first error, and an entry that is neither a directory nor a regular file is one.
func Copy(from, to string) error {
	return walk(from, func(rel string, d fs.DirEntry, read func() ([]byte, error)) error {
		target := filepath.Join(to, filepath.FromSlash(rel))
		if d.IsDir() {
			return os.MkdirAll(target, dirMode)
		}
		body, err := read()
		if err != nil {
			return err
		}
		return os.WriteFile(target, body, fileMode)
	})
}

// ReadAll reads every regular file of the tree at dir. The keys are the
// slash-separated paths relative to dir, each present once.
func ReadAll(dir string) (map[string][]byte, error) {
	files := map[string][]byte{}
	err := walk(dir, func(rel string, d fs.DirEntry, read func() ([]byte, error)) error {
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

// walk opens dir as a root and calls visit for each directory and each regular
// file in it, with a read function that reads that file through the root.
func walk(dir string, visit func(rel string, d fs.DirEntry, read func() ([]byte, error)) error) error {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()
	tree := root.FS()
	return fs.WalkDir(tree, ".", func(rel string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !d.IsDir() && !d.Type().IsRegular() {
			return fmt.Errorf("treecopy: %s in %s is %s, not a regular file or a directory", rel, dir, d.Type())
		}
		read := func() ([]byte, error) {
			if beforeRead != nil {
				beforeRead(rel)
			}
			return fs.ReadFile(tree, rel)
		}
		return visit(rel, d, read)
	})
}
