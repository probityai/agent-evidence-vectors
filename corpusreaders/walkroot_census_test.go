package corpusreaders

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

// The census reads the Go files of this directory and of cmd/aee-verify with
// go/parser and fails when a directory walk opens, reads or stats the path it was
// handed by name. A walk lists a path and the open then follows whatever the path
// names by then, so a directory entry swapped for a symlink between the two is
// read from outside the tree (gosec G122). The root-scoped form is
// internal/treecopy, or an fs.FS over os.OpenRoot or os.DirFS.

// walkRootProductionFiles are the files that still hold the old form on purpose.
// They read a corpus under judgement, so rooting them changes verdicts and belongs
// to its own item: board row AEV-WALK-ROOT-PROD-1209. They are named here and
// nowhere else, and a file that is not named fails.
var walkRootProductionFiles = map[string]bool{
	"recorded.go":        true,
	"refundconnected.go": true,
	"w3cintake.go":       true,
}

// walkOpeners are the os functions that open or stat a path by name.
var walkOpeners = map[string]bool{
	"ReadFile": true, "Open": true, "OpenFile": true, "Stat": true, "Lstat": true, "Readlink": true,
}

// walkCensusDirs are the directories the census reads, relative to this package.
var walkCensusDirs = []string{".", filepath.Join("..", "cmd", "aee-verify")}

// localNames returns the names a file gives the package at path, "" when it does
// not import it.
func localNames(file *ast.File, path, def string) string {
	for _, imp := range file.Imports {
		if strings.Trim(imp.Path.Value, `"`) != path {
			continue
		}
		if imp.Name != nil {
			return imp.Name.Name
		}
		return def
	}
	return ""
}

// selectorOf returns pkg and name of a call written pkg.name(...), else "".
func selectorOf(call *ast.CallExpr) (string, string) {
	sel, ok := call.Fun.(*ast.SelectorExpr)
	if !ok {
		return "", ""
	}
	id, ok := sel.X.(*ast.Ident)
	if !ok {
		return "", ""
	}
	return id.Name, sel.Sel.Name
}

// walkCall is one directory walk found in a file.
type walkCall struct {
	pos      token.Position
	callback ast.Node // the function literal, or the expression that is not one
	fn       *ast.FuncDecl
}

func walksOf(fset *token.FileSet, file *ast.File) []walkCall {
	filepathName := localNames(file, "path/filepath", "filepath")
	fsName := localNames(file, "io/fs", "fs")
	var out []walkCall
	for _, decl := range file.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok {
			continue
		}
		ast.Inspect(fn, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok || len(call.Args) == 0 {
				return true
			}
			pkg, name := selectorOf(call)
			isWalk := (filepathName != "" && pkg == filepathName && (name == "Walk" || name == "WalkDir")) ||
				(fsName != "" && pkg == fsName && name == "WalkDir")
			if isWalk {
				out = append(out, walkCall{pos: fset.Position(call.Pos()), callback: call.Args[len(call.Args)-1], fn: fn})
			}
			return true
		})
	}
	return out
}

// walkFiles returns the parsed Go files of the census directories.
func walkFiles(t *testing.T) (*token.FileSet, map[string]*ast.File) {
	t.Helper()
	fset := token.NewFileSet()
	files := map[string]*ast.File{}
	for _, dir := range walkCensusDirs {
		entries, err := os.ReadDir(dir)
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range entries {
			if e.IsDir() || !strings.HasSuffix(e.Name(), ".go") {
				continue
			}
			path := filepath.Join(dir, e.Name())
			f, err := parser.ParseFile(fset, path, nil, parser.ParseComments|parser.SkipObjectResolution)
			if err != nil {
				t.Fatal(err)
			}
			files[path] = f
		}
	}
	if len(files) < 20 {
		t.Fatalf("the census read %d Go files, so it asserted too little", len(files))
	}
	return fset, files
}

func TestNoTestWalkCallbackOpensItsWalkedPathByName(t *testing.T) {
	fset, files := walkFiles(t)
	walks := 0
	for path, file := range files {
		base := filepath.Base(path)
		if walkRootProductionFiles[base] {
			continue
		}
		osName := localNames(file, "os", "os")
		for _, w := range walksOf(fset, file) {
			walks++
			where := path
			lit, isLit := w.callback.(*ast.FuncLit)
			if !isLit {
				t.Errorf("%s: a walk whose callback is not a function literal, which the census cannot read; use internal/treecopy or an fs.FS over os.OpenRoot", where)
				continue
			}
			ast.Inspect(lit.Body, func(n ast.Node) bool {
				call, ok := n.(*ast.CallExpr)
				if !ok {
					return true
				}
				if pkg, name := selectorOf(call); osName != "" && pkg == osName && walkOpeners[name] {
					t.Errorf("%s: a walk callback calls %s.%s on a walked path, which can be raced into reading outside the tree (G122). "+
						"Copy or read the tree through internal/treecopy, or walk an fs.FS over os.OpenRoot. Only %s may keep the old form, "+
						"and only until board row AEV-WALK-ROOT-PROD-1209 closes",
						where, pkg, name, strings.Join(censusNames(walkRootProductionFiles), ", "))
				}
				return true
			})
			// Every test file that walks a tree reads it through a root or an fs.FS.
			if strings.HasSuffix(base, "_test.go") && !rootedIn(w.fn, file) {
				t.Errorf("%s: %s walks a tree without os.OpenRoot or os.DirFS in the same function", where, w.fn.Name.Name)
			}
		}
	}
	t.Logf("the census read %d Go files and %d walks outside the named production files", len(files), walks)
}

// The three readers of a corpus under judgement read their trees through the root: no
// gosec waiver in them names the walk findings, the exception list above is empty, and
// no walk callback in them reads or stats a walked path by name.
func TestProductionWalkCallbacksReadThroughTheRoot(t *testing.T) {
	if len(walkRootProductionFiles) != 0 {
		t.Errorf("the exception list still names %s", strings.Join(censusNames(walkRootProductionFiles), ", "))
	}
	fset, files := walkFiles(t)
	waiver := "#no" + "sec"
	for _, name := range []string{"recorded.go", "refundconnected.go", "w3cintake.go"} {
		file := files[name]
		if file == nil {
			t.Fatalf("the census did not read %s", name)
		}
		for _, group := range file.Comments {
			for _, c := range group.List {
				text := strings.ToLower(c.Text)
				if strings.Contains(text, waiver) && (strings.Contains(text, "g122") || strings.Contains(text, "g304")) {
					t.Errorf("%s: a gosec waiver naming a walk or read finding: %q", fset.Position(c.Pos()), c.Text)
				}
			}
		}
		osName := localNames(file, "os", "os")
		byName := map[string]bool{"ReadFile": true, "Open": true, "OpenFile": true, "Stat": true, "Lstat": true, "ReadDir": true}
		for _, w := range walksOf(fset, file) {
			lit, ok := w.callback.(*ast.FuncLit)
			if !ok {
				t.Errorf("%s: a walk whose callback is not a function literal", fset.Position(w.callback.Pos()))
				continue
			}
			ast.Inspect(lit.Body, func(n ast.Node) bool {
				if call, ok := n.(*ast.CallExpr); ok {
					if pkg, fn := selectorOf(call); osName != "" && pkg == osName && byName[fn] {
						t.Errorf("%s: a walk callback calls %s.%s by name", fset.Position(call.Pos()), pkg, fn)
					}
				}
				return true
			})
		}
	}
}

// rootedIn reports whether fn calls os.OpenRoot or os.DirFS.
func rootedIn(fn *ast.FuncDecl, file *ast.File) bool {
	osName := localNames(file, "os", "os")
	found := false
	ast.Inspect(fn, func(n ast.Node) bool {
		if call, ok := n.(*ast.CallExpr); ok {
			if pkg, name := selectorOf(call); osName != "" && pkg == osName && (name == "OpenRoot" || name == "DirFS") {
				found = true
			}
		}
		return !found
	})
	return found
}

func censusNames(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// The suppression check: no test file in corpusreaders, cmd or
// internal carries a gosec waiver that names the finding, or a lint-disable
// directive of the other kind, so the finding cannot be hidden again by the comment
// the nine copiers used.
func TestNoTestFileSuppressesG122OrNolint(t *testing.T) {
	roots := []string{".", filepath.Join("..", "cmd"), filepath.Join("..", "internal")}
	fset := token.NewFileSet()
	checked := 0
	for _, root := range roots {
		tree := os.DirFS(root)
		err := fs.WalkDir(tree, ".", func(rel string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(rel, "_test.go") {
				return err
			}
			src, err := fs.ReadFile(tree, rel)
			if err != nil {
				return err
			}
			f, err := parser.ParseFile(fset, filepath.Join(root, filepath.FromSlash(rel)), src, parser.ParseComments|parser.SkipObjectResolution)
			if err != nil {
				return err
			}
			checked++
			for _, group := range f.Comments {
				for _, c := range group.List {
					text := strings.ToLower(c.Text)
					if strings.Contains(text, "no"+"lint") {
						t.Errorf("%s: a lint-disable comment: %q", fset.Position(c.Pos()), c.Text)
					}
					if strings.Contains(text, "#nosec") && strings.Contains(text, "g122") {
						t.Errorf("%s: a gosec waiver naming G122: %q", fset.Position(c.Pos()), c.Text)
					}
				}
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	if checked < 30 {
		t.Fatalf("only %d test files were read, so this test asserted too little", checked)
	}
}
