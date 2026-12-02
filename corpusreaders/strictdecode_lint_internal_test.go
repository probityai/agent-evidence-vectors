package corpusreaders

import (
	"fmt"
	"go/ast"
	"go/importer"
	"go/parser"
	"go/token"
	"go/types"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

// The strict-decode lint: the rule that one decoder reads every JSON text a Go
// reader did not write, and one file reads every number it decodes, as code.
// It type-checks every non-test file of this package and of every command under
// cmd/, and refuses:
//
//	L1  a use of encoding/json's Unmarshal or NewDecoder, or of a *json.Decoder
//	    method, outside strictjson.go (an alias or a method value is a use);
//	L2  a type assertion or type-switch case of float64 or float32 on an
//	    interface value, or an == or != between an interface value and a float,
//	    outside pynumber.go: after strictDecode a number is a json.Number, so
//	    such a check never matches and silently drops what it guarded;
//	L3  a type reachable from the static type of a decode target (through
//	    fields json fills, elements, map values and pointers) whose kind is
//	    float32 or float64. A decode target is the argument of a decode entry
//	    (strictDecode, StrictDecode, strictDecodeExcept, strictDecodeExempt,
//	    strictDecodeDepth, strictDecodePrefix, strictTokenStream.Decode) or of any function that
//	    passes one of its own parameters on to a decode entry, found to a fixed
//	    point (a wrapper such as scReadJSON(dir, name string, into any)), so a
//	    target typed any at the entry is still checked at its caller;
//	L4  a use of a json.Number method (Float64, Int64, String) or a conversion
//	    of a json.Number to a string, outside pynumber.go.
//
// lintAllow names the functions a rule admits, each with its reason; an entry
// that no longer matches a site fails the test, so the list cannot go stale.
var lintAllow = map[string]map[string]string{
	"L1": {},
	"L2": {
		"catalogtrust.go:ctNumbersFirst": "ctNumber is the double catalogtrust's own parser (ctParse) reads a literal as, never a strictDecode value; |double| > 2^53-1 refuses exactly the literals catalogtrust.py _numbers_first refuses, every int up to 2^53 being a double",
		"catalogtrust.go:ctWrite":        "the RFC 8785 writer writes the double catalogtrust's own parser (ctParse) reads as ECMAScript Number::toString, the form catalogtrust.py _number writes; encoding/json never decodes these values",
		"decisionrecord_json.go":         "the decision-record reader's own JSON parser yields float64 for its own number domain; encoding/json never decodes these values",
		"decisionrecord_read.go":         "reads values the decision-record reader's own parser yields as float64; encoding/json never decodes these values",
		"agentdecision.go:adWrite":       "writes the RFC 8785 spelling of an adFloat, a double the reader's own adNumber built from the literal text (canonical.py _encode's float arm); no decoded json.Number reaches it",
	},
	"L3": {},
	"L4": {
		"a2ajcs.go:a2aWrite":           "a2aExactNumber checks the token's own text against the shortest spelling of its double, as a2ajcs.py _exact_integer and _exact_number check the text parse_int and parse_float receive",
		"w3cjcs.go:jcsProfileNumber":   "the jcs-sha256 profile decides on the token's exact decimal value, as w3creport.py's Decimal tokens do (w3creport.py:292-305), and a refusal names the token as written",
		"w3cjcs.go:jcsPlainNumber":     "RFC 8785 writes the double float(Decimal(token)) gives (w3creport.py:281-289), and a refusal names the token as written",
		"w3cjcs.go:w3cNumberEqualsInt": "w3creport.py reads a number as the exact Decimal of its token (w3creport.py:205-219), so == decides on the token's exact value, which no double reading gives",
	},
}

type lintSite struct{ rule, file, fn, what string }

func (s lintSite) String() string { return fmt.Sprintf("%s %s %s: %s", s.rule, s.file, s.fn, s.what) }

// checkedPackage is one type-checked package of the lint's input.
type checkedPackage struct {
	info  *types.Info
	files []*ast.File
	fset  *token.FileSet
}

func checkPackage(t *testing.T, fset *token.FileSet, path string, files []*ast.File) checkedPackage {
	t.Helper()
	info := &types.Info{
		Types: map[ast.Expr]types.TypeAndValue{},
		Uses:  map[*ast.Ident]types.Object{},
		Defs:  map[*ast.Ident]types.Object{},
	}
	conf := types.Config{Importer: importer.ForCompiler(fset, "source", nil)}
	if _, err := conf.Check(path, fset, files, info); err != nil {
		t.Fatalf("type-check %s: %v", path, err)
	}
	return checkedPackage{info: info, files: files, fset: fset}
}

// funcKey names a function or method across packages: each package is
// type-checked on its own, so one function is a different types.Object in the
// package that declares it and in a package that imports it.
func funcKey(obj types.Object) string {
	f, ok := obj.(*types.Func)
	if !ok || f.Pkg() == nil {
		return ""
	}
	if recv := recvNamed(obj); recv != "" {
		return f.Pkg().Path() + "." + recv + "." + f.Name()
	}
	return f.Pkg().Path() + "." + f.Name()
}

// decodeEntries are the functions whose argument at the given index is decoded
// into: the entries of strictjson.go. A fixture package declares its own
// strictDecode, so the entries are matched by name in any package.
var decodeEntries = map[string]int{
	"strictDecode":             1,
	"StrictDecode":             1,
	"strictDecodeExcept":       1,
	"strictDecodeExempt":       1,
	"strictDecodeDepth":        1,
	"strictDecodePrefix":       1,
	"strictTokenStream.Decode": 0,
}

func entryIndex(obj types.Object) (int, bool) {
	f, ok := obj.(*types.Func)
	if !ok {
		return 0, false
	}
	name := f.Name()
	if recv := recvNamed(obj); recv != "" {
		name = recv + "." + name
	}
	i, ok := decodeEntries[name]
	return i, ok
}

// decodeTargets maps funcKey to the indexes of the arguments it decodes into:
// the entries, then every function that passes a parameter of its own straight
// on as a decoded argument, repeated until no function is added.
func decodeTargets(pkgs []checkedPackage) map[string]map[int]bool {
	targets := map[string]map[int]bool{}
	add := func(key string, i int) bool {
		if targets[key] == nil {
			targets[key] = map[int]bool{}
		}
		if targets[key][i] {
			return false
		}
		targets[key][i] = true
		return true
	}
	for changed := true; changed; {
		changed = false
		for _, p := range pkgs {
			for _, file := range p.files {
				for _, decl := range file.Decls {
					fd, ok := decl.(*ast.FuncDecl)
					if !ok || fd.Body == nil {
						continue
					}
					params := map[types.Object]int{}
					i := 0
					for _, field := range fd.Type.Params.List {
						for _, name := range field.Names {
							params[p.info.Defs[name]] = i
							i++
						}
						if len(field.Names) == 0 {
							i++
						}
					}
					self := funcKey(p.info.Defs[fd.Name])
					ast.Inspect(fd.Body, func(n ast.Node) bool {
						call, ok := n.(*ast.CallExpr)
						if !ok {
							return true
						}
						for _, idx := range decodedArgs(p.info, call, targets) {
							id, ok := ast.Unparen(call.Args[idx]).(*ast.Ident)
							if !ok {
								continue
							}
							if pi, ok := params[p.info.Uses[id]]; ok && self != "" && add(self, pi) {
								changed = true
							}
						}
						return true
					})
				}
			}
		}
	}
	return targets
}

// decodedArgs are the indexes of call's arguments that a decode entry or a
// wrapper of one decodes into.
func decodedArgs(info *types.Info, call *ast.CallExpr, targets map[string]map[int]bool) []int {
	id := calleeIdent(call.Fun)
	if id == nil {
		return nil
	}
	obj := info.Uses[id]
	if obj == nil {
		return nil
	}
	var out []int
	if i, ok := entryIndex(obj); ok && i < len(call.Args) {
		out = append(out, i)
	}
	for i := range targets[funcKey(obj)] {
		if i < len(call.Args) {
			out = append(out, i)
		}
	}
	return out
}

// lintPackage type-checks one package's files and returns every site the lint
// refuses, before any allowlist; decode wrappers are found within the package.
func lintPackage(t *testing.T, fset *token.FileSet, path string, files []*ast.File) []lintSite {
	t.Helper()
	p := checkPackage(t, fset, path, files)
	return lintChecked(p, decodeTargets([]checkedPackage{p}))
}

// lintChecked returns every site one checked package holds, before any allowlist.
func lintChecked(p checkedPackage, targets map[string]map[int]bool) []lintSite {
	var sites []lintSite
	for _, file := range p.files {
		name := filepath.Base(p.fset.Position(file.Pos()).Filename)
		for _, decl := range file.Decls {
			fn := "(package)"
			if d, ok := decl.(*ast.FuncDecl); ok {
				fn = d.Name.Name
			}
			ast.Inspect(decl, func(n ast.Node) bool {
				for _, s := range lintNode(p.info, n, targets) {
					s.file, s.fn = name, fn
					sites = append(sites, s)
				}
				return true
			})
		}
	}
	return sites
}

func isJSONObj(obj types.Object, names ...string) bool {
	if obj == nil || obj.Pkg() == nil || obj.Pkg().Path() != "encoding/json" {
		return false
	}
	for _, n := range names {
		if obj.Name() == n {
			return true
		}
	}
	return false
}

func recvNamed(obj types.Object) string {
	f, ok := obj.(*types.Func)
	if !ok {
		return ""
	}
	sig, ok := f.Type().(*types.Signature)
	if !ok || sig.Recv() == nil {
		return ""
	}
	rt := sig.Recv().Type()
	if p, ok := rt.(*types.Pointer); ok {
		rt = p.Elem()
	}
	if named, ok := rt.(*types.Named); ok {
		return named.Obj().Name()
	}
	return ""
}

func isJSONNumber(t types.Type) bool {
	named, ok := t.(*types.Named)
	return ok && named.Obj().Pkg() != nil && named.Obj().Pkg().Path() == "encoding/json" && named.Obj().Name() == "Number"
}

func isFloat(t types.Type) bool {
	b, ok := t.Underlying().(*types.Basic)
	return ok && b.Info()&types.IsFloat != 0
}

func isIface(t types.Type) bool {
	_, ok := t.Underlying().(*types.Interface)
	return ok
}

func lintNode(info *types.Info, n ast.Node, targets map[string]map[int]bool) []lintSite {
	var out []lintSite
	switch x := n.(type) {
	case *ast.Ident:
		obj := info.Uses[x]
		if obj == nil {
			break
		}
		if isJSONObj(obj, "Unmarshal", "NewDecoder") && recvNamed(obj) == "" {
			out = append(out, lintSite{rule: "L1", what: "json." + obj.Name()})
		}
		if isJSONObj(obj, "Decode", "Token", "More", "Buffered", "InputOffset", "UseNumber", "DisallowUnknownFields") && recvNamed(obj) == "Decoder" {
			out = append(out, lintSite{rule: "L1", what: "(*json.Decoder)." + obj.Name()})
		}
		if isJSONObj(obj, "Float64", "Int64", "String") && recvNamed(obj) == "Number" {
			out = append(out, lintSite{rule: "L4", what: "json.Number." + obj.Name()})
		}
	case *ast.TypeAssertExpr:
		if x.Type != nil && isIface(info.Types[x.X].Type) && isFloat(info.Types[x.Type].Type) {
			out = append(out, lintSite{rule: "L2", what: "assertion ." + types.ExprString(x.Type)})
		}
	case *ast.TypeSwitchStmt:
		var subject ast.Expr
		switch a := x.Assign.(type) {
		case *ast.AssignStmt:
			subject = a.Rhs[0].(*ast.TypeAssertExpr).X
		case *ast.ExprStmt:
			subject = a.X.(*ast.TypeAssertExpr).X
		}
		if subject != nil && isIface(info.Types[subject].Type) {
			for _, c := range x.Body.List {
				for _, e := range c.(*ast.CaseClause).List {
					if tv, ok := info.Types[e]; ok && tv.IsType() && isFloat(tv.Type) {
						out = append(out, lintSite{rule: "L2", what: "type switch case " + types.ExprString(e)})
					}
				}
			}
		}
	case *ast.BinaryExpr:
		if x.Op == token.EQL || x.Op == token.NEQ {
			l, r := info.Types[x.X], info.Types[x.Y]
			if l.Type != nil && r.Type != nil &&
				(isIface(l.Type) && isFloat(r.Type) || isIface(r.Type) && isFloat(l.Type)) {
				out = append(out, lintSite{rule: "L2", what: "comparison " + types.ExprString(x)})
			}
		}
	case *ast.CallExpr:
		if tv, ok := info.Types[x.Fun]; ok && tv.IsType() && len(x.Args) == 1 {
			if b, ok := tv.Type.Underlying().(*types.Basic); ok && b.Kind() == types.String && isJSONNumber(info.Types[x.Args[0]].Type) {
				out = append(out, lintSite{rule: "L4", what: "string(json.Number)"})
			}
		}
		for _, i := range decodedArgs(info, x, targets) {
			if path := floatReachable(info.Types[x.Args[i]].Type, map[types.Type]bool{}); path != "" {
				out = append(out, lintSite{rule: "L3", what: "decode target reaches a float: " + path})
			}
		}
	}
	return out
}

func calleeIdent(e ast.Expr) *ast.Ident {
	switch f := e.(type) {
	case *ast.Ident:
		return f
	case *ast.SelectorExpr:
		return f.Sel
	}
	return nil
}

// floatReachable is the path to a float32 or float64 json fills when it decodes
// into a value of type t, or "" when there is none. A type with its own
// UnmarshalJSON decodes itself (and is held to L1 there).
func floatReachable(t types.Type, seen map[types.Type]bool) string {
	if t == nil || seen[t] {
		return ""
	}
	seen[t] = true
	if implementsUnmarshaler(t) {
		return ""
	}
	if isFloat(t) {
		return t.String()
	}
	switch u := t.Underlying().(type) {
	case *types.Pointer:
		return floatReachable(u.Elem(), seen)
	case *types.Slice:
		return floatReachable(u.Elem(), seen)
	case *types.Array:
		return floatReachable(u.Elem(), seen)
	case *types.Map:
		return floatReachable(u.Elem(), seen)
	case *types.Struct:
		for i := 0; i < u.NumFields(); i++ {
			f := u.Field(i)
			if !f.Exported() && !f.Embedded() || reflectTag(u.Tag(i)) == "-" {
				continue
			}
			if p := floatReachable(f.Type(), seen); p != "" {
				return f.Name() + "." + p
			}
		}
	}
	return ""
}

func reflectTag(tag string) string {
	const key = `json:"`
	i := strings.Index(tag, key)
	if i < 0 {
		return ""
	}
	rest := tag[i+len(key):]
	if j := strings.IndexByte(rest, '"'); j >= 0 {
		rest = rest[:j]
	}
	name, _, _ := strings.Cut(rest, ",")
	return name
}

func implementsUnmarshaler(t types.Type) bool {
	for _, cand := range []types.Type{t, types.NewPointer(t)} {
		ms := types.NewMethodSet(cand)
		if sel := ms.Lookup(nil, "UnmarshalJSON"); sel != nil {
			return true
		}
	}
	return false
}

func parseDir(t *testing.T, fset *token.FileSet, dir string, keep func(string) bool) []*ast.File {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var files []*ast.File
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || !strings.HasSuffix(name, ".go") || !keep(name) {
			continue
		}
		f, err := parser.ParseFile(fset, filepath.Join(dir, name), nil, parser.SkipObjectResolution)
		if err != nil {
			t.Fatal(err)
		}
		files = append(files, f)
	}
	return files
}

func notTest(name string) bool { return !strings.HasSuffix(name, "_test.go") }

func lintExempt(s lintSite) bool {
	switch {
	case s.rule == "L1" && s.file == "strictjson.go":
		return true
	case (s.rule == "L2" || s.rule == "L4") && s.file == "pynumber.go":
		return true
	}
	return false
}

// TestStrictDecodeLint runs the lint over this package and every command, and
// holds the allowlist to the sites it still admits.
func TestStrictDecodeLint(t *testing.T) {
	fset := token.NewFileSet()
	type pkg struct{ path, dir string }
	pkgs := []pkg{{"github.com/probityai/agent-evidence-vectors/corpusreaders", "."}}
	cmds, err := os.ReadDir(filepath.Join("..", "cmd"))
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range cmds {
		if c.IsDir() {
			pkgs = append(pkgs, pkg{"github.com/probityai/agent-evidence-vectors/cmd/" + c.Name(), filepath.Join("..", "cmd", c.Name())})
		}
	}
	checked := make([]checkedPackage, len(pkgs))
	for i, p := range pkgs {
		checked[i] = checkPackage(t, fset, p.path, parseDir(t, fset, p.dir, notTest))
	}
	targets := decodeTargets(checked)
	if !targets["github.com/probityai/agent-evidence-vectors/corpusreaders.scReadJSON"][2] {
		t.Error("the wrapper search does not find scReadJSON(caseDir, name string, into any)")
	}
	used := map[string]map[string]bool{}
	var refused []string
	for i, p := range pkgs {
		for _, s := range lintChecked(checked[i], targets) {
			if lintExempt(s) {
				continue
			}
			if _, ok := lintAllow[s.rule][s.file]; ok {
				if used[s.rule] == nil {
					used[s.rule] = map[string]bool{}
				}
				used[s.rule][s.file] = true
				continue
			}
			if _, ok := lintAllow[s.rule][s.file+":"+s.fn]; ok {
				if used[s.rule] == nil {
					used[s.rule] = map[string]bool{}
				}
				used[s.rule][s.file+":"+s.fn] = true
				continue
			}
			refused = append(refused, filepath.Base(p.dir)+"/"+s.String())
		}
	}
	sort.Strings(refused)
	for _, r := range refused {
		t.Error(r)
	}
	for rule, entries := range lintAllow {
		for entry := range entries {
			if !used[rule][entry] {
				t.Errorf("%s allowlist entry %q matches no site: remove it", rule, entry)
			}
		}
	}
}

// TestStrictDecodeLintRefusesEveryFixture holds each rule to a fixture that
// breaks it (testdata/strictdecode-lint/<rule>*.go), so a rule that stops
// seeing its class fails here.
func TestStrictDecodeLintRefusesEveryFixture(t *testing.T) {
	dir := filepath.Join("testdata", "strictdecode-lint")
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	seen := 0
	for _, e := range entries {
		name := e.Name()
		if !strings.HasSuffix(name, ".go") {
			continue
		}
		seen++
		rule, _, _ := strings.Cut(name, "_")
		fset := token.NewFileSet()
		files := parseDir(t, fset, dir, func(n string) bool { return n == name })
		sites := lintPackage(t, fset, "github.com/probityai/agent-evidence-vectors/corpusreaders", files)
		hit := false
		for _, s := range sites {
			hit = hit || s.rule == rule
		}
		if !hit {
			t.Errorf("%s: the lint finds no %s site in it: %v", name, rule, sites)
		}
	}
	if seen < 4 {
		t.Fatalf("%d fixtures; every rule needs one", seen)
	}
}
