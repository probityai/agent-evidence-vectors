package corpusreaders

// An entry of a record can say it did not take effect: refused, withheld,
// dropped, denied, suppressed or blocked. It still states members: who wrote it,
// what it was about, where it sits in the chain. A reader that returns,
// continues or leaves out a check because of that state, while the entry still
// states a member the check would have caught, accepts a false statement on
// every entry that says it did not run.
//
// This census lists, from the syntax tree of every non-test reader in this
// package, each if, switch case, loop guard and short-circuit operator whose
// condition reads one of those six states, and holds that list equal to the
// audit table testdata/refused-entry-audit.json, where each branch carries its
// disposition. A text search cannot do this: it matches error variables named
// refused, and misses a state read through a helper or a table.

import (
	"bytes"
	"encoding/json"
	"fmt"
	"go/ast"
	"go/parser"
	"go/printer"
	"go/token"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"testing"
)

// rsStateWords are the six words an entry uses to say it did not take effect.
var rsStateWords = map[string]bool{
	"refused": true, "withheld": true, "dropped": true, "denied": true, "suppressed": true, "blocked": true,
}

// rsBranch is one conditional of a reader whose condition reads an entry state.
// Nth tells apart branches of one function with the same condition text.
type rsBranch struct {
	Language  string `json:"language"`
	File      string `json:"file"`
	Function  string `json:"function"`
	Kind      string `json:"kind"`
	Condition string `json:"condition"`
	Nth       int    `json:"nth"`
}

func (b rsBranch) String() string {
	return fmt.Sprintf("%s %s %s %s [%s] #%d", b.Language, b.File, b.Function, b.Kind, b.Condition, b.Nth)
}

// rsStateLiteral is whether a string literal names a state word, in any case and
// with any surrounding whitespace, whole, followed by a separator ("REFUSED:"), or
// as the last segment of a dotted member path ("outcome.refused").
func rsStateLiteral(lit *ast.BasicLit) bool {
	if lit == nil || lit.Kind != token.STRING {
		return false
	}
	s, err := strconv.Unquote(lit.Value)
	if err != nil {
		return false
	}
	s = strings.ToLower(strings.TrimSpace(s))
	return rsStateWord(s) || rsStateWord(s[strings.LastIndex(s, ".")+1:])
}

// rsStateWord is whether a lower-cased string is a state word, whole or followed
// by a separator and more ("refused:", "refused_at", "withheld-by", "denied by").
func rsStateWord(s string) bool {
	if rsStateWords[s] {
		return true
	}
	for word := range rsStateWords {
		if len(s) > len(word) && strings.HasPrefix(s, word) && strings.ContainsRune(":_- \t", rune(s[len(word)])) {
			return true
		}
	}
	return false
}

// rsJSONTagged lists every struct field name the JSON decoder fills from a state
// word: a field whose json tag names one, or an untagged field whose own name is
// one in another case (the decoder matches a key to a field name case-insensitively).
func rsJSONTagged(files []*ast.File) map[string]bool {
	out := map[string]bool{}
	for _, f := range files {
		ast.Inspect(f, func(n ast.Node) bool {
			field, ok := n.(*ast.Field)
			if !ok {
				return true
			}
			name := ""
			if field.Tag != nil {
				if raw, err := strconv.Unquote(field.Tag.Value); err == nil {
					name = strings.Split(reflect.StructTag(raw).Get("json"), ",")[0]
				}
			}
			for _, id := range field.Names {
				// A field with no tag says the state by its own name, exported
				// (the decoder fills it from that key) or not (a parser sets it).
				key := name
				if key == "" {
					key = strings.ToLower(id.Name)
				}
				if rsStateWord(key) {
					out[id.Name] = true
				}
			}
			return true
		})
	}
	return out
}

// rsDecl is one declaration of a local name: the source range it is in scope
// over, and whether a value bound to it reads an entry state.
type rsDecl struct {
	name       string
	from, to   token.Pos
	stateBound bool
}

// rsScope is what reads an entry state where a condition sits: the package's
// tagged fields, state constants and variables, and bool helpers, and the
// enclosing function's local declarations (block scoped, as Go scopes them).
type rsScope struct {
	tagged  map[string]bool
	globals map[string]bool
	helpers map[string]bool
	decls   []*rsDecl
	// binding is set while a variable's initializer is read: there a state
	// word as an element or key of a set or table binds the variable as well.
	binding bool
	// vocab is, per member name, the closed vocabulary a file compares it with,
	// kept only when it holds a state word: a comparison with any of its words
	// reads that state.
	vocab map[string]map[string]bool
}

// rsMemberName is the member an expression reads: a field, a literal map key or
// a local name, through a type assertion or parentheses.
func rsMemberName(e ast.Expr) string {
	switch t := e.(type) {
	case *ast.ParenExpr:
		return rsMemberName(t.X)
	case *ast.TypeAssertExpr:
		return rsMemberName(t.X)
	case *ast.SelectorExpr:
		return strings.ToLower(t.Sel.Name)
	case *ast.Ident:
		return strings.ToLower(t.Name)
	case *ast.IndexExpr:
		if lit, ok := t.Index.(*ast.BasicLit); ok && lit.Kind == token.STRING {
			if s, err := strconv.Unquote(lit.Value); err == nil {
				return strings.ToLower(s)
			}
		}
	}
	return ""
}

// rsWord is a string literal's lower-cased, trimmed text, or "".
func rsWord(e ast.Expr) string {
	lit, ok := e.(*ast.BasicLit)
	if !ok || lit.Kind != token.STRING {
		return ""
	}
	s, err := strconv.Unquote(lit.Value)
	if err != nil {
		return ""
	}
	return strings.ToLower(strings.TrimSpace(s))
}

// rsVocabulary collects, per member name, the words a file compares it with
// (==, != and switch cases) and keeps the vocabularies that hold a state word.
func rsVocabulary(f *ast.File) map[string]map[string]bool {
	vocab := map[string]map[string]bool{}
	add := func(member ast.Expr, word string) {
		if name := rsMemberName(member); name != "" && word != "" {
			if vocab[name] == nil {
				vocab[name] = map[string]bool{}
			}
			vocab[name][word] = true
		}
	}
	ast.Inspect(f, func(n ast.Node) bool {
		switch t := n.(type) {
		case *ast.BinaryExpr:
			if t.Op == token.EQL || t.Op == token.NEQ {
				add(t.X, rsWord(t.Y))
				add(t.Y, rsWord(t.X))
			}
		case *ast.SwitchStmt:
			if t.Tag != nil {
				for _, stmt := range t.Body.List {
					for _, e := range stmt.(*ast.CaseClause).List {
						add(t.Tag, rsWord(e))
					}
				}
			}
		}
		return true
	})
	for name, words := range vocab {
		state := false
		for w := range words {
			state = state || rsStateWord(w)
		}
		if !state {
			delete(vocab, name)
		}
	}
	return vocab
}

// rsVocabularyRead is whether member compared with word reads a state through
// the member's closed state vocabulary.
func (s rsScope) rsVocabularyRead(member, word ast.Expr) bool {
	w := rsWord(word)
	return w != "" && s.vocab[rsMemberName(member)][w]
}

// rsHoldsStateWord is whether a table literal holds a state word as an
// element or a key.
func rsHoldsStateWord(c *ast.CompositeLit) bool {
	for _, elt := range c.Elts {
		if kv, ok := elt.(*ast.KeyValueExpr); ok {
			elt = kv.Key
		}
		if lit, ok := elt.(*ast.BasicLit); ok && rsStateLiteral(lit) {
			return true
		}
	}
	return false
}

// rsLocal is the innermost local declaration of a name in scope at pos, or nil
// when the name is not declared in the function (a package name).
func (s rsScope) rsLocal(name string, pos token.Pos) *rsDecl {
	var best *rsDecl
	for _, d := range s.decls {
		if d.name == name && d.from <= pos && pos < d.to && (best == nil || d.to-d.from < best.to-best.from) {
			best = d
		}
	}
	return best
}

// rsCalled is the name a call resolves to: a bare function or a method name.
func rsCalled(call *ast.CallExpr) string {
	switch fun := call.Fun.(type) {
	case *ast.Ident:
		return fun.Name
	case *ast.SelectorExpr:
		return fun.Sel.Name
	}
	return ""
}

// rsTableLiteral is whether a composite literal is a set or table (a map, slice
// or array, or an element whose type is elided inside one), never a struct
// value spelled with its type, such as a decision a reader returns.
func rsTableLiteral(c *ast.CompositeLit) bool {
	switch c.Type.(type) {
	case nil, *ast.MapType, *ast.ArrayType:
		return true
	}
	return false
}

// reads is whether an expression reads an entry state: a state word as a map
// key, a call argument, a comparison operand or a case value; a field whose json
// tag is a state word; a constant or variable bound to such a read; or a call of
// a bool helper that answers from one.
func (s rsScope) reads(e ast.Node) bool {
	found := false
	var walk func(n, parent ast.Node)
	walk = func(n, parent ast.Node) {
		if found || n == nil || reflect.ValueOf(n).IsNil() {
			return
		}
		switch t := n.(type) {
		case *ast.BasicLit:
			if rsStateLiteral(t) {
				switch p := parent.(type) {
				case *ast.IndexExpr, *ast.CallExpr, *ast.CaseClause, nil:
					found = true
				case *ast.BinaryExpr:
					found = p.Op == token.EQL || p.Op == token.NEQ
				case *ast.KeyValueExpr:
					found = s.binding
				case *ast.CompositeLit:
					found = s.binding && rsTableLiteral(p)
				}
			}
			return
		case *ast.Ident:
			if d := s.rsLocal(t.Name, t.Pos()); d != nil {
				found = d.stateBound
			} else {
				found = s.globals[t.Name]
			}
			return
		case *ast.SelectorExpr:
			// The selected name is a field or method, never a local variable.
			found = s.tagged[t.Sel.Name]
			walk(t.X, t)
			return
		case *ast.BinaryExpr:
			if (t.Op == token.EQL || t.Op == token.NEQ) && (s.rsVocabularyRead(t.X, t.Y) || s.rsVocabularyRead(t.Y, t.X)) {
				found = true
				return
			}
		case *ast.CompositeLit:
			// A table literal read in place: indexed, or handed to a call.
			switch parent.(type) {
			case *ast.IndexExpr, *ast.CallExpr:
				if rsTableLiteral(t) && rsHoldsStateWord(t) {
					found = true
					return
				}
			}
		case *ast.CallExpr:
			if s.helpers[rsCalled(t)] {
				found = true
				return
			}
		case *ast.FuncLit:
			return
		}
		ast.Inspect(n, func(c ast.Node) bool {
			if c == n {
				return true
			}
			if c != nil {
				walk(c, n)
			}
			return false
		})
	}
	walk(e, nil)
	return found
}

func (s rsScope) bindingReads(e ast.Node) bool {
	s.binding = true
	return s.reads(e)
}

// rsScopeOf is the node a declaration in this statement is scoped to, given the
// stack of nodes enclosing it.
func rsScopeOf(stack []ast.Node) ast.Node {
	for i := len(stack) - 1; i >= 0; i-- {
		switch stack[i].(type) {
		case *ast.BlockStmt, *ast.IfStmt, *ast.ForStmt, *ast.RangeStmt, *ast.SwitchStmt,
			*ast.TypeSwitchStmt, *ast.CaseClause, *ast.CommClause, *ast.FuncLit, *ast.FuncDecl:
			return stack[i]
		}
	}
	return nil
}

// withLocals settles a function's local declarations and, to a fixpoint, which
// of them a state-reading value is bound to.
func (s rsScope) withLocals(fn *ast.FuncDecl) rsScope {
	s.decls = nil
	declare := func(id *ast.Ident, scope ast.Node) *rsDecl {
		d := &rsDecl{name: id.Name, from: id.Pos(), to: scope.End()}
		s.decls = append(s.decls, d)
		return d
	}
	type binding struct {
		names  []*ast.Ident
		values []ast.Expr
	}
	var bindings []binding
	var stack []ast.Node
	params := func(ft *ast.FuncType, scope ast.Node) {
		for _, list := range []*ast.FieldList{ft.Params, ft.Results} {
			if list == nil {
				continue
			}
			for _, f := range list.List {
				for _, id := range f.Names {
					d := declare(id, scope)
					d.from = scope.Pos()
				}
			}
		}
	}
	params(fn.Type, fn)
	if fn.Recv != nil {
		for _, f := range fn.Recv.List {
			for _, id := range f.Names {
				declare(id, fn).from = fn.Pos()
			}
		}
	}
	ast.Inspect(fn.Body, func(n ast.Node) bool {
		if n == nil {
			stack = stack[:len(stack)-1]
			return true
		}
		switch t := n.(type) {
		case *ast.FuncLit:
			params(t.Type, t)
		case *ast.AssignStmt:
			var names []*ast.Ident
			for _, l := range t.Lhs {
				if id, ok := l.(*ast.Ident); ok && id.Name != "_" {
					if t.Tok == token.DEFINE && !rsDeclaredIn(s.decls, id.Name, rsScopeOf(stack)) {
						declare(id, rsScopeOf(stack))
					}
					names = append(names, id)
				}
			}
			bindings = append(bindings, binding{names, t.Rhs})
		case *ast.ValueSpec:
			for _, id := range t.Names {
				if id.Name != "_" {
					declare(id, rsScopeOf(stack))
				}
			}
			bindings = append(bindings, binding{t.Names, t.Values})
		case *ast.RangeStmt:
			var names []*ast.Ident
			for _, l := range []ast.Expr{t.Key, t.Value} {
				if id, ok := l.(*ast.Ident); ok && id.Name != "_" {
					if t.Tok == token.DEFINE {
						declare(id, t)
					}
					names = append(names, id)
				}
			}
			bindings = append(bindings, binding{names, []ast.Expr{t.X}})
		}
		stack = append(stack, n)
		return true
	})
	for changed := true; changed; {
		changed = false
		for _, b := range bindings {
			for _, v := range b.values {
				if !s.bindingReads(v) {
					continue
				}
				for _, id := range b.names {
					if d := s.rsLocal(id.Name, id.Pos()); d != nil && !d.stateBound {
						d.stateBound, changed = true, true
					}
				}
			}
		}
	}
	return s
}

// rsDeclaredIn is whether a name already has a declaration scoped to exactly
// this node (a := that redeclares it there binds the same variable).
func rsDeclaredIn(decls []*rsDecl, name string, scope ast.Node) bool {
	for _, d := range decls {
		if d.name == name && d.to == scope.End() {
			return true
		}
	}
	return false
}

func rsFuncName(d *ast.FuncDecl) string {
	if d.Recv == nil || len(d.Recv.List) == 0 {
		return d.Name.Name
	}
	recv := d.Recv.List[0].Type
	if star, ok := recv.(*ast.StarExpr); ok {
		recv = star.X
	}
	if idx, ok := recv.(*ast.IndexExpr); ok {
		recv = idx.X
	}
	if id, ok := recv.(*ast.Ident); ok {
		return id.Name + "." + d.Name.Name
	}
	return d.Name.Name
}

// rsReturnsBool is whether a function's first result is a bool: the shape of a
// helper that answers whether an entry took effect, with or without an error
// beside it or a name.
func rsReturnsBool(d *ast.FuncDecl) bool {
	res := d.Type.Results
	if res == nil || len(res.List) == 0 || len(res.List[0].Names) > 1 {
		return false
	}
	id, ok := res.List[0].Type.(*ast.Ident)
	return ok && id.Name == "bool"
}

// rsPackageScope settles, to a fixpoint, the package-level names bound to a
// state read and the bool helpers whose returned value reads one.
func rsPackageScope(files []*ast.File) rsScope {
	s := rsScope{tagged: rsJSONTagged(files), globals: map[string]bool{}, helpers: map[string]bool{}}
	for changed := true; changed; {
		changed = false
		for _, f := range files {
			s.vocab = rsVocabulary(f)
			for _, decl := range f.Decls {
				switch d := decl.(type) {
				case *ast.GenDecl:
					for _, spec := range d.Specs {
						vs, ok := spec.(*ast.ValueSpec)
						if !ok {
							continue
						}
						for i, id := range vs.Names {
							if i < len(vs.Values) && !s.globals[id.Name] && s.bindingReads(vs.Values[i]) {
								s.globals[id.Name], changed = true, true
							}
						}
					}
				case *ast.FuncDecl:
					if d.Body == nil || s.helpers[d.Name.Name] || !rsReturnsBool(d) {
						continue
					}
					inner := s.withLocals(d)
					ast.Inspect(d.Body, func(n ast.Node) bool {
						if _, lit := n.(*ast.FuncLit); lit {
							return false
						}
						ret, ok := n.(*ast.ReturnStmt)
						if !ok || s.helpers[d.Name.Name] {
							return !ok
						}
						if named := d.Type.Results.List[0].Names; len(ret.Results) == 0 && len(named) == 1 {
							if r := inner.rsLocal(named[0].Name, ret.Pos()); r != nil && r.stateBound {
								s.helpers[d.Name.Name], changed = true, true
							}
						}
						for _, r := range ret.Results {
							if inner.reads(r) {
								s.helpers[d.Name.Name], changed = true, true
							}
						}
						return false
					})
				}
			}
		}
	}
	return s
}

func rsSource(fset *token.FileSet, n ast.Node) string {
	var b bytes.Buffer
	if err := printer.Fprint(&b, fset, n); err != nil {
		return fmt.Sprintf("<unprintable %T>", n)
	}
	return strings.Join(strings.Fields(b.String()), " ")
}

func rsJoin(fset *token.FileSet, nodes ...ast.Node) string {
	var parts []string
	for _, n := range nodes {
		if n != nil && !reflect.ValueOf(n).IsNil() {
			parts = append(parts, rsSource(fset, n))
		}
	}
	return strings.Join(parts, "; ")
}

// rsCensus lists every if, switch case, loop guard and short-circuit operator
// of the files whose condition reads an entry state. A short-circuit operator
// inside an if, loop or case condition is part of that condition, not a branch
// of its own.
func rsCensus(fset *token.FileSet, files []*ast.File, names []string) []rsBranch {
	pkg := rsPackageScope(files)
	var out []rsBranch
	for i, f := range files {
		pkg.vocab = rsVocabulary(f)
		for _, decl := range f.Decls {
			d, ok := decl.(*ast.FuncDecl)
			if !ok || d.Body == nil {
				continue
			}
			s := pkg.withLocals(d)
			add := func(kind, condition string) {
				out = append(out, rsBranch{"go", names[i], rsFuncName(d), kind, condition, 0})
			}
			inCondition := map[ast.Node]bool{}
			mark := func(n ast.Node) {
				if n == nil || reflect.ValueOf(n).IsNil() {
					return
				}
				ast.Inspect(n, func(c ast.Node) bool {
					if _, lit := c.(*ast.FuncLit); lit {
						return false
					}
					if c != nil {
						inCondition[c] = true
					}
					return true
				})
			}
			ast.Inspect(d.Body, func(n ast.Node) bool {
				switch t := n.(type) {
				case *ast.IfStmt:
					mark(t.Init)
					mark(t.Cond)
					if s.reads(t.Cond) || (t.Init != nil && s.reads(t.Init)) {
						add("if", rsJoin(fset, t.Init, t.Cond))
					}
				case *ast.ForStmt:
					mark(t.Cond)
					if t.Cond != nil && s.reads(t.Cond) {
						add("for", rsJoin(fset, t.Cond))
					}
				case *ast.SwitchStmt:
					mark(t.Init)
					mark(t.Tag)
					tagReads := (t.Tag != nil && s.reads(t.Tag)) || (t.Init != nil && s.reads(t.Init))
					for _, stmt := range t.Body.List {
						cc, _ := stmt.(*ast.CaseClause)
						caseReads := false
						parts := []string{}
						for _, e := range cc.List {
							mark(e)
							caseReads = caseReads || s.reads(e) || (t.Tag != nil && s.rsVocabularyRead(t.Tag, e))
							parts = append(parts, rsSource(fset, e))
						}
						if !tagReads && !caseReads {
							continue
						}
						label := "default"
						if cc.List != nil {
							label = "case " + strings.Join(parts, ", ")
						}
						if t.Tag != nil {
							label = rsSource(fset, t.Tag) + " " + label
						}
						add("case", label)
					}
				case *ast.BinaryExpr:
					if (t.Op == token.LAND || t.Op == token.LOR) && !inCondition[t] {
						mark(t)
						if s.reads(t) {
							add("short-circuit", rsSource(fset, t))
						}
					}
				}
				return true
			})
		}
	}
	return rsNumbered(out)
}

// rsNumbered sorts branches and numbers the ones a function repeats.
func rsNumbered(out []rsBranch) []rsBranch {
	sort.SliceStable(out, func(a, b int) bool {
		if out[a].File != out[b].File {
			return out[a].File < out[b].File
		}
		return out[a].Function < out[b].Function
	})
	seen := map[rsBranch]int{}
	for i := range out {
		key := out[i]
		key.Nth = 0
		seen[key]++
		out[i].Nth = seen[key]
	}
	return out
}

func rsParseReaders(t *testing.T) (*token.FileSet, []*ast.File, []string) {
	t.Helper()
	paths, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	var files []*ast.File
	var names []string
	for _, p := range paths {
		if strings.HasSuffix(p, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, p, nil, parser.SkipObjectResolution)
		if err != nil {
			t.Fatalf("parse %s: %v", p, err)
		}
		files = append(files, f)
		names = append(names, p)
	}
	if len(files) < 50 {
		t.Fatalf("only %d reader files found; the census is not reading the package", len(files))
	}
	return fset, files, names
}

// rsAuditRow is one row of testdata/refused-entry-audit.json.
type rsAuditRow struct {
	rsBranch
	States      []string `json:"states"`
	Disposition string   `json:"disposition"`
	Test        string   `json:"test,omitempty"`
	Reason      string   `json:"reason,omitempty"`
	Twin        string   `json:"twin"`
	Basis       string   `json:"basis,omitempty"`
	TwinDiffers string   `json:"twin_differs,omitempty"`
	// Exceptions are the members of a checked row's entry that a refused entry
	// leaves unchecked because the check reads an effect only a run produces.
	Exceptions []rsException `json:"exceptions,omitempty"`
}

// rsException is one effect-only member line of a checked row.
type rsException struct {
	Member string `json:"member"`
	Reason string `json:"reason"`
}

type rsAudit struct {
	Schema string       `json:"schema"`
	Rows   []rsAuditRow `json:"rows"`
	// FamilyNA says, per reader and input family, why no edit can reach it.
	FamilyNA map[string]map[string]string `json:"family_na,omitempty"`
}

func rsReadAudit(t *testing.T) rsAudit {
	t.Helper()
	body, err := os.ReadFile(filepath.Join("testdata", "refused-entry-audit.json"))
	if err != nil {
		t.Fatalf("the audit table cannot be read: %v", err)
	}
	var audit rsAudit
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&audit); err != nil {
		t.Fatalf("the audit table does not parse: %v", err)
	}
	if audit.Schema != "refused-entry-audit/v1" {
		t.Fatalf("audit schema %q", audit.Schema)
	}
	return audit
}

// rsCheckRow refuses a row whose disposition is not one of the three, or that
// lacks what its disposition needs.
func rsCheckRow(row rsAuditRow) error {
	switch row.Disposition {
	case "checked":
		if !strings.Contains(row.Test, "::") {
			return fmt.Errorf("checked row names no test id: %s", row.rsBranch)
		}
	case "effect-only", "not-entry-state":
		if len(strings.Fields(row.Reason)) < 8 {
			return fmt.Errorf("%s row gives no reason: %s", row.Disposition, row.rsBranch)
		}
	default:
		return fmt.Errorf("disposition %q is not checked, effect-only or not-entry-state: %s", row.Disposition, row.rsBranch)
	}
	if row.Twin == "" {
		return fmt.Errorf("row names no twin (a twin file, or \"none: <why>\"): %s", row.rsBranch)
	}
	if row.Disposition != "not-entry-state" && len(row.States) == 0 {
		return fmt.Errorf("row lists no member the entry states: %s", row.rsBranch)
	}
	seen := map[string]bool{}
	for _, member := range row.States {
		if seen[member] {
			return fmt.Errorf("row lists the member %s twice: %s", member, row.rsBranch)
		}
		seen[member] = true
	}
	for _, x := range row.Exceptions {
		if row.Disposition != "checked" || !seen[x.Member] || len(strings.Fields(x.Reason)) < 8 {
			return fmt.Errorf("effect-only member %s is not a stated member of a checked row with a reason: %s",
				x.Member, row.rsBranch)
		}
	}
	return nil
}

// rsCompare is the branches with no row and the rows no branch matches.
func rsCompare(found []rsBranch, rows []rsAuditRow, language string) (missing, stale []string) {
	want := map[rsBranch]bool{}
	for _, row := range rows {
		if row.Language == language {
			want[row.rsBranch] = true
		}
	}
	have := map[rsBranch]bool{}
	for _, b := range found {
		have[b] = true
		if !want[b] {
			missing = append(missing, b.String())
		}
	}
	for b := range want {
		if !have[b] {
			stale = append(stale, b.String())
		}
	}
	sort.Strings(stale)
	return missing, stale
}

// testdata/refused-entry-planted.go.txt is one reader file holding one refused-entry
// branch of each form the census reads. Each function's name says the form; every
// one must be found.
func TestEveryGoRefusedEntryBranchIsInTheAuditTableAndAPlantedOneIsFound(t *testing.T) {
	t.Run("planted", func(t *testing.T) {
		fset := token.NewFileSet()
		src, err := os.ReadFile(filepath.Join("testdata", "refused-entry-planted.go.txt"))
		if err != nil {
			t.Fatal(err)
		}
		planted, err := parser.ParseFile(fset, "planted.go", src, parser.SkipObjectResolution)
		if err != nil {
			t.Fatal(err)
		}
		got := map[string]bool{}
		for _, b := range rsCensus(fset, []*ast.File{planted}, []string{"planted.go"}) {
			got[b.Function] = true
		}
		for _, decl := range planted.Decls {
			if fn, ok := decl.(*ast.FuncDecl); ok && strings.HasPrefix(fn.Name.Name, "planted") && !got[fn.Name.Name] {
				t.Errorf("the census does not find the planted branch of %s", fn.Name.Name)
			}
		}
		if len(got) < 15 {
			t.Errorf("the census found %d planted forms: %v", len(got), got)
		}
	})
	t.Run("not planted", func(t *testing.T) {
		// The source the census must not read as entry state, kept as a testdata file.
		src, err := os.ReadFile(filepath.Join("testdata", "refused-entry-not-planted.go.txt"))
		if err != nil {
			t.Fatal(err)
		}
		fset := token.NewFileSet()
		clean, err := parser.ParseFile(fset, "clean.go", src, parser.SkipObjectResolution)
		if err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, b := range rsCensus(fset, []*ast.File{clean}, []string{"clean.go"}) {
			if b.Function != "notStateShadowed" || b.Condition != `gone, _ := e["dropped"].(bool); gone` {
				got = append(got, b.String())
			}
		}
		if len(got) > 0 {
			t.Errorf("the census reads as entry state what is not: %v", got)
		}
	})
	t.Run("readers", func(t *testing.T) {
		fset, files, names := rsParseReaders(t)
		found := rsCensus(fset, files, names)
		audit := rsReadAudit(t)
		for _, row := range audit.Rows {
			if err := rsCheckRow(row); err != nil {
				t.Error(err)
			}
		}
		missing, stale := rsCompare(found, audit.Rows, "go")
		for _, m := range missing {
			t.Errorf("a refused-entry branch has no audit row: %s", m)
		}
		for _, s := range stale {
			t.Errorf("an audit row matches no branch: %s", s)
		}
		if os.Getenv("REFUSED_ENTRY_CENSUS_DUMP") != "" {
			dump, _ := json.Marshal(found)
			t.Logf("CENSUS %s", dump)
		}
	})
}

// rsSeparatorForms are a state word followed by each separator, as a reader
// writes it in a key, a prefix test or a compared value.
var rsSeparatorForms = []string{`"REFUSED:"`, `"refused_at"`, `"withheld-by"`, `"denied by policy"`}

// TestAStateWordFollowedByASeparatorIsFoundByBothCensuses holds both censuses to
// a state word followed by a separator. The Go census must find a branch on each
// form; the Python census test (test_every_python_refused_entry_branch_is_in_the_
// audit_table_and_a_planted_one_is_found) requires every planted function of its
// PLANTED source to be found, so each form must sit in a planted function there.
func TestAStateWordFollowedByASeparatorIsFoundByBothCensuses(t *testing.T) {
	for _, form := range rsSeparatorForms {
		for _, use := range []string{
			"strings.HasPrefix(v, " + form + ")", "e[" + form + "] != nil", "v == " + form,
		} {
			src := "package p\n\nimport \"strings\"\n\nfunc f(e map[string]any, v string) string {\n\tif " +
				use + " {\n\t\treturn \"\"\n\t}\n\treturn strings.TrimSpace(v)\n}\n"
			fset := token.NewFileSet()
			file, err := parser.ParseFile(fset, "p.go", src, parser.SkipObjectResolution)
			if err != nil {
				t.Fatal(err)
			}
			if got := rsCensus(fset, []*ast.File{file}, []string{"p.go"}); len(got) != 1 {
				t.Errorf("the Go census finds %d branches on `%s`, want 1", len(got), use)
			}
		}
	}
	body, err := os.ReadFile(filepath.Join("..", "tests", "test_refused_entry_members.py"))
	if err != nil {
		t.Fatal(err)
	}
	text := string(body)
	start, end := strings.Index(text, "\nPLANTED = '''"), strings.Index(text, "\nNOT_PLANTED = '''")
	if start < 0 || end < start {
		t.Fatal("the Python census test has no PLANTED source")
	}
	planted := text[start:end]
	for _, form := range rsSeparatorForms {
		at := strings.Index(planted, form)
		def := -1
		if at >= 0 {
			def = strings.LastIndex(planted[:at], "\ndef ")
		}
		if def < 0 || !strings.HasPrefix(planted[def:], "\ndef planted_") {
			t.Errorf("the Python census has no planted function holding %s", form)
		}
	}
	for _, word := range []string{"the call was refused", "refusedcount", "unrefused", "refusal"} {
		if rsStateWord(word) {
			t.Errorf("%q is read as a state word", word)
		}
	}
}
