// Package catalogcheck holds the test that keeps the engine's message keys and the web UI's catalog in step.
package catalogcheck

import (
	"encoding/json"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// keyedTypes are the structs whose Key field names a message in the catalog; keyedSlices are named slices of them.
var (
	keyedTypes  = map[string]bool{"FieldError": true, "Finding": true, "errorBody": true, "apiFailure": true, "apiError": true}
	keyedSlices = map[string]bool{"validationError": true, "ValidationError": true}
)

// forwarder is where a function takes a message's key, English and params among its arguments; -1 when it does not,
// and unknown when it sends params it builds itself.
type forwarder struct{ key, message, params int }

const unknown = -2

// seeds are the helpers that set a key without a keyed literal of their own.
var seeds = map[string]forwarder{"writeKeyedError": {4, 5, 6}, "invalidKeyedField": {1, 2, 3}}

var placeholder = regexp.MustCompile(`\{([A-Za-z][A-Za-z0-9_]*)\}`)

// site is a message: a keyed literal, or a call to a forwarder, with the function it sits in.
type site struct {
	at                   token.Pos
	dir                  string
	key, message, params ast.Expr
	fn                   string   // the enclosing named function or closure, "" when it has none
	args                 []string // its parameters, in order
	call                 *ast.CallExpr
}

// Every message key the engine sends is in web/src/locales/en.json as engine.<key> (or its plural forms), written as
// a literal where the message is made, or passed through helpers whose callers write it; every placeholder of its
// English is a param the message sends; and a literal English message matches the catalog's.
func TestEngineKeysAreInTheCatalog(t *testing.T) {
	raw, err := os.ReadFile("../../web/src/locales/en.json")
	if err != nil {
		t.Fatal(err)
	}
	var catalog map[string]string
	if err := json.Unmarshal(raw, &catalog); err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	var sites []site
	for _, root := range []string{"../../internal", "../../cmd"} {
		err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return err
			}
			f, err := parser.ParseFile(fset, path, nil, 0)
			if err != nil {
				return err
			}
			sites = append(sites, collect(t, fset, filepath.Dir(path), f)...)
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}

	// A key that is a parameter of the function it sits in makes that function a forwarder, whose calls are messages.
	forwarders := map[string]forwarder{}
	for name, fw := range seeds {
		forwarders[name] = fw
	}
	resolve := func(s site) (key, message, params ast.Expr, ok bool) {
		if s.call == nil {
			return s.key, s.message, s.params, true
		}
		fw, ok := forwarders[scope(s.dir, calleeName(s.call))]
		if !ok {
			fw, ok = forwarders[calleeName(s.call)]
		}
		if !ok || len(s.call.Args) <= max(fw.key, fw.message, fw.params) {
			return nil, nil, nil, false
		}
		arg := func(i int) ast.Expr {
			switch i {
			case -1:
				return nil
			case unknown:
				return &ast.BadExpr{}
			}
			return s.call.Args[i]
		}
		return arg(fw.key), arg(fw.message), arg(fw.params), true
	}
	for changed := true; changed; {
		changed = false
		for _, s := range sites {
			key, message, params, ok := resolve(s)
			if !ok || s.fn == "" {
				continue
			}
			k := paramIndex(s.args, key)
			if k < 0 {
				continue
			}
			name := scope(s.dir, s.fn)
			if ast.IsExported(s.fn) {
				name = s.fn
			}
			if _, seen := forwarders[name]; !seen {
				p := paramIndex(s.args, params)
				if id, isIdent := params.(*ast.Ident); p < 0 && params != nil && !(isIdent && id.Name == "nil") {
					p = unknown // the forwarder builds its params itself
				}
				forwarders[name] = forwarder{k, paramIndex(s.args, message), p}
				changed = true
			}
		}
	}

	found := 0
	for _, s := range sites {
		key, message, params, ok := resolve(s)
		if !ok || key == nil {
			continue
		}
		where := fset.Position(s.at).String()
		if paramIndex(s.args, key) >= 0 {
			continue // a forwarder's own body: its callers are checked
		}
		if sel, ok := key.(*ast.SelectorExpr); ok && (s.call == nil || sel.Sel.Name == "Key") {
			continue // a key carried over from a message checked where it was made
		}
		lit, ok := key.(*ast.BasicLit)
		if !ok || lit.Kind != token.STRING {
			t.Errorf("%s: a message key must be a string literal", where)
			continue
		}
		name, _ := strconv.Unquote(lit.Value)
		found++
		texts := forms(catalog, "engine."+name)
		if len(texts) == 0 {
			t.Errorf("%s: engine.%s is not in web/src/locales/en.json", where, name)
			continue
		}
		if m, ok := message.(*ast.BasicLit); ok && m.Kind == token.STRING && len(texts) == 1 {
			english, _ := strconv.Unquote(m.Value)
			if !placeholder.MatchString(texts[0]) && english != texts[0] {
				t.Errorf("%s: the English %q differs from engine.%s %q", where, english, name, texts[0])
			}
		}
		given := map[string]bool{}
		switch p := params.(type) {
		case *ast.CompositeLit:
			for _, e := range p.Elts {
				if kv, ok := e.(*ast.KeyValueExpr); ok {
					if k, ok := kv.Key.(*ast.BasicLit); ok {
						s, _ := strconv.Unquote(k.Value)
						given[s] = true
					}
				}
			}
		case nil:
		case *ast.Ident:
			if p.Name != "nil" {
				continue // built elsewhere: its keys are not known here
			}
		default:
			continue
		}
		for _, text := range texts {
			for _, p := range placeholder.FindAllStringSubmatch(text, -1) {
				if !given[p[1]] {
					t.Errorf("%s: engine.%s needs the param %q", where, name, p[1])
				}
			}
		}
	}
	if found == 0 {
		t.Fatal("no keyed messages found: the walk or the helper names no longer match the engine")
	}
	t.Logf("%d keyed messages", found)
}

// collect returns the file's keyed literals and calls, each with the function it sits in.
func collect(t *testing.T, fset *token.FileSet, dir string, f *ast.File) []site {
	var out []site
	var stack []ast.Node
	ast.Inspect(f, func(n ast.Node) bool {
		if n == nil {
			stack = stack[:len(stack)-1]
			return true
		}
		fn, args := enclosing(stack)
		switch x := n.(type) {
		case *ast.CompositeLit:
			elided := false
			if len(stack) > 0 {
				if outer, ok := stack[len(stack)-1].(*ast.CompositeLit); ok && x.Type == nil {
					elided = keyedSlice(outer.Type)
				}
			}
			if keyedType(x.Type) || elided {
				s := site{at: x.Pos(), dir: dir, fn: fn, args: args}
				for _, e := range x.Elts {
					kv, ok := e.(*ast.KeyValueExpr)
					if !ok {
						t.Errorf("%s: a keyed message type written positionally; name its fields", fset.Position(x.Pos()))
						break
					}
					switch kv.Key.(*ast.Ident).Name {
					case "Key", "key":
						s.key = kv.Value
					case "Message", "message":
						s.message = kv.Value
					case "Params", "params":
						s.params = kv.Value
					}
				}
				if s.key != nil {
					out = append(out, s)
				}
			}
		case *ast.CallExpr:
			if calleeName(x) != "" {
				out = append(out, site{at: x.Pos(), dir: dir, fn: fn, args: args, call: x})
			}
		}
		stack = append(stack, n)
		return true
	})
	return out
}

// enclosing names the innermost named function or closure on the stack, with its parameters.
func enclosing(stack []ast.Node) (string, []string) {
	for i := len(stack) - 1; i >= 0; i-- {
		switch fn := stack[i].(type) {
		case *ast.FuncDecl:
			return fn.Name.Name, params(fn.Type)
		case *ast.FuncLit:
			if i == 0 {
				return "", nil
			}
			switch parent := stack[i-1].(type) {
			case *ast.AssignStmt:
				for j, r := range parent.Rhs {
					if id, ok := parent.Lhs[j].(*ast.Ident); ok && r == fn {
						return id.Name, params(fn.Type)
					}
				}
			case *ast.ValueSpec:
				for j, v := range parent.Values {
					if v == fn {
						return parent.Names[j].Name, params(fn.Type)
					}
				}
			}
			return "", nil
		}
	}
	return "", nil
}

func params(ft *ast.FuncType) []string {
	var out []string
	for _, field := range ft.Params.List {
		if len(field.Names) == 0 {
			out = append(out, "_")
		}
		for _, n := range field.Names {
			out = append(out, n.Name)
		}
	}
	return out
}

func paramIndex(args []string, e ast.Expr) int {
	if id, ok := e.(*ast.Ident); ok {
		for i, a := range args {
			if a == id.Name {
				return i
			}
		}
	}
	return -1
}

func calleeName(c *ast.CallExpr) string {
	switch f := c.Fun.(type) {
	case *ast.Ident:
		return f.Name
	case *ast.SelectorExpr:
		return f.Sel.Name
	}
	return ""
}

func scope(dir, name string) string { return dir + "." + name }

func typeName(e ast.Expr) string {
	switch x := e.(type) {
	case *ast.Ident:
		return x.Name
	case *ast.SelectorExpr:
		return x.Sel.Name
	case *ast.StarExpr:
		return typeName(x.X)
	}
	return ""
}

func keyedType(e ast.Expr) bool { return keyedTypes[typeName(e)] }

func keyedSlice(e ast.Expr) bool {
	if a, ok := e.(*ast.ArrayType); ok {
		return keyedType(a.Elt)
	}
	return keyedSlices[typeName(e)]
}

// forms is the catalog English of key: the text itself, or its plural forms.
func forms(catalog map[string]string, key string) []string {
	if text, ok := catalog[key]; ok {
		return []string{text}
	}
	var out []string
	for _, form := range []string{"zero", "one", "two", "few", "many", "other"} {
		if text, ok := catalog[key+"."+form]; ok {
			out = append(out, text)
		}
	}
	return out
}
