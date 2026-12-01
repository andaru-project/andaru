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

// keyedTypes are the structs whose Key field names a message in the catalog.
var keyedTypes = map[string]bool{"FieldError": true, "Finding": true, "errorBody": true, "apiFailure": true}

// keyArg is, by function, the argument that is a message key, and the one with its params.
var keyArg = map[string][2]int{"writeKeyedError": {4, 6}, "invalidKeyedField": {1, 3}}

var placeholder = regexp.MustCompile(`\{([A-Za-z][A-Za-z0-9_]*)\}`)

// Every message key the engine sends is in web/src/locales/en.json as engine.<key>, written as a literal so this test
// sees it, and every placeholder of its English is a param the message sends.
func TestEngineKeysAreInTheCatalog(t *testing.T) {
	raw, err := os.ReadFile("../../web/src/locales/en.json")
	if err != nil {
		t.Fatal(err)
	}
	var catalog map[string]string
	if err := json.Unmarshal(raw, &catalog); err != nil {
		t.Fatal(err)
	}
	found := 0
	for _, root := range []string{"../../internal", "../../cmd"} {
		err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return err
			}
			fset := token.NewFileSet()
			f, err := parser.ParseFile(fset, path, nil, 0)
			if err != nil {
				return err
			}
			check := func(at token.Pos, key, params ast.Expr) {
				where := fset.Position(at).String()
				switch key.(type) {
				case *ast.Ident, *ast.SelectorExpr:
					return // a helper passing on its caller's key; the caller is checked
				}
				lit, ok := key.(*ast.BasicLit)
				if !ok || lit.Kind != token.STRING {
					t.Errorf("%s: a message key must be a string literal", where)
					return
				}
				name, _ := strconv.Unquote(lit.Value)
				found++
				text, ok := catalog["engine."+name]
				if !ok {
					t.Errorf("%s: engine.%s is not in web/src/locales/en.json", where, name)
					return
				}
				given := map[string]bool{}
				if m, ok := params.(*ast.CompositeLit); ok {
					for _, e := range m.Elts {
						if kv, ok := e.(*ast.KeyValueExpr); ok {
							if k, ok := kv.Key.(*ast.BasicLit); ok {
								s, _ := strconv.Unquote(k.Value)
								given[s] = true
							}
						}
					}
				} else if params != nil {
					return // built elsewhere: its keys are not known here
				}
				for _, p := range placeholder.FindAllStringSubmatch(text, -1) {
					if !given[p[1]] {
						t.Errorf("%s: engine.%s needs the param %q", where, name, p[1])
					}
				}
			}
			ast.Inspect(f, func(n ast.Node) bool {
				switch x := n.(type) {
				case *ast.CompositeLit:
					typeName := ""
					switch tt := x.Type.(type) {
					case *ast.Ident:
						typeName = tt.Name
					case *ast.SelectorExpr:
						typeName = tt.Sel.Name
					}
					if !keyedTypes[typeName] {
						return true
					}
					var key, params ast.Expr
					for _, e := range x.Elts {
						if kv, ok := e.(*ast.KeyValueExpr); ok {
							switch kv.Key.(*ast.Ident).Name {
							case "Key", "key":
								key = kv.Value
							case "Params", "params":
								params = kv.Value
							}
						}
					}
					if key != nil {
						check(x.Pos(), key, params)
					}
				case *ast.CallExpr:
					id, ok := x.Fun.(*ast.Ident)
					if !ok {
						return true
					}
					if args, ok := keyArg[id.Name]; ok && len(x.Args) > args[1] {
						check(x.Pos(), x.Args[args[0]], x.Args[args[1]])
					}
				}
				return true
			})
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	t.Logf("%d keyed messages", found)
}
