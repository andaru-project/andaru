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

// Every msg.Key constant names an entry of the web UI's catalog: engine.<key> in web/src/locales/en.json, or its
// plural forms, and every engine. entry is named by one. Keys are only ever such constants, and a message whose params
// are a literal map gives every placeholder of its catalog text.
func TestKeyConstantsAreInTheCatalog(t *testing.T) {
	raw, err := os.ReadFile("../../web/src/locales/en.json")
	if err != nil {
		t.Fatal(err)
	}
	var catalog map[string]string
	if err := json.Unmarshal(raw, &catalog); err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	type parsed struct {
		dir  string
		file *ast.File
	}
	var files []parsed
	for _, root := range []string{"../../internal", "../../cmd"} {
		err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return err
			}
			f, err := parser.ParseFile(fset, path, nil, 0)
			if err != nil {
				return err
			}
			files = append(files, parsed{filepath.Dir(path), f})
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}

	// The constants, by directory and name.
	consts := map[string]map[string]string{}
	for _, p := range files {
		inMsg := filepath.Base(p.dir) == "msg"
		for _, decl := range p.file.Decls {
			g, ok := decl.(*ast.GenDecl)
			if !ok || g.Tok != token.CONST {
				continue
			}
			for _, spec := range g.Specs {
				v := spec.(*ast.ValueSpec)
				if !isKeyType(v.Type, inMsg) {
					continue
				}
				for i, value := range v.Values {
					lit, ok := value.(*ast.BasicLit)
					if !ok || lit.Kind != token.STRING {
						t.Errorf("%s: a msg.Key constant is a string literal", fset.Position(value.Pos()))
						continue
					}
					key, _ := strconv.Unquote(lit.Value)
					if len(forms(catalog, "engine."+key)) == 0 {
						t.Errorf("%s: engine.%s is not in web/src/locales/en.json", fset.Position(value.Pos()), key)
					}
					if consts[p.dir] == nil {
						consts[p.dir] = map[string]string{}
					}
					consts[p.dir][v.Names[i].Name] = key
				}
			}
		}
	}
	msgConsts := map[string]string{}
	for dir, names := range consts {
		if filepath.Base(dir) == "msg" {
			msgConsts = names
		}
	}
	found := 0
	for _, names := range consts {
		found += len(names)
	}
	if found == 0 {
		t.Fatal("no msg.Key constants found")
	}

	// Every key a message is made with is a constant; a literal params map fills its text's placeholders.
	for _, p := range files {
		if filepath.Base(p.dir) == "msg" {
			continue
		}
		resolve := func(e ast.Expr) (string, bool) {
			switch x := e.(type) {
			case *ast.Ident:
				k, ok := consts[p.dir][x.Name]
				return k, ok
			case *ast.SelectorExpr:
				if pkg, ok := x.X.(*ast.Ident); ok && pkg.Name == "msg" {
					k, ok := msgConsts[x.Sel.Name]
					return k, ok
				}
			}
			return "", false
		}
		placeholders := func(at token.Pos, key string, params ast.Expr) {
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
			} else if id, ok := params.(*ast.Ident); params != nil && !(ok && id.Name == "nil") {
				return // built elsewhere
			}
			for _, text := range forms(catalog, "engine."+key) {
				for _, m := range placeholder.FindAllStringSubmatch(text, -1) {
					if !given[m[1]] {
						t.Errorf("%s: engine.%s needs the param %q", fset.Position(at), key, m[1])
					}
				}
			}
		}
		withParams := map[*ast.CallExpr]ast.Expr{} // msg.New calls given params by .With
		ast.Inspect(p.file, func(n ast.Node) bool {
			if c, ok := n.(*ast.CallExpr); ok && len(c.Args) == 1 {
				if sel, ok := c.Fun.(*ast.SelectorExpr); ok && sel.Sel.Name == "With" {
					if inner, ok := sel.X.(*ast.CallExpr); ok {
						withParams[inner] = c.Args[0]
					}
				}
			}
			return true
		})
		ast.Inspect(p.file, func(n ast.Node) bool {
			switch x := n.(type) {
			case *ast.CallExpr:
				sel, ok := x.Fun.(*ast.SelectorExpr)
				if !ok {
					return true
				}
				if pkg, ok := sel.X.(*ast.Ident); !ok || pkg.Name != "msg" {
					return true
				}
				switch sel.Sel.Name {
				case "Key":
					t.Errorf("%s: a message key is a msg.Key constant, not a conversion", fset.Position(x.Pos()))
				case "New", "Wrap":
					if len(x.Args) == 0 {
						return true
					}
					key, ok := resolve(x.Args[0])
					if !ok {
						t.Errorf("%s: a message key is a msg.Key constant", fset.Position(x.Pos()))
						return true
					}
					params := withParams[x]
					if sel.Sel.Name == "Wrap" {
						params = &ast.CompositeLit{Elts: []ast.Expr{&ast.KeyValueExpr{Key: &ast.BasicLit{Kind: token.STRING, Value: `"detail"`}}}}
					}
					placeholders(x.Pos(), key, params)
				}
			case *ast.CompositeLit:
				sel, ok := x.Type.(*ast.SelectorExpr)
				if !ok || sel.Sel.Name != "Error" {
					return true
				}
				if pkg, ok := sel.X.(*ast.Ident); !ok || pkg.Name != "msg" {
					return true
				}
				var key, params ast.Expr
				for _, e := range x.Elts {
					if kv, ok := e.(*ast.KeyValueExpr); ok {
						switch kv.Key.(*ast.Ident).Name {
						case "Key":
							key = kv.Value
						case "Params":
							params = kv.Value
						}
					}
				}
				k, ok := resolve(key)
				if !ok {
					t.Errorf("%s: a message key is a msg.Key constant", fset.Position(x.Pos()))
					return true
				}
				placeholders(x.Pos(), k, params)
			}
			return true
		})
	}
	// No catalog entry under engine. outlives its constant.
	named := map[string]bool{}
	for _, names := range consts {
		for _, key := range names {
			named["engine."+key] = true
		}
	}
	for entry := range catalog {
		base := entry
		for _, form := range []string{".zero", ".one", ".two", ".few", ".many", ".other"} {
			base = strings.TrimSuffix(base, form)
		}
		if strings.HasPrefix(entry, "engine.") && !named[entry] && !named[base] {
			t.Errorf("%s in web/src/locales/en.json names no msg.Key constant; remove it", entry)
		}
	}
	t.Logf("%d message key constants", found)
}

var placeholder = regexp.MustCompile(`\{([A-Za-z][A-Za-z0-9_]*)\}`)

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

// isKeyType says whether e is msg.Key, or Key inside package msg.
func isKeyType(e ast.Expr, inMsg bool) bool {
	switch x := e.(type) {
	case *ast.SelectorExpr:
		pkg, ok := x.X.(*ast.Ident)
		return ok && pkg.Name == "msg" && x.Sel.Name == "Key"
	case *ast.Ident:
		return inMsg && x.Name == "Key"
	}
	return false
}
