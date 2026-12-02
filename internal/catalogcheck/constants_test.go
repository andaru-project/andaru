package catalogcheck

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/andaru-project/andaru/web/src/locales"
)

// Every msg.Key constant names an entry of the web UI's catalog: engine.<key> in web/src/locales/en.json, or its
// plural forms, and every engine. entry is named by one. Keys are only ever such constants, and a message whose params
// are a literal map gives every placeholder of its catalog text.
func TestKeyConstantsAreInTheCatalog(t *testing.T) {
	catalog := locales.Catalogs()["en"]
	fset, files := parseEngine(t)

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
	// Message types: structs with Key, Message and Params fields; and named slices of them, by directory.
	types, slices := map[string]map[string]bool{}, map[string]map[string]string{}
	for _, p := range files {
		for _, decl := range p.file.Decls {
			g, ok := decl.(*ast.GenDecl)
			if !ok || g.Tok != token.TYPE {
				continue
			}
			for _, spec := range g.Specs {
				ts := spec.(*ast.TypeSpec)
				switch x := ts.Type.(type) {
				case *ast.StructType:
					fields := map[string]bool{}
					for _, field := range x.Fields.List {
						for _, n := range field.Names {
							fields[strings.ToLower(n.Name)] = true
						}
					}
					if fields["key"] && fields["message"] && fields["params"] {
						if types[p.dir] == nil {
							types[p.dir] = map[string]bool{}
						}
						types[p.dir][ts.Name.Name] = true
					}
				case *ast.ArrayType:
					if id, ok := x.Elt.(*ast.Ident); ok {
						if slices[p.dir] == nil {
							slices[p.dir] = map[string]string{}
						}
						slices[p.dir][ts.Name.Name] = id.Name
					}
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
		isMessage := func(e ast.Expr) bool {
			switch x := e.(type) {
			case *ast.Ident:
				return types[p.dir][x.Name]
			case *ast.SelectorExpr:
				for dir, names := range types {
					if pkg, ok := x.X.(*ast.Ident); ok && filepath.Base(dir) == pkg.Name && names[x.Sel.Name] {
						return true
					}
				}
			case *ast.StarExpr:
				return false
			}
			return false
		}
		elementIsMessage := func(e ast.Expr) bool {
			if a, ok := e.(*ast.ArrayType); ok {
				return isMessage(a.Elt)
			}
			id, ok := e.(*ast.Ident)
			return ok && types[p.dir][slices[p.dir][id.Name]]
		}
		var stack []ast.Node
		ast.Inspect(p.file, func(n ast.Node) bool {
			if n == nil {
				stack = stack[:len(stack)-1]
				return true
			}
			defer func() { stack = append(stack, n) }()
			lit, ok := n.(*ast.CompositeLit)
			if !ok {
				return true
			}
			message := isMessage(lit.Type)
			if lit.Type == nil && len(stack) > 0 {
				if outer, ok := stack[len(stack)-1].(*ast.CompositeLit); ok {
					message = elementIsMessage(outer.Type)
				}
			}
			if !message {
				return true
			}
			var hasMessage, hasKey bool
			for _, e := range lit.Elts {
				if kv, ok := e.(*ast.KeyValueExpr); ok {
					switch strings.ToLower(kv.Key.(*ast.Ident).Name) {
					case "message":
						hasMessage = true
					case "key":
						hasKey = true
					}
				}
			}
			if hasMessage && !hasKey {
				t.Errorf("%s: a message without a key; build it from a *msg.Error (msg.New, or msg.Wrap for text from elsewhere)", fset.Position(lit.Pos()))
			}
			return true
		})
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
				case "New", "Wrap", "Keep":
					if len(x.Args) == 0 {
						return true
					}
					key, ok := resolve(x.Args[0])
					if !ok {
						t.Errorf("%s: a message key is a msg.Key constant", fset.Position(x.Pos()))
						return true
					}
					params := withParams[x]
					if sel.Sel.Name != "New" && params == nil {
						params = &ast.CompositeLit{Elts: []ast.Expr{&ast.KeyValueExpr{Key: &ast.BasicLit{Kind: token.STRING, Value: `"detail"`}}}}
						// Wrap and Keep fill {detail}: a text without it would drop the text from elsewhere.
						for _, text := range forms(catalog, "engine."+key) {
							if !strings.Contains(text, "{detail}") {
								t.Errorf("%s: engine.%s has no {detail} for msg.%s", fset.Position(x.Pos()), key, sel.Sel.Name)
							}
						}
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

type parsed struct {
	dir  string
	file *ast.File
}

// parseEngine parses the engine's Go sources, tests aside.
func parseEngine(t *testing.T) (*token.FileSet, []parsed) {
	fset := token.NewFileSet()
	var files []parsed
	for _, root := range []string{"../../internal", "../../cmd"} {
		err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
			if err == nil && d.IsDir() && d.Name() == "testdata" {
				return filepath.SkipDir // fixtures, not the engine
			}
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
	return fset, files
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
