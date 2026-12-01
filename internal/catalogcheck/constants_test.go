package catalogcheck

import (
	"encoding/json"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// Every msg.Key constant names an entry of the web UI's catalog: engine.<key> in web/src/locales/en.json, or its
// plural forms.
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
	found := 0
	for _, root := range []string{"../../internal", "../../cmd"} {
		err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return err
			}
			f, err := parser.ParseFile(fset, path, nil, 0)
			if err != nil {
				return err
			}
			inMsg := filepath.Base(filepath.Dir(path)) == "msg"
			for _, decl := range f.Decls {
				g, ok := decl.(*ast.GenDecl)
				if !ok || g.Tok != token.CONST {
					continue
				}
				for _, spec := range g.Specs {
					v := spec.(*ast.ValueSpec)
					if !isKeyType(v.Type, inMsg) {
						continue
					}
					for _, value := range v.Values {
						lit, ok := value.(*ast.BasicLit)
						if !ok || lit.Kind != token.STRING {
							t.Errorf("%s: a msg.Key constant is a string literal", fset.Position(value.Pos()))
							continue
						}
						key, _ := strconv.Unquote(lit.Value)
						found++
						if len(forms(catalog, "engine."+key)) == 0 {
							t.Errorf("%s: engine.%s is not in web/src/locales/en.json", fset.Position(value.Pos()), key)
						}
					}
				}
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	if found == 0 {
		t.Fatal("no msg.Key constants found")
	}
	t.Logf("%d message key constants", found)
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
