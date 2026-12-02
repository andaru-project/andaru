package catalogcheck

import (
	"go/ast"
	"go/token"
	"path/filepath"
	"strings"
	"testing"
)

// textFields are the names of response fields a person reads.
var textFields = map[string]bool{
	"Error": true, "LastError": true, "Message": true, "Detail": true, "Reason": true,
	"Subject": true, "Waiting": true, "Summary": true,
}

// notForPeople are the packages whose text fields only code reads, by directory.
var notForPeople = map[string]bool{
	"internal/bus": true, // the add-on bus protocol: its errors answer add-on code
}

// A JSON string field a person reads (an error, a message, a summary) is never given the engine's English: a string
// literal, a formatted string or an error's text. The engine's words travel as a *msg.Error. A field set beside a Key
// is exempt: its string is the English fallback of that key.
func TestTextFieldsAreNotEnglish(t *testing.T) {
	fset, files := parseEngine(t)
	fields := map[string]bool{}
	for _, p := range files {
		ast.Inspect(p.file, func(n ast.Node) bool {
			st, ok := n.(*ast.StructType)
			if !ok {
				return true
			}
			var names []string
			for _, f := range st.Fields.List {
				for _, n := range f.Names {
					if n.Name == "Key" {
						return true
					}
					if id, ok := f.Type.(*ast.Ident); ok && id.Name == "string" && textFields[n.Name] &&
						f.Tag != nil && strings.Contains(f.Tag.Value, `json:"`) {
						names = append(names, n.Name)
					}
				}
			}
			for _, n := range names {
				fields[n] = true
			}
			return true
		})
	}
	if len(fields) == 0 {
		t.Fatal("no text fields found")
	}
	check := func(name string, value ast.Expr) {
		if fields[name] && english(value) {
			t.Errorf("%s: %s is given the engine's English; send a *msg.Error", fset.Position(value.Pos()), name)
		}
	}
	for _, p := range files {
		if notForPeople[strings.TrimPrefix(filepath.ToSlash(p.dir), "../../")] {
			continue
		}
		ast.Inspect(p.file, func(n ast.Node) bool {
			switch x := n.(type) {
			case *ast.CompositeLit:
				var set []*ast.KeyValueExpr
				for _, e := range x.Elts {
					if kv, ok := e.(*ast.KeyValueExpr); ok {
						if id, ok := kv.Key.(*ast.Ident); ok && id.Name == "Key" {
							return true
						}
						set = append(set, kv)
					}
				}
				for _, kv := range set {
					if id, ok := kv.Key.(*ast.Ident); ok {
						check(id.Name, kv.Value)
					}
				}
			case *ast.AssignStmt:
				for _, lhs := range x.Lhs {
					if sel, ok := lhs.(*ast.SelectorExpr); ok && sel.Sel.Name == "Key" {
						return true
					}
				}
				for i, lhs := range x.Lhs {
					if sel, ok := lhs.(*ast.SelectorExpr); ok && i < len(x.Rhs) {
						check(sel.Sel.Name, x.Rhs[i])
					}
				}
			}
			return true
		})
	}
}

// english says whether e is the engine's own text: a non-empty string literal, a formatted string or an error's text.
func english(e ast.Expr) bool {
	switch x := e.(type) {
	case *ast.BasicLit:
		return x.Kind == token.STRING && len(x.Value) > 2
	case *ast.BinaryExpr:
		return english(x.X) || english(x.Y)
	case *ast.CallExpr:
		sel, ok := x.Fun.(*ast.SelectorExpr)
		if !ok {
			return false
		}
		if pkg, ok := sel.X.(*ast.Ident); ok && pkg.Name == "fmt" && strings.HasPrefix(sel.Sel.Name, "Sprint") {
			return true
		}
		return sel.Sel.Name == "Error" && len(x.Args) == 0
	}
	return false
}
