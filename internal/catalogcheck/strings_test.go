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

// plainTextFields are the JSON string fields with a text field's name that hold no engine words, by directory, type and
// field. Any other such field is a *msg.Error, or sits beside a Key that names its message.
var plainTextFields = map[string]string{
	"internal/addonscript.FieldError.Message":             "an add-on's own messages key",
	"internal/addonscript.Action.Message":                 "an add-on's log line",
	"internal/bus.frame.Message":                          "the add-on bus protocol: its errors answer add-on code",
	"internal/config.AliasSearchItem.Summary":             "an alias's content: addresses, ports, member names",
	"internal/config.pkiCertInfo.Subject":                 "a certificate's subject name",
	"internal/netplane/driver/opnsense.pingJob.LastError": "decoded from OPNsense",
	"internal/netplane/model.ServiceStatus.Summary":       "a device's service description",
}

// A JSON string field a person reads (an error, a message, a summary) never holds the engine's words: they travel as a
// *msg.Error, or as the English fallback beside the Key that names them. So every such field of a named struct type
// is one of plainTextFields or sits beside a Key, and none is given the engine's English (a string literal, a formatted
// string or an error's text) without a key beside it.
//
// shortcut: the second rule sees English only where it is assigned, not through a variable or a call's argument; the
// first is what holds. Type-check the engine (go/packages) if English ever slips past both.
func TestTextFieldsAreNotEnglish(t *testing.T) {
	fset, files := parseEngine(t)
	fields := map[string]bool{}
	seen := map[string]bool{}
	for _, p := range files {
		dir := strings.TrimPrefix(filepath.ToSlash(p.dir), "../../")
		for _, decl := range p.file.Decls {
			g, ok := decl.(*ast.GenDecl)
			if !ok || g.Tok != token.TYPE {
				continue
			}
			for _, spec := range g.Specs {
				ts := spec.(*ast.TypeSpec)
				st, ok := ts.Type.(*ast.StructType)
				if !ok || hasField(st, "Key") {
					continue
				}
				for _, f := range st.Fields.List {
					id, ok := f.Type.(*ast.Ident)
					if !ok || id.Name != "string" || f.Tag == nil || !strings.Contains(f.Tag.Value, `json:"`) {
						continue
					}
					for _, n := range f.Names {
						if !textFields[n.Name] {
							continue
						}
						fields[n.Name] = true
						name := dir + "." + ts.Name.Name + "." + n.Name
						seen[name] = true
						if _, ok := plainTextFields[name]; !ok {
							t.Errorf("%s: %s.%s is text a person reads; make it a *msg.Error", fset.Position(n.Pos()), ts.Name.Name, n.Name)
						}
					}
				}
			}
		}
	}
	for name := range plainTextFields {
		if !seen[name] {
			t.Errorf("%s is no longer a plain text field; remove it from plainTextFields", name)
		}
	}
	// The fields beside a Key too: their English needs the key.
	for _, p := range files {
		for _, decl := range p.file.Decls {
			if g, ok := decl.(*ast.GenDecl); ok && g.Tok == token.TYPE {
				for _, spec := range g.Specs {
					if st, ok := spec.(*ast.TypeSpec).Type.(*ast.StructType); ok && hasField(st, "Key") {
						for _, f := range st.Fields.List {
							for _, n := range f.Names {
								fields[n.Name] = fields[n.Name] || textFields[n.Name]
							}
						}
					}
				}
			}
		}
	}
	check := func(name string, value ast.Expr) {
		if fields[name] && english(value) {
			t.Errorf("%s: %s is given the engine's English; send a *msg.Error", fset.Position(value.Pos()), name)
		}
	}
	for _, p := range files {
		if strings.TrimPrefix(filepath.ToSlash(p.dir), "../../") == "internal/bus" {
			continue // the add-on bus protocol: its errors answer add-on code
		}
		ast.Inspect(p.file, func(n ast.Node) bool {
			switch x := n.(type) {
			case *ast.CompositeLit:
				var set []*ast.KeyValueExpr
				for _, e := range x.Elts {
					if kv, ok := e.(*ast.KeyValueExpr); ok {
						if id, ok := kv.Key.(*ast.Ident); ok && id.Name == "Key" && !empty(kv.Value) {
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
				for i, lhs := range x.Lhs {
					if sel, ok := lhs.(*ast.SelectorExpr); ok && sel.Sel.Name == "Key" && i < len(x.Rhs) && !empty(x.Rhs[i]) {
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

func hasField(st *ast.StructType, name string) bool {
	for _, f := range st.Fields.List {
		for _, n := range f.Names {
			if n.Name == name {
				return true
			}
		}
	}
	return false
}

// empty says whether e is the empty string literal: a Key given it names no message.
func empty(e ast.Expr) bool {
	lit, ok := e.(*ast.BasicLit)
	return ok && lit.Kind == token.STRING && len(lit.Value) == 2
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
