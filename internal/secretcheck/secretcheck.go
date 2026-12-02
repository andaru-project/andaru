// Package secretcheck holds the places a secret's value leaves its types to an allowlist: where a secret is revealed,
// where its value is taken, where that value becomes something else (a string, bytes, another type), and where one is
// built from a plain string. Every place a secret becomes a plain string is then on one reviewed list, allowed below.
// TestModule runs it over the module's code (not its tests, which build and read secrets freely).
package secretcheck

import (
	"go/ast"
	"go/types"
	"slices"
	"strings"

	"golang.org/x/tools/go/analysis"
)

const (
	secretPkg = "github.com/andaru-project/andaru/internal/secret"
	module    = "github.com/andaru-project/andaru/"
)

// The operations held to the allowlist.
const (
	opReveal  = "Secret.Reveal"                                 // loads a value from a store
	opValue   = "RevealedSecret.Value"                          // takes a loaded secret's value
	opConvert = "conversion of a RevealedSecretValue"           // makes the value a plain string, bytes or another type
	opBuild   = "building a revealed secret from a plain value" // RevealedSecretValue(s), secret.Labelled
)

// allowed lists, for each operation, where it may happen: a package (its path below the module), or a function in one
// ("internal/x.Func", "internal/x.Type.Method"; "internal/x.Type" allows its methods). A function literal belongs to the function it is written in.
// internal/secret itself is free of the check.
var allowed = map[string][]string{
	opReveal: {
		"internal/config.outboundSecretsOf", // the secret store, reading what andaru-outbound may send
		"internal/outbound.Service.secrets", // andaru-outbound, reading the secrets file
	},
	opValue: {
		"internal/ddns",                       // the dynamic DNS sender
		"internal/outbound.Service.resolve",   // notification senders, until each takes the typed value
		"internal/engine.secretsFile.replace", // writes the secrets file andaru-outbound reads
	},
	opConvert: {
		"internal/ddns",
		"internal/outbound.Service.resolve",
		"internal/engine.secretsFile.replace",
	},
	opBuild: {},
}

// Analyzer reports each operation outside its allowlist.
var Analyzer = &analysis.Analyzer{
	Name: "secretcheck",
	Doc:  "holds revealing a secret, taking its value, converting the value and building one from a plain string to an allowlist",
	Run:  run,
}

func run(pass *analysis.Pass) (any, error) {
	if pass.Pkg.Path() == secretPkg {
		return nil, nil
	}
	for _, file := range pass.Files {
		for _, decl := range file.Decls {
			where := strings.TrimPrefix(pass.Pkg.Path(), module)
			if fn, ok := decl.(*ast.FuncDecl); ok {
				where += "." + funcName(fn)
			}
			ast.Inspect(decl, func(n ast.Node) bool {
				if op := operation(pass.TypesInfo, n); op != "" && !allows(op, where) {
					pass.Reportf(n.Pos(), "%s in %s, which internal/secretcheck does not allow", op, where)
				}
				return true
			})
		}
	}
	return nil, nil
}

// operation is the operation n is, or "".
func operation(info *types.Info, n ast.Node) string {
	switch n := n.(type) {
	case *ast.SelectorExpr: // a call, a method value or a method expression
		fn, ok := info.Uses[n.Sel].(*types.Func)
		if !ok || fn.Pkg() == nil || fn.Pkg().Path() != secretPkg {
			return ""
		}
		recv := ""
		if r := fn.Signature().Recv(); r != nil {
			if named, ok := types.Unalias(derefType(r.Type())).(*types.Named); ok {
				recv = named.Obj().Name()
			}
		}
		switch recv + "." + fn.Name() {
		case "Secret.Reveal":
			return opReveal
		case "RevealedSecret.Value":
			return opValue
		case ".Labelled":
			return opBuild
		}
	case *ast.CallExpr:
		if len(n.Args) != 1 || !info.Types[n.Fun].IsType() {
			return ""
		}
		to, from := isValue(info.TypeOf(n.Fun)), isValue(info.TypeOf(n.Args[0]))
		switch {
		case from && !to:
			return opConvert
		case to && !from:
			return opBuild
		}
	}
	return ""
}

func isValue(t types.Type) bool {
	named, ok := types.Unalias(t).(*types.Named)
	return ok && named.Obj().Pkg() != nil && named.Obj().Pkg().Path() == secretPkg && named.Obj().Name() == "RevealedSecretValue"
}

func derefType(t types.Type) types.Type {
	if p, ok := t.(*types.Pointer); ok {
		return p.Elem()
	}
	return t
}

// funcName is fn's name, Type.Method for a method.
func funcName(fn *ast.FuncDecl) string {
	if fn.Recv == nil || len(fn.Recv.List) == 0 {
		return fn.Name.Name
	}
	t := fn.Recv.List[0].Type
	for {
		switch x := t.(type) {
		case *ast.StarExpr:
			t = x.X
			continue
		case *ast.IndexExpr:
			t = x.X
			continue
		case *ast.IndexListExpr:
			t = x.X
			continue
		case *ast.Ident:
			return x.Name + "." + fn.Name.Name
		}
		return fn.Name.Name
	}
}

// allows reports whether where, a package or a function in one, may do op.
func allows(op, where string) bool {
	return slices.ContainsFunc(allowed[op], func(a string) bool {
		return where == a || strings.HasPrefix(where, a+".")
	})
}
