// Package secretcheck holds the places a secret's value leaves its types to an allowlist: where a secret is revealed,
// where its value is taken, where that value becomes something else (a string, bytes, another type), and where one is
// built from a plain string. It also refuses keeping a RevealedSecretValue in a struct field or as a map key, where
// fmt and json read the string past its methods. Every place a secret becomes a plain string is then on one reviewed
// list, allowed below.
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
	opReveal  = "Secret.Reveal"                                      // loads a value from a store
	opValue   = "RevealedSecret.Value"                               // takes a loaded secret's value
	opConvert = "conversion of a RevealedSecretValue"                // makes the value a plain string, bytes or another type
	opBuild   = "building a revealed secret from a plain value"      // RevealedSecretValue(s), secret.Labelled
	opKeep    = "a RevealedSecretValue in a struct field or map key" // where fmt and json read the string past its methods
)

// ddnsSenders are where the dynamic DNS sender's providers take their credentials into the requests they send, and
// where Run takes them to redact its answers.
var ddnsSenders = []string{
	"internal/ddns.cloudflare.Update", "internal/ddns.hetzner.Update", "internal/ddns.digitalocean.Update",
	"internal/ddns.porkbun.Update", "internal/ddns.duckdns.Update", "internal/ddns.customSend",
	"internal/ddns.rfc2136Send", "internal/ddns.secretForms",
}

// allowed lists, for each operation, where it may happen: a package (its path below the module), or a function in
// one ("internal/x.Func", "internal/x.Type.Method"; "internal/x.Type" allows its methods). A function literal belongs
// to the function it is written in. internal/secret itself is free of the check.
var allowed = map[string][]string{
	opReveal: {
		"internal/config.outboundSecretsOf", // the secret store, reading what andaru-outbound may send
		"internal/outbound.Service.secrets", // andaru-outbound, reading the secrets file
	},
	opValue: append([]string{
		"internal/outbound.Service.resolve",   // notification senders, until each takes the typed value
		"internal/engine.secretsFile.replace", // writes the secrets file andaru-outbound reads
	}, ddnsSenders...),
	opConvert: append([]string{
		"internal/outbound.Service.resolve",
		"internal/engine.secretsFile.replace",
	}, ddnsSenders...),
	opBuild: {},
	opKeep:  {},
}

// Analyzer reports each operation outside its allowlist.
var Analyzer = &analysis.Analyzer{
	Name: "secretcheck",
	Doc:  "holds revealing a secret, taking its value, converting the value and building one from a plain string to an allowlist, and refuses keeping the value in a struct field or map key",
	Run:  run,
}

func run(pass *analysis.Pass) (any, error) {
	if pass.Pkg.Path() == secretPkg {
		return nil, nil
	}
	pkg := strings.TrimPrefix(pass.Pkg.Path(), module)
	for _, file := range pass.Files {
		for _, decl := range file.Decls {
			where := pkg
			if fn, ok := decl.(*ast.FuncDecl); ok {
				where += "." + fn.Name.Name // a blank function has no object
				if obj, ok := pass.TypesInfo.Defs[fn.Name].(*types.Func); ok {
					where = pkg + "." + funcName(obj)
				}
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
		if !ok {
			return ""
		}
		if inSecret(fn) {
			switch funcName(fn) {
			case "Secret.Reveal":
				return opReveal
			case "RevealedSecret.Value":
				return opValue
			case "Labelled":
				return opBuild
			}
			return ""
		}
		// An interface's method that RevealedSecret or Secret satisfies.
		if recv := fn.Signature().Recv(); recv != nil && types.IsInterface(recv.Type()) {
			for v := range fn.Signature().Results().Variables() {
				switch {
				case isNamed(v.Type(), "RevealedSecretValue"):
					return opValue
				case isNamed(v.Type(), "RevealedSecret"):
					return opReveal
				}
			}
		}
	case *ast.Ident: // a generic function or type instantiated with the value, which may convert it inside
		if inst, ok := info.Instances[n]; ok {
			for t := range inst.TypeArgs.Types() {
				if isNamed(t, "RevealedSecretValue") {
					return opConvert
				}
			}
		}
	case *ast.StructType:
		for _, f := range n.Fields.List {
			if keeps(info.TypeOf(f.Type), false) {
				return opKeep
			}
		}
	case *ast.MapType:
		if keeps(info.TypeOf(n.Key), true) {
			return opKeep
		}
	case *ast.IndexExpr: // a byte of the value
		if isNamed(info.TypeOf(n.X), "RevealedSecretValue") {
			return opConvert
		}
	case *ast.RangeStmt: // its bytes or runes
		if isNamed(info.TypeOf(n.X), "RevealedSecretValue") {
			return opConvert
		}
	case *ast.CallExpr:
		if b, ok := info.Uses[identOf(n.Fun)].(*types.Builtin); ok {
			// copy(dst, v) and append(dst, v...) take its bytes.
			if (b.Name() == "copy" || b.Name() == "append" && n.Ellipsis.IsValid()) && isNamed(info.TypeOf(n.Args[len(n.Args)-1]), "RevealedSecretValue") {
				return opConvert
			}
			return ""
		}
		if len(n.Args) != 1 || !info.Types[n.Fun].IsType() {
			return ""
		}
		to, from := isNamed(info.TypeOf(n.Fun), "RevealedSecretValue"), isNamed(info.TypeOf(n.Args[0]), "RevealedSecretValue")
		switch {
		case from && !to:
			return opConvert
		case to && !from:
			return opBuild
		}
	}
	return ""
}

// keeps reports whether t holds the value: is it, or (deep, through defined types too) has it as an element. A key is
// only the value itself.
func keeps(t types.Type, key bool) bool {
	seen := map[types.Type]bool{}
	var holds func(t types.Type) bool
	holds = func(t types.Type) bool {
		if isNamed(t, "RevealedSecretValue") {
			return true
		}
		if key || seen[t] {
			return false
		}
		seen[t] = true
		switch u := t.Underlying().(type) {
		case *types.Slice:
			return holds(u.Elem())
		case *types.Array:
			return holds(u.Elem())
		case *types.Map:
			return holds(u.Key()) || holds(u.Elem())
		case *types.Chan:
			return holds(u.Elem())
		case *types.Pointer:
			return holds(u.Elem())
		}
		return false
	}
	return holds(t)
}

func identOf(e ast.Expr) *ast.Ident {
	id, _ := ast.Unparen(e).(*ast.Ident)
	return id
}

func inSecret(o types.Object) bool { return o.Pkg() != nil && o.Pkg().Path() == secretPkg }

// isNamed reports whether t is internal/secret's type name.
func isNamed(t types.Type, name string) bool {
	named, ok := types.Unalias(t).(*types.Named)
	return ok && inSecret(named.Obj()) && named.Obj().Name() == name
}

// funcName is fn's name, Type.Method for a method.
func funcName(fn *types.Func) string {
	recv := fn.Signature().Recv()
	if recv == nil {
		return fn.Name()
	}
	t := recv.Type()
	if p, ok := t.(*types.Pointer); ok {
		t = p.Elem()
	}
	if named, ok := types.Unalias(t).(*types.Named); ok {
		return named.Obj().Name() + "." + fn.Name()
	}
	return fn.Name()
}

// allows reports whether where, a package or a function in one, may do op.
func allows(op, where string) bool {
	return slices.ContainsFunc(allowed[op], func(a string) bool { return where == a || strings.HasPrefix(where, a+".") })
}
