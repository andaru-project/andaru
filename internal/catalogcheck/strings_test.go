package catalogcheck

import (
	"encoding/json"
	"go/ast"
	"go/constant"
	"go/importer"
	"go/parser"
	"go/token"
	"go/types"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"sort"
	"strconv"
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
	"internal/engine.logEntry.Message":                    "a journal entry's text, as its program logged it",
	"internal/config.pkiCertInfo.Subject":                 "a certificate's subject name",
	"internal/engine.ovpnImportCA.Subject":                "a certificate's subject name",
	"internal/engine.ovpnImportCertificate.Subject":       "a certificate's subject name",
	"internal/gitsync.FetchResult.Subject":                "a fetched commit's subject, as its writer wrote it",
	"internal/identity.ExternalIdentity.Subject":          "a person's identifier at their sign-in provider",
	"internal/netplane/driver/opnsense.pingJob.LastError": "decoded from OPNsense",
	"internal/netplane/model.ServiceStatus.Summary":       "a device's service description",
	"internal/update.Trial.Detail":                        "what cp, btrfs or ostree said, for the {detail} of a message",
}

const module = "github.com/andaru-project/andaru/"

// A JSON string field a person reads (an error, a message, a summary) never holds the engine's words: they travel as a
// *msg.Error, or as the English fallback beside the Key that names them. So every such field of a named struct type
// is one of plainTextFields or sits beside a Key, and none is given the engine's English (a string constant, a
// formatted string or an error's text, directly, through a local variable, a strings function or one call's argument)
// without a key beside it.
//
// shortcut: the Linux build only (the engine's *_other.go files are not read); English is followed through one call's
// arguments, not through a function's results, deeper calls, closures' parameters, method expressions' arguments,
// range variables, index expressions, multi-value assignments, wrappers outside package strings (strconv,
// strings.Builder), or the text fields of local and anonymous struct types; follow those if English ever slips past.
func TestTextFieldsAreNotEnglish(t *testing.T) {
	fset, pkgs, info := loadPackages(t, "./internal/...", "./cmd/...")
	seen := map[string]bool{}
	for _, p := range pkgs {
		dir := strings.TrimPrefix(p.Path(), module)
		structs(p, func(name string, st *types.Struct) {
			if structField(st, "Key") {
				return
			}
			for f := range st.Fields() {
				if !personText(f, st) {
					continue
				}
				full := dir + "." + name + "." + f.Name()
				seen[full] = true
				if _, ok := plainTextFields[full]; !ok {
					t.Errorf("%s: %s.%s is text a person reads; make it a *msg.Error", fset.Position(f.Pos()), name, f.Name())
				}
			}
		})
	}
	for name := range plainTextFields {
		if !seen[name] {
			t.Errorf("%s is no longer a plain text field; remove it from plainTextFields", name)
		}
	}
	for _, f := range englishFields(fset, pkgs, info, "internal/bus") {
		t.Errorf("%s: %s is given the engine's English; send a *msg.Error", f.pos, f.field)
	}
}

// The English check itself, against testdata/english: its lines marked "want" are the ones it refuses.
func TestEnglishFixture(t *testing.T) {
	fset, pkgs, info := loadPackages(t, "./internal/catalogcheck/testdata/english")
	var got []string
	for _, f := range englishFields(fset, pkgs, info) {
		got = append(got, filepath.Base(f.pos.Filename)+":"+strconv.Itoa(f.pos.Line)+" "+f.field)
	}
	var want []string
	for _, p := range pkgs {
		for _, file := range p.files {
			for _, g := range file.Comments {
				for _, c := range g.List {
					if field, ok := strings.CutPrefix(c.Text, "// want "); ok {
						pos := fset.Position(c.Pos())
						want = append(want, filepath.Base(pos.Filename)+":"+strconv.Itoa(pos.Line)+" "+field)
					}
				}
			}
		}
	}
	sort.Strings(got)
	sort.Strings(want)
	if !reflect.DeepEqual(got, want) {
		t.Errorf("refused\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

type pkg struct {
	*types.Package
	files []*ast.File
}

// loadPackages type-checks the packages of patterns from source, their dependencies from the build's export data.
func loadPackages(t *testing.T, patterns ...string) (*token.FileSet, []pkg, *types.Info) {
	cmd := exec.Command("go", append([]string{"list", "-export", "-deps", "-json=ImportPath,Dir,GoFiles,Export,DepOnly"}, patterns...)...)
	cmd.Dir = "../.."
	// The engine's build, whatever the host: it runs on Linux, and a host's tags or platform would read other files.
	cmd.Env = append(os.Environ(), "GOOS=linux", "GOARCH=amd64", "CGO_ENABLED=0", "GOFLAGS=")
	cmd.Stderr = os.Stderr
	out, err := cmd.Output()
	if err != nil {
		t.Fatal(err)
	}
	type listed struct {
		ImportPath, Dir, Export string
		GoFiles                 []string
		DepOnly                 bool
	}
	var roots []listed
	exports := map[string]string{}
	for dec := json.NewDecoder(strings.NewReader(string(out))); dec.More(); {
		var l listed
		if err := dec.Decode(&l); err != nil {
			t.Fatal(err)
		}
		exports[l.ImportPath] = l.Export
		if !l.DepOnly && len(l.GoFiles) > 0 {
			roots = append(roots, l) // -deps lists a package after its dependencies
		}
	}
	fset := token.NewFileSet()
	checked := map[string]*types.Package{}
	gc := importer.ForCompiler(fset, "gc", func(path string) (io.ReadCloser, error) { return os.Open(exports[path]) })
	conf := types.Config{Importer: importerFunc(func(path string) (*types.Package, error) {
		if p, ok := checked[path]; ok {
			return p, nil
		}
		return gc.Import(path)
	})}
	info := &types.Info{
		Types: map[ast.Expr]types.TypeAndValue{}, Defs: map[*ast.Ident]types.Object{},
		Uses: map[*ast.Ident]types.Object{}, Selections: map[*ast.SelectorExpr]*types.Selection{},
	}
	root, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	var pkgs []pkg
	for _, l := range roots {
		dir, err := filepath.Rel(root, l.Dir)
		if err != nil {
			t.Fatal(err)
		}
		var files []*ast.File
		for _, name := range l.GoFiles {
			f, err := parser.ParseFile(fset, filepath.Join("../..", dir, name), nil, parser.ParseComments)
			if err != nil {
				t.Fatal(err)
			}
			files = append(files, f)
		}
		p, err := conf.Check(l.ImportPath, fset, files, info)
		if err != nil {
			t.Fatal(err)
		}
		checked[l.ImportPath] = p
		pkgs = append(pkgs, pkg{p, files})
	}
	return fset, pkgs, info
}

type importerFunc func(string) (*types.Package, error)

func (f importerFunc) Import(path string) (*types.Package, error) { return f(path) }

// structs calls f with each named struct type of p's package block.
func structs(p pkg, f func(name string, st *types.Struct)) {
	for _, name := range p.Scope().Names() {
		if tn, ok := p.Scope().Lookup(name).(*types.TypeName); ok && !tn.IsAlias() {
			if st, ok := tn.Type().Underlying().(*types.Struct); ok {
				f(name, st)
			}
		}
	}
}

func structField(st *types.Struct, name string) bool {
	return slices.ContainsFunc(slices.Collect(st.Fields()), func(f *types.Var) bool { return f.Name() == name })
}

// personText says whether f of st is a JSON string field with a text field's name.
func personText(f *types.Var, st *types.Struct) bool {
	for i := range st.NumFields() {
		if st.Field(i) == f {
			return textFields[f.Name()] && types.Identical(types.Unalias(f.Type()), types.Typ[types.String]) && strings.Contains(st.Tag(i), `json:"`)
		}
	}
	return false
}

type finding struct {
	pos   token.Position
	field string
}

// englishFields finds the engine's English given to a text field: one of a keyless struct's (personText), or any
// text-named field of a struct with a Key, when no non-empty Key is set beside it. Packages under skip are not checked.
func englishFields(fset *token.FileSet, pkgs []pkg, info *types.Info, skip ...string) []finding {
	fields := map[*types.Var]bool{}
	for _, p := range pkgs {
		structs(p, func(_ string, st *types.Struct) {
			keyed := structField(st, "Key")
			for f := range st.Fields() {
				fields[f] = keyed && textFields[f.Name()] || !keyed && personText(f, st)
			}
		})
	}
	// Every value given each variable, and each function's parameters.
	defs := map[*types.Var][]ast.Expr{}
	params := map[*types.Var]bool{}
	var files []*ast.File
	for _, p := range pkgs {
		if !slices.Contains(skip, strings.TrimPrefix(p.Path(), module)) {
			files = append(files, p.files...)
		}
	}
	for _, file := range files {
		ast.Inspect(file, func(n ast.Node) bool {
			switch x := n.(type) {
			case *ast.AssignStmt:
				if len(x.Lhs) == len(x.Rhs) {
					for i, lhs := range x.Lhs {
						if v, ok := info.ObjectOf(identOf(lhs)).(*types.Var); ok {
							defs[v] = append(defs[v], x.Rhs[i])
						}
					}
				}
			case *ast.ValueSpec:
				if len(x.Names) == len(x.Values) {
					for i, n := range x.Names {
						if v, ok := info.Defs[n].(*types.Var); ok {
							defs[v] = append(defs[v], x.Values[i])
						}
					}
				}
			case *ast.FuncDecl:
				for _, f := range x.Type.Params.List {
					for _, n := range f.Names {
						if v, ok := info.Defs[n].(*types.Var); ok {
							params[v] = true
						}
					}
				}
			}
			return true
		})
	}
	var found []finding
	sinks := map[*types.Var]string{} // a parameter given to a text field, and the field
	give := func(field *types.Var, value ast.Expr) {
		eng, from := english(info, defs, params, value, map[*types.Var]bool{})
		if eng {
			found = append(found, finding{fset.Position(value.Pos()), field.Name()})
		}
		for _, p := range from {
			sinks[p] = field.Name()
		}
	}
	for _, file := range files {
		ast.Inspect(file, func(n ast.Node) bool {
			switch x := n.(type) {
			case *ast.CompositeLit:
				typ := info.TypeOf(x)
				if p, ok := typ.Underlying().(*types.Pointer); ok {
					typ = p.Elem() // an elided &T in a slice or map literal
				}
				st, ok := typ.Underlying().(*types.Struct)
				if !ok {
					return true
				}
				for i, e := range x.Elts {
					field, value := (*types.Var)(nil), e
					if kv, ok := e.(*ast.KeyValueExpr); ok {
						field, _ = info.ObjectOf(identOf(kv.Key)).(*types.Var)
						value = kv.Value
					} else if i < st.NumFields() {
						field = st.Field(i)
					}
					if field != nil && field.Name() == "Key" && !empty(info, value) {
						return true
					}
				}
				for i, e := range x.Elts {
					if kv, ok := e.(*ast.KeyValueExpr); ok {
						if field, ok := info.ObjectOf(identOf(kv.Key)).(*types.Var); ok && fields[field.Origin()] {
							give(field, kv.Value)
						}
					} else if i < st.NumFields() && fields[st.Field(i).Origin()] {
						give(st.Field(i), e)
					}
				}
			case *ast.AssignStmt:
				keyed := map[string]bool{} // the values given a Key here, by expression: only their own text is the key's English
				for i, lhs := range x.Lhs {
					if sel, ok := lhs.(*ast.SelectorExpr); ok && sel.Sel.Name == "Key" && i < len(x.Rhs) && !empty(info, x.Rhs[i]) {
						keyed[types.ExprString(sel.X)] = true
					}
				}
				for i, lhs := range x.Lhs {
					if s := asSelector(lhs); s != nil && keyed[types.ExprString(s.X)] {
						continue
					}
					if sel, ok := info.Selections[asSelector(lhs)]; ok && sel.Kind() == types.FieldVal && i < len(x.Rhs) {
						if field := sel.Obj().(*types.Var); fields[field.Origin()] {
							give(field, x.Rhs[i])
						}
					}
				}
			}
			return true
		})
	}
	// One call deep: the arguments given to those parameters.
	for _, file := range files {
		ast.Inspect(file, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			fn, ok := info.ObjectOf(identOf(call.Fun)).(*types.Func)
			if !ok {
				return true
			}
			sig := fn.Origin().Type().(*types.Signature)
			for i, arg := range call.Args {
				if i >= sig.Params().Len() && !sig.Variadic() {
					break
				}
				// Arguments past the last parameter are a variadic one's.
				if field, ok := sinks[sig.Params().At(min(i, sig.Params().Len()-1))]; ok {
					if eng, _ := english(info, defs, params, arg, map[*types.Var]bool{}); eng {
						found = append(found, finding{fset.Position(arg.Pos()), field})
					}
				}
			}
			return true
		})
	}
	sort.Slice(found, func(i, j int) bool {
		a, b := found[i].pos, found[j].pos
		return a.Filename < b.Filename || a.Filename == b.Filename && a.Offset < b.Offset
	})
	return found
}

// identOf is the identifier e names: itself, or a selector's.
func identOf(e ast.Expr) *ast.Ident {
	switch x := ast.Unparen(e).(type) {
	case *ast.Ident:
		return x
	case *ast.SelectorExpr:
		return x.Sel
	case *ast.IndexExpr: // a generic function's instance
		return identOf(x.X)
	case *ast.IndexListExpr:
		return identOf(x.X)
	}
	return nil
}

func asSelector(e ast.Expr) *ast.SelectorExpr {
	sel, _ := ast.Unparen(e).(*ast.SelectorExpr)
	return sel
}

// empty says whether e is the empty string: a Key given it names no message.
func empty(info *types.Info, e ast.Expr) bool {
	tv := info.Types[e]
	return tv.Value != nil && tv.Value.Kind() == constant.String && constant.StringVal(tv.Value) == ""
}

// english says whether e is, or is made from, the engine's own text: a non-empty string constant, a formatted string,
// an error's text, a strings function of one or a local variable given one; and which of a function's parameters it
// is made from.
func english(info *types.Info, defs map[*types.Var][]ast.Expr, params map[*types.Var]bool, e ast.Expr, seen map[*types.Var]bool) (bool, []*types.Var) {
	e = ast.Unparen(e)
	if tv := info.Types[e]; tv.Value != nil {
		return tv.Value.Kind() == constant.String && constant.StringVal(tv.Value) != "", nil
	}
	either := func(es ...ast.Expr) (bool, []*types.Var) {
		eng, from := false, []*types.Var(nil)
		for _, e := range es {
			ok, f := english(info, defs, params, e, seen)
			eng, from = eng || ok, append(from, f...)
		}
		return eng, from
	}
	switch x := e.(type) {
	case *ast.Ident:
		v, ok := info.Uses[x].(*types.Var)
		if !ok || seen[v] || v.IsField() {
			return false, nil
		}
		seen[v] = true
		if params[v] {
			eng, from := either(defs[v]...) // what the function itself adds to it, as text += " failed"
			return eng, append(from, v)
		}
		return either(defs[v]...)
	case *ast.BinaryExpr:
		if x.Op == token.ADD {
			return either(x.X, x.Y)
		}
	case *ast.CompositeLit:
		switch info.TypeOf(x).Underlying().(type) {
		case *types.Slice, *types.Array: // a list of texts, as strings.Join reads; a struct's fields are its own
		default:
			return false, nil
		}
		var es []ast.Expr
		for _, e := range x.Elts {
			if kv, ok := e.(*ast.KeyValueExpr); ok {
				e = kv.Value
			}
			es = append(es, e)
		}
		return either(es...)
	case *ast.CallExpr:
		if info.Types[x.Fun].IsType() && len(x.Args) == 1 {
			return either(x.Args[0]) // a conversion
		}
		if b, ok := info.ObjectOf(identOf(x.Fun)).(*types.Builtin); ok && b.Name() == "append" {
			return either(x.Args...)
		}
		fn, ok := info.ObjectOf(identOf(x.Fun)).(*types.Func)
		if !ok {
			return false, nil
		}
		sig := fn.Type().(*types.Signature)
		switch {
		case fn.Pkg() != nil && fn.Pkg().Path() == "fmt" && strings.HasPrefix(fn.Name(), "Sprint"):
			return true, nil
		case fn.Name() == "Error" && sig.Recv() != nil && sig.Params().Len() == 0:
			return true, nil
		case fn.Pkg() != nil && fn.Pkg().Path() == "strings" && (fn.Name() == "Replace" || fn.Name() == "ReplaceAll") && len(x.Args) > 2:
			return either(x.Args[0], x.Args[2]) // its text and what it puts in
		case fn.Pkg() != nil && fn.Pkg().Path() == "strings" && len(x.Args) > 0:
			return either(x.Args[0]) // its text: TrimSpace, Join's parts; not a separator or a cutset
		}
	}
	return false, nil
}
