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

// forwarder is where a function takes a message's key, English and params among its arguments: -1 when it does not
// (a key of -1 makes it a helper for messages without a key), and unknown when it sends params it builds itself.
type forwarder struct{ key, message, params int }

const unknown = -2

// seeds are the helpers that set a key without a message literal of their own.
var seeds = map[string]forwarder{"writeKeyedError": {4, 5, 6}, "invalidKeyedField": {1, 2, 3}}

var placeholder = regexp.MustCompile(`\{([A-Za-z][A-Za-z0-9_]*)\}`)

// fn is a function a message sits in: its scope name and parameters, and the function-typed parameters of it and the
// functions around it, by name.
type fn struct {
	scope   string
	args    []string
	body    ast.Node
	funcArg map[string]*ast.FuncType
}

// site is a message: a literal of a message type, or a call that may reach one, with the function it sits in.
type site struct {
	at                   token.Pos
	dir, top             string // the package directory and the top-level function, for closures' scopes
	key, message, params ast.Expr
	hasKey               bool // a literal with a Key field
	in                   fn
	call                 *ast.CallExpr
}

// Every engine message names its text in the web UI's catalog, or carries no English of its own:
//   - A message type is any struct with Key, Message and Params fields.
//   - A message with a key writes it as a string literal, or passes on its caller's through helpers whose callers are
//     then checked. engine.<key> (or its plural forms) is in web/src/locales/en.json, every placeholder of its English
//     is a param the message sends, and a literal English message matches the catalog's.
//   - A message without a key writes no text: its English comes from elsewhere (an error, a remote service, an
//     add-on), and no string literal appears in it.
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
	types, slices := map[string]map[string]bool{}, map[string]map[string]string{}
	for _, p := range files {
		messageTypes(p.dir, p.file, types, slices)
	}
	if len(types) == 0 {
		t.Fatal("no message types found: no struct has Key, Message and Params fields")
	}
	var sites []site
	for _, p := range files {
		sites = append(sites, collect(t, fset, p.dir, p.file, types, slices)...)
	}

	forwarders := map[string]forwarder{}
	resolve := func(s site) (key, message, params ast.Expr, keyed, ok bool) {
		if s.call == nil {
			return s.key, s.message, s.params, s.hasKey, true
		}
		fw, found := lookup(forwarders, s)
		if !found || len(s.call.Args) <= max(fw.key, fw.message, fw.params) {
			return nil, nil, nil, false, false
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
		return arg(fw.key), arg(fw.message), arg(fw.params), fw.key >= 0, true
	}
	// A message whose key, or whose English when it has no key, is a parameter of the function it sits in makes that
	// function a forwarder: its calls are messages.
	for changed := true; changed; {
		changed = false
		for _, s := range sites {
			key, message, params, keyed, ok := resolve(s)
			if !ok || s.in.scope == "" {
				continue
			}
			if _, seeded := seeds[name(s.in.scope)]; seeded {
				continue
			}
			k, m := paramIndex(s.in.args, key), messageParam(s.in.args, message)
			if keyed && k < 0 || !keyed && m < 0 {
				continue
			}
			// A helper that sends messages with and without a key is a keyed one: its callers' keys are checked.
			if old, seen := forwarders[s.in.scope]; !seen || old.key < 0 && keyed {
				p := paramIndex(s.in.args, params)
				if id, isIdent := params.(*ast.Ident); p < 0 && params != nil && !(isIdent && id.Name == "nil") {
					p = unknown // the forwarder builds its params itself
				}
				if !keyed {
					k = -1
				}
				forwarders[s.in.scope] = forwarder{k, m, p}
				changed = true
			}
		}
	}

	found := 0
	for _, s := range sites {
		key, message, params, keyed, ok := resolve(s)
		if !ok {
			continue
		}
		where := fset.Position(s.at).String()
		if !keyed {
			if messageParam(s.in.args, message) < 0 && (writesText(message) || assignsText(s.in.body, message)) {
				t.Errorf("%s: this engine message writes English without a catalog key; give it a key (see AGENTS.md)", where)
			}
			continue
		}
		if paramIndex(s.in.args, key) >= 0 {
			continue // a forwarder's own body: its callers are checked
		}
		if conv, ok := key.(*ast.CallExpr); ok && calleeName(conv) == "string" && len(conv.Args) == 1 {
			key = conv.Args[0] // string(m.Key): a msg.Error's key, checked by TestKeyConstantsAreInTheCatalog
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
	// Every message has moved to msg.Key constants (TestKeyConstantsAreInTheCatalog), so found is 0; this test now
	// guards only that messages without a key write no English.
	t.Logf("%d keyed messages", found)
}

// messageTypes adds the file's structs with Key, Message and Params fields to types (name to directories), and its
// named slice types to slices (directory and name to element type).
func messageTypes(dir string, f *ast.File, types map[string]map[string]bool, slices map[string]map[string]string) {
	for _, decl := range f.Decls {
		g, ok := decl.(*ast.GenDecl)
		if !ok {
			continue
		}
		for _, spec := range g.Specs {
			ts, ok := spec.(*ast.TypeSpec)
			if !ok {
				continue
			}
			switch x := ts.Type.(type) {
			case *ast.StructType:
				fields := map[string]bool{}
				for _, field := range x.Fields.List {
					for _, n := range field.Names {
						fields[strings.ToLower(n.Name)] = true
					}
				}
				if fields["key"] && fields["message"] && fields["params"] {
					if types[ts.Name.Name] == nil {
						types[ts.Name.Name] = map[string]bool{}
					}
					types[ts.Name.Name][dir] = true
				}
			case *ast.ArrayType:
				if slices[dir] == nil {
					slices[dir] = map[string]string{}
				}
				slices[dir][ts.Name.Name] = typeName(x.Elt)
			}
		}
	}
}

// isType says whether e, a type written in dir, is one of types: a name of dir's package, or pkg.Name of a package
// whose directory is named pkg.
func isType(types map[string]map[string]bool, dir string, e ast.Expr) bool {
	if star, ok := e.(*ast.StarExpr); ok {
		e = star.X
	}
	switch x := e.(type) {
	case *ast.Ident:
		return types[x.Name][dir]
	case *ast.SelectorExpr:
		if pkg, ok := x.X.(*ast.Ident); ok {
			for d := range types[x.Sel.Name] {
				if filepath.Base(d) == pkg.Name {
					return true
				}
			}
		}
	}
	return false
}

// collect returns the file's message literals and calls, each with the function it sits in.
func collect(t *testing.T, fset *token.FileSet, dir string, f *ast.File, types map[string]map[string]bool, slices map[string]map[string]string) []site {
	keyedSlice := func(e ast.Expr) bool {
		if a, ok := e.(*ast.ArrayType); ok {
			return isType(types, dir, a.Elt)
		}
		id, ok := e.(*ast.Ident)
		return ok && slices[dir][id.Name] != "" && types[slices[dir][id.Name]][dir]
	}
	var out []site
	var stack []ast.Node
	ast.Inspect(f, func(n ast.Node) bool {
		if n == nil {
			stack = stack[:len(stack)-1]
			return true
		}
		top, in := enclosing(dir, stack)
		switch x := n.(type) {
		case *ast.CompositeLit:
			elided := false
			if len(stack) > 0 {
				if outer, ok := stack[len(stack)-1].(*ast.CompositeLit); ok && x.Type == nil {
					elided = keyedSlice(outer.Type)
				}
			}
			if isType(types, dir, x.Type) || elided {
				s := site{at: x.Pos(), dir: dir, top: top, in: in}
				for _, e := range x.Elts {
					kv, ok := e.(*ast.KeyValueExpr)
					if !ok {
						t.Errorf("%s: a message type written positionally; name its fields", fset.Position(x.Pos()))
						break
					}
					switch strings.ToLower(kv.Key.(*ast.Ident).Name) {
					case "key":
						s.key, s.hasKey = kv.Value, true
					case "message":
						s.message = kv.Value
					case "params":
						s.params = kv.Value
					}
				}
				if s.hasKey || s.message != nil {
					out = append(out, s)
				}
			}
		case *ast.CallExpr:
			if calleeName(x) != "" {
				out = append(out, site{at: x.Pos(), dir: dir, top: top, in: in, call: x})
			}
		}
		stack = append(stack, n)
		return true
	})
	return out
}

// enclosing returns the top-level function on the stack and the innermost named function or closure with its scope.
// A closure's scope is its name inside its top-level function, so two closures named bad never mix.
func enclosing(dir string, stack []ast.Node) (string, fn) {
	in := fn{funcArg: map[string]*ast.FuncType{}}
	top := ""
	for _, n := range stack {
		if d, ok := n.(*ast.FuncDecl); ok {
			top = d.Name.Name
		}
	}
	for i := len(stack) - 1; i >= 0; i-- {
		var ft *ast.FuncType
		var body ast.Node
		switch x := stack[i].(type) {
		case *ast.FuncDecl:
			ft, body = x.Type, x.Body
		case *ast.FuncLit:
			ft, body = x.Type, x.Body
		}
		if ft == nil {
			continue
		}
		for _, field := range ft.Params.List {
			if inner, ok := field.Type.(*ast.FuncType); ok {
				for _, n := range field.Names {
					if _, shadowed := in.funcArg[n.Name]; !shadowed {
						in.funcArg[n.Name] = inner
					}
				}
			}
		}
		if in.args != nil || in.scope != "" {
			continue
		}
		in.args, in.body = params(ft), body
		switch x := stack[i].(type) {
		case *ast.FuncDecl:
			in.scope = declScope(dir, x.Name.Name)
		case *ast.FuncLit:
			if name := closureName(stack, i); name != "" && top == "" {
				in.scope = declScope(dir, name) // a package-level closure is the package's function
			} else if name != "" {
				in.scope = dir + "/" + top + "/" + name
			}
		}
	}
	return top, in
}

func closureName(stack []ast.Node, i int) string {
	if i == 0 {
		return ""
	}
	switch parent := stack[i-1].(type) {
	case *ast.AssignStmt:
		for j, r := range parent.Rhs {
			if id, ok := parent.Lhs[j].(*ast.Ident); ok && r == stack[i] {
				return id.Name
			}
		}
	case *ast.ValueSpec:
		for j, v := range parent.Values {
			if v == stack[i] {
				return parent.Names[j].Name
			}
		}
	}
	return ""
}

// lookup resolves a call: a seeded helper, a closure of the same top-level function, a function-typed parameter (by
// its parameters' names key, msg or message, and params), or a function of the package or an exported one elsewhere.
func lookup(forwarders map[string]forwarder, s site) (forwarder, bool) {
	name := calleeName(s.call)
	if fw, ok := seeds[name]; ok {
		return fw, true
	}
	if _, isIdent := s.call.Fun.(*ast.Ident); isIdent {
		if fw, ok := forwarders[s.dir+"/"+s.top+"/"+name]; ok {
			return fw, true
		}
		if ft, ok := s.in.funcArg[name]; ok {
			args := params(ft)
			fw := forwarder{indexOf(args, "key"), max(indexOf(args, "msg"), indexOf(args, "message")), indexOf(args, "params")}
			return fw, fw.message >= 0 && (fw.key >= 0 || indexOf(args, "path") >= 0)
		}
	}
	if fw, ok := forwarders[declScope(s.dir, name)]; ok {
		return fw, true
	}
	fw, ok := forwarders[name]
	return fw, ok
}

func declScope(dir, name string) string {
	if ast.IsExported(name) {
		return name
	}
	return dir + "." + name
}

// name is the function name a scope ends with.
func name(scope string) string {
	return scope[strings.LastIndexAny(scope, "./")+1:]
}

// writesText says whether a message's English is written here: it holds a non-empty string literal, other than a
// strings function's argument after the text (a separator or a suffix to trim).
func writesText(e ast.Expr) bool {
	found := false
	ast.Inspect(e, func(n ast.Node) bool {
		if c, ok := n.(*ast.CallExpr); ok {
			if sel, ok := c.Fun.(*ast.SelectorExpr); ok {
				if pkg, ok := sel.X.(*ast.Ident); ok && pkg.Name == "strings" {
					// Its first argument is the text; the others are separators, prefixes and suffixes.
					found = len(c.Args) > 0 && writesText(c.Args[0])
					return false
				}
			}
		}
		if lit, ok := n.(*ast.BasicLit); ok && lit.Kind == token.STRING && lit.Value != `""` && lit.Value != "``" {
			found = true
		}
		return !found
	})
	return found
}

// assignsText says whether message is a variable that body assigns written English to.
func assignsText(body ast.Node, message ast.Expr) bool {
	id, ok := message.(*ast.Ident)
	if !ok || body == nil {
		return false
	}
	found := false
	ast.Inspect(body, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.AssignStmt:
			for i, l := range x.Lhs {
				if lid, ok := l.(*ast.Ident); ok && lid.Name == id.Name && i < len(x.Rhs) && writesText(x.Rhs[i]) {
					found = true
				}
			}
		case *ast.ValueSpec:
			for i, n := range x.Names {
				if n.Name == id.Name && i < len(x.Values) && writesText(x.Values[i]) {
					found = true
				}
			}
		}
		return !found
	})
	return found
}

// messageParam is the parameter a message's English comes from: the parameter itself, or the format of fmt.Sprintf.
func messageParam(args []string, message ast.Expr) int {
	if c, ok := message.(*ast.CallExpr); ok && calleeName(c) == "Sprintf" && len(c.Args) > 0 {
		return paramIndex(args, c.Args[0])
	}
	return paramIndex(args, message)
}

func params(ft *ast.FuncType) []string {
	out := []string{}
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

func indexOf(args []string, name string) int {
	for i, a := range args {
		if a == name {
			return i
		}
	}
	return -1
}

func paramIndex(args []string, e ast.Expr) int {
	if id, ok := e.(*ast.Ident); ok {
		return indexOf(args, id.Name)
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
