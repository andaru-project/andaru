package interp

import (
	"fmt"
	"maps"
	"slices"
	"strings"

	"go.starlark.net/starlark"
	"go.starlark.net/syntax"

	"github.com/andaru-project/andaru/internal/addon"
	"github.com/andaru-project/andaru/internal/addonscript"
)

// Lint checks an add-on's scripts without running them: every file compiles against the builtins scripts have, every
// load() names a file of its scripts/, each entry point defines its job's function, and every socket a handler names
// literally is declared.
func Lint(m *addon.Manifest) []error {
	files := m.ScriptFiles()
	predeclared := (&interp{}).predeclared()
	isPredeclared := func(name string) bool { return predeclared.Has(name) || starlark.Universe.Has(name) }
	var errs []error
	defines := map[string][]string{} // each file's top-level names
	var loads []*syntax.LoadStmt
	for _, path := range slices.Sorted(maps.Keys(files)) {
		if !strings.HasPrefix(path, "scripts/") {
			continue
		}
		f, _, err := starlark.SourceProgramOptions(fileOptions, path, files[path], isPredeclared)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		for _, stmt := range f.Stmts {
			switch s := stmt.(type) {
			case *syntax.DefStmt:
				defines[path] = append(defines[path], s.Name.Name)
			case *syntax.AssignStmt:
				syntax.Walk(s.LHS, func(n syntax.Node) bool {
					if id, ok := n.(*syntax.Ident); ok {
						defines[path] = append(defines[path], id.Name)
					}
					return true
				})
			case *syntax.LoadStmt:
				module, _ := s.Module.Value.(string)
				if _, ok := files["scripts/"+module]; !ok || !addon.ScriptFileName.MatchString(module) {
					errs = append(errs, fmt.Errorf("%s: load(%q): not a file of the add-on's scripts/", s.Load, module))
				} else {
					loads = append(loads, s)
				}
				for _, to := range s.To {
					defines[path] = append(defines[path], to.Name)
				}
			}
		}
		syntax.Walk(f, func(n syntax.Node) bool {
			call, ok := n.(*syntax.CallExpr)
			if !ok {
				return true
			}
			if fn, ok := call.Fn.(*syntax.Ident); !ok || fn.Name != "socket" {
				return true
			}
			if name, ok := literalArg(call, 0, "name"); ok && !slices.Contains(m.Sockets, name) {
				errs = append(errs, fmt.Errorf("%s: socket %q is not declared in the manifest's sockets", call.Lparen, name))
			}
			return true
		})
	}
	for _, l := range loads {
		module := "scripts/" + l.Module.Value.(string)
		for _, from := range l.From {
			if _, parsed := defines[module]; parsed && !slices.Contains(defines[module], from.Name) {
				errs = append(errs, fmt.Errorf("%s: load(%q): it defines no %s", l.Load, l.Module.Value, from.Name))
			}
		}
	}
	if sc := m.Scripts; sc != nil {
		type entry struct{ path, job string }
		entries := []entry{{sc.Render, addonscript.JobRender}, {sc.Reload, addonscript.JobReload}}
		for _, topic := range slices.Sorted(maps.Keys(sc.Events)) {
			entries = append(entries, entry{sc.Events[topic], addonscript.JobEvent})
		}
		for _, e := range entries {
			fn := addonscript.Functions[e.job]
			if _, parsed := defines[e.path]; e.path != "" && parsed && !slices.Contains(defines[e.path], fn) {
				errs = append(errs, fmt.Errorf("%s: defines no function %s", e.path, fn))
			}
		}
	}
	return errs
}

// literalArg is a call's string literal argument, by position or keyword.
func literalArg(call *syntax.CallExpr, pos int, keyword string) (string, bool) {
	positional := 0
	for _, arg := range call.Args {
		if kw, ok := arg.(*syntax.BinaryExpr); ok && kw.Op == syntax.EQ {
			if id, ok := kw.X.(*syntax.Ident); ok && id.Name == keyword {
				return stringLiteral(kw.Y)
			}
			continue
		}
		if positional == pos {
			return stringLiteral(arg)
		}
		positional++
	}
	return "", false
}

func stringLiteral(e syntax.Expr) (string, bool) {
	lit, ok := e.(*syntax.Literal)
	if !ok || lit.Token != syntax.STRING {
		return "", false
	}
	s, ok := lit.Value.(string)
	return s, ok
}
