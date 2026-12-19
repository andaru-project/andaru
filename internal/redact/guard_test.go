package redact

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// unscrubbed are the programs whose output never reaches an Andaru box's journal, which the guard leaves alone.
var unscrubbed = map[string]string{
	"cmd/andaru-addon-lint": "an add-on author's tool, run on their machine",
	"cmd/netplane":          "Netplane's container, which logs to its own runtime",
}

// loggerBuilders are the functions, by package, that make a logger or a default one.
var loggerBuilders = map[string][]string{"log/slog": {"NewTextHandler", "NewJSONHandler", "SetDefault"}, "log": {"New", "SetOutput"}}

// Every Andaru program's output is scrubbed before it reaches the journal: each main starts with Stderr, which makes
// the default loggers the scrubbing ones, and no code writes to standard error, builds a logger or writes to the
// journal around it, but to io.Discard.
func TestEveryProgramScrubsItsOutput(t *testing.T) {
	root := filepath.Join("..", "..")
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(root, path)
		rel = filepath.ToSlash(rel)
		if d.IsDir() {
			name := d.Name()
			if rel != "." && (strings.HasPrefix(name, ".") || name == "testdata" || name == "node_modules" || rel == "web") ||
				unscrubbed[rel] != "" || rel == "internal/redact" {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		f, err := parser.ParseFile(token.NewFileSet(), path, nil, 0)
		if err != nil {
			return err
		}
		for _, problem := range checkFile(rel, f) {
			t.Error(problem)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

// journalWriters write to a journal's socket themselves: the add-ons' script messages, which redact scrubs first, and the
// firewall log, which holds packets and no secret.
var journalWriters = []string{"internal/addonscript/actions.go", "internal/firewalllog/reader.go"}

// checkFile is what f, at rel, does around the scrub.
func checkFile(rel string, f *ast.File) (problems []string) {
	report := func(format string, args ...any) { problems = append(problems, fmt.Sprintf(format, args...)) }
	imports := map[string]string{} // local name: path
	for _, s := range f.Imports {
		p, _ := strconv.Unquote(s.Path.Value)
		name := path.Base(p)
		if s.Name != nil {
			name = s.Name.Name
		}
		imports[name] = p
		if p == "log/syslog" {
			report("%s: imports log/syslog, whose writes Stderr does not scrub", rel)
		}
	}
	selects := func(e ast.Expr, path, sel string) bool {
		s, ok := e.(*ast.SelectorExpr)
		if !ok {
			return false
		}
		x, ok := s.X.(*ast.Ident)
		return ok && imports[x.Name] == path && s.Sel.Name == sel
	}
	ast.Inspect(f, func(n ast.Node) bool {
		switch n := n.(type) {
		case *ast.SelectorExpr:
			if selects(n, "os", "Stderr") {
				report("%s: writes to os.Stderr; take redact.Stderr's writer", rel)
			}
		case *ast.CallExpr:
			for pkg, names := range loggerBuilders {
				for _, name := range names {
					if selects(n.Fun, pkg, name) && (len(n.Args) == 0 || !selects(n.Args[0], "io", "Discard")) {
						report("%s: %s.%s builds a logger redact.Stderr does not scrub", rel, pkg, name)
					}
				}
			}
		case *ast.BasicLit:
			if n.Kind == token.STRING && (strings.Contains(n.Value, "/run/systemd/journal/") || strings.Contains(n.Value, "/run/systemd/journal.")) && !slices.Contains(journalWriters, rel) {
				report("%s: writes to the journal around redact", rel)
			}
		}
		return true
	})
	if f.Name.Name != "main" {
		return
	}
	for _, d := range f.Decls {
		if fn, ok := d.(*ast.FuncDecl); ok && fn.Recv == nil && fn.Name.Name == "main" {
			// Its first statement, so nothing is written before: stderr := redact.Stderr(), or the call alone.
			var first ast.Expr
			if len(fn.Body.List) > 0 {
				switch s := fn.Body.List[0].(type) {
				case *ast.ExprStmt:
					first = s.X
				case *ast.AssignStmt:
					if len(s.Rhs) == 1 {
						first = s.Rhs[0]
					}
				}
			}
			if c, ok := first.(*ast.CallExpr); !ok || !selects(c.Fun, "github.com/andaru-project/andaru/internal/redact", "Stderr") {
				report("%s: main does not start with redact.Stderr()", rel)
			}
		}
	}
	return problems
}

// A main that calls Stderr late, deferred or never is refused.
func TestGuardRefusesALateStderr(t *testing.T) {
	for name, body := range map[string]string{
		"deferred":       "defer redact.Stderr()\nslog.Info(\"start\")",
		"not first":      "slog.Info(\"start\")\nredact.Stderr()",
		"in a func lit":  "_ = func() { redact.Stderr() }\nslog.Info(\"start\")",
		"in an argument": "slog.Info(\"start\", \"w\", redact.Stderr())",
	} {
		src := "package main\nimport (\n\"log/slog\"\n\"github.com/andaru-project/andaru/internal/redact\"\n)\nfunc main() {\n" + body + "\n}\n"
		f, err := parser.ParseFile(token.NewFileSet(), "main.go", src, 0)
		if err != nil {
			t.Fatal(err)
		}
		if problems := checkFile("cmd/x/main.go", f); !slices.Equal(problems, []string{"cmd/x/main.go: main does not start with redact.Stderr()"}) {
			t.Errorf("%s: %q", name, problems)
		}
	}
	f, _ := parser.ParseFile(token.NewFileSet(), "main.go", "package main\nimport \"github.com/andaru-project/andaru/internal/redact\"\nfunc main() {\nstderr := redact.Stderr()\n_ = stderr\n}\n", 0)
	if problems := checkFile("cmd/x/main.go", f); len(problems) > 0 {
		t.Errorf("a main that starts with it: %q", problems)
	}
}
