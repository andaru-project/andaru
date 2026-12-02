package secretcheck

import (
	"os"
	"testing"

	"golang.org/x/tools/go/analysis"
	"golang.org/x/tools/go/analysis/analysistest"
	"golang.org/x/tools/go/analysis/checker"
	"golang.org/x/tools/go/packages"
)

func TestAnalyzer(t *testing.T) {
	setAllowed(t, map[string][]string{
		opReveal:  {"internal/allowed"},
		opValue:   {"internal/allowed", "internal/refused.Allowed"},
		opConvert: {"internal/allowed", "internal/refused.Allowed"},
		opBuild:   {"internal/allowed"},
	})
	analysistest.Run(t, analysistest.TestData(), Analyzer, "github.com/andaru-project/andaru/internal/allowed", "github.com/andaru-project/andaru/internal/refused")
}

func TestAllows(t *testing.T) {
	setAllowed(t, map[string][]string{opValue: {"internal/ddns", "internal/engine.secretsFile.replace", "internal/x.T"}})
	for where, want := range map[string]bool{
		"internal/ddns": true, "internal/ddns.rfc2136Send": true, "internal/ddns.rfc2136.Update": true,
		"internal/ddnsx.F": false, "internal/ddns/sub.F": false,
		"internal/engine.secretsFile.replace": true, "internal/engine.secretsFile.write": false, "internal/engine": false,
		"internal/x.T.M": true, "internal/x.Tx": false,
	} {
		if allows(opValue, where) != want {
			t.Errorf("allows(%q) = %v", where, !want)
		}
	}
}

func setAllowed(t *testing.T, m map[string][]string) {
	saved := allowed
	t.Cleanup(func() { allowed = saved })
	allowed = m
}

// TestModule runs the analyzer over the module's code, as CI's go test does, as built for Linux. The files Linux leaves
// out are other systems' and the embedded web UI's stubs, which handle no secret.
func TestModule(t *testing.T) {
	cfg := &packages.Config{Mode: packages.LoadAllSyntax, Dir: "../..", Env: append(os.Environ(), "GOOS=linux")}
	pkgs, err := packages.Load(cfg, "./...")
	if err != nil {
		t.Fatal(err)
	}
	if packages.PrintErrors(pkgs) > 0 {
		t.Fatal("the module does not load")
	}
	result, err := checker.Analyze([]*analysis.Analyzer{Analyzer}, pkgs, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, root := range result.Roots {
		for _, d := range root.Diagnostics {
			t.Errorf("%s: %s", root.Package.Fset.Position(d.Pos), d.Message)
		}
	}
}
