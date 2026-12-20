//go:build !integration

package generation

import (
	"os"
	"regexp"
	"testing"
)

// The loader finds the sets by the line the renderer writes for them: it must know every one, or lists would stay empty
// without a word. Not in the root suites, whose binaries run without the source tree.
func TestListSetsAsRendered(t *testing.T) {
	golden, err := os.ReadFile("../render/testdata/lists-first.nft.golden")
	if err != nil {
		t.Fatal(err)
	}
	declared := regexp.MustCompile(`(?m)^\tset (?:pfB_|crowdsec_)`).FindAll(golden, -1)
	if found := listSet.FindAll(golden, -1); len(declared) == 0 || len(found) != len(declared) {
		t.Fatalf("%d of the %d rendered sets found", len(found), len(declared))
	}
}
