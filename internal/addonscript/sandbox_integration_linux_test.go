//go:build integration

package addonscript

import (
	"os"
	"strings"
	"testing"
)

// A lab proof, not run by CI (its root suites run in a container without systemd): the helper at
// ANDARU_TEST_ADDON_SCRIPT, outside the paths the sandbox hides (/tmp, /var/tmp, /run, /home, /root), runs in the
// real sandbox and sees its request, answer and failure files. On an SELinux-enforcing host it is the proof that the
// run needs no pipe through D-Bus.
func TestSandboxedReal(t *testing.T) {
	helper := os.Getenv("ANDARU_TEST_ADDON_SCRIPT")
	if helper == "" || os.Geteuid() != 0 {
		t.Skip("needs root, systemd and ANDARU_TEST_ADDON_SCRIPT")
	}
	realHelper, realDir := Helper, scriptDir
	scriptDir = "/run/andaru-test-addon-script"
	if err := os.Mkdir(scriptDir, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { Helper, scriptDir = realHelper, realDir; os.RemoveAll("/run/andaru-test-addon-script") })
	Helper = helper
	req := Request{Job: JobReload, Entry: "scripts/a.star", Files: map[string]string{"scripts/a.star": `def reload(ctx): return [signal("HUP")]`}}
	a, err := Sandboxed(t.Context(), "proxy", req)
	if err != nil || len(a.Actions) != 1 || a.Actions[0].Name != "HUP" {
		t.Fatalf("got %+v, %v", a, err)
	}
	req.Files["scripts/a.star"] = `def reload(ctx): fail("no master")`
	if _, err := Sandboxed(t.Context(), "proxy", req); err == nil || !strings.Contains(err.Error(), "no master") {
		t.Fatalf("got %v", err)
	}
	if left, _ := os.ReadDir(scriptDir); len(left) != 0 {
		t.Fatalf("runs left %v", left)
	}
}
