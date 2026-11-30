package addonscript

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"testing"
)

func TestSandboxed(t *testing.T) {
	var gotArgs []string
	real := systemdRun
	t.Cleanup(func() { systemdRun = real })
	systemdRun = func(_ context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) error {
		gotArgs = args
		var req Request
		if err := json.NewDecoder(stdin).Decode(&req); err != nil {
			return err
		}
		if strings.Contains(req.Files["scripts/a.star"], "fail") {
			fmt.Fprintln(stderr, "Running as unit: run-u1.service")
			fmt.Fprintln(stderr, "scripts/a.star:1:23: no master")
			fmt.Fprintln(stderr, "Finished with result: exit-code")
			return errors.New("exit status 1")
		}
		return json.NewEncoder(stdout).Encode(Answer{Actions: []Action{{Action: "signal", Name: "HUP"}}})
	}
	req := Request{Job: JobReload, Entry: "scripts/a.star", Files: map[string]string{"scripts/a.star": `def reload(ctx): return [signal("HUP")]`}}
	a, err := Sandboxed(t.Context(), "proxy", req)
	if err != nil || len(a.Actions) != 1 || a.Actions[0].Name != "HUP" {
		t.Fatalf("got %+v, %v", a, err)
	}
	for _, want := range []string{"--pipe", "--wait", "--property=DynamicUser=yes", "--property=PrivateNetwork=yes", "--property=ProtectSystem=strict", "--property=InaccessiblePaths=-/tmp -/var/tmp",
		"--property=MemoryMax=256M", "--property=SystemCallFilter=@system-service", "--property=SystemCallFilter=~@network-io", "--property=CapabilityBoundingSet=", Helper} {
		if !slices.Contains(gotArgs, want) {
			t.Errorf("systemd-run lacks %s: %v", want, gotArgs)
		}
	}
	req.Files["scripts/a.star"] = `def reload(ctx): fail("no master")`
	if _, err := Sandboxed(t.Context(), "proxy", req); err == nil || !strings.Contains(err.Error(), "no master") || strings.Contains(err.Error(), "Finished") {
		t.Fatalf("got %v", err)
	}
}

func TestSandboxFailure(t *testing.T) {
	for stderr, want := range map[string]string{
		"Running as unit: run-u2.service\nFinished with result: oom-kill\nMain processes terminated with: code=killed/status=KILL\n": "ran out of memory",
		"Running as unit: run-u2.service\nFinished with result: timeout\n":                                                           "timed out",
		"": "sandbox failed: exit status 1",
	} {
		if got := sandboxFailure(stderr, errors.New("exit status 1")); !strings.Contains(got, want) {
			t.Errorf("%q: got %q, want %q", stderr, got, want)
		}
	}
}
