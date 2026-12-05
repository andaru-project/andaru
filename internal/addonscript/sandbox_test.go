package addonscript

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
)

// fakeSystemd runs fn in place of systemd-run with the run's host directory, which it reads from the bind of SandboxIn,
// and records the arguments and the directory.
func fakeSystemd(t *testing.T, fn func(ctx context.Context, dir string, stderr io.Writer) error) (args *[]string, dir *string) {
	t.Helper()
	realRun, realDir := systemdRun, scriptDir
	t.Cleanup(func() { systemdRun, scriptDir = realRun, realDir })
	scriptDir = t.TempDir()
	args, dir = new([]string), new(string)
	systemdRun = func(ctx context.Context, a []string, stderr io.Writer) error {
		*args = a
		for _, p := range a {
			if in, ok := strings.CutPrefix(p, "--property=BindReadOnlyPaths="); ok {
				*dir = filepath.Dir(strings.TrimSuffix(in, ":"+SandboxIn))
			}
		}
		return fn(ctx, *dir, stderr)
	}
	return args, dir
}

func TestSandboxed(t *testing.T) {
	args, dir := fakeSystemd(t, func(_ context.Context, dir string, stderr io.Writer) error {
		var req Request
		raw, err := os.ReadFile(filepath.Join(dir, "in"))
		if err != nil {
			return err
		}
		if err := json.Unmarshal(raw, &req); err != nil {
			return err
		}
		if strings.Contains(req.Files["scripts/a.star"], "fail") {
			fmt.Fprintln(stderr, "Running as unit: run-u1.service")
			fmt.Fprintln(stderr, "a line of systemd-run's the filter does not know")
			if err := os.WriteFile(filepath.Join(dir, "err"), []byte("scripts/a.star:1:23: no master\n"), 0); err != nil {
				return err
			}
			fmt.Fprintln(stderr, "Finished with result: exit-code")
			return errors.New("exit status 1")
		}
		answer, _ := json.Marshal(Answer{Actions: []Action{{Action: "signal", Name: "HUP"}}})
		return os.WriteFile(filepath.Join(dir, "out"), answer, 0)
	})
	req := Request{Job: JobReload, Entry: "scripts/a.star", Files: map[string]string{"scripts/a.star": `def reload(ctx): return [signal("HUP")]`}}
	a, err := Sandboxed(t.Context(), "proxy", req)
	if err != nil || len(a.Actions) != 1 || a.Actions[0].Name != "HUP" {
		t.Fatalf("got %+v, %v", a, err)
	}
	for _, want := range []string{"--wait", "--collect", "--property=DynamicUser=yes", "--property=PrivateNetwork=yes", "--property=ProtectSystem=strict", "--property=InaccessiblePaths=-/tmp -/var/tmp",
		"--property=MemoryMax=256M", "--property=SystemCallFilter=@system-service", "--property=SystemCallFilter=~@network-io", "--property=CapabilityBoundingSet=",
		"--property=TemporaryFileSystem=/run:ro",
		"--property=BindReadOnlyPaths=" + *dir + "/in:/run/in",
		"--property=BindPaths=" + *dir + "/out:/run/out " + *dir + "/err:/run/err",
		fmt.Sprintf("--property=LimitFSIZE=%d", maxAnswer), Helper} {
		if !slices.Contains(*args, want) {
			t.Errorf("systemd-run lacks %s: %v", want, *args)
		}
	}
	// --pipe, --pty and --stdio hand the helper's standard streams to PID 1 over D-Bus, which SELinux refuses.
	for _, a := range *args {
		if a == "--pipe" || a == "-P" || a == "--pty" || a == "-t" || strings.HasPrefix(a, "--stdio") {
			t.Errorf("systemd-run has %s", a)
		}
	}
	req.Files["scripts/a.star"] = `def reload(ctx): fail("no master")`
	if _, err := Sandboxed(t.Context(), "proxy", req); err == nil || err.Error() != "scripts/a.star:1:23: no master" {
		t.Fatalf("got %v", err)
	}
	if left, _ := os.ReadDir(scriptDir); len(left) != 0 {
		t.Fatalf("runs left %v", left)
	}
}

// The run's directory holds root-only files the dynamic user can still use: in readable, out and err writable.
func TestSandboxedFiles(t *testing.T) {
	modes := map[string]os.FileMode{}
	fakeSystemd(t, func(_ context.Context, dir string, _ io.Writer) error {
		st, err := os.Stat(dir)
		if err != nil {
			return err
		}
		modes["."] = st.Mode().Perm()
		for _, name := range []string{"in", "out", "err"} {
			st, err := os.Stat(filepath.Join(dir, name))
			if err != nil {
				return err
			}
			modes[name] = st.Mode().Perm()
		}
		return os.WriteFile(filepath.Join(dir, "out"), []byte("{}"), 0)
	})
	if _, err := Sandboxed(t.Context(), "proxy", Request{Job: JobReload}); err != nil {
		t.Fatal(err)
	}
	if want := map[string]os.FileMode{".": 0o700, "in": 0o644, "out": 0o622, "err": 0o622}; !maps.Equal(modes, want) {
		t.Fatalf("modes %v, want %v", modes, want)
	}
}

// Every way out of a run removes its directory: a bad answer, a cancelled caller, and a unit that outlives its time.
func TestSandboxedCleansUp(t *testing.T) {
	// cleaned runs Sandboxed on ctx, with run in place of systemd-run, and checks that it fails and leaves no run.
	cleaned := func(t *testing.T, ctx context.Context, run func(ctx context.Context, dir string, _ io.Writer) error) {
		t.Helper()
		fakeSystemd(t, run)
		if _, err := Sandboxed(ctx, "proxy", Request{Job: JobReload}); err == nil {
			t.Fatal("no error")
		}
		if left, _ := os.ReadDir(scriptDir); len(left) != 0 {
			t.Fatalf("runs left %v", left)
		}
	}
	waits := func(ctx context.Context, _ string, _ io.Writer) error {
		<-ctx.Done()
		return ctx.Err()
	}
	t.Run("bad answer", func(t *testing.T) {
		cleaned(t, t.Context(), func(_ context.Context, dir string, _ io.Writer) error {
			return os.WriteFile(filepath.Join(dir, "out"), []byte("not json"), 0)
		})
	})
	t.Run("cancelled", func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		cleaned(t, ctx, waits)
	})
	t.Run("cancelled says so", func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		fakeSystemd(t, func(ctx context.Context, _ string, stderr io.Writer) error {
			fmt.Fprintln(stderr, "a line of systemd-run's")
			return errors.New("signal: killed")
		})
		if _, err := Sandboxed(ctx, "proxy", Request{Job: JobReload}); !errors.Is(err, context.Canceled) {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("timeout", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) { cleaned(t, t.Context(), waits) })
	})
}

func TestReadCapped(t *testing.T) {
	path := filepath.Join(t.TempDir(), "out")
	if err := os.WriteFile(path, []byte("12345"), 0o600); err != nil {
		t.Fatal(err)
	}
	if b, err := readCapped(path, 5); err != nil || string(b) != "12345" {
		t.Fatalf("at the cap: %q, %v", b, err)
	}
	if b, err := readCapped(path, 4); len(b) != 5 || err == nil || !strings.Contains(err.Error(), "too large") {
		t.Fatalf("over the cap: %v", err)
	}
}

// The directory exists on the box and the engine, under ProtectSystem=strict, may write it.
func TestScriptDirPackaged(t *testing.T) {
	for file, want := range map[string]string{
		"../../packaging/tmpfiles.d/andaru.conf":        "d " + scriptDir + "   0700 root root -",
		"../../packaging/systemd/andaru-engine.service": "ReadWritePaths=-" + scriptDir,
	} {
		b, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		if !slices.Contains(strings.Split(string(b), "\n"), want) {
			t.Errorf("%s lacks %q", file, want)
		}
	}
}

func TestSandboxFailure(t *testing.T) {
	done, cancel := context.WithCancel(t.Context())
	cancel()
	runErr := errors.New("exit status 1")
	for _, c := range []struct {
		ctx          context.Context
		said, stderr string
		want         string
	}{
		{t.Context(), "", "Running as unit: run-u2.service\nFinished with result: oom-kill\nMain processes terminated with: code=killed/status=KILL\n", "the script ran out of memory"},
		{t.Context(), "a.star:1: no master\n", "Finished with result: timeout\n", "the script timed out"},
		// The helper's last line wins over systemd-run's; a caller that left gets its own error.
		{t.Context(), "Traceback\na.star:1: no master\n\n", "Failed to start\nFinished with result: exit-code\n", "a.star:1: no master"},
		{done, "a.star:1: no master\n", "Failed to start\n", "add-on script: context canceled"},
		{t.Context(), "", "Running as unit: run-u2.service\nFailed to start transient service unit: Connection reset by peer\n", "Failed to start transient service unit: Connection reset by peer"},
		{t.Context(), "", "", "the script's sandbox failed: exit status 1"},
	} {
		if got := sandboxFailure(c.ctx, c.said, c.stderr, runErr); got.Error() != c.want {
			t.Errorf("%q, %q: got %q, want %q", c.said, c.stderr, got, c.want)
		}
	}
}
