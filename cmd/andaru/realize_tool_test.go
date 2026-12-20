package main

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// ip says on standard error when the kernel interrupted a dump: the command runs again, and fails only when every one
// of its 3 attempts was interrupted (#592). Another warning, or another tool's, is left alone; a failing ip says why.
func TestRunToolRetriesAnInterruptedDump(t *testing.T) {
	const interrupted = "Dump was interrupted and may be inconsistent."
	// tool writes a script that prints its run number, the warning on its first warnRuns runs, and exits with code then.
	tool := func(name, stderr string, warnRuns, code int) string {
		path := filepath.Join(t.TempDir(), name)
		script := "#!/bin/sh\ncount=\"$(dirname \"$0\")/count\"\nn=$(($(cat \"$count\" 2>/dev/null || echo 0) + 1))\necho $n > \"$count\"\n" +
			"echo \"run $n\"\n[ $n -le " + strconv.Itoa(warnRuns) + " ] && echo '" + stderr + "' >&2\nexit " + strconv.Itoa(code) + "\n"
		if err := os.WriteFile(path, []byte(script), 0o755); err != nil {
			t.Fatal(err)
		}
		return path
	}
	runs := func(path string) string {
		data, _ := os.ReadFile(filepath.Join(filepath.Dir(path), "count"))
		return strings.TrimSpace(string(data))
	}
	// Every script is written before any runs: a write still open in a forked child makes exec fail (ETXTBSY).
	once, always, failed := tool("ip", interrupted, 2, 0), tool("ip", interrupted, 9, 0), tool("ip", interrupted, 9, 1)
	warning, other, failing := tool("ip", "Warning: something", 9, 0), tool("other", interrupted, 9, 0), tool("ip", "Cannot find device", 9, 1)
	terminated := tool("ip", "Dump terminated", 9, 0)
	loud := filepath.Join(t.TempDir(), "loud")
	if err := os.WriteFile(loud, []byte("#!/bin/sh\nhead -c 1000000 /dev/zero >&2\nexit 1\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if out, err := runTool(t.Context(), time.Minute, once, "-j", "link", "show"); err != nil || string(out) != "run 3\n" {
		t.Fatalf("dump interrupted twice = %q, %v; want the third run's listing", out, err)
	}
	if out, err := runTool(t.Context(), time.Minute, always, "-j", "link", "show"); err == nil || out != nil || !strings.Contains(err.Error(), "interrupted") || runs(always) != "3" {
		t.Fatalf("dump always interrupted = %q, %v after %s runs; want an error after 3", out, err, runs(always))
	}
	// An ip that exits non-zero on an interrupted dump runs again as well.
	if _, err := runTool(t.Context(), time.Minute, failed, "-j", "link", "show"); err == nil || !strings.Contains(err.Error(), "interrupted") || runs(failed) != "3" {
		t.Fatalf("failing interrupted dump = %v after %s runs; want an error after 3", err, runs(failed))
	}
	// ip address show exits 0 with an empty listing when a dump failed.
	if out, err := runTool(t.Context(), time.Minute, terminated, "-j", "address", "show"); err == nil || out != nil || runs(terminated) != "3" {
		t.Fatalf("terminated dump = %q, %v after %s runs; want an error after 3", out, err, runs(terminated))
	}
	if out, err := runTool(t.Context(), time.Minute, warning, "-j", "link", "show"); err != nil || string(out) != "run 1\n" {
		t.Fatalf("other warning = %q, %v", out, err)
	}
	if out, err := runTool(t.Context(), time.Minute, other, "show"); err != nil || string(out) != "run 1\n" {
		t.Fatalf("other tool = %q, %v", out, err)
	}
	if _, err := runTool(t.Context(), time.Minute, failing, "link", "show", "x"); err == nil || !strings.Contains(err.Error(), "Cannot find device") {
		t.Fatalf("failing ip = %v; want its standard error", err)
	}
	if _, err := runTool(t.Context(), time.Minute, loud); err == nil || len(err.Error()) > 65<<10 {
		t.Fatalf("a tool's standard error is kept whole: %d bytes", len(err.Error()))
	}
}

// A descendant that inherits a tool's output does not hold the call once the tool has exited (#596).
func TestRunToolLeavesAnInheritedPipe(t *testing.T) {
	dir := t.TempDir()
	tool, pid := filepath.Join(dir, "tool"), filepath.Join(dir, "pid")
	if err := os.WriteFile(tool, []byte("#!/bin/sh\nsleep 600 &\necho $! > \""+pid+"\"\necho done\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if data, err := os.ReadFile(pid); err == nil {
			if n, err := strconv.Atoi(strings.TrimSpace(string(data))); err == nil {
				if p, err := os.FindProcess(n); err == nil {
					_ = p.Kill()
				}
			}
		}
	})
	if out, err := runTool(t.Context(), time.Hour, tool); !errors.Is(err, exec.ErrWaitDelay) || string(out) != "done\n" {
		t.Fatalf("runTool = %q, %v; want the output and exec.ErrWaitDelay", out, err)
	}
}

// A tool killed at its limit says so, and leaves no empty standard error behind its error (#604).
func TestRunToolSaysItWasKilledAtItsLimit(t *testing.T) {
	tool := filepath.Join(t.TempDir(), "tool")
	if err := os.WriteFile(tool, []byte("#!/bin/sh\nexec sleep 600\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	// The tool never ends on its own, so the limit only decides when, not whether, it is killed.
	_, err := runTool(t.Context(), 50*time.Millisecond, tool)
	if !errors.Is(err, context.DeadlineExceeded) || strings.HasSuffix(err.Error(), ": ") {
		t.Fatalf("runTool = %v; want the context's error and no empty standard error", err)
	}
}

// A systemctl that starts or stops a unit gets as long as a verb may take, as does nft with a script;
// other tools keep the short limit (#604).
func TestToolLimit(t *testing.T) {
	for _, c := range []struct {
		name string
		args []string
		long bool
	}{
		{"/usr/bin/systemctl", []string{"stop", "rsyslog.service"}, true},
		{"/usr/bin/systemctl", []string{"restart", "andaru-web.service"}, true},
		{"/usr/bin/systemctl", []string{"start", "andaru-addon-x.service"}, true},
		{"/usr/bin/systemctl", []string{"try-restart", "andaru-web.service"}, true},
		{"/usr/bin/systemctl", []string{"try-reload-or-restart", "andaru-web.service"}, true},
		{"/usr/bin/systemctl", []string{"reload", "systemd-journald.service"}, true},
		{"/usr/bin/systemctl", []string{"is-active", "rsyslog.service"}, false},
		{"/usr/bin/systemctl", nil, false},
		{"/usr/sbin/ip", []string{"stop"}, false},
		{"/usr/sbin/nft", []string{"-f", "/run/filter.nft"}, true},
		{"/usr/sbin/nft", []string{"-c", "-f", "/run/filter.nft"}, true},
		{"/usr/sbin/nft", []string{"-t", "-j", "list", "table", "inet", "andaru"}, false},
	} {
		want := 10 * time.Second
		if c.long {
			want = time.Minute
		}
		if got := toolLimit(c.name, c.args); got != want {
			t.Errorf("toolLimit(%s %q) = %s", c.name, c.args, got)
		}
	}
}
