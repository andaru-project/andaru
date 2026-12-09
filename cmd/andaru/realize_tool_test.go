package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// ip exits 0 on a dump the kernel interrupted and says so on standard error: the listing runs again, and fails only
// when every attempt was interrupted (#592). Another warning, or another tool's, is left alone; a failing ip says why.
func TestRunToolRetriesAnInterruptedDump(t *testing.T) {
	const interrupted = "Dump was interrupted and may be inconsistent."
	dir := t.TempDir()
	n := 0
	// tool writes a script that prints its run number, and the warning on its first runs, the given number of times.
	tool := func(name, stderr string, warnRuns, code int) string {
		n++
		path := filepath.Join(dir, string(rune('a'+n)), name)
		if err := os.Mkdir(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		count := filepath.Join(filepath.Dir(path), "count")
		script := "#!/bin/sh\nn=$(($(cat " + count + " 2>/dev/null || echo 0) + 1))\necho $n > " + count + "\necho \"run $n\"\n" +
			"[ $n -le " + string(rune('0'+warnRuns)) + " ] && echo '" + stderr + "' >&2\nexit " + string(rune('0'+code)) + "\n"
		if err := os.WriteFile(path, []byte(script), 0o755); err != nil {
			t.Fatal(err)
		}
		return path
	}
	// Every script is written before any runs: a write still open in a forked child makes exec fail (ETXTBSY).
	once, always, warning := tool("ip", interrupted, 2, 0), tool("ip", interrupted, 9, 0), tool("ip", "Warning: something", 9, 0)
	other, failing := tool("other", interrupted, 9, 0), tool("ip", "Cannot find device", 9, 1)
	if out, err := runTool(t.Context(), time.Minute, once, "-j", "link", "show"); err != nil || string(out) != "run 3\n" {
		t.Fatalf("dump interrupted twice = %q, %v; want the third run's listing", out, err)
	}
	if out, err := runTool(t.Context(), time.Minute, always, "-j", "link", "show"); err == nil || out != nil || !strings.Contains(err.Error(), "interrupted") {
		t.Fatalf("dump always interrupted = %q, %v; want an error", out, err)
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
}
