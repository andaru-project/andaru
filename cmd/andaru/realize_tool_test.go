package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// ip exits 0 on a dump the kernel interrupted and says so on standard error: that fails, so a baseline missing links
// is never compared with (#590). Another warning, or another tool's, is left alone; a failing ip still says why.
func TestRunToolRefusesAnInterruptedDump(t *testing.T) {
	dir := t.TempDir()
	n := 0
	tool := func(name, stderr string, code int) string {
		n++
		path := filepath.Join(dir, string(rune('a'+n)), name)
		if err := os.Mkdir(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		script := "#!/bin/sh\necho '[]'\necho '" + stderr + "' >&2\nexit " + string(rune('0'+code)) + "\n"
		if err := os.WriteFile(path, []byte(script), 0o755); err != nil {
			t.Fatal(err)
		}
		return path
	}
	const interrupted = "Dump was interrupted and may be inconsistent."
	// Every script is written before any runs: a write still open in a forked child makes exec fail (ETXTBSY).
	ip, warning, other, failing := tool("ip", interrupted, 0), tool("ip", "Warning: something", 0), tool("other", interrupted, 0), tool("ip", "Cannot find device", 1)
	if out, err := runTool(t.Context(), time.Minute, ip, "-j", "link", "show"); err == nil || !strings.Contains(err.Error(), "interrupted") {
		t.Fatalf("interrupted dump = %q, %v; want an error", out, err)
	}
	if out, err := runTool(t.Context(), time.Minute, warning, "-j", "link", "show"); err != nil || string(out) != "[]\n" {
		t.Fatalf("other warning = %q, %v", out, err)
	}
	if out, err := runTool(t.Context(), time.Minute, other, "show"); err != nil || string(out) != "[]\n" {
		t.Fatalf("other tool = %q, %v", out, err)
	}
	if _, err := runTool(t.Context(), time.Minute, failing, "link", "show", "x"); err == nil || !strings.Contains(err.Error(), "Cannot find device") {
		t.Fatalf("failing ip = %v; want its standard error", err)
	}
}
