package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// ip exits 0 on a dump the kernel interrupted and says so on standard error: a listing that warns fails, so a
// baseline missing links is never compared with (#590). Other tools' warnings are left alone.
func TestRunToolRefusesAWarningListing(t *testing.T) {
	dir := t.TempDir()
	script := "#!/bin/sh\necho '[]'\necho 'Dump was interrupted and may be inconsistent.' >&2\n"
	for _, name := range []string{"ip", "other"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(script), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	out, err := runTool(t.Context(), time.Minute, filepath.Join(dir, "ip"), "-j", "link", "show")
	if err == nil || !strings.Contains(err.Error(), "interrupted") {
		t.Fatalf("ip listing = %q, %v; want the warning as an error", out, err)
	}
	if out, err := runTool(t.Context(), time.Minute, filepath.Join(dir, "other"), "show"); err != nil || string(out) != "[]\n" {
		t.Fatalf("other tool = %q, %v", out, err)
	}
}
