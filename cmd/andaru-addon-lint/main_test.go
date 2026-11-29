package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestRun(t *testing.T) {
	shipped := filepath.Join("..", "..", "image", "files", "usr", "share", "andaru", "addons")
	if code := run([]string{shipped}); code != 0 {
		t.Fatalf("shipped catalog: exit %d", code)
	}
	empty := t.TempDir()
	if code := run([]string{empty}); code != 1 {
		t.Fatalf("empty catalog: exit %d", code)
	}
	if code := run([]string{filepath.Join(empty, "missing")}); code != 1 {
		t.Fatalf("missing dir: exit %d", code)
	}
	bad := filepath.Join(empty, "x")
	if err := os.MkdirAll(bad, 0o755); err != nil {
		t.Fatal(err)
	}
	if code := run([]string{empty}); code != 1 {
		t.Fatalf("dir without manifest: exit %d", code)
	}
	if code := run(nil); code != 2 {
		t.Fatalf("no args: exit %d", code)
	}
}
