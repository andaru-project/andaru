package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRun(t *testing.T) {
	var out bytes.Buffer
	req := `{"job": "render", "entry": "scripts/a.star", "files": {"scripts/a.star": "def render(ctx):\n  print('hi')\n  return {'files': {'a.cfg': ctx['x']}}"}, "context": {"x": "y"}}`
	if err := run(strings.NewReader(req), &out); err != nil {
		t.Fatal(err)
	}
	if out.String() != `{"files":{"a.cfg":"y"}}`+"\n" {
		t.Fatalf("got %q", out.String())
	}
	if err := run(strings.NewReader(`{"job": "render", "entry": "scripts/a.star", "files": {}}`), &out); err == nil {
		t.Fatal("a missing entry passed")
	}
}

// runFiles reads the request from in and writes the answer over out, which the engine made empty.
func TestRunFiles(t *testing.T) {
	dir := t.TempDir()
	in, out := filepath.Join(dir, "in"), filepath.Join(dir, "out")
	req := `{"job": "render", "entry": "scripts/a.star", "files": {"scripts/a.star": "def render(ctx):\n  return {'files': {'a.cfg': 'y'}}"}, "context": {}}`
	if err := os.WriteFile(in, []byte(req), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(out, []byte("a stale answer, longer than the new one"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := runFiles(in, out); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(out); string(got) != `{"files":{"a.cfg":"y"}}`+"\n" {
		t.Fatalf("got %q", got)
	}
	if err := runFiles(filepath.Join(dir, "missing"), out); err == nil {
		t.Fatal("a missing request passed")
	}
}
