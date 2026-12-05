package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRun(t *testing.T) {
	var out, errs bytes.Buffer
	req := `{"job": "render", "entry": "scripts/a.star", "files": {"scripts/a.star": "def render(ctx):\n  print('hi')\n  return {'files': {'a.cfg': ctx['x']}}"}, "context": {"x": "y"}}`
	if err := run(strings.NewReader(req), &out, &errs); err != nil {
		t.Fatal(err)
	}
	if out.String() != `{"files":{"a.cfg":"y"}}`+"\n" || errs.String() != "hi\n" {
		t.Fatalf("got %q, %q", out.String(), errs.String())
	}
	if err := run(strings.NewReader(`{"job": "render", "entry": "scripts/a.star", "files": {}}`), &out, &errs); err == nil {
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
	var errs bytes.Buffer
	if err := runFiles(in, out, &errs); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(out); string(got) != `{"files":{"a.cfg":"y"}}`+"\n" {
		t.Fatalf("got %q", got)
	}
	if err := runFiles(filepath.Join(dir, "missing"), out, &errs); err == nil {
		t.Fatal("a missing request passed")
	}
}

func TestCapped(t *testing.T) {
	var b bytes.Buffer
	c := &capped{w: &b, room: 4}
	for _, s := range []string{"ab", "cde", "f"} {
		if n, err := c.Write([]byte(s)); n != len(s) || err != nil {
			t.Fatalf("%q: %d, %v", s, n, err)
		}
	}
	if b.String() != "abcd" {
		t.Fatalf("got %q", b.String())
	}
}
