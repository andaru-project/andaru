package main

import (
	"bytes"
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
