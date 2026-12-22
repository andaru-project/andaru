package main

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"testing"
)

func TestWriteRuleCounters(t *testing.T) {
	dir := t.TempDir()
	run := func(context.Context, string, ...string) ([]byte, error) {
		return []byte(`{"nftables":[{"table":{"family":"inet","name":"andaru","handle":3}},{"rule":{"comment":"rul_a","expr":[{"counter":{"packets":2,"bytes":120}},{"accept":null}]}}]}`), nil
	}
	out := filepath.Join(dir, "rule-counters-1234.json")
	// The engine creates the file it names.
	if err := os.WriteFile(out, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := writeRuleCounters(t.Context(), dir, out, run); err != nil {
		t.Fatal(err)
	}
	if raw, err := os.ReadFile(out); err != nil || string(raw) != `{"rules":{"rul_a":{"packets":2,"bytes":120}},"policies":{},"totals":{"blocked":{"packets":0,"bytes":0},"allowed":{"packets":2,"bytes":120}},"sets":{}}` {
		t.Fatalf("%s %v", raw, err)
	}
	if err := writeRuleCounters(t.Context(), dir, filepath.Join(dir, "upnp-status-1.json"), run); err == nil {
		t.Fatal("wrote outside its file name")
	}
}

func TestRealizeRuleCountersIsItsOwnVerb(t *testing.T) {
	dir := t.TempDir()
	verbs := &fakeVerbs{}
	// A name the verb refuses: it fails on its own, never reaching the realizer's verbs.
	code := realizeCommand(t.Context(), []string{"--state-dir", dir, "rule-counters", filepath.Join(dir, "other.json")}, nil, io.Discard,
		func(string, string) (realizeVerbs, error) { return verbs, nil })
	if code != 1 || len(verbs.calls) != 0 {
		t.Fatalf("exit %d, calls %q", code, verbs.calls)
	}
}
