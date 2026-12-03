package generation

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
)

// kernelTable fakes nft's listing of table inet andaru, as nft 1.1.3 prints it, with each rule's counter; a nil map is
// no table.
type kernelTable struct{ rules map[string]RuleCount }

func (k *kernelTable) run(_ context.Context, name string, args ...string) ([]byte, error) {
	if name != "/usr/sbin/nft" || strings.Join(args, " ") != "-j list table inet andaru" {
		return nil, fmt.Errorf("unexpected %s %v", name, args)
	}
	if k.rules == nil {
		return nil, errors.New("Error: No such file or directory")
	}
	var items []string
	for id, n := range k.rules {
		// Two lines of the same rule, and a rule of Andaru's own without a counter.
		items = append(items, fmt.Sprintf(`{"rule":{"family":"inet","table":"andaru","chain":"forward","handle":2,"comment":%q,"expr":[{"match":{"op":"==","left":{"meta":{"key":"iif"}},"right":"lo"}},{"counter":{"packets":%d,"bytes":%d}},{"log":{"prefix":"andaru"}},{"accept":null}]}}`, id, n.Packets-1, n.Bytes-10),
			fmt.Sprintf(`{"rule":{"family":"inet","table":"andaru","chain":"forward","handle":3,"comment":%q,"expr":[{"counter":{"packets":1,"bytes":10}},{"accept":null}]}}`, id))
	}
	items = append(items, `{"rule":{"family":"inet","table":"andaru","chain":"postrouting","handle":4,"comment":"reflection","expr":[{"masquerade":null}]}}`)
	return []byte(`{"nftables":[{"metainfo":{"version":"1.1.3"}},{"table":{"family":"inet","name":"andaru","handle":1,"comment":"sha256:x"}},` + strings.Join(items, ",") + `]}`), nil
}

func TestRuleCountersSurviveReplacementsAndReboots(t *testing.T) {
	ctx := context.Background()
	state := t.TempDir()
	if err := os.MkdirAll(Dir(state), 0o700); err != nil {
		t.Fatal(err)
	}
	k := &kernelTable{rules: map[string]RuleCount{"rul_a": {10, 500}}}
	r := Realizer{StateDir: state, Run: k.run}
	want := func(step string, id string, n RuleCount) {
		t.Helper()
		got, err := ReadRuleCounters(ctx, state, k.run)
		if err != nil || got[id] != n {
			t.Fatalf("%s: %s = %+v, %v; want %+v", step, id, got[id], err, n)
		}
	}
	want("before any fold", "rul_a", RuleCount{10, 500})

	// A replacement starts the kernel's counters at zero.
	if err := r.keepCounters(ctx, func() error { k.rules = map[string]RuleCount{"rul_a": {1, 10}, "rul_b": {2, 20}}; return nil }); err != nil {
		t.Fatal(err)
	}
	want("after a replacement", "rul_a", RuleCount{11, 510})
	want("after a replacement", "rul_b", RuleCount{2, 20})

	// A save, twice, as a stop and a start of its unit would, counts nothing twice.
	for range 2 {
		if err := r.SaveCounters(ctx); err != nil {
			t.Fatal(err)
		}
	}
	want("after saves", "rul_a", RuleCount{11, 510})

	// A failed replacement leaves the table, and its counters, as they were.
	if err := r.keepCounters(ctx, func() error { return errors.New("nft refused") }); err == nil {
		t.Fatal("a failed replacement succeeded")
	}
	k.rules["rul_a"] = RuleCount{5, 50}
	want("after a failed replacement", "rul_a", RuleCount{15, 550})
	if err := r.SaveCounters(ctx); err != nil {
		t.Fatal(err)
	}

	// A reboot clears the kernel; boot loads the filter again.
	k.rules = nil
	want("after a reboot", "rul_a", RuleCount{15, 550})
	if err := r.keepCounters(ctx, func() error { k.rules = map[string]RuleCount{"rul_a": {1, 10}}; return nil }); err != nil {
		t.Fatal(err)
	}
	want("after the boot's load", "rul_a", RuleCount{16, 560})
	want("after the boot's load", "rul_b", RuleCount{2, 20})
}

func TestKeepCountersNeverStopsTheFilter(t *testing.T) {
	state := t.TempDir() // no generations directory: the file cannot be written
	r := Realizer{StateDir: state, Run: func(context.Context, string, ...string) ([]byte, error) { return nil, errors.New("nft broke") }}
	replaced := false
	if err := r.keepCounters(context.Background(), func() error { replaced = true; return nil }); err != nil || !replaced {
		t.Fatalf("keepCounters = %v, replaced %v", err, replaced)
	}
}
