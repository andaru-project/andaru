package generation

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// kernelTable fakes nft's terse listing of table inet andaru, as nft 1.1.3 prints it, with each rule's counter, and
// the commands that replace and delete it. A handle of 0 is no table.
type kernelTable struct {
	handle, next int
	rules        map[string]RuleCount
}

// load replaces the table, as nft -f does: a new handle, and counters from zero.
func (k *kernelTable) load(rules map[string]RuleCount) {
	k.next++
	k.handle, k.rules = k.next, rules
}

func (k *kernelTable) run(_ context.Context, name string, args ...string) ([]byte, error) {
	switch command := strings.Join(args, " "); {
	case name != "/usr/sbin/nft":
	case command == "-t -j list table inet andaru":
		if k.handle == 0 {
			return nil, errors.New("Error: No such file or directory")
		}
		var items []string
		for id, n := range k.rules {
			// Two lines of the same rule.
			items = append(items, fmt.Sprintf(`{"rule":{"family":"inet","table":"andaru","chain":"forward","handle":2,"comment":%q,"expr":[{"match":{"op":"==","left":{"meta":{"key":"iif"}},"right":"lo"}},{"counter":{"packets":%d,"bytes":%d}},{"log":{"prefix":"andaru"}},{"accept":null}]}}`, id, n.Packets-1, n.Bytes-10),
				fmt.Sprintf(`{"rule":{"family":"inet","table":"andaru","chain":"forward","handle":3,"comment":%q,"expr":[{"counter":{"packets":1,"bytes":10}},{"accept":null}]}}`, id))
		}
		// A rule of Andaru's own without a counter.
		items = append(items, `{"rule":{"family":"inet","table":"andaru","chain":"postrouting","handle":4,"comment":"reflection","expr":[{"masquerade":null}]}}`)
		return []byte(fmt.Sprintf(`{"nftables":[{"metainfo":{"version":"1.1.3"}},{"table":{"family":"inet","name":"andaru","handle":%d}},%s]}`, k.handle, strings.Join(items, ","))), nil
	case strings.HasPrefix(command, "-f "):
		k.load(nil) // deny-all: no rule of the user's
		return nil, nil
	case command == "delete table inet andaru":
		k.handle, k.rules = 0, nil
		return nil, nil
	}
	return nil, fmt.Errorf("unexpected %s %v", name, args)
}

func TestRuleCountersSurviveReplacementsAndReboots(t *testing.T) {
	ctx := context.Background()
	root, state := t.TempDir(), t.TempDir()
	for _, dir := range []string{Dir(state), filepath.Join(root, "run"), filepath.Join(root, filepath.Dir(bootID))} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	boot := func(id string) {
		if err := os.WriteFile(filepath.Join(root, bootID), []byte(id+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	boot("boot-1")
	k := &kernelTable{}
	k.load(map[string]RuleCount{"rul_a": {10, 500}})
	r := Realizer{StateDir: state, Root: root, Run: k.run}
	want := func(step, id string, n RuleCount) {
		t.Helper()
		got, err := ReadRuleCounters(ctx, root, state, k.run)
		if err != nil || got[id] != n {
			t.Fatalf("%s: %s = %+v, %v; want %+v", step, id, got[id], err, n)
		}
	}
	want("before any fold", "rul_a", RuleCount{10, 500})

	// A rollback to no generation replaces the table with deny-all: what it counted is kept.
	if err := r.toward(ctx, nil, func() error { return nil }); err != nil {
		t.Fatal(err)
	}
	want("behind deny-all", "rul_a", RuleCount{10, 500})
	r.keepCounters(ctx)
	k.load(map[string]RuleCount{"rul_a": {1, 10}, "rul_b": {2, 20}})
	want("after a replacement", "rul_a", RuleCount{11, 510})
	want("after a replacement", "rul_b", RuleCount{2, 20})

	// Saves, from the timer and at shutdown, count nothing twice; the table counts on between them.
	for range 2 {
		if err := r.SaveCounters(ctx); err != nil {
			t.Fatal(err)
		}
	}
	k.rules["rul_a"] = RuleCount{5, 50}
	want("after saves", "rul_a", RuleCount{15, 550})
	if err := r.SaveCounters(ctx); err != nil {
		t.Fatal(err)
	}

	// A reboot clears the kernel, which may give the next table the handle of the one folded last: it counts from
	// zero, even past what the last fold read.
	boot("boot-2")
	k.handle, k.next, k.rules = 0, 1, nil
	want("after a reboot", "rul_a", RuleCount{15, 550})
	k.load(map[string]RuleCount{"rul_a": {20, 600}})
	want("after the boot's load", "rul_a", RuleCount{35, 1150})
	want("after the boot's load", "rul_b", RuleCount{2, 20})

	// Deleting the table keeps what it counted.
	if err := r.deleteTable(ctx); err != nil || k.handle != 0 {
		t.Fatalf("deleteTable = %v, table %d", err, k.handle)
	}
	want("without a table", "rul_a", RuleCount{35, 1150})
}

func TestKeepCountersNeverStopsTheFilter(t *testing.T) {
	state := t.TempDir() // no generations directory: the file cannot be written
	r := Realizer{StateDir: state, Run: func(context.Context, string, ...string) ([]byte, error) { return nil, errors.New("nft broke") }}
	r.keepCounters(context.Background())
	if err := r.SaveCounters(context.Background()); err == nil {
		t.Fatal("a save without its directory succeeded")
	}
}

func TestFoldCountersKeepsTotalsItCannotRead(t *testing.T) {
	state := t.TempDir()
	if err := os.MkdirAll(filepath.Join(Dir(state), countersFile), 0o700); err != nil { // a directory: unreadable
		t.Fatal(err)
	}
	r := Realizer{StateDir: state, Run: (&kernelTable{}).run}
	if err := r.SaveCounters(context.Background()); err == nil {
		t.Fatal("a save over totals it could not read succeeded")
	}
	if err := os.Remove(filepath.Join(Dir(state), countersFile)); err != nil {
		t.Fatal(err)
	}
	// A damaged file starts again from zero.
	if err := os.WriteFile(filepath.Join(Dir(state), countersFile), []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := r.SaveCounters(context.Background()); err != nil {
		t.Fatal(err)
	}
}
