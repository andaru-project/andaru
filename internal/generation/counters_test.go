package generation

import (
	"context"
	"encoding/json"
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
	// blocked are the rules that refuse: their lines end in a goto, an allow rule's in accept.
	blocked map[string]bool
	// sets are the sets the table declares, with their comments, and setCounters the counters named as sets are.
	sets        map[string]string
	setCounters map[string]RuleCount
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
		slot := 0
		for id, n := range k.rules {
			verdict := `{"accept":null}`
			if k.blocked[id] {
				verdict = `{"mangle":{"key":{"meta":{"key":"mark"}},"value":5}},{"goto":{"target":"block_drop"}}`
			}
			// Two lines of the same rule.
			items = append(items, fmt.Sprintf(`{"rule":{"family":"inet","table":"andaru","chain":"forward","handle":2,"comment":%q,"expr":[{"match":{"op":"==","left":{"meta":{"key":"iif"}},"right":"lo"}},{"counter":{"packets":%d,"bytes":%d}},{"log":{"prefix":"andaru"}},%s]}}`, id, n.Packets-1, n.Bytes-10, verdict),
				fmt.Sprintf(`{"rule":{"family":"inet","table":"andaru","chain":"forward","handle":3,"comment":%q,"expr":[{"counter":{"packets":1,"bytes":10}},%s]}}`, id, verdict))
			slot++
			// A rule past the renderer's slot limit has no named counter; one that counted no attempts stands for it.
			if k.blocked[id] && n.Attempts > 0 {
				items = append(items, fmt.Sprintf(`{"counter":{"family":"inet","name":"attempts_%d","table":"andaru","handle":9,"comment":%q,"packets":%d,"bytes":%d}}`, slot, id, n.Attempts, n.Attempts*60))
			} else if !k.blocked[id] {
				items = append(items, fmt.Sprintf(`{"counter":{"family":"inet","name":"connections_%d","table":"andaru","handle":9,"comment":%q,"packets":%d,"bytes":%d}}`, slot, id, n.ConnectionPackets, n.ConnectionBytes))
			}
		}
		for name, comment := range k.sets {
			c := ""
			if comment != "" {
				c = fmt.Sprintf(`"comment":%q,`, comment)
			}
			items = append(items, fmt.Sprintf(`{"set":{"family":"inet","name":%q,"table":"andaru","type":"ipv4_addr","handle":3,%s"flags":["interval"],"auto-merge":true}}`, name, c))
		}
		for name, n := range k.setCounters {
			items = append(items, fmt.Sprintf(`{"counter":{"family":"inet","name":%q,"table":"andaru","handle":2,"packets":%d,"bytes":%d}}`, name, n.Packets, n.Bytes))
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
	k.load(map[string]RuleCount{"rul_a": {Packets: 10, Bytes: 500}})
	r := Realizer{StateDir: state, Root: root, Run: k.run}
	want := func(step, id string, n RuleCount) {
		t.Helper()
		got, err := ReadRuleCounters(ctx, root, state, k.run)
		if err != nil || got.Rules[id] != n {
			t.Fatalf("%s: %s = %+v, %v; want %+v", step, id, got.Rules[id], err, n)
		}
	}
	want("before any fold", "rul_a", RuleCount{Packets: 10, Bytes: 500})

	// A rollback to no generation replaces the table with deny-all: what it counted is kept.
	if err := r.toward(ctx, nil, func() error { return nil }); err != nil {
		t.Fatal(err)
	}
	want("behind deny-all", "rul_a", RuleCount{Packets: 10, Bytes: 500})
	r.keepCounters(ctx)
	k.load(map[string]RuleCount{"rul_a": {Packets: 1, Bytes: 10}, "rul_b": {Packets: 2, Bytes: 20}})
	want("after a replacement", "rul_a", RuleCount{Packets: 11, Bytes: 510})
	want("after a replacement", "rul_b", RuleCount{Packets: 2, Bytes: 20})

	// Saves, from the timer and at shutdown, count nothing twice; the table counts on between them.
	for range 2 {
		if err := r.SaveCounters(ctx); err != nil {
			t.Fatal(err)
		}
	}
	k.rules["rul_a"] = RuleCount{Packets: 5, Bytes: 50}
	want("after saves", "rul_a", RuleCount{Packets: 15, Bytes: 550})
	if err := r.SaveCounters(ctx); err != nil {
		t.Fatal(err)
	}

	// A reboot clears the kernel, which may give the next table the handle of the one folded last: it counts from
	// zero, even past what the last fold read.
	boot("boot-2")
	k.handle, k.next, k.rules = 0, 1, nil
	want("after a reboot", "rul_a", RuleCount{Packets: 15, Bytes: 550})
	k.load(map[string]RuleCount{"rul_a": {Packets: 20, Bytes: 600}})
	want("after the boot's load", "rul_a", RuleCount{Packets: 35, Bytes: 1150})
	want("after the boot's load", "rul_b", RuleCount{Packets: 2, Bytes: 20})

	// Deleting the table keeps what it counted.
	if err := r.deleteTable(ctx); err != nil || k.handle != 0 {
		t.Fatalf("deleteTable = %v, table %d", err, k.handle)
	}
	want("without a table", "rul_a", RuleCount{Packets: 35, Bytes: 1150})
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

// Block rules and the default policies count attempts, allow rules their connections' traffic; the totals keep what
// each rule counted as what it was then, blocked or allowed, whatever it is now.
func TestCountersByKind(t *testing.T) {
	ctx := context.Background()
	root, state := t.TempDir(), t.TempDir()
	for _, dir := range []string{Dir(state), filepath.Join(root, filepath.Dir(bootID))} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(root, bootID), []byte("boot-1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	// rul_c refuses, but has no slot: what it refuses is blocked all the same.
	k := &kernelTable{blocked: map[string]bool{"rul_b": true, "rul_c": true, "policy:input": true}}
	k.load(map[string]RuleCount{
		"rul_a":        {Packets: 2, Bytes: 100, ConnectionPackets: 10, ConnectionBytes: 1000},
		"rul_b":        {Packets: 4, Bytes: 240, Attempts: 1},
		"rul_c":        {Packets: 2, Bytes: 20},
		"policy:input": {Packets: 3, Bytes: 180, Attempts: 2},
	})
	r := Realizer{StateDir: state, Root: root, Run: k.run}
	got, err := ReadRuleCounters(ctx, root, state, k.run)
	if err != nil {
		t.Fatal(err)
	}
	want := Counters{
		Rules: map[string]RuleCount{
			"rul_a": {Packets: 2, Bytes: 100, ConnectionPackets: 10, ConnectionBytes: 1000},
			"rul_b": {Packets: 4, Bytes: 240, Attempts: 1},
			"rul_c": {Packets: 2, Bytes: 20},
		},
		Policies: map[string]RuleCount{"input": {Packets: 3, Bytes: 180, Attempts: 2}},
		Totals: Totals{
			Blocked: RuleCount{Packets: 9, Bytes: 440, Attempts: 3},
			Allowed: RuleCount{Packets: 2, Bytes: 100, ConnectionPackets: 10, ConnectionBytes: 1000},
		},
	}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("got %+v\nwant %+v", got, want)
	}

	// rul_b now allows: what it blocked stays blocked in the totals.
	if err := r.SaveCounters(ctx); err != nil {
		t.Fatal(err)
	}
	k.blocked["rul_b"] = false
	k.load(map[string]RuleCount{"rul_b": {Packets: 1, Bytes: 10}})
	got, err = ReadRuleCounters(ctx, root, state, k.run)
	if err != nil {
		t.Fatal(err)
	}
	if b, a := got.Totals.Blocked, got.Totals.Allowed; b != want.Totals.Blocked || a.Packets != 3 || a.Bytes != 110 {
		t.Fatalf("totals after rul_b turned: blocked %+v, allowed %+v", b, a)
	}
	if n := got.Rules["rul_b"]; n != (RuleCount{Packets: 5, Bytes: 250, Attempts: 1}) {
		t.Fatalf("rul_b = %+v", n)
	}
}

// A kernel counter's packets and bytes are reset together: either below its fold makes all of both new.
func TestSinceResetsPacketsAndBytesTogether(t *testing.T) {
	fold := RuleCount{Packets: 10, Bytes: 200, Attempts: 4, ConnectionPackets: 7, ConnectionBytes: 70}
	got := RuleCount{Packets: 5, Bytes: 300, Attempts: 6, ConnectionPackets: 9, ConnectionBytes: 90}.since(fold, true)
	if want := (RuleCount{Packets: 5, Bytes: 300, Attempts: 2, ConnectionPackets: 2, ConnectionBytes: 20}); got != want {
		t.Fatalf("since = %+v, want %+v", got, want)
	}
	if got := fold.since(fold, false); got != fold {
		t.Fatalf("another table's counters: %+v", got)
	}
}

// Each of pfBlockerNG's sets that the loaded table holds has its list, the entries of the Outpost's file and its own counter.
func TestCountersOfListSets(t *testing.T) {
	ctx := context.Background()
	root, state := t.TempDir(), t.TempDir()
	sets := filepath.Join(root, listsDir)
	for _, dir := range []string{Dir(state), sets, filepath.Join(root, filepath.Dir(bootID)), filepath.Join(root, filepath.Dir(listsEmpty))} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(root, bootID), []byte("boot-1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	write := func(name, body string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(sets, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("pfB_A_v4", "192.0.2.0/24\n198.51.100.7\n203.0.113.9\n")
	write("pfB_Off_v4", "192.0.2.1\n") // a list the table does not hold
	if err := os.Symlink("pfB_A_v4", filepath.Join(sets, "crowdsec_v4")); err != nil {
		t.Fatal(err)
	}
	k := &kernelTable{
		sets:        map[string]string{"pfB_A_v4": "pfl_a", "pfB_Deny_Aggregated_v4": "combined:deny", "crowdsec_v4": "", "adr_x_v4": "an alias"},
		setCounters: map[string]RuleCount{"pfB_A_v4": {Packets: 5, Bytes: 300}, "attempts_1": {Packets: 1}},
	}
	k.load(map[string]RuleCount{"list:pfB_A_v4": {Packets: 4, Bytes: 240}})
	read := func() string {
		t.Helper()
		got, err := ReadRuleCounters(ctx, root, state, k.run)
		if err != nil {
			t.Fatal(err)
		}
		data, _ := json.Marshal(got.Sets)
		return string(data)
	}
	// No file is a list no Update has filled; a link is not the Outpost's file, and its entries are unknown.
	want := `{"crowdsec_v4":{"entries":null,"packets":0,"bytes":0},"pfB_A_v4":{"list":"pfl_a","entries":3,"packets":5,"bytes":300},"pfB_Deny_Aggregated_v4":{"list":"combined:deny","entries":0,"packets":0,"bytes":0}}`
	if got := read(); got != want {
		t.Fatalf("sets:\n%s\nwant\n%s", got, want)
	}
	// A file larger than the load takes is not known (a sparse one, so the test writes nothing).
	if err := os.Truncate(filepath.Join(sets, "pfB_A_v4"), maxLists+1); err != nil {
		t.Fatal(err)
	}
	if got := read(); !strings.Contains(got, `"pfB_A_v4":{"list":"pfl_a","entries":null,`) {
		t.Fatalf("a file over the limit: %s", got)
	}
	// The Outpost replaces a file by a rename: a new file is counted again.
	write("pfB_A_v4.new", "192.0.2.0/24\n")
	if err := os.Rename(filepath.Join(sets, "pfB_A_v4.new"), filepath.Join(sets, "pfB_A_v4")); err != nil {
		t.Fatal(err)
	}
	if got := read(); !strings.Contains(got, `"pfB_A_v4":{"list":"pfl_a","entries":1,`) {
		t.Fatalf("after a refill: %s", got)
	}
	// A boot or a rollback that loaded the lists empty: the sets hold nothing, whatever the files say.
	if err := os.WriteFile(filepath.Join(root, listsEmpty), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if got := read(); !strings.Contains(got, `"pfB_A_v4":{"list":"pfl_a","entries":0,`) {
		t.Fatalf("lists loaded empty: %s", got)
	}
	// No table holds no set.
	k.handle = 0
	if got := read(); got != `{}` {
		t.Fatalf("no table: %s", got)
	}
}
