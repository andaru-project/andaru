package generation

import (
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// countersFile keeps each rule's packet and byte totals beside the generations: the kernel's counters start at zero
// whenever the table is replaced, and at every boot.
// shortcut: the totals of deleted rules stay in the file; prune them should rule churn ever make it large.
const countersFile = "rule-counters.json"

// PolicyCounter starts the ID the renderer keeps a chain's default policy's counters by; the chain's name follows.
const PolicyCounter = "policy:"

// bootID names this boot; with the kernel's handle, which only grows within a boot, it names a loaded table.
const bootID = "/proc/sys/kernel/random/boot_id"

// RuleCount is what a rule, or a chain's default policy, has matched: the packets it decided on, and what came of
// them. Only a refusal counts attempts, and only an allow rule its connections' traffic; a rule whose action changed
// keeps what it counted before.
type RuleCount struct {
	Packets uint64 `json:"packets"`
	Bytes   uint64 `json:"bytes"`
	// Attempts are the new connections refused, each once however often it was sent again.
	Attempts uint64 `json:"attempts,omitempty"`
	// ConnectionPackets and ConnectionBytes are the traffic of the connections allowed, after the packet that opened
	// each, which Packets and Bytes hold.
	ConnectionPackets uint64 `json:"connectionPackets,omitempty"`
	ConnectionBytes   uint64 `json:"connectionBytes,omitempty"`
}

func (n RuleCount) plus(m RuleCount) RuleCount {
	return RuleCount{n.Packets + m.Packets, n.Bytes + m.Bytes, n.Attempts + m.Attempts, n.ConnectionPackets + m.ConnectionPackets, n.ConnectionBytes + m.ConnectionBytes}
}

// since is what n counted after fold f of the same table; another table's counters are all new. Each kernel
// counter's packets and bytes go together: one below its fold was reset (nft reset counters), and all it holds is
// new. One reset by hand and grown past its fold before the next read is counted short by the fold.
func (n RuleCount) since(f RuleCount, same bool) RuleCount {
	pair := func(p, b, fp, fb uint64) (uint64, uint64) {
		if same && p >= fp && b >= fb {
			return p - fp, b - fb
		}
		return p, b
	}
	var d RuleCount
	d.Packets, d.Bytes = pair(n.Packets, n.Bytes, f.Packets, f.Bytes)
	d.Attempts, _ = pair(n.Attempts, 0, f.Attempts, 0)
	d.ConnectionPackets, d.ConnectionBytes = pair(n.ConnectionPackets, n.ConnectionBytes, f.ConnectionPackets, f.ConnectionBytes)
	return d
}

// Totals are what the firewall's rules and default policies blocked and allowed, deleted rules' too.
type Totals struct {
	Blocked RuleCount `json:"blocked"`
	Allowed RuleCount `json:"allowed"`
}

// Counters are the running totals: each rule's by its ID, each default policy's by its chain, and their sums; and each of
// pfBlockerNG's sets that the loaded table holds, by its name.
type Counters struct {
	Rules    map[string]RuleCount `json:"rules"`
	Policies map[string]RuleCount `json:"policies"`
	Totals   Totals               `json:"totals"`
	Sets     map[string]ListSet   `json:"sets"`
}

// ListSet is one of pfBlockerNG's sets as the loaded table holds it.
type ListSet struct {
	// List is the ID the renderer gave the set: its list's, or combined:<class>.
	List string `json:"list,omitempty"`
	// Entries are what the set holds now, nil when that is not known (listEntries).
	Entries *int64 `json:"entries"`
	// Packets and Bytes are what the set's own counter counted since the table was loaded: the rules of a Deny, Permit
	// and Match list count in it, an alias list's in none.
	Packets uint64 `json:"packets"`
	Bytes   uint64 `json:"bytes"`
}

// ruleCounters is the file: Total holds what each rule counted up to the last read of the kernel, and Totals their
// sums; Folded is what table Table's counters said then, which both already hold. Any other table counts from zero.
type ruleCounters struct {
	Total  map[string]RuleCount `json:"total"`
	Totals Totals               `json:"totals"`
	Table  string               `json:"table,omitempty"`
	Folded map[string]RuleCount `json:"folded,omitempty"`
}

// liveTable is the loaded table's counters by rule ID, and the IDs of the rules that refuse; ID is empty without a
// table.
type liveTable struct {
	ID      string
	Counts  map[string]RuleCount
	Blocked map[string]bool
	// Sets are pfBlockerNG's sets, each with its comment and the counter named as it is.
	Sets map[string]ListSet
}

// view is the running totals: what the file holds and what the loaded table counted since. What a rule counted is
// blocked or allowed by what the rule does in the table that counted it.
func (c ruleCounters) view(live liveTable) ruleCounters {
	out := ruleCounters{Total: make(map[string]RuleCount, len(c.Total)+len(live.Counts)), Totals: c.Totals}
	for id, n := range c.Total {
		out.Total[id] = n
	}
	for id, n := range live.Counts {
		n = n.since(c.Folded[id], live.ID == c.Table)
		out.Total[id] = out.Total[id].plus(n)
		if live.Blocked[id] {
			out.Totals.Blocked = out.Totals.Blocked.plus(n)
		} else {
			out.Totals.Allowed = out.Totals.Allowed.plus(n)
		}
	}
	return out
}

// liveCounters sums the counters of table inet andaru's rules by their comment, the rule's ID, and its named counters
// by theirs: attempts_* count a refusal's attempts, connections_* the traffic of an allow rule's connections. A rule
// whose lines go to a block_* chain refuses, with or without a slot for named counters. Rules without a counter are
// not a rule's. No table counts nothing.
func liveCounters(ctx context.Context, root string, run func(ctx context.Context, name string, args ...string) ([]byte, error)) (liveTable, error) {
	out, loaded, err := listTable(ctx, run)
	if err != nil || !loaded {
		return liveTable{}, err
	}
	var listing struct {
		Nftables []struct {
			Table *struct{ Handle int } `json:"table"`
			Rule  *struct {
				Comment string            `json:"comment"`
				Expr    []json.RawMessage `json:"expr"`
			} `json:"rule"`
			Counter *struct {
				Name, Comment  string
				Packets, Bytes uint64
			} `json:"counter"`
			Set *struct{ Name, Comment string } `json:"set"`
		} `json:"nftables"`
	}
	if err := json.Unmarshal(out, &listing); err != nil {
		return liveTable{}, err
	}
	boot, err := os.ReadFile(filepath.Join(root, bootID))
	if err != nil {
		return liveTable{}, err
	}
	live := liveTable{Counts: map[string]RuleCount{}, Blocked: map[string]bool{}, Sets: map[string]ListSet{}}
	named := map[string]RuleCount{}
	for _, item := range listing.Nftables {
		if item.Table != nil {
			live.ID = strings.TrimSpace(string(boot)) + "/" + strconv.Itoa(item.Table.Handle)
		}
		if s := item.Set; s != nil && listName.MatchString(s.Name) {
			live.Sets[s.Name] = ListSet{List: s.Comment}
		}
		if c := item.Counter; c != nil && c.Comment == "" {
			named[c.Name] = RuleCount{Packets: c.Packets, Bytes: c.Bytes}
		}
		if c := item.Counter; c != nil && c.Comment != "" {
			id, n := c.Comment, live.Counts[c.Comment]
			switch {
			case strings.HasPrefix(c.Name, "attempts_"):
				live.Counts[id] = n.plus(RuleCount{Attempts: c.Packets})
			case strings.HasPrefix(c.Name, "connections_"):
				live.Counts[id] = n.plus(RuleCount{ConnectionPackets: c.Packets, ConnectionBytes: c.Bytes})
			}
		}
		if item.Rule == nil || item.Rule.Comment == "" {
			continue
		}
		for _, raw := range item.Rule.Expr {
			// An expression that is not an object is neither a counter nor a verdict.
			var e struct {
				Counter *RuleCount
				Goto    *struct{ Target string }
			}
			if json.Unmarshal(raw, &e) != nil {
				continue
			}
			if e.Counter != nil {
				live.Counts[item.Rule.Comment] = live.Counts[item.Rule.Comment].plus(*e.Counter)
			}
			if e.Goto != nil && strings.HasPrefix(e.Goto.Target, "block_") {
				live.Blocked[item.Rule.Comment] = true
			}
		}
	}
	for name, set := range live.Sets {
		set.Packets, set.Bytes = named[name].Packets, named[name].Bytes
		live.Sets[name] = set
	}
	return live, nil
}

func readCounters(dir string) (ruleCounters, error) {
	data, err := os.ReadFile(filepath.Join(dir, countersFile))
	var c ruleCounters
	if errors.Is(err, fs.ErrNotExist) {
		return c, nil
	}
	if err == nil {
		err = json.Unmarshal(data, &c)
	}
	return c, err
}

// foldCounters adds what the loaded table counted since the last read to the totals. Callers hold the lock.
func (r Realizer) foldCounters(ctx context.Context) error {
	c, err := readCounters(r.dir())
	var syntax *json.SyntaxError
	var kind *json.UnmarshalTypeError
	if errors.As(err, &syntax) || errors.As(err, &kind) {
		// A damaged file starts again from zero rather than stop the counting for good.
		slog.Warn("rule counters damaged; they start again from zero", "error", err)
		c = ruleCounters{}
	} else if err != nil {
		return err
	}
	live, err := liveCounters(ctx, r.Root, r.Run)
	if err != nil {
		return err
	}
	v := c.view(live)
	v.Table, v.Folded = live.ID, live.Counts
	data, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return writeAtomic(filepath.Join(r.dir(), countersFile), data, 0o600)
}

// keepCounters folds the loaded table's counters before it is replaced or deleted. Counters never stop the filter:
// a failure is logged, and loses only what the table counted since the last fold.
func (r Realizer) keepCounters(ctx context.Context) {
	if err := r.foldCounters(ctx); err != nil {
		slog.Warn("rule counters not kept before the filter is replaced", "error", err)
	}
}

// SaveCounters folds the loaded table's counters into the totals, so a reboot, which clears them, loses none.
func (r Realizer) SaveCounters(ctx context.Context) error {
	unlock, err := r.lock()
	if err != nil {
		return err
	}
	defer unlock()
	return r.foldCounters(ctx)
}

// ReadRuleCounters returns the running totals. It takes no lock: a replacement between its two reads leaves out what
// the old table counted since its last fold, until the next read.
func ReadRuleCounters(ctx context.Context, root, stateDir string, run func(ctx context.Context, name string, args ...string) ([]byte, error)) (Counters, error) {
	c, err := readCounters(Dir(stateDir))
	if err != nil {
		return Counters{}, err
	}
	live, err := liveCounters(ctx, root, run)
	if err != nil {
		return Counters{}, err
	}
	v := c.view(live)
	out := Counters{Rules: map[string]RuleCount{}, Policies: map[string]RuleCount{}, Totals: v.Totals, Sets: live.Sets}
	if out.Sets == nil {
		out.Sets = map[string]ListSet{}
	}
	listEntries(root, stateDir, out.Sets)
	for id, n := range v.Total {
		if chain, ok := strings.CutPrefix(id, PolicyCounter); ok {
			out.Policies[chain] = n
		} else {
			out.Rules[id] = n
		}
	}
	return out, nil
}
