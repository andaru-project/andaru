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

// bootID names this boot; with the kernel's handle, which only grows within a boot, it names a loaded table.
const bootID = "/proc/sys/kernel/random/boot_id"

// RuleCount is what a rule has matched.
type RuleCount struct {
	Packets uint64 `json:"packets"`
	Bytes   uint64 `json:"bytes"`
}

// ruleCounters is the file: Total holds what each rule counted up to the last read of the kernel, and Folded what
// table Table's counters said then, which Total already holds. Any other table counts from zero.
type ruleCounters struct {
	Total  map[string]RuleCount `json:"total"`
	Table  string               `json:"table,omitempty"`
	Folded map[string]RuleCount `json:"folded,omitempty"`
}

// liveTable is the loaded table's counters by rule ID; ID is empty without a table.
type liveTable struct {
	ID     string
	Counts map[string]RuleCount
}

// view is each rule's running total: what the file holds and what the loaded table counted since.
func (c ruleCounters) view(live liveTable) map[string]RuleCount {
	out := make(map[string]RuleCount, len(c.Total)+len(live.Counts))
	for id, n := range c.Total {
		out[id] = n
	}
	for id, n := range live.Counts {
		// A counter below its fold was reset (nft reset counters): all it holds is new. One reset by hand and grown
		// past its fold before the next read is counted short by the fold.
		if f := c.Folded[id]; live.ID == c.Table && n.Packets >= f.Packets && n.Bytes >= f.Bytes {
			n = RuleCount{n.Packets - f.Packets, n.Bytes - f.Bytes}
		}
		out[id] = RuleCount{out[id].Packets + n.Packets, out[id].Bytes + n.Bytes}
	}
	return out
}

// liveCounters sums the counters of table inet andaru's rules by their comment, the rule's ID; rules without a
// counter are not a rule's. No table counts nothing.
func liveCounters(ctx context.Context, root string, run func(ctx context.Context, name string, args ...string) ([]byte, error)) (liveTable, error) {
	// -t leaves out the sets' elements, which URL and host-name aliases make large.
	out, err := run(ctx, "/usr/sbin/nft", "-t", "-j", "list", "table", "inet", "andaru")
	if noTable(err) {
		return liveTable{}, nil
	}
	if err != nil {
		return liveTable{}, err
	}
	var listing struct {
		Nftables []struct {
			Table *struct{ Handle int } `json:"table"`
			Rule  *struct {
				Comment string            `json:"comment"`
				Expr    []json.RawMessage `json:"expr"`
			} `json:"rule"`
		} `json:"nftables"`
	}
	if err := json.Unmarshal(out, &listing); err != nil {
		return liveTable{}, err
	}
	boot, err := os.ReadFile(filepath.Join(root, bootID))
	if err != nil {
		return liveTable{}, err
	}
	live := liveTable{Counts: map[string]RuleCount{}}
	for _, item := range listing.Nftables {
		if item.Table != nil {
			live.ID = strings.TrimSpace(string(boot)) + "/" + strconv.Itoa(item.Table.Handle)
		}
		if item.Rule == nil || item.Rule.Comment == "" {
			continue
		}
		for _, raw := range item.Rule.Expr {
			var e struct{ Counter *RuleCount }
			if json.Unmarshal(raw, &e) == nil && e.Counter != nil {
				n := live.Counts[item.Rule.Comment]
				live.Counts[item.Rule.Comment] = RuleCount{n.Packets + e.Counter.Packets, n.Bytes + e.Counter.Bytes}
			}
		}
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
	data, err := json.Marshal(ruleCounters{Total: c.view(live), Table: live.ID, Folded: live.Counts})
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

// ReadRuleCounters returns each rule's running total by its ID. It takes no lock: a replacement between its two reads
// leaves out what the old table counted since its last fold, until the next read.
func ReadRuleCounters(ctx context.Context, root, stateDir string, run func(ctx context.Context, name string, args ...string) ([]byte, error)) (map[string]RuleCount, error) {
	c, err := readCounters(Dir(stateDir))
	if err != nil {
		return nil, err
	}
	live, err := liveCounters(ctx, root, run)
	if err != nil {
		return nil, err
	}
	return c.view(live), nil
}
