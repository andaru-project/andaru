package generation

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
)

// countersFile keeps each rule's packet and byte totals beside the generations: the kernel's counters start at zero
// whenever the table is replaced, and at every boot.
const countersFile = "rule-counters.json"

// RuleCount is what a rule has matched.
type RuleCount struct {
	Packets uint64 `json:"packets"`
	Bytes   uint64 `json:"bytes"`
}

// ruleCounters is the file: Total holds what each rule counted up to the last read of the kernel, and Folded what
// the loaded table's counters said then, which Total already holds.
type ruleCounters struct {
	Total  map[string]RuleCount `json:"total"`
	Folded map[string]RuleCount `json:"folded"`
}

// view is each rule's running total: what the file holds and what the loaded table counted since.
func (c ruleCounters) view(live map[string]RuleCount) map[string]RuleCount {
	out := make(map[string]RuleCount, len(c.Total)+len(live))
	for id, n := range c.Total {
		out[id] = n
	}
	for id, n := range live {
		d := since(n, c.Folded[id])
		out[id] = RuleCount{out[id].Packets + d.Packets, out[id].Bytes + d.Bytes}
	}
	return out
}

// since is what a rule counted after folded was read; a counter below it belongs to a table loaded since.
func since(live, folded RuleCount) RuleCount {
	if live.Packets < folded.Packets || live.Bytes < folded.Bytes {
		return live
	}
	return RuleCount{live.Packets - folded.Packets, live.Bytes - folded.Bytes}
}

// liveCounters sums the counters of table inet andaru's rules by their comment, the rule's ID; rules without a
// counter are not a rule's. No table counts nothing.
func liveCounters(ctx context.Context, run func(ctx context.Context, name string, args ...string) ([]byte, error)) (map[string]RuleCount, error) {
	out, err := run(ctx, "/usr/sbin/nft", "-j", "list", "table", "inet", "andaru")
	if noTable(err) {
		return map[string]RuleCount{}, nil
	}
	if err != nil {
		return nil, err
	}
	var listing struct {
		Nftables []struct {
			Rule *struct {
				Comment string            `json:"comment"`
				Expr    []json.RawMessage `json:"expr"`
			} `json:"rule"`
		} `json:"nftables"`
	}
	if err := json.Unmarshal(out, &listing); err != nil {
		return nil, err
	}
	counts := map[string]RuleCount{}
	for _, item := range listing.Nftables {
		if item.Rule == nil || item.Rule.Comment == "" {
			continue
		}
		for _, raw := range item.Rule.Expr {
			var e struct{ Counter *RuleCount }
			if json.Unmarshal(raw, &e) == nil && e.Counter != nil {
				n := counts[item.Rule.Comment]
				counts[item.Rule.Comment] = RuleCount{n.Packets + e.Counter.Packets, n.Bytes + e.Counter.Bytes}
			}
		}
	}
	return counts, nil
}

func readCounters(dir string) (ruleCounters, []byte, error) {
	data, err := os.ReadFile(filepath.Join(dir, countersFile))
	var c ruleCounters
	if errors.Is(err, fs.ErrNotExist) {
		return c, nil, nil
	}
	if err == nil {
		err = json.Unmarshal(data, &c)
	}
	return c, data, err
}

func writeCounters(dir string, c ruleCounters) error {
	data, err := json.Marshal(c)
	if err != nil {
		return err
	}
	return writeAtomic(filepath.Join(dir, countersFile), data, 0o600)
}

// foldCounters adds what the loaded table counted since the last read to the totals. Callers hold the lock.
func (r Realizer) foldCounters(ctx context.Context) error {
	c, _, err := readCounters(r.dir())
	if err != nil {
		// An unreadable file starts again from zero rather than stop the filter.
		slog.Warn("rule counters unreadable; they start again from zero", "error", err)
	}
	live, err := liveCounters(ctx, r.Run)
	if err != nil {
		return err
	}
	return writeCounters(r.dir(), ruleCounters{Total: c.view(live), Folded: live})
}

// keepCounters runs replace, which replaces or deletes table inet andaru, keeping the totals of its counters.
// Counters never stop the filter: a failure is logged, and loses only what the table counted since the last read.
func (r Realizer) keepCounters(ctx context.Context, replace func() error) error {
	if err := r.foldCounters(ctx); err != nil {
		slog.Warn("rule counters not read before the filter is replaced", "error", err)
	}
	if err := replace(); err != nil {
		return err
	}
	// The new table counts from zero.
	c, _, err := readCounters(r.dir())
	if err == nil {
		err = writeCounters(r.dir(), ruleCounters{Total: c.Total})
	}
	if err != nil {
		slog.Warn("rule counters not reset for the new filter", "error", err)
	}
	return nil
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

// ReadRuleCounters returns each rule's running total by its ID. It takes no lock: a fold between its reads of the
// file shows as a change, and it reads again.
func ReadRuleCounters(ctx context.Context, stateDir string, run func(ctx context.Context, name string, args ...string) ([]byte, error)) (map[string]RuleCount, error) {
	dir := Dir(stateDir)
	for tries := 0; ; tries++ {
		c, before, err := readCounters(dir)
		if err != nil {
			return nil, err
		}
		live, err := liveCounters(ctx, run)
		if err != nil {
			return nil, err
		}
		_, after, err := readCounters(dir)
		if err != nil {
			return nil, err
		}
		if bytes.Equal(before, after) || tries == 2 {
			return c.view(live), nil
		}
	}
}
