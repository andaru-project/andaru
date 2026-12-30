package generation

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

const (
	// rsyslog's configuration, which forwards the journal to a syslog server, and the CA that checks it over TLS; its
	// unit's Andaru drop-in runs it on this file only while it exists.
	syslogConf = "/run/andaru-syslog/rsyslog.conf"
	syslogCA   = "/run/andaru-syslog/ca.crt"
	syslogUnit = "rsyslog.service"
	// The firewall log's: an rsyslog reads one journal, and that log has its own.
	syslogFirewallConf = "/run/andaru-syslog/firewall.conf"
	syslogFirewallUnit = "andaru-syslog@firewall.service"
	// The DNS log's, the same.
	syslogDNSConf = "/run/andaru-syslog/dns.conf"
	syslogDNSUnit = "andaru-syslog@dns.service"
	// syslogRestartPending says a CA was written but rsyslog not yet asked to restart on it.
	syslogRestartPending = "/run/andaru-syslog/.restart-pending"
	// syslogState holds imjournal's position in the journal and each destination's queue (forward-<digest>.*).
	syslogState         = "/var/lib/rsyslog/"
	syslogFirewallState = syslogState + "firewall/"
	syslogDNSState      = syslogState + "dns/"
)

// syslogs are the rsyslogs, each with the file it runs on and its state.
var syslogs = []struct{ unit, conf, state string }{
	{syslogUnit, syslogConf, syslogState},
	{syslogFirewallUnit, syslogFirewallConf, syslogFirewallState},
	{syslogDNSUnit, syslogDNSConf, syslogDNSState},
}

// isSyslogConf says whether path is the file one of the rsyslogs runs on.
func isSyslogConf(path string) bool {
	return slices.ContainsFunc(syslogs, func(s struct{ unit, conf, state string }) bool { return s.conf == path })
}

var syslogQueue = regexp.MustCompile(`queue\.filename="(forward-[0-9a-f]+)"`)

// syslog runs each rsyslog on the generation's configuration as metrics runs its units: restarted when a file changed
// or it is not active, stopped when forwarding is off. Stopped, it forgets its journal position, so forwarding enabled
// again starts at the journal's end rather than sending what was logged while it was off. Each destination has a queue
// of its own, so its entries never reach another server. The queue of the destination an apply replaces stays until
// Confirm, so a rollback finds the entries it still holds; other destinations' queues go. A rollback or a reset
// converges from what the box holds without its content, so it keeps only the queue of the destination it runs, if any.
// A changed configuration stops rsyslog before it starts again, so the old one has written its queue before the queue
// is kept or goes. Leftovers are only stale files: failing to remove them fails nothing.
func (r Realizer) syslog(ctx context.Context, from, to []placed) error {
	for _, s := range syslogs {
		next, want := find(to, s.conf)
		prev, had := find(from, s.conf)
		if !want && !had {
			continue
		}
		if want && had && placedDigest(prev) != placedDigest(next) {
			if _, err := r.Run(ctx, "/usr/bin/systemctl", "stop", s.unit); err != nil {
				return fmt.Errorf("stop %s: %w", s.unit, err)
			}
		}
		if err := r.runOn(ctx, s.unit, from, to, s.conf, syslogCA); err != nil {
			return err
		}
		if err := r.clearSyslogState(want, s.conf, s.state, prev.data); err != nil {
			slog.Warn("remove rsyslog's stale state", "error", err)
		}
	}
	return nil
}

// clearSyslogState removes from state the queues of destinations neither the rsyslog that runs on path nor the
// configuration replaced names and, when that rsyslog no longer runs, its journal position.
func (r Realizer) clearSyslogState(want bool, path, state string, replaced []byte) error {
	confs := [][]byte{replaced}
	if want {
		conf, err := os.ReadFile(r.Root + path)
		if err != nil {
			return err
		}
		confs = append(confs, conf)
	}
	var keep []string
	for _, conf := range confs {
		if m := syslogQueue.FindSubmatch(conf); m != nil {
			keep = append(keep, string(m[1])+".")
		}
	}
	kept := func(n string) bool {
		return slices.ContainsFunc(keep, func(k string) bool { return strings.HasPrefix(n, k) })
	}
	entries, err := os.ReadDir(r.Root + state)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	} else if err != nil {
		return err
	}
	var errs []error
	for _, e := range entries {
		n := e.Name()
		if !want && n == "imjournal.state" || strings.HasPrefix(n, "forward-") && !kept(n) {
			if err := os.Remove(filepath.Join(r.Root+state, n)); err != nil && !errors.Is(err, fs.ErrNotExist) {
				errs = append(errs, err)
			}
		}
	}
	return errors.Join(errs...)
}

// syncSyslogCA rewrites a TLS forwarding's CA when it changed and restarts the rsyslogs, which read it only as they
// start. A live generation that forwards without a chosen CA has no file to rewrite. A marker written before the CA
// keeps the restart due until it is asked for, so a failed request is retried though the file already matches.
func (r Realizer) syncSyslogCA(ctx context.Context, ca string) error {
	if ca == "" {
		return nil
	}
	if _, err := os.Lstat(r.Root + syslogCA); errors.Is(err, fs.ErrNotExist) {
		return nil
	} else if err != nil {
		return err
	}
	_, pendingErr := os.Lstat(r.Root + syslogRestartPending)
	same := sameRegularFile(r.Root+syslogCA, []byte(ca), 0o644)
	if same && pendingErr != nil {
		return nil
	}
	if !same {
		if err := writeAtomic(r.Root+syslogRestartPending, []byte("1\n"), 0o600); err != nil {
			return fmt.Errorf("mark rsyslog's restart pending: %w", err)
		}
		if err := writeAtomic(r.Root+syslogCA, []byte(ca), 0o644); err != nil {
			return fmt.Errorf("place the log forwarding's CA: %w", err)
		}
	}
	// try-restart leaves a stopped rsyslog stopped: it reads the file when it next starts.
	if _, err := r.Run(ctx, "/usr/bin/systemctl", "try-restart", "--no-block", syslogUnit, syslogFirewallUnit, syslogDNSUnit); err != nil {
		return fmt.Errorf("restart rsyslog: %w", err)
	}
	return os.Remove(r.Root + syslogRestartPending)
}
