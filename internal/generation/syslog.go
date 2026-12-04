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
	"strings"
)

const (
	// rsyslog's configuration, which forwards the journal to a syslog server, and the CA that checks it over TLS; its
	// unit's Andaru drop-in runs it on this file only while it exists.
	syslogConf = "/run/andaru-syslog/rsyslog.conf"
	syslogCA   = "/run/andaru-syslog/ca.crt"
	syslogUnit = "rsyslog.service"
	// syslogRestartPending says a CA was written but rsyslog not yet asked to restart on it.
	syslogRestartPending = "/run/andaru-syslog/.restart-pending"
	// syslogState holds imjournal's position in the journal and each destination's queue (forward-<digest>.*).
	syslogState = "/var/lib/rsyslog/"
)

var syslogQueue = regexp.MustCompile(`queue\.filename="(forward-[0-9a-f]+)"`)

// syslog runs rsyslog on the generation's configuration as metrics runs its units: restarted when a file changed or it
// is not active, stopped when forwarding is off. Stopped, it forgets its journal position, so forwarding enabled again
// starts at the journal's end rather than sending what was logged while it was off; the queues of destinations it no
// longer sends to go, so their entries never reach another server. A changed configuration stops rsyslog before it
// starts again, so the old one has written its queue before the queue goes. Leftovers are only stale files: failing to
// remove them fails nothing.
func (r Realizer) syslog(ctx context.Context, from, to []placed) error {
	next, want := find(to, syslogConf)
	prev, had := find(from, syslogConf)
	if !want && !had {
		return nil
	}
	if want && had && placedDigest(prev) != placedDigest(next) {
		if _, err := r.Run(ctx, "/usr/bin/systemctl", "stop", syslogUnit); err != nil {
			return fmt.Errorf("stop %s: %w", syslogUnit, err)
		}
	}
	if err := r.runOn(ctx, syslogUnit, from, to, syslogConf, syslogCA); err != nil {
		return err
	}
	if err := r.clearSyslogState(want); err != nil {
		slog.Warn("remove rsyslog's stale state", "error", err)
	}
	return nil
}

// clearSyslogState removes the queues of destinations rsyslog no longer sends to and, when it no longer runs, its
// journal position.
func (r Realizer) clearSyslogState(want bool) error {
	keep := ""
	if want {
		conf, err := os.ReadFile(r.Root + syslogConf)
		if err != nil {
			return err
		}
		if m := syslogQueue.FindSubmatch(conf); m != nil {
			keep = string(m[1]) + "."
		}
	}
	entries, err := os.ReadDir(r.Root + syslogState)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	} else if err != nil {
		return err
	}
	var errs []error
	for _, e := range entries {
		n := e.Name()
		if !want && n == "imjournal.state" || strings.HasPrefix(n, "forward-") && (keep == "" || !strings.HasPrefix(n, keep)) {
			if err := os.Remove(filepath.Join(r.Root+syslogState, n)); err != nil && !errors.Is(err, fs.ErrNotExist) {
				errs = append(errs, err)
			}
		}
	}
	return errors.Join(errs...)
}

// syncSyslogCA rewrites a TLS forwarding's CA when it changed and restarts rsyslog, which reads it only as it starts.
// A live generation that forwards without a chosen CA has no file to rewrite. A marker written before the CA keeps the
// restart due until it is asked for, so a failed request is retried though the file already matches.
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
	if _, err := r.Run(ctx, "/usr/bin/systemctl", "try-restart", "--no-block", syslogUnit); err != nil {
		return fmt.Errorf("restart %s: %w", syslogUnit, err)
	}
	return os.Remove(r.Root + syslogRestartPending)
}
