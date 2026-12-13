package generation

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"slices"
	"strings"
)

// A PPPoE session is pppd's options under pppDir and a unit that runs pppd on them. The directory carries pppd's
// SELinux type, so pppd may read what Andaru writes there.
const (
	pppDir        = "/run/andaru-ppp/"
	pppUnitPrefix = "/run/systemd/system/andaru-pppoe-"
)

// pppSessions lists the PPPoE sessions a set carries, by interface name.
func pppSessions(set []placed) []string {
	var names []string
	for _, f := range set {
		if pppUnit.MatchString(f.path) {
			names = append(names, strings.TrimSuffix(strings.TrimPrefix(f.path, pppUnitPrefix), ".service"))
		}
	}
	return names
}

// pppIPv4 lists the PPPoE sessions of a set that negotiate IPv4: one rendered with noip gets no IPv4 address or
// route (#603).
func pppIPv4(set []placed) []string {
	var names []string
	for _, f := range set {
		if pppOptions.MatchString(f.path) && !slices.Contains(strings.Split(string(f.data), "\n"), "noip") {
			names = append(names, strings.TrimSuffix(strings.TrimPrefix(f.path, pppDir), ".options"))
		}
	}
	return names
}

// pppParents lists the interfaces a set's PPPoE sessions run over.
func pppParents(set []placed) []string {
	var names []string
	for _, f := range set {
		if pppOptions.MatchString(f.path) {
			for line := range strings.SplitSeq(string(f.data), "\n") {
				if name, ok := strings.CutPrefix(line, "nic-"); ok {
					names = append(names, name)
				}
			}
		}
	}
	return names
}

func pppUnitName(name string) string { return "andaru-pppoe-" + name + ".service" }

// pppStamp is where Andaru records what a session's pppd was last started on.
func pppStamp(name string) string { return pppDir + name + ".started" }

// pppSum digests a session's unit and options as they are on disk now.
func (r Realizer) pppSum(name string) (string, error) {
	h := sha256.New()
	for _, path := range []string{pppUnitPrefix + name + ".service", pppDir + name + ".options"} {
		data, err := os.ReadFile(r.Root + path)
		if err != nil {
			return "", err
		}
		h.Write(data)
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// stopUnit stops a systemd unit, ignoring units systemd does not know (LoadState=not-found).
func (r Realizer) stopUnit(ctx context.Context, unit string) error {
	_, err := r.Run(ctx, "/usr/bin/systemctl", "stop", unit)
	if err == nil {
		return nil
	}
	// A unit systemd does not know, as after a reload once its file is gone, is not running either.
	if state, showErr := r.Run(ctx, "/usr/bin/systemctl", "show", "-p", "LoadState", "--value", unit); showErr == nil && strings.TrimSpace(string(state)) == "not-found" {
		return nil
	}
	return err
}

// sessions stops the PPPoE sessions the new set dropped and starts the ones it carries. pppd reads its options only
// when it starts, so a running session is restarted only when its unit or options changed since Andaru started it:
// a redial drops every connection through it and may change the public address.
func (r Realizer) sessions(ctx context.Context, from, to []placed) error {
	return r.cycleUnits(ctx, pppSessions(from), pppSessions(to), pppUnitName, pppStamp, r.pppSum, "PPPoE session")
}

// cycleUnits stops the units of had that has dropped and starts those of has. A running unit is restarted only when
// sum, its files' digest, changed since Andaru started it, as its stamp records. A restart stops the old daemon first
// and waits for it, so verification cannot mistake the old one for the new; starts do not wait for the daemon to come
// up, and verification decides whether it had to.
func (r Realizer) cycleUnits(ctx context.Context, had, has []string, unit, stamp func(string) string, sum func(string) (string, error), what string) error {
	if len(had) == 0 && len(has) == 0 {
		return nil
	}
	stop := func(name string) error {
		if err := r.stopUnit(ctx, unit(name)); err != nil {
			return fmt.Errorf("stop the %s %s: %w", what, unit(name), err)
		}
		return nil
	}
	for _, name := range had {
		if slices.Contains(has, name) {
			continue
		}
		// systemd keeps a unit loaded after its file is gone, until the reload below.
		if err := stop(name); err != nil {
			return err
		}
		if err := os.Remove(r.Root + stamp(name)); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
	}
	if _, err := r.Run(ctx, "/usr/bin/systemctl", "daemon-reload"); err != nil {
		return fmt.Errorf("load the %s units: %w", what, err)
	}
	for _, name := range has {
		digest, err := sum(name)
		if err != nil {
			return err
		}
		// Unchanged, a running unit stays up and a stopped or failed one is started again.
		if started, err := os.ReadFile(r.Root + stamp(name)); err != nil || string(started) != digest {
			// Gone first: interrupted before the new stamp, the unit may run either file, and the next converge restarts it.
			if err := os.Remove(r.Root + stamp(name)); err != nil && !errors.Is(err, fs.ErrNotExist) {
				return err
			}
			if err := stop(name); err != nil {
				return err
			}
		}
		if _, err := r.Run(ctx, "/usr/bin/systemctl", "start", "--no-block", unit(name)); err != nil {
			return fmt.Errorf("start the %s %s: %w", what, unit(name), err)
		}
		if err := writeAtomic(r.Root+stamp(name), []byte(digest), 0o600); err != nil {
			return err
		}
	}
	return nil
}

// pppNetwork reports a .network file for a PPPoE interface, which exists only while its session is up.
func pppNetwork(data []byte) bool {
	return strings.Contains(string(data), "\nType=ppp\n")
}
