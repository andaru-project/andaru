package generation

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/andaru-project/andaru/internal/pfblockerng"
)

const (
	coreUnit = "pfblockerng-core.service"
	// OutpostUnit runs the part of pfBlockerNG that changes the packet filter's sets.
	OutpostUnit = "pfblockerng-outpost.service"
	// outpostSocket takes Core's jobs, one message each.
	outpostSocket = "/run/pfblockerng-outpost/jobs.sock"
	coreGroup     = "pfb-core"
)

// pfblockerngStep runs a step of pfBlockerNG's, whose fault fails an apply but no restore: that would lose the configuration
// that ran for an older one, and a long wait would leave the add-ons' check no time. systemd goes on with a restart or a stop
// that it took and nobody waits for, and the engine tells Core of its settings until it takes them.
// shortcut: a stop that never reaches systemd leaves both units running without a file until lists are on again or a reboot;
// have an apply without lists stop them when that is seen to happen.
func (r Realizer) pfblockerngStep(ctx context.Context, step func(context.Context) error) error {
	if !r.restoring {
		return step(ctx)
	}
	ctx, cancel := context.WithTimeout(ctx, restorePfBlockerNG)
	defer cancel()
	if err := step(ctx); err != nil {
		slog.Warn("a generation is restored despite a fault of pfBlockerNG", "error", err)
	}
	return nil
}

// stopPfBlockerNG stops Core and its Outpost when to has no settings file. It comes before the file goes: systemd does
// not look at the units' condition again when it restarts a program that ended.
func (r Realizer) stopPfBlockerNG(ctx context.Context, from, to []placed) error {
	if !has(from, pfblockerng.SettingsFile) || has(to, pfblockerng.SettingsFile) {
		return nil
	}
	if _, err := r.Run(ctx, "/usr/bin/systemctl", "stop", coreUnit, OutpostUnit); err != nil {
		return fmt.Errorf("stop pfBlockerNG: %w", err)
	}
	return nil
}

// pfblockerng has Core and its Outpost run on the settings file: started when one does not run, and told of the file when
// that changed. Their programs change with the image alone, which is another boot. A Core that does not answer, or does not
// take the file, fails the apply.
func (r Realizer) pfblockerng(ctx context.Context, from, to []placed) error {
	next, ok := find(to, pfblockerng.SettingsFile)
	if !ok {
		return nil
	}
	prev, had := find(from, pfblockerng.SettingsFile)
	same := had && placedDigest(prev) != "" && placedDigest(prev) == placedDigest(next)
	if !r.runs(ctx, OutpostUnit) || !r.runs(ctx, coreUnit) {
		if _, err := r.Run(ctx, "/usr/bin/systemctl", "restart", OutpostUnit, coreUnit); err != nil {
			return fmt.Errorf("start pfBlockerNG: %w", err)
		}
	} else if same {
		return nil
	}
	core := pfblockerng.Client{Socket: r.Root + pfblockerng.CoreSocket}
	if err := r.waitFor(ctx, r.outpostListens); err != nil {
		return fmt.Errorf("pfBlockerNG's Outpost is not ready: %w", err)
	}
	if err := r.waitFor(ctx, func() error {
		ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
		defer cancel()
		return core.Version(ctx)
	}); err != nil {
		return fmt.Errorf("pfBlockerNG's Core is not answering: %w", err)
	}
	// One just started has read the file; being told again changes nothing.
	if err := core.SettingsChanged(ctx); err != nil {
		return fmt.Errorf("pfBlockerNG's Core does not take its settings: %w", err)
	}
	return nil
}

// outpostListens asks the kernel whether the Outpost's socket takes connections. It makes none: the Outpost talks to Core's
// user only, and logs any other's as refused. The socket's file says nothing, as one that was killed leaves it behind.
func (r Realizer) outpostListens() error {
	const acceptsConnections = "00010000" // __SO_ACCEPTCON, of a socket that listens
	raw, err := os.ReadFile(r.Root + "/proc/net/unix")
	if err != nil {
		return err
	}
	for line := range strings.Lines(string(raw)) {
		// Num RefCount Protocol Flags Type St Inode Path
		f := strings.Fields(line)
		if len(f) != 8 {
			continue
		}
		if flags, path := f[3], f[7]; flags == acceptsConnections && path == outpostSocket {
			return nil
		}
	}
	return errors.New("nothing listens on " + outpostSocket)
}

// PfBlockerNGNotRunning lists the units of Core and its Outpost that systemd does not report running, none while there is no
// settings file under root.
func PfBlockerNGNotRunning(ctx context.Context, root string, run func(ctx context.Context, name string, args ...string) ([]byte, error)) (down []string, err error) {
	if _, err := os.Stat(root + pfblockerng.SettingsFile); errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	} else if err != nil {
		return nil, err
	}
	for _, unit := range []string{coreUnit, OutpostUnit} {
		ok, err := unitRunning(ctx, run, unit)
		if err != nil {
			return down, fmt.Errorf("ask systemd about %s: %w", unit, err)
		} else if !ok {
			down = append(down, unit)
		}
	}
	return down, nil
}

// keepToken is target with the token that the box's settings file has beside target's very settings: an apply that changes
// nothing of them leaves the file, and so Core, alone.
func keepToken(held, target []placed) []placed {
	i := slices.IndexFunc(target, func(f placed) bool { return f.path == pfblockerng.SettingsFile })
	on, ok := find(held, pfblockerng.SettingsFile)
	if i < 0 || !ok {
		return target
	}
	next := target[i]
	var err error
	if next.data, err = pfblockerng.WithToken(next.data); err != nil {
		return target
	}
	next.sha256 = ""
	if placedDigest(next) != placedDigest(on) {
		return target
	}
	target = slices.Clone(target)
	target[i] = next
	return target
}

// FollowLists writes the pending token into the settings file of generation id, by which Core puts the settings into effect
// in an Update. It does nothing unless the generation runs and none awaits its confirmation: the lists never follow settings
// that are taken back, whose sets no rollback restores. The generation's own file has no token, so a rollback, a boot and each
// apply that changes the settings place it without one.
func (r Realizer) FollowLists(ctx context.Context, id int) error {
	unlock, err := r.lock()
	if err != nil {
		return err
	}
	defer unlock()
	p, err := readPointers(r.dir())
	if err != nil || p.Pending != nil || !is(p.Live, id) {
		return err
	}
	g, err := read(r.dir(), id, p)
	if err != nil {
		return err
	}
	set, err := r.files(g)
	if err != nil {
		return err
	}
	f, ok := find(set, pfblockerng.SettingsFile)
	if !ok {
		return nil
	}
	if f.data, err = pfblockerng.WithToken(f.data); err != nil {
		return err
	}
	return r.place(nil, []placed{f})
}
