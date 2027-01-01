package generation

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/andaru-project/andaru/internal/authz"
	"github.com/andaru-project/andaru/internal/kept"
	"github.com/andaru-project/andaru/internal/msg"
)

// Confirm makes a pending generation the one boot uses.
func (r Realizer) Confirm(ctx context.Context, id int) (result error) {
	unlock, err := r.lock()
	if err != nil {
		return err
	}
	defer unlock()
	authorization, err := r.authorization(ctx)
	if err != nil {
		return err
	}
	if authorization != nil {
		defer authorization.Close()
	}
	ctx, cancel := context.WithTimeout(ctx, verbLimit)
	defer cancel()
	p, err := readPointers(r.dir())
	if err != nil {
		return err
	}
	if !is(p.Pending, id) {
		return fmt.Errorf("confirm %d: %w", id, ErrWrongState)
	}
	g, err := read(r.dir(), id, p)
	if err != nil {
		return err
	}
	if g.State.State != Awaiting || !r.windowOpen(g.State) {
		err := fmt.Errorf("confirm %d: %w", id, ErrWrongState)
		// The transition the API staged for this confirmation goes with it, or it would block authorization.
		if pending, found, pendingErr := authorizationPending(authorization); pendingErr == nil && found && pending.GenerationID == id && pending.Phase == authz.TransitionConfirm {
			err = errors.Join(err, authorization.ClearPending(id, authz.TransitionConfirm))
		}
		return err
	}
	previousDigest, err := generationAuthorizationDigest(r.dir(), p, g.Previous)
	if err != nil {
		return err
	}
	if authorization != nil && g.AuthorizationDigest != previousDigest {
		if err = requireAuthorizationTransition(authorization, g, id, authz.TransitionConfirm); err != nil {
			return err
		}
		defer func() { result = errors.Join(result, authorization.ClearPending(id, authz.TransitionConfirm)) }()
	}
	if authorization != nil {
		authState, err := authorization.Read()
		if err != nil || authState.LiveDigest != g.AuthorizationDigest {
			return errors.Join(authz.ErrStateUnavailable, err)
		}
	}
	// Pointers first: once they name this generation a late timer and the next boot both keep it.
	// Live is set too: a kill during activation may have left it behind the files.
	// Last-known-good is what ran before this generation, which after a boot fallback is not the confirmed pointer.
	p.LastKnownGood, p.Confirmed, p.Pending, p.Live = g.Previous, &id, nil, &id
	if err := r.writePointers("confirm:pointers", p); err != nil {
		return err
	}
	if err := r.writeState("confirm:state", id, State{State: Confirmed, Previous: g.Previous}); err != nil {
		return err
	}
	r.copyKeptFirst(ctx, id, g.Seed)
	// The destination this generation replaced will not come back: its queue goes.
	for _, s := range syslogs {
		if err := r.clearSyslogState(slices.ContainsFunc(g.Files, func(f FileEntry) bool { return f.Path == s.conf }), s.conf, s.state, nil); err != nil {
			slog.Warn("remove rsyslog's stale state", "error", err)
		}
	}
	return nil
}

// copyKeptFirst copies the closure written beside this generation. A missing
// file is a generation without management or from before this copy existed.
// The install seed's apply counts as confirmed by an administrator (#465), so its LAN is the last LAN too, until one
// changes a setting: a factory reset before that comes back on it (#685).
func (r Realizer) copyKeptFirst(ctx context.Context, id int, seed bool) {
	raw, err := os.ReadFile(LANClosurePath(r.dir(), id))
	if err != nil {
		if !os.IsNotExist(err) {
			slog.Error("read the LAN closure", "error", err)
		}
		return
	}
	root := kept.Root
	if r.KeptRoot != "" {
		root = r.KeptRoot
	}
	if err = kept.CopyFirst(ctx, root, r.StateDir, raw); err != nil {
		slog.Error("copy the first LAN", "error", err)
	}
	if seed {
		if err = kept.CopyInstalled(ctx, root, r.StateDir, raw); err != nil {
			slog.Error("keep the installed LAN", "error", err)
		}
	}
}

// Boot puts the confirmed generation into /run before networkd starts. It renders nothing. What it cannot read or write
// beside the generations it reports, and goes on. A host on which it brings up neither a generation nor the kept LAN
// gets the bare filter.
func (r Realizer) Boot(ctx context.Context) error {
	// Before anything that may hang until the unit's time is over, a read too: DHCPv4 uses packet sockets that bypass the
	// filter, so only the catch-all keeps WAN from taking a lease from the factory network. A generation replaces it, and
	// a box that proves never set up loses it.
	down := r.place(nil, []placed{catchAll})
	r.applySafeModeOnBoot()
	// Before any .link file applies, what each Ethernet device runs is its driver's default. It runs before the lock,
	// which the disaster path never takes; the record is written atomically.
	// Short: the unit's 30s start limit must leave the restore its own restoreLimit.
	note, stop := context.WithTimeout(ctx, offloadRecordLimit)
	r.noteOffloadDefaults(note)
	stop()
	if _, statErr := os.Lstat(r.StateDir); os.IsNotExist(statErr) {
		return errors.Join(down, r.disasterBoot(ctx))
	}
	// Before the restore, as this helper may be ended at any step of it.
	dropped := errors.Join(down, authz.DropPending(r.StateDir))
	if _, statErr := os.Lstat(filepath.Join(r.dir(), "pointers.json")); os.IsNotExist(statErr) {
		return errors.Join(dropped, r.disasterBoot(ctx))
	}
	filtered, err := r.restore(ctx)
	if !filtered {
		// Here, not in restore: a restore that used up its time must not leave this none.
		if r.setUp() {
			err = errors.Join(err, r.place(nil, []placed{catchAll}), r.DenyAll(ctx)) // again: the first may have failed
		} else {
			err = errors.Join(err, r.factoryBoot(ctx))
		}
	}
	return errors.Join(dropped, err)
}

// restore puts the confirmed generation, or else the last-known-good one, into /run. It reports whether the host now
// runs that generation's filter, or runs a generation that has none.
func (r Realizer) restore(ctx context.Context) (filtered bool, result error) {
	var noted []error
	defer func() { result = errors.Join(append(noted, result)...) }()
	// Nothing else runs this early, so a lock that cannot be used is no reason to stay without a network. On a disk
	// mounted read-only, neither this one nor the authorization's can.
	if unlock, err := r.lock(); err != nil {
		noted = append(noted, err)
	} else {
		defer unlock()
	}
	authorization, err := r.authorization(ctx)
	if err != nil {
		noted = append(noted, err)
	}
	if authorization != nil {
		defer authorization.Close()
	}
	ctx, cancel := context.WithTimeout(ctx, restoreLimit)
	defer cancel()
	dir := r.dir()
	p, err := readPointers(dir)
	if err != nil {
		return false, err
	}
	if err := r.serviceDirs(); err != nil {
		slog.Error("create the service directories", "error", err)
	}
	var undone func() // records the unconfirmed generation as rolled back, once the pointers no longer name it
	writeLast := func() error {
		err := r.writePointers("boot:pointers", p)
		if err == nil && undone != nil {
			undone()
		}
		return err
	}
	if p.Pending != nil {
		// /run was emptied by the reboot, so an unconfirmed generation is already gone; only the record remains.
		id := *p.Pending
		g, err := read(dir, id, p)
		// Live as after any reboot: the engine takes the roles in force from it.
		p.Pending, p.Live = nil, p.Confirmed
		undone = func() {
			if err == nil {
				err = r.writeState("boot:state", id, State{State: RolledBack, Previous: g.Previous, Reason: msg.New(ReasonReboot)})
			}
			if err != nil {
				slog.Error("record the unconfirmed generation as rolled back", "generation", id, "error", err)
			}
		}
		if e := r.writePointers("boot:pointers-pending", p); e != nil {
			// They are written again below. While they still name the generation, its state must stay one that can be rolled
			// back.
			noted = append(noted, e)
		} else {
			undone()
			undone = nil
		}
	}
	if p.Confirmed == nil {
		p.Live = nil
		return false, errors.Join(advanceAuthorization(authorization, ""), writeLast())
	}
	var failures []error
	var listsFailed error
	for _, id := range []*int{p.Confirmed, p.LastKnownGood} {
		if id == nil {
			continue
		}
		g, err := read(dir, *id, p)
		var set []placed
		if err == nil {
			set, err = r.files(g)
		}
		if err != nil {
			failures = append(failures, err)
			continue
		}
		// The adapters get their names first, so everything after sees the final ones: udev may have named them
		// before the .link files existed, and they are down until networkd starts.
		links := slices.DeleteFunc(slices.Clone(set), func(f placed) bool { return !strings.HasSuffix(f.path, ".link") })
		if len(links) > 0 {
			if err := r.place(nil, links); err != nil {
				return false, err
			}
			for _, args := range [][]string{{"control", "--reload"}, {"trigger", "--settle", "--action=add", "--subsystem-match=net"}} {
				if _, err := r.Run(ctx, "/usr/bin/udevadm", args...); err != nil {
					slog.Error("apply the adapter names", "error", err)
				}
			}
		}
		// A candidate whose filter does not load is unusable: never its files without its filter.
		path, comment, ok, err := r.filter(g)
		if err == nil && ok {
			err = r.loadRestored(ctx, path, comment, bootListsLimit, &listsFailed)
		} else if err == nil {
			// An earlier candidate's filter may have half-loaded; this generation runs without one.
			err = r.dropFilter(ctx)
		}
		if err != nil {
			failures = append(failures, fmt.Errorf("generation %d: its packet filter does not load: %w", *id, err))
			// None of an unusable candidate's files may stay, its adapter names included.
			if err := r.place(links, nil); err != nil {
				failures = append(failures, err)
			}
			// udev applied the offloads those files set: the devices go back to their defaults.
			r.applyOffloads(ctx, nil)
			continue
		}
		r.renameMetrics(ctx, g, set)
		live, err := r.withLiveData(set)
		if err != nil {
			slog.Error("bring the platform document up to date", "error", err)
		}
		if err := r.place([]placed{catchAll}, live); err != nil {
			return ok, err // its filter stays, and the catch-all, for the ports whose files are missing
		}
		// udev set what the files declare; the rest as a verb would, LRO off included, before anything forwards.
		r.applyOffloads(ctx, set)
		if err := r.sessions(ctx, nil, set); err != nil {
			slog.Error("start the PPPoE sessions", "error", err)
		}
		if err := r.openvpn(ctx, nil, set); err != nil {
			slog.Error("start the OpenVPN instances", "error", err)
		}
		if err := r.bootIPsec(ctx, set); err != nil {
			slog.Error("start strongSwan", "error", err)
		}
		if err := r.bootUPnP(ctx, set); err != nil {
			slog.Error("start miniupnpd", "error", err)
		}
		if err := r.bootMetrics(ctx, set); err != nil {
			slog.Error("start the metrics listener and log forwarding", "error", err)
		}
		if err := r.journal(ctx, nil, set); err != nil {
			slog.Error("set the log retention", "error", err)
		}
		r.startRecursion(ctx, set)
		if err := r.bootPrefixes(); err != nil {
			slog.Error("fill the DHCPv6 subnets of delegated segments", "error", err)
		}
		if err = advanceAuthorization(authorization, g.AuthorizationDigest); err != nil {
			noted = append(noted, err)
		}
		p.Live = id
		if is(p.Confirmed, *id) {
			r.copyKeptFirst(ctx, *id, g.Seed) // a confirmation killed after its pointers did not
		}
		if len(failures) > 0 {
			slog.Error("boot fell back to an older generation", "generation", *id, "error", errors.Join(failures...))
		}
		return true, writeLast()
	}
	// No generation runs, so the pointers and the authorization say so.
	p.Live = nil
	failures = append(failures, errors.New("no generation is usable; the host has no managed interface"),
		advanceAuthorization(authorization, ""), writeLast())
	return false, errors.Join(failures...)
}
