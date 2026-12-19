package reset

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"syscall"
	"time"

	"github.com/andaru-project/andaru/internal/audit"
	"github.com/andaru-project/andaru/internal/authz"
	"github.com/andaru-project/andaru/internal/config"
	"github.com/andaru-project/andaru/internal/generation"
	"github.com/andaru-project/andaru/internal/identity"
	"github.com/andaru-project/andaru/internal/kept"
)

// Env is everything a reset touches. Production builds it in cmd/andaru.
type Env struct {
	StateDir string // /var/lib/andaru, the wiped tree
	Dir      string // the journal directory, Dir in production
	KeptRoot string // "" uses kept.Root
	// SyncDir is the settings repository's tree, /var/lib/andaru-sync: its repo/ and in/ are emptied with the state
	// and kept as tmpfiles.d made them. "" has none.
	SyncDir string
	// SyncCache is andaru-outbound's clone of the local repository, /var/cache/andaru-outbound/sync: emptied with the
	// state, so outbound never pushes the old settings again. "" has none.
	SyncCache string
	// LogRoot is the root directory whose logs are deleted with the state, / in production. "" deletes none.
	LogRoot  string
	Realizer generation.Realizer
	Run      func(ctx context.Context, name string, args ...string) ([]byte, error)
	// Apply applies a saved version through the engine and confirms it; true when it came up and was confirmed.
	Apply func(ctx context.Context, savedVersion string) (bool, error)
	// ConsolePassword gives the OS account admin a password hash (identity.ConsoleHash).
	ConsolePassword func(ctx context.Context, hash []byte) error
	// failAt lets tests stop the reset before a named step, as a crash would.
	failAt func(step string) error
}

func (e Env) at(step string) error {
	if e.failAt != nil {
		return e.failAt(step)
	}
	return nil
}

var root = authz.Actor{Kind: authz.ActorSystem, ID: "root"}

// ErrBusy marks a refusal that passes: a reset, an apply or realization work is in progress.
var ErrBusy = errors.New("busy")

// ExitBusy is andaru realize factory-reset-plan's exit status for ErrBusy (EX_TEMPFAIL).
const ExitBusy = 75

type busyError struct{ error }

func (busyError) Is(target error) bool { return target == ErrBusy }

func busy(err error) error { return busyError{err} }

// Plan checks that a reset may start, then writes the marker and the planned journal. It stops and deletes nothing.
// A refusal that a later retry may pass is ErrBusy. The caller checked dhcp against the kept copy (config.CheckKeptDHCP).
func Plan(ctx context.Context, e Env, admin identity.AdminHashes, dhcp config.ManagementDHCP, backup, reboot bool, by Starter) (Operation, error) {
	if !admin.Valid() {
		return Operation{}, errors.New("the reset needs the new admin password's hashes")
	}
	if err := privateDir(e.Dir); err != nil {
		return Operation{}, err
	}
	fence, err := lockFile(filepath.Join(e.Dir, "lock"))
	if err != nil {
		err = fmt.Errorf("a factory reset is running: %w", err)
		if errors.Is(err, syscall.EWOULDBLOCK) {
			err = busy(err)
		}
		return Operation{}, err
	}
	defer fence.Close()
	if _, err := readJournal(e.Dir); err == nil {
		return Operation{}, busy(errors.New("a factory reset is already in progress; see andaru ctl factory-reset status"))
	} else if !errors.Is(err, os.ErrNotExist) {
		return Operation{}, err
	}
	if err := check(ctx, e); err != nil {
		return Operation{}, err
	}
	id := make([]byte, 16)
	if _, err := rand.Read(id); err != nil {
		return Operation{}, err
	}
	op := Operation{ID: hex.EncodeToString(id), Phase: Planned, Admin: admin, DHCP: dhcp, Backup: backup, Reboot: reboot, Started: time.Now().UTC(), StartedBy: by}
	// The marker goes first: a crash before the journal leaves only a stale marker, which the next plan replaces.
	if err := writeMarker(e.StateDir, op.ID); err != nil {
		return Operation{}, err
	}
	if err := e.at("plan:journal"); err != nil {
		return Operation{}, err
	}
	return op, writeJournal(e.Dir, op)
}

func check(ctx context.Context, e Env) error {
	if !kept.LiveTreeUsable(e.StateDir) {
		return fmt.Errorf("%s holds no Andaru state; is its mount missing?", e.StateDir)
	}
	return checkIdle(ctx, e.Run, e.StateDir)
}

// planWait bounds how long a planned reset waits for work that started after its plan, such as a status job the
// engine ran or an apply, before it gives up.
const planWait = time.Minute

// waitIdle checks that a planned reset may go on, waiting up to planWait while the check finds work in progress.
func waitIdle(ctx context.Context, e Env) error {
	// The checks themselves run under the deadline too, so a slow one cannot carry the wait past it.
	waitCtx, cancel := context.WithTimeout(ctx, planWait)
	defer cancel()
	for {
		err := check(waitCtx, e)
		if waitCtx.Err() != nil {
			if ctx.Err() != nil {
				return errors.Join(err, ctx.Err())
			}
			return errors.Join(ErrBusy, err)
		}
		if !errors.Is(err, ErrBusy) {
			return err
		}
		select {
		case <-waitCtx.Done():
		case <-time.After(250 * time.Millisecond):
		}
	}
}

var errInvalidAdmin = errors.New("the reset journal's administrator password hashes are not valid")

// Abort drops a reset that has not stopped anything yet.
func Abort(e Env) error {
	fence, err := lockFile(filepath.Join(e.Dir, "lock"))
	if err != nil {
		return fmt.Errorf("the factory reset is running; it can no longer be aborted: %w", err)
	}
	defer fence.Close()
	op, err := readJournal(e.Dir)
	if err != nil {
		return err
	}
	if op.Phase != Planned || op.Stopping {
		return fmt.Errorf("the reset is at %s and has begun stopping Andaru; it can no longer be aborted; resume it with: systemctl start andaru-factory-reset.service", op.Phase)
	}
	return drop(e)
}

// drop deletes the journal before the marker, so a crash between them leaves no journal without its marker.
func drop(e Env) error {
	if err := removeJournal(e.Dir); err != nil {
		return err
	}
	if err := e.at("drop:marker"); err != nil {
		return err
	}
	return removeMarker(e.StateDir)
}

// Resume runs the journaled reset from its phase to the end. The reset unit calls it, at the start and after a boot.
func Resume(ctx context.Context, e Env) (Operation, error) {
	if err := privateDir(e.Dir); err != nil {
		return Operation{}, err
	}
	fence, err := lockFile(filepath.Join(e.Dir, "lock"))
	if err != nil {
		return Operation{}, fmt.Errorf("another reset is running: %w", err)
	}
	defer fence.Close()
	op, err := readJournal(e.Dir)
	if err != nil {
		return Operation{}, err
	}
	// Before anything is wiped: a reset that cannot give admin its password must not go on (#538). Abort still
	// reads such a journal, so a planned reset can be dropped.
	if !op.Admin.Valid() {
		return op, errInvalidAdmin
	}
	if err = checkMarker(e.StateDir, op.ID); err != nil {
		return op, err
	}
	// A teardown that began left the host behind deny-all; after a boot or a crash it must be there before anything goes on.
	if (op.Phase == TornDown || op.Phase == Wiped) && op.Ownership.Live {
		if err := e.Realizer.DenyAll(ctx); err != nil {
			return op, fmt.Errorf("load the deny-all filter: %w", err)
		}
	}
	// entered is the phase this run moved into; a phase found in the journal was interrupted.
	var entered Phase
	advance := func(p Phase) error {
		if err := e.at(string(p)); err != nil {
			return err
		}
		op.Phase, entered = p, p
		return writeJournal(e.Dir, op)
	}
	for {
		switch op.Phase {
		case Planned:
			if op.Released {
				return op, e.release(ctx, op, errors.New("the factory reset was given up; its units are being restarted"))
			}
			if !op.Stopping {
				if err := waitIdle(ctx, e); err != nil {
					return op, errors.Join(err, drop(e))
				}
				// Sampled and journaled before the first stop, so a retry restarts what ran before, not what is left.
				for _, unit := range writerUnits() {
					if _, err := e.Run(ctx, "systemctl", "is-active", "--quiet", unit); err == nil {
						op.Units = append(op.Units, unit)
					}
				}
				op.Stopping = true
				if err := writeJournal(e.Dir, op); err != nil {
					return op, err
				}
			}
			if err := stopWriters(ctx, e.Run); err != nil {
				return op, err
			}
			// An apply that went pending while the units stopped must be confirmed or rolled back by its owner.
			if err := check(ctx, e); err != nil {
				op.Released = true
				if werr := writeJournal(e.Dir, op); werr != nil {
					return op, errors.Join(err, werr)
				}
				return op, e.release(ctx, op, err)
			}
			if op.Ownership, err = e.Realizer.ReadOwnership(); err != nil {
				// Teardown has not begun, so the reset is given up the way a failed check gives it up.
				op.Released = true
				if werr := writeJournal(e.Dir, op); werr != nil {
					return op, errors.Join(err, werr)
				}
				return op, e.release(ctx, op, err)
			}
			op.OwnershipKnown = true
			err = advance(Stopped)
		case Stopped:
			if err = stopWriters(ctx, e.Run); err == nil {
				err = e.Realizer.Teardown(ctx)
			}
			if err == nil {
				err = advance(TornDown)
			}
		case TornDown:
			if err = stopWriters(ctx, e.Run); err == nil {
				err = wipe(e.StateDir, MarkerName, func() error { return e.at("wipe:entry") })
			}
			if err == nil {
				err = e.wipeSync()
			}
			if err == nil {
				err = e.at("logs")
			}
			// Last, so a wipe that fails leaves the logs that say why.
			if err == nil {
				err = e.clearLogs(ctx)
			}
			if err == nil {
				err = advance(Wiped)
			}
		case Wiped:
			// Fresh stores are all or nothing: whatever an interrupted attempt left goes first.
			if err = wipe(e.StateDir, MarkerName, nil); err == nil {
				err = e.fresh(ctx, op)
			}
			if err == nil {
				err = advance(Fresh)
			}
		case Fresh:
			switch {
			case !op.Ownership.Live:
				// Andaru never ran this host's networking, so there is none of its own to bring up.
				err = advance(Up)
			default:
				err = advance(ApplyingLastLAN)
			}
		case ApplyingLastLAN:
			if entered == op.Phase {
				if err = e.at("apply:last-lan"); err != nil {
					return op, err
				}
			}
			switch {
			case e.confirmedLive():
				err = advance(Up)
			case entered == op.Phase && e.applyLastLAN(ctx, op.DHCP):
				err = advance(Up)
			default:
				// A copy that did not come up, or whose attempt a crash interrupted, is not tried again. An apply it
				// left pending would refuse the next one, so it is rolled back first; until then the phase stays.
				if err = e.rollbackPending(ctx); err == nil {
					err = advance(ConsoleRequired)
				}
			}
		case Up, ConsoleRequired:
			return op, e.finish(ctx, op)
		}
		if err != nil {
			return op, err
		}
	}
}

// fresh writes the new tree: the ownership record, empty configuration, the admin account and the first audit event.
func (e Env) fresh(ctx context.Context, op Operation) error {
	if err := e.Realizer.WriteOwnership(op.Ownership); err != nil {
		return err
	}
	// The stores refuse -wal and -shm other than 0600, and their connections make them with the umask's mode. A reset
	// may run from a shell, so the store steps run under the unit's UMask=0077; the Realizer's do not.
	defer syscall.Umask(syscall.Umask(0o077))
	cs, err := config.Open(ctx, e.StateDir)
	if err != nil {
		return err
	}
	if err = cs.Close(); err != nil {
		return err
	}
	ids, err := identity.Open(ctx, e.StateDir)
	if err != nil {
		return err
	}
	_, _, _, err = ids.ResetAdminPassword(ctx, op.Admin)
	if err = errors.Join(err, ids.Close()); err != nil {
		return err
	}
	// The console's admin follows the web's (#535). A failure keeps its old password, which still logs in, so the
	// reset goes on: the next password change sets it again.
	if err = e.ConsolePassword(ctx, op.Admin.Console); err != nil {
		slog.Error("the console account admin keeps its old password", "error", err)
	}
	if err = e.at("fresh:audit"); err != nil {
		return err
	}
	audits, err := audit.Open(ctx, e.StateDir)
	if err != nil {
		return err
	}
	// Recorded at the reset's start, so the store's first event is the one the old store lost with the wipe.
	if _, err := audits.Append(ctx, audit.Event{
		At: op.Started, Actor: op.StartedBy.Actor, Source: op.StartedBy.Source, Action: audit.ActionFactoryResetStarted,
		Result: audit.ResultSuccess, Category: audit.CategoryProtected,
	}); err != nil {
		// The journal goes with the reset; the system log keeps who started it.
		slog.Error("record who started the factory reset", "error", err, "actor_kind", op.StartedBy.Actor.Kind, "actor_id", op.StartedBy.Actor.ID, "source", op.StartedBy.Source)
	}
	reason := audit.ReasonFactoryResetBackupSkipped
	if op.Backup {
		reason = audit.ReasonFactoryResetBackupWritten
	}
	// A safety event: its receipt is written even when the database refuses it, and the reset goes on either way.
	if err := audits.AppendSafety(ctx, audit.Event{
		Actor: root, Source: "local", Action: audit.ActionRecoveryCompleted, Result: audit.ResultRecovered,
		Category: audit.CategoryProtected, Metadata: map[string]string{audit.MetadataReasonCode: reason},
	}); err != nil {
		slog.Error("record the factory reset", "error", err)
	}
	return audits.Close()
}

// wipeSync empties the settings repository's local repository and inbox, and outbound's clone: their commits are the
// old settings.
func (e Env) wipeSync() error {
	var dirs []string
	if e.SyncDir != "" {
		dirs = append(dirs, filepath.Join(e.SyncDir, "repo"), filepath.Join(e.SyncDir, "in"))
	}
	if e.SyncCache != "" {
		dirs = append(dirs, e.SyncCache)
	}
	for _, dir := range dirs {
		if err := wipe(dir, "", nil); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	return nil
}

// LastLAN reads the kept management settings a reset brings the box back on (last-lan/).
func (e Env) LastLAN() ([]byte, error) {
	var store *kept.Store
	var err error
	if e.KeptRoot == "" {
		store, err = kept.Open(e.StateDir)
	} else {
		store, err = kept.OpenIn(e.KeptRoot, e.StateDir)
	}
	if err != nil {
		return nil, err
	}
	return store.Read("last-lan")
}

// applyLastLAN saves the kept management settings (last-lan/), with the DHCP server dhcp chooses, as the next saved
// version and has the engine apply and confirm them.
func (e Env) applyLastLAN(ctx context.Context, dhcp config.ManagementDHCP) bool {
	err := func() error {
		body, err := e.LastLAN()
		if err != nil {
			return err
		}
		// A range checked against a copy that changed since (an apply confirmed while the console asked) no longer
		// fits: the LAN comes back without a DHCP server rather than not at all.
		if err = config.CheckKeptDHCP(body, dhcp); err != nil {
			slog.Error("factory reset: the DHCP range chosen does not fit the kept LAN; it comes back without DHCP", "error", err)
			dhcp = config.ManagementDHCP{}
		}
		docs, err := config.KeptDeclaration(body, dhcp)
		if err != nil {
			return err
		}
		// The store takes the engine's lock, so the engine is stopped while the copy is saved.
		if _, err = e.Run(ctx, "systemctl", "stop", "andaru-engine.service"); err != nil {
			return err
		}
		var saved config.RestoreResult
		if err = func() error {
			defer syscall.Umask(syscall.Umask(0o077)) // as in fresh
			cs, err := config.Open(ctx, e.StateDir)
			if err != nil {
				return err
			}
			head, err := cs.Export(ctx, "", false)
			if err == nil {
				saved, err = cs.Restore(ctx, root, head.SavedVersion, docs)
			}
			return errors.Join(err, cs.Close())
		}(); err != nil {
			return err
		}
		if err = e.startEngine(ctx); err != nil {
			return err
		}
		up, err := e.Apply(ctx, string(saved.SavedVersion))
		if err == nil && !up {
			err = errors.New("the apply did not come up")
		}
		return err
	}()
	if err != nil {
		slog.Error("factory reset: kept copy not applied", "copy", "last-lan", "error", err)
	}
	// The engine may have confirmed although its answer was lost: the pointers decide.
	return e.confirmedLive()
}

func (e Env) confirmedLive() bool {
	p, _, err := generation.List(generation.Dir(e.StateDir))
	return err == nil && p.Confirmed != nil && p.Live != nil && *p.Confirmed == *p.Live
}

func (e Env) rollbackPending(ctx context.Context) error {
	p, _, err := generation.List(generation.Dir(e.StateDir))
	if err == nil && p.Pending != nil {
		err = e.Realizer.Rollback(ctx, *p.Pending, "factory-reset")
	}
	if err != nil {
		return fmt.Errorf("roll back the unconfirmed apply: %w", err)
	}
	return nil
}

func (e Env) startEngine(ctx context.Context) error {
	if _, err := e.Run(ctx, "systemctl", "reset-failed", "andaru-engine.service"); err != nil {
		slog.Warn("reset the engine unit", "error", err)
	}
	_, err := e.Run(ctx, "systemctl", "start", "andaru-engine.service")
	return err
}

// finish starts Andaru's units on the fresh state, drops the journal and the marker, and reboots when asked.
func (e Env) finish(ctx context.Context, op Operation) error {
	// The journal stays until the filter and every unit are right, so the unit can retry the end alone.
	if op.Phase == ConsoleRequired && !e.confirmedLive() {
		// Nothing came up: nothing but the console may reach the host.
		if err := e.Realizer.DenyAll(ctx); err != nil {
			return fmt.Errorf("load the deny-all filter: %w", err)
		}
	}
	if err := e.startUnits(ctx, op); err != nil {
		return err
	}
	var failures []error
	if err := e.at("finish:drop"); err != nil {
		return err
	}
	if err := drop(e); err != nil {
		return errors.Join(append(failures, err)...)
	}
	if op.Reboot {
		if _, err := e.Run(ctx, "systemctl", "reboot"); err != nil {
			failures = append(failures, err)
		}
	}
	if op.Phase == ConsoleRequired {
		failures = append(failures, errors.New("CONSOLE_REQUIRED: the last LAN did not come up; log in at the console as admin"))
	}
	return errors.Join(failures...)
}

// release ends a reset given up after its stop: with the fence down, the units start again, and only once they
// all run is the journal dropped; until then a retry starts them again.
func (e Env) release(ctx context.Context, op Operation, cause error) error {
	if err := e.startUnits(ctx, op); err != nil {
		return errors.Join(cause, err)
	}
	return errors.Join(cause, drop(e))
}

// startUnits starts the engine, which the console's root CLI needs, and the other units that ran before the reset.
func (e Env) startUnits(ctx context.Context, op Operation) error {
	units := []string{"andaru-engine.service"}
	for _, unit := range writerUnits() {
		if unit != "andaru-engine.service" && slices.Contains(op.Units, unit) {
			units = append(units, unit)
		}
	}
	var failures []error
	for _, unit := range units {
		if _, err := e.Run(ctx, "systemctl", "reset-failed", unit); err != nil {
			slog.Warn("reset unit", "unit", unit, "error", err)
		}
		if _, err := e.Run(ctx, "systemctl", "start", unit); err != nil {
			failures = append(failures, fmt.Errorf("start %s: %w", unit, err))
		}
	}
	return errors.Join(failures...)
}

func lockFile(path string) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return nil, err
	}
	if err = syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		f.Close()
		return nil, err
	}
	return f, nil
}
