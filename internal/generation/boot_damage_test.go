package generation

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/synctest"

	"golang.org/x/sys/unix"
)

const transitionFile = "authorization-transition.json"

// stage stages a transition no one can read: a boot removes what it finds without looking at it.
func (b *bench) stage() {
	b.t.Helper()
	writeFile(b.t, filepath.Join(b.r.StateDir, transitionFile), "{")
}

func (b *bench) wantNoTransition() {
	b.t.Helper()
	if _, err := os.Lstat(filepath.Join(b.r.StateDir, transitionFile)); !errors.Is(err, fs.ErrNotExist) {
		b.t.Errorf("a transition is still staged, which refuses sign-ins and writes: %v", err)
	}
}

// Whatever transition a boot finds is over: the helper and the timer that would have ended it went with the reboot.
func TestBootEndsAStagedTransition(t *testing.T) {
	t.Run("before the first pointers", func(t *testing.T) {
		b := newBench(t)
		b.gen(one)
		b.stage()
		if err := b.r.Boot(t.Context()); err != nil {
			t.Fatal(err)
		}
		b.wantNoTransition()
		b.wantBare(false)
		// The engine takes a new lock for a box with no authorization state yet.
		if _, err := os.Lstat(filepath.Join(b.r.StateDir, "authorization.lock")); !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("the boot made the authorization's lock: %v", err)
		}
	})
	t.Run("before it restores", func(t *testing.T) {
		b := newBench(t)
		b.live(one)
		b.stage()
		b.reboot()
		// A boot that the unit's time limit ends while it restores runs no deferred call.
		restoring := false
		b.net.onRun = func(command string) {
			if !restoring && strings.HasPrefix(command, "nft") {
				restoring = true
				b.wantNoTransition()
			}
		}
		if err := b.r.Boot(t.Context()); err != nil || !restoring {
			t.Fatalf("boot: %v, ran a command: %v", err, restoring)
		}
		b.wantDisk(one)
	})
}

// Damage to what a boot reads beside the generations does not keep the confirmed one from coming back.
func TestBootRestoresDespiteDamage(t *testing.T) {
	for _, c := range []struct {
		name, file, says string
		damage           func(path string) error
	}{
		{"the authorization's lock is not usable", "authorization.lock", "unsafe authorization state file", func(path string) error { return os.Chmod(path, 0o666) }},
		{"the authorization's state is not readable", "authorization.json", "authorization state is unavailable", func(path string) error { return os.WriteFile(path, []byte("{"), 0o600) }},
		{"the generations' lock is not usable", "generations/lock", "generations/lock", func(path string) error { return errors.Join(os.Remove(path), os.Mkdir(path, 0o700)) }},
	} {
		t.Run(c.name, func(t *testing.T) {
			b := newBench(t)
			b.live(filtered(one, "11"))
			initializeAuthorization(t, b.r.StateDir, b.read(1).AuthorizationDigest)
			if err := b.r.Activate(t.Context(), b.gen(filtered(two, "22"))); err != nil {
				t.Fatal(err)
			}
			if err := c.damage(filepath.Join(b.r.StateDir, c.file)); err != nil {
				t.Fatal(err)
			}
			b.stage()
			b.reboot()
			b.r.failAt = func(step string) error { // so the last write has the pointers to correct
				if step == "boot:pointers-pending" {
					return errors.New("the disk is full")
				}
				return nil
			}
			if err := b.r.Boot(t.Context()); err == nil || !strings.Contains(err.Error(), c.says) {
				t.Errorf("boot does not say %q: %v", c.says, err)
			}
			b.wantRestored()
			b.wantNoTransition()
			b.wantPointers(1, 0, 0, 1)
		})
	}
}

// wantRestored checks that generation 1 runs, its filter included.
func (b *bench) wantRestored() {
	b.t.Helper()
	b.wantDisk(one)
	if b.net.table != "sha256:11" {
		b.t.Fatalf("filter %q, want the generation's", b.net.table)
	}
}

// A disk that takes no pointers keeps the confirmed generation from nothing, and the unconfirmed one can still be rolled
// back once it takes them again.
func TestBootRestoresOnAFullDisk(t *testing.T) {
	b := newBench(t)
	b.live(filtered(one, "11"))
	id := b.gen(filtered(two, "22"))
	if err := b.r.Activate(t.Context(), id); err != nil {
		t.Fatal(err)
	}
	b.reboot()
	b.r.failAt = func(step string) error {
		if strings.HasPrefix(step, "boot:pointers") {
			return errors.New("the disk is full")
		}
		return nil
	}
	if err := b.r.Boot(t.Context()); err == nil {
		t.Error("boot says nothing of the damage")
	}
	b.wantRestored()
	if got := b.read(id).State.State; got != Awaiting {
		t.Errorf("generation %d is %s while the pointers name it as pending", id, got)
	}
}

// The first write of a boot's pointers may be its last: they name the confirmed generation, whose roles the engine takes.
func TestBootNamesNoUnconfirmedGenerationAsLive(t *testing.T) {
	b := newBench(t)
	b.live(one)
	if err := b.r.Activate(t.Context(), b.gen(filtered(two, "22"))); err != nil {
		t.Fatal(err)
	}
	b.reboot()
	b.r.failAt = func(step string) error {
		if step == "boot:pointers" {
			return errors.New("the disk is full")
		}
		return nil
	}
	if err := b.r.Boot(t.Context()); err != nil { // nothing is left for the last write to change
		t.Fatal(err)
	}
	b.wantPointers(1, 0, 0, 1)
}

// A restore that uses up its time leaves the bare filter its own.
func TestBootFencesAfterTheRestoreTimedOut(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		b := newBench(t)
		b.live(filtered(one, "11"))
		b.reboot()
		run := b.r.Run
		b.r.Run = func(ctx context.Context, name string, args ...string) ([]byte, error) {
			if len(args) > 1 && args[0] == "-f" && strings.HasPrefix(args[1], b.dir) {
				<-ctx.Done()
			}
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			return run(ctx, name, args...)
		}
		if err := b.r.Boot(t.Context()); err == nil {
			t.Error("boot says nothing of the generation it did not restore")
		}
		b.wantBare(true)
	})
}

// A generation whose files cannot all be placed keeps its filter, or gets the bare one when it has none; either way the
// ports left without a file stay down.
func TestBootFencesAGenerationHalfPlaced(t *testing.T) {
	b := halfPlaced(t, one)
	b.wantBare(true)
	b = halfPlaced(t, filtered(one, "11"))
	if b.net.table != "sha256:11" || !b.exists(catchAllPath[1:]) {
		t.Fatalf("filter %q, catch-all %v", b.net.table, b.exists(catchAllPath[1:]))
	}
}

// halfPlaced boots a host whose confirmed generation holds files, one of which cannot be placed.
func halfPlaced(t *testing.T, files map[string]string) *bench {
	t.Helper()
	b := newBench(t)
	b.live(files)
	b.reboot()
	if err := os.MkdirAll(filepath.Join(b.net.root, netDir, "50-andaru-eth0.network", "in-the-way"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := b.r.Boot(t.Context()); err == nil {
		t.Error("boot says nothing of the generation it did not restore")
	}
	return b
}

// The catch-all comes before every command and every step that may fail: without it, the factory network's DHCP
// would run on every port, WAN's too, once the boot unit's time is over.
func TestBootKeepsThePortsDownFirst(t *testing.T) {
	b := newBench(t)
	b.live(filtered(one, "11"))
	if err := b.r.Activate(t.Context(), b.gen(filtered(two, "22"))); err != nil {
		t.Fatal(err)
	}
	b.reboot()
	steps := 0
	check := func(step string) {
		steps++
		if !b.exists(catchAllPath[1:]) {
			t.Errorf("no catch-all before %q", step)
		}
	}
	b.net.fail = "nft"
	b.net.onRun = check
	b.r.failAt = func(step string) error {
		check(step)
		return nil
	}
	if err := b.r.Boot(t.Context()); err == nil || steps == 0 {
		t.Errorf("boot with nft failing: %v after %d steps", err, steps)
	}
	check("the end")
}

// A read may hang as well, such as that of the pointers, which tells whether the box was set up.
func TestBootKeepsThePortsDownBeforeItReads(t *testing.T) {
	b := newBench(t)
	pipe := filepath.Join(b.dir, "pointers.json")
	if err := unix.Mkfifo(pipe, 0o600); err != nil {
		t.Fatal(err)
	}
	booted := make(chan error, 1)
	go func() { booted <- b.r.Boot(t.Context()) }()
	w, err := os.OpenFile(pipe, os.O_WRONLY, 0) // returns once Boot reads
	if err != nil {
		t.Fatal(err)
	}
	if !b.exists(catchAllPath[1:]) {
		t.Error("no catch-all before the pointers are read")
	}
	if err = errors.Join(os.Remove(pipe), os.WriteFile(pipe, []byte("{"), 0o600), w.Close()); err != nil {
		t.Fatal(err)
	}
	if err = <-booted; err == nil {
		t.Error("boot says nothing of pointers that do not read")
	}
	b.wantBare(true)
}

// The catch-all that could not be placed at first is placed once nothing else was.
func TestBootPlacesTheCatchAllOnceItCan(t *testing.T) {
	b := newBench(t)
	b.live(filtered(one, "11"))
	b.reboot()
	inTheWay := filepath.Join(b.net.root, netDir)
	if err := errors.Join(os.RemoveAll(inTheWay), os.MkdirAll(filepath.Dir(inTheWay), 0o755), os.WriteFile(inTheWay, nil, 0o600)); err != nil {
		t.Fatal(err)
	}
	b.net.fail = "nft -f " + b.dir
	b.net.onRun = func(string) { _ = os.Remove(inTheWay) }
	if err := b.r.Boot(t.Context()); err == nil || !strings.Contains(err.Error(), "not a directory") {
		t.Errorf("boot says nothing of the first placement: %v", err)
	}
	b.wantBare(true)
}

// A generation keeps the catch-all only if it has one.
func TestBootLeavesOnlyTheGenerationsFiles(t *testing.T) {
	for _, files := range []map[string]string{one, withCatchAll(one)} {
		b := newBench(t)
		b.live(files)
		b.reboot()
		if err := b.r.Boot(t.Context()); err != nil {
			t.Fatal(err)
		}
		b.wantDisk(files)
	}
}

// A filter that is completed as it is loaded, as one with management zones is, needs no disk that takes writes.
func TestBootLoadsACompletedFilterFromAReadOnlyDisk(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root writes to a directory without the permission")
	}
	b := newBench(t)
	b.live(map[string]string{"50-andaru-eth0.network": uplinkDHCP, filterEntry: `# management-zones ["tailscale0"]` + "\n" + script("11")})
	b.reboot()
	if err := os.WriteFile(filepath.Join(b.dir, "lock"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(b.dir, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(b.dir, 0o700) })
	_ = b.r.Boot(t.Context()) // what it cannot write, it reports
	b.wantRestored()
}

// An apply that the reboot undid is recorded so also when only the last write of the pointers goes through.
func TestBootRecordsTheUndoneApplyOnceItCan(t *testing.T) {
	b := newBench(t)
	b.live(one)
	id := b.gen(two)
	if err := b.r.Activate(t.Context(), id); err != nil {
		t.Fatal(err)
	}
	b.reboot()
	b.r.failAt = func(step string) error {
		if step == "boot:pointers-pending" {
			return errors.New("input/output error")
		}
		return nil
	}
	if err := b.r.Boot(t.Context()); err == nil || !strings.Contains(err.Error(), "input/output error") {
		t.Errorf("boot does not say that a write failed: %v", err)
	}
	b.wantPointers(1, 0, 0, 1)
	if g := b.read(id); g.State.State != RolledBack || !g.ReasonIs(ReasonReboot) {
		t.Errorf("state = %+v", g.State)
	}
}

// A boot that cannot tell which generation is confirmed lets nobody in but the console, rather than run unfiltered.
func TestBootWithDamagedPointersFences(t *testing.T) {
	b := newBench(t)
	b.live(one)
	writeFile(t, filepath.Join(b.dir, "pointers.json"), "{")
	b.reboot()
	if err := b.r.Boot(t.Context()); err == nil {
		t.Error("boot says nothing of the damage")
	}
	b.wantBare(true)
}
