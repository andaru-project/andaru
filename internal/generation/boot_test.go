package generation

import (
	"context"
	"errors"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/andaru-project/andaru/internal/authz"
	"github.com/andaru-project/andaru/internal/kept"
)

// reboot empties /run as a boot does.
func (b *bench) reboot() {
	b.t.Helper()
	if err := os.RemoveAll(filepath.Join(b.net.root, "run")); err != nil {
		b.t.Fatal(err)
	}
	b.net.argv = nil
}

// first activates a generation of one on a host where none ran before.
func (b *bench) first() int {
	b.t.Helper()
	id := b.gen(one)
	if err := b.r.Activate(b.t.Context(), id); err != nil {
		b.t.Fatal(err)
	}
	return id
}

func (b *bench) exists(rel string) bool {
	_, err := os.Stat(filepath.Join(b.net.root, rel))
	return err == nil
}

// The installer's settings count as confirmed (#465): confirming their apply keeps its LAN as the last LAN, the one a
// factory reset comes back on (#685), unless one is kept already. Any other apply confirmed keeps no last LAN.
func TestConfirmKeepsTheInstalledLAN(t *testing.T) {
	for _, row := range []struct {
		name, before, want string
		seed, confirm      bool
	}{
		{"the install settings", "", "lan", true, true},
		{"one kept already", "used", "used", true, true},
		{"another apply", "", "", false, true},
		{"the install settings, not confirmed", "", "", true, false},
	} {
		t.Run(row.name, func(t *testing.T) {
			b := newBench(t)
			b.r.KeptRoot = filepath.Join(b.net.root, kept.Root)
			if row.before != "" {
				writeFile(t, filepath.Join(b.r.KeptRoot, "last-lan", "last-lan.json"), row.before)
			}
			id := create(t, b.dir, Manifest{SavedVersion: "1", Seed: row.seed, ConfirmTimeoutSeconds: 600}, one)
			writeFile(t, LANClosurePath(b.dir, id), "lan")
			if err := b.r.Activate(t.Context(), id); err != nil {
				t.Fatal(err)
			}
			end := b.r.Confirm
			if !row.confirm {
				end = func(ctx context.Context, id int) error { return b.r.Rollback(ctx, id, "requested") }
			}
			if err := end(t.Context(), id); err != nil {
				t.Fatal(err)
			}
			got, err := os.ReadFile(filepath.Join(b.r.KeptRoot, "last-lan", "last-lan.json"))
			if string(got) != row.want || (err != nil) != (row.want == "") {
				t.Fatalf("last LAN %q, %v; want %q", got, err, row.want)
			}
		})
	}
}

func TestConfirmMovesPointers(t *testing.T) {
	b := newBench(t)
	id := b.first()
	if err := b.r.Confirm(t.Context(), id); err != nil {
		t.Fatal(err)
	}
	b.wantPointers(1, 0, 0, 1)
	if g := b.read(id); g.State.State != Confirmed || g.Reason != nil {
		t.Fatalf("state = %+v", g.State)
	}
	// A later apply confirmed on top keeps the first as last-known-good.
	second := b.gen(two)
	if err := b.r.Activate(t.Context(), second); err != nil {
		t.Fatal(err)
	}
	if err := b.r.Confirm(t.Context(), second); err != nil {
		t.Fatal(err)
	}
	b.wantPointers(2, 1, 0, 2)
}

func TestConfirmRefusals(t *testing.T) {
	b := newBench(t)
	id := b.first()
	if err := b.r.Confirm(t.Context(), 99); !errors.Is(err, ErrWrongState) {
		t.Fatalf("unknown id: %v", err)
	}
	b.pass(121 * time.Second)
	if err := b.r.Confirm(t.Context(), id); !errors.Is(err, ErrWrongState) {
		t.Fatalf("after the deadline: %v", err)
	}
	b.wantPointers(0, 0, 1, 1)
	if err := b.timerFires(id); err != nil {
		t.Fatal(err)
	}
	if err := b.r.Confirm(t.Context(), id); !errors.Is(err, ErrWrongState) {
		t.Fatalf("after a rollback: %v", err)
	}
	b.wantPointers(0, 0, 0, 0)

	b = newBench(t)
	id = b.first()
	if err := b.r.Confirm(t.Context(), id); err != nil {
		t.Fatal(err)
	}
	if err := b.r.Confirm(t.Context(), id); !errors.Is(err, ErrWrongState) {
		t.Fatalf("twice: %v", err)
	}
	b.wantPointers(1, 0, 0, 1)
}

func TestRollbackAfterConfirmDoesNothing(t *testing.T) {
	b := newBench(t)
	id := b.first()
	if err := b.r.Confirm(t.Context(), id); err != nil {
		t.Fatal(err)
	}
	before := len(b.net.argv)
	if err := b.timerFires(id); !errors.Is(err, ErrWrongState) {
		t.Fatalf("a late timer rolled back a confirmed generation: %v", err)
	}
	b.wantDisk(one)
	b.wantPointers(1, 0, 0, 1)
	if len(b.net.argv) != before {
		t.Fatalf("argv = %q", b.net.argv[before:])
	}
}

func TestRollbackQueuedBehindConfirm(t *testing.T) {
	b := newBench(t)
	b.r.LockWait = time.Hour // the test lets go of the lock; this only bounds a hang
	id := b.first()
	lock := filepath.Join(b.dir, "lock")
	held, err := os.OpenFile(lock, os.O_RDWR, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if err := syscall.Flock(int(held.Fd()), syscall.LOCK_EX); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- b.timerFires(id) }()
	// The timer opens the lock file before it tries the lock, so once it has opened it, it takes the lock only
	// after the confirmation below.
	for opened(t, lock) < 2 {
		select {
		case err := <-done:
			t.Fatalf("the timer ended without opening the lock file: %v", err)
		case <-time.After(time.Millisecond):
		}
	}
	if err := writeJSON(filepath.Join(b.dir, "pointers.json"), Pointers{Confirmed: &id, Live: &id}); err != nil {
		t.Fatal(err)
	}
	_ = held.Close()
	if err := <-done; !errors.Is(err, ErrWrongState) {
		t.Fatalf("rollback queued behind a confirmation: %v", err)
	}
	b.wantDisk(one)
}

func TestConfirmKilledBetweenWrites(t *testing.T) {
	b := newBench(t)
	b.r.KeptRoot = filepath.Join(b.net.root, kept.Root)
	id := b.first()
	writeFile(t, LANClosurePath(b.dir, id), "lan")
	killed := errors.New("killed")
	b.r.failAt = func(step string) error {
		if step == "confirm:state" {
			return killed
		}
		return nil
	}
	if err := b.r.Confirm(t.Context(), id); !errors.Is(err, killed) {
		t.Fatal(err)
	}
	b.r.failAt = nil
	b.reboot()
	if err := b.r.Boot(t.Context()); err != nil {
		t.Fatal(err)
	}
	b.wantDisk(one)
	b.wantPointers(1, 0, 0, 1)
	if g := b.read(id); g.State.State != Confirmed {
		t.Fatalf("a confirmed apply was undone by the reboot: %+v", g.State)
	}
	// The confirmation had not kept its LAN yet, so the boot does.
	if got, err := os.ReadFile(filepath.Join(b.r.KeptRoot, "first", "first.json")); string(got) != "lan" {
		t.Fatalf("first LAN %q, %v", got, err)
	}
}

func TestBootRenamesAdaptersBeforeNetworkd(t *testing.T) {
	b := newBench(t)
	link := "50-andaru-eth0.link"
	id := b.gen(map[string]string{"50-andaru-eth0.network": uplinkDHCP, link: "[Match]\nPermanentMACAddress=02:00:00:00:00:01\n\n[Link]\nName=eth0\n"})
	if err := b.r.Activate(t.Context(), id); err != nil {
		t.Fatal(err)
	}
	if err := b.r.Confirm(t.Context(), id); err != nil {
		t.Fatal(err)
	}
	b.reboot()
	// udev named the adapters at boot before Andaru's .link files existed: it must apply them before networkd starts.
	renamed := false
	b.net.onRun = func(command string) {
		if command == "udevadm trigger --settle --action=add --subsystem-match=net" {
			// Named before anything else is placed, so what follows sees the final names.
			renamed = b.exists(netDir+link) && !b.exists(netDir+"50-andaru-eth0.network")
		}
	}
	if err := b.r.Boot(t.Context()); err != nil {
		t.Fatal(err)
	}
	// udev reads the new .link files only after the reload, so the trigger must come after it.
	reload := slices.Index(b.net.argv, "udevadm control --reload")
	trigger := slices.Index(b.net.argv, "udevadm trigger --settle --action=add --subsystem-match=net")
	if !renamed || b.net.ran("udevadm control --reload") != 1 || reload < 0 || trigger < reload {
		t.Fatalf("adapters not renamed after the .link files were placed: %q", b.net.argv)
	}
}

func TestBootContinuesWhenSystemctlFails(t *testing.T) {
	b := newBench(t)
	if err := b.r.Confirm(t.Context(), b.first()); err != nil {
		t.Fatal(err)
	}
	b.reboot()
	b.net.fail = "systemctl"
	if err := b.r.Boot(t.Context()); err != nil {
		t.Fatal(err)
	}
	b.wantDisk(one)
	if b.net.ran("networkctl") != 0 {
		t.Fatalf("boot talked to a networkd that has not started: %q", b.net.argv)
	}
}

func TestBootBeforeAnyConfirmation(t *testing.T) {
	b := newBench(t)
	id := b.first()
	b.reboot()
	if err := b.r.Boot(t.Context()); err != nil {
		t.Fatal(err)
	}
	b.wantDisk(map[string]string{})
	b.wantPointers(0, 0, 0, 0)
	if g := b.read(id); g.State.State != RolledBack || !g.ReasonIs(ReasonReboot) {
		t.Fatalf("state = %+v", g.State)
	}
}

func TestBootFallsBack(t *testing.T) {
	b := newBench(t)
	if err := b.r.Confirm(t.Context(), b.first()); err != nil {
		t.Fatal(err)
	}
	second := b.gen(two)
	if err := b.r.Activate(t.Context(), second); err != nil {
		t.Fatal(err)
	}
	if err := b.r.Confirm(t.Context(), second); err != nil {
		t.Fatal(err)
	}
	corrupt := func(id int) {
		writeFile(t, filepath.Join(b.dir, itoa(id), "files", storedName(netDir+"50-andaru-eth0.network")), "evil")
	}

	corrupt(2)
	b.reboot()
	if err := b.r.Boot(t.Context()); err != nil {
		t.Fatal(err)
	}
	b.wantDisk(one)
	b.wantPointers(2, 1, 0, 1) // live differs from confirmed: that is the reported fallback

	corrupt(1)
	b.reboot()
	if err := b.r.Boot(t.Context()); err == nil {
		t.Fatal("boot reported success with nothing usable")
	}
	b.wantPointers(2, 1, 0, 0)
	// Only the catch-all, which a box set up always keeps.
	if got := b.net.netFiles(); len(got) != 1 || got["51-andaru-unclassified.network"] == "" {
		t.Fatalf("boot wrote unverified files: %v", slices.Collect(maps.Keys(got)))
	}
}

func TestDeadlineRollbackWaitsForTheDeadline(t *testing.T) {
	b := newBench(t)
	b.live(one)
	id := b.gen(two)
	if err := b.r.Activate(t.Context(), id); err != nil {
		t.Fatal(err)
	}
	// The timer was armed before activation; if it fires early the operator must still get the window they were shown.
	if err := b.r.Rollback(t.Context(), id, "deadline"); err == nil || errors.Is(err, ErrWrongState) {
		t.Fatalf("the timer rolled back before the deadline: %v", err)
	}
	b.wantDisk(two)
	b.wantPointers(1, 0, id, id)
	if err := b.r.Rollback(t.Context(), id, "requested"); err != nil {
		t.Fatalf("an operator's rollback must not wait: %v", err)
	}
}

// The window is elapsed time, as the rollback timer's is: a step of the wall clock neither ends nor extends it (#645).
func TestConfirmationWindowIgnoresClockSteps(t *testing.T) {
	for _, step := range []time.Duration{-24 * time.Hour, 0, 24 * time.Hour} {
		awaiting := func() (*bench, int) {
			b := newBench(t)
			b.live(one)
			id := b.gen(two)
			if err := b.r.Activate(t.Context(), id); err != nil {
				t.Fatal(err)
			}
			b.now = b.now.Add(step)
			b.pass(119 * time.Second)
			return b, id
		}
		b, id := awaiting()
		if err := b.r.Rollback(t.Context(), id, "deadline"); err == nil || errors.Is(err, ErrWrongState) {
			t.Errorf("step %v: the timer rolled back inside the window: %v", step, err)
		}
		if err := b.r.Confirm(t.Context(), id); err != nil {
			t.Errorf("step %v: confirm inside the window: %v", step, err)
		}
		b, id = awaiting()
		b.pass(time.Second)
		if err := b.r.Confirm(t.Context(), id); !errors.Is(err, ErrWrongState) {
			t.Errorf("step %v: confirm after the window: %v", step, err)
		}
		if err := b.r.Rollback(t.Context(), id, "deadline"); err != nil {
			t.Errorf("step %v: the timer after the window: %v", step, err)
		}
	}
}

// Only a window judged to be open admits a confirmation and holds the timer's rollback back.
func TestConfirmationWindowFailsClosed(t *testing.T) {
	for name, end := range map[string]func(t *testing.T, b *bench, id int){
		// Boot clears the pending generation; were it not to, the new boot's clock starts below the recorded end.
		"another boot": func(_ *testing.T, b *bench, _ int) { b.uptime = Instant{Boot: "boot-2", Since: time.Second} },
		"no window recorded": func(t *testing.T, b *bench, id int) {
			s := b.read(id).State
			s.WindowEnd = nil
			if err := b.r.writeState("", id, s); err != nil {
				t.Fatal(err)
			}
		},
		"unreadable clock": func(_ *testing.T, b *bench, _ int) {
			b.r.Uptime = func() (Instant, error) { return Instant{}, errors.New("no clock") }
		},
	} {
		t.Run(name, func(t *testing.T) {
			b := newBench(t)
			b.live(one)
			id := b.gen(two)
			if err := b.r.Activate(t.Context(), id); err != nil {
				t.Fatal(err)
			}
			end(t, b, id)
			if err := b.r.Confirm(t.Context(), id); !errors.Is(err, ErrWrongState) {
				t.Errorf("confirm: %v", err)
			}
			if err := b.r.Rollback(t.Context(), id, "deadline"); err != nil {
				t.Errorf("the timer: %v", err)
			}
			b.wantPointers(1, 0, 0, 1)
		})
	}
}

// Without the clock there is no window to record: the activation fails, and what ran before comes back at once.
func TestActivateRestoresWhenTheClockIsUnreadable(t *testing.T) {
	b := newBench(t)
	b.live(one)
	id := b.gen(two)
	b.r.Uptime = func() (Instant, error) { return Instant{}, errors.New("no clock") }
	if err := b.r.Activate(t.Context(), id); err == nil {
		t.Fatal("activated without a confirmation window")
	}
	b.wantDisk(one)
	b.wantPointers(1, 0, 0, 1)
	if g := b.read(id); g.State.State != Failed || !g.ReasonIs(activateFailed) || !strings.Contains(g.Reason.Error(), "no clock") {
		t.Fatalf("state = %+v", g.State)
	}
}

// A timer that fires inside the window leaves the confirmation the API has staged to go through.
func TestRollbackInsideTheWindowKeepsAStagedConfirmation(t *testing.T) {
	b := newBench(t)
	b.live(one)
	initializeAuthorization(t, b.r.StateDir, b.read(1).AuthorizationDigest)
	m := Manifest{SavedVersion: "7", ConfirmTimeoutSeconds: 120, AuthorizationDigest: strings.Repeat("ab", 32), IdentityRevision: 1}
	id := create(t, b.dir, m, two)
	stage := func(phase string) {
		t.Helper()
		lock, err := authz.Acquire(t.Context(), b.r.StateDir)
		if err != nil {
			t.Fatal(err)
		}
		defer lock.Close()
		if err = lock.SetPending(authz.PendingTransition{GenerationID: id, Phase: phase, IdentityRevision: 1, AuthorizationDigest: m.AuthorizationDigest}); err != nil {
			t.Fatal(err)
		}
	}
	stage(authz.TransitionActivate)
	if err := b.r.Activate(t.Context(), id); err != nil {
		t.Fatal(err)
	}
	stage(authz.TransitionConfirm)
	if err := b.r.Rollback(t.Context(), id, "deadline"); err == nil || errors.Is(err, ErrWrongState) {
		t.Fatalf("the timer rolled back inside the window: %v", err)
	}
	if err := b.r.Confirm(t.Context(), id); err != nil {
		t.Fatalf("confirm after the refused rollback: %v", err)
	}
	b.wantPointers(id, 1, 0, id)
	// One with nothing to roll back still takes a leftover transition away, which would block every other.
	stage(authz.TransitionConfirm)
	if err := b.r.Rollback(t.Context(), id, "deadline"); !errors.Is(err, ErrWrongState) {
		t.Fatalf("the timer after the confirmation: %v", err)
	}
	stage(authz.TransitionConfirm)
}

// The kernel's clock, which every other test replaces, names the boot and runs.
func TestUptimeReadsTheKernel(t *testing.T) {
	if now, err := (Realizer{}).uptime(); err != nil || len(now.Boot) != 36 || now.Since <= 0 {
		t.Fatalf("uptime = %+v, %v", now, err)
	}
}

func TestConfirmAfterFallbackKeepsTheUsableGeneration(t *testing.T) {
	b := newBench(t)
	b.live(one)
	second := b.gen(two)
	if err := b.r.Activate(t.Context(), second); err != nil {
		t.Fatal(err)
	}
	if err := b.r.Confirm(t.Context(), second); err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(b.dir, itoa(second), "files", storedName(netDir+"50-andaru-eth0.network")), "evil")
	b.reboot()
	if err := b.r.Boot(t.Context()); err != nil {
		t.Fatal(err)
	}
	b.net.devices = map[string]bool{"eth0": true}
	b.net.apply()
	b.wantPointers(second, 1, 0, 1) // boot fell back to generation 1
	third := b.gen(map[string]string{"50-andaru-eth0.network": uplinkStatic})
	if err := b.r.Activate(t.Context(), third); err != nil {
		t.Fatal(err)
	}
	if err := b.r.Confirm(t.Context(), third); err != nil {
		t.Fatal(err)
	}
	// Last-known-good must be what actually ran before, not the corrupt generation the confirmed pointer still named.
	b.wantPointers(third, 1, 0, third)
}

func TestBootFallbackAdvancesAuthorizationWithoutIdentityDatabase(t *testing.T) {
	b := newBench(t)
	b.live(one)
	live := b.read(1).AuthorizationDigest
	initial := initializeAuthorization(t, b.r.StateDir, live)
	changed := "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd"
	second := create(t, b.dir, Manifest{SavedVersion: "8", AuthorizationDigest: changed, ConfirmTimeoutSeconds: 120}, two)
	if err := b.r.Activate(t.Context(), second); err != nil {
		t.Fatal(err)
	}
	if err := b.r.Confirm(t.Context(), second); err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(b.dir, itoa(second), "files", storedName(netDir+"50-andaru-eth0.network")), "corrupt")
	b.reboot()
	if err := b.r.Boot(t.Context()); err != nil {
		t.Fatal(err)
	}
	state := authorizationState(t, b.r.StateDir)
	if state.LiveDigest != live || state.AuthorizationEpoch != initial.AuthorizationEpoch+2 {
		t.Fatalf("boot fallback authorization state = %+v", state)
	}
	b.wantPointers(second, 1, 0, 1)
}

// opened counts this process's open files at path.
func opened(t *testing.T, path string) int {
	t.Helper()
	fds, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, fd := range fds {
		if target, err := os.Readlink(filepath.Join("/proc/self/fd", fd.Name())); err == nil && target == path {
			n++
		}
	}
	return n
}
