package generation

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/andaru-project/andaru/internal/authz"
	"github.com/andaru-project/andaru/internal/kept"
)

const transitionFile = "authorization-transition.json"

// stage stages phase of generation id, as the engine does before it runs the helper.
func (b *bench) stage(id int, phase string) {
	b.t.Helper()
	lock, err := authz.Acquire(b.t.Context(), b.r.StateDir)
	if err != nil {
		b.t.Fatal(err)
	}
	defer lock.Close()
	if err = lock.SetPending(authz.PendingTransition{GenerationID: id, Phase: phase, IdentityRevision: 1, AuthorizationDigest: strings.Repeat("ab", 32)}); err != nil {
		b.t.Fatal(err)
	}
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
		initializeAuthorization(t, b.r.StateDir, "")
		b.stage(b.gen(one), authz.TransitionActivate)
		b.reboot()
		if err := b.r.Boot(t.Context()); err != nil {
			t.Fatal(err)
		}
		b.wantNoTransition()
		b.wantBare(false)
	})
	t.Run("of an unconfirmed generation", func(t *testing.T) {
		b := newBench(t)
		b.live(one)
		initializeAuthorization(t, b.r.StateDir, b.read(1).AuthorizationDigest)
		id := b.gen(two)
		if err := b.r.Activate(t.Context(), id); err != nil {
			t.Fatal(err)
		}
		b.stage(id, authz.TransitionConfirm)
		b.reboot()
		if err := b.r.Boot(t.Context()); err != nil {
			t.Fatal(err)
		}
		b.wantNoTransition()
		b.wantDisk(one)
	})
	t.Run("that cannot be read", func(t *testing.T) {
		b := newBench(t)
		b.live(one)
		initializeAuthorization(t, b.r.StateDir, b.read(1).AuthorizationDigest)
		if err := os.WriteFile(filepath.Join(b.r.StateDir, transitionFile), []byte("{"), 0o600); err != nil {
			t.Fatal(err)
		}
		b.reboot()
		if err := b.r.Boot(t.Context()); err != nil {
			t.Fatal(err)
		}
		b.wantNoTransition()
		b.wantDisk(one)
	})
	t.Run("and the boot is cut short", func(t *testing.T) {
		b := newBench(t)
		b.live(one)
		initializeAuthorization(t, b.r.StateDir, b.read(1).AuthorizationDigest)
		b.stage(1, authz.TransitionConfirm)
		b.reboot()
		// A boot that the unit's time limit ends while it restores runs no deferred call.
		restoring := false
		run := b.r.Run
		b.r.Run = func(ctx context.Context, name string, args ...string) ([]byte, error) {
			if !restoring && filepath.Base(name) == "nft" {
				restoring = true
				b.wantNoTransition()
			}
			return run(ctx, name, args...)
		}
		if err := b.r.Boot(t.Context()); err != nil || !restoring {
			t.Fatalf("boot: %v, ran a command: %v", err, restoring)
		}
	})
}

// A boot that finds no pointers must not make the authorization's lock: the engine takes a new one for a box with no
// authorization state yet.
func TestBootWithoutPointersMakesNoAuthorizationLock(t *testing.T) {
	b := newBench(t)
	if err := b.r.Boot(t.Context()); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(filepath.Join(b.r.StateDir, "authorization.lock")); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("authorization lock: %v", err)
	}
}

// Damage to what a boot reads beside the generations does not keep the confirmed one from coming back.
func TestBootRestoresDespiteDamage(t *testing.T) {
	for _, c := range []struct {
		name   string
		damage func(b *bench)
	}{
		{"the authorization's lock is not usable", func(b *bench) {
			if err := os.Chmod(filepath.Join(b.r.StateDir, "authorization.lock"), 0o666); err != nil {
				b.t.Fatal(err)
			}
		}},
		{"the unconfirmed generation cannot be recorded", func(b *bench) {
			if err := b.r.Activate(b.t.Context(), b.gen(two)); err != nil {
				b.t.Fatal(err)
			}
			b.r.failAt = func(step string) error {
				if step == "boot:pointers-pending" {
					return errors.New("the disk is full")
				}
				return nil
			}
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			b := newBench(t)
			b.live(one)
			initializeAuthorization(t, b.r.StateDir, b.read(1).AuthorizationDigest)
			c.damage(b)
			b.reboot()
			if err := b.r.Boot(t.Context()); err == nil {
				t.Error("boot says nothing of the damage")
			}
			b.wantDisk(one)
		})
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

// A confirmation killed once its pointers were written has kept no LAN yet, so a boot does.
func TestBootKeepsTheLANOfAConfirmationThatWasKilled(t *testing.T) {
	b := newBench(t)
	b.r.KeptRoot = filepath.Join(b.net.root, kept.Root)
	id := b.first()
	writeFile(t, LANClosurePath(b.dir, id), "lan")
	b.r.failAt = func(step string) error {
		if step == "confirm:state" {
			return errors.New("killed")
		}
		return nil
	}
	if err := b.r.Confirm(t.Context(), id); err == nil {
		t.Fatal("the confirmation was not killed")
	}
	b.r.failAt = nil
	b.reboot()
	if err := b.r.Boot(t.Context()); err != nil {
		t.Fatal(err)
	}
	if got, err := os.ReadFile(filepath.Join(b.r.KeptRoot, "first", "first.json")); string(got) != "lan" {
		t.Fatalf("first LAN %q, %v", got, err)
	}
}
