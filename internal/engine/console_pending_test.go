package engine

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/andaru-project/andaru/internal/identity"
)

type consoleHashStore struct {
	identity.Store
	hash []byte
	err  error
}

func (s consoleHashStore) ConsolePasswordHash(context.Context) ([]byte, error) { return s.hash, s.err }

// The engine's start gives the console the stored hash only after a change that may not have reached it (#538). A
// change records itself pending before its identity change commits, so a crash after the commit, a failed lookup and
// a failed helper all leave the record; a change refused before its commit takes back the record it made.
func TestPendingConsoleIsGivenAgainOnlyAfterAFailure(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	marker := filepath.Join(dir, ConsolePendingName)
	pending := func() bool {
		_, err := os.Stat(marker)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			t.Fatal(err)
		}
		return err == nil
	}
	var given []string
	fail := true
	mark, give := pendingConsole(dir, func(_ context.Context, hash []byte) error {
		given = append(given, string(hash))
		if fail {
			return errors.New("chpasswd failed")
		}
		return nil
	})
	store := consoleHashStore{hash: []byte("stored")}

	// Nothing pending: a start leaves the console alone.
	followPendingConsole(ctx, dir, store, give)
	if len(given) != 0 {
		t.Fatalf("a start with nothing pending gave the console %q", given)
	}

	// A change that does not commit takes its record back.
	undo, err := mark()
	if err != nil || !pending() {
		t.Fatalf("the change is not pending before its commit: %v", err)
	}
	undo()
	if pending() {
		t.Fatal("a change that did not commit left its record")
	}

	// Recorded before the commit: a crash right after it leaves the change pending.
	if _, err := mark(); err != nil || !pending() {
		t.Fatalf("the change is not pending before its commit: %v", err)
	}
	// A later change that does not commit leaves the earlier record alone.
	undo, err = mark()
	if err != nil {
		t.Fatal(err)
	}
	undo()
	if !pending() {
		t.Fatal("a change that did not commit took back an earlier change's record")
	}
	// A failed lookup at start keeps it pending.
	followPendingConsole(ctx, dir, consoleHashStore{err: errors.New("locked")}, give)
	if len(given) != 0 || !pending() {
		t.Fatalf("a failed lookup gave %q, pending %v", given, pending())
	}
	// A failed helper keeps it pending.
	if err := give(ctx, []byte("new")); err == nil || !pending() {
		t.Fatalf("a failed change is not pending: %v", err)
	}
	// The next start gives the stored hash and clears the record.
	fail = false
	followPendingConsole(ctx, dir, store, give)
	if len(given) != 2 || given[1] != "stored" || pending() {
		t.Fatalf("the start gave %q, pending %v", given, pending())
	}
	// Once given, the next start leaves the console alone.
	followPendingConsole(ctx, dir, store, give)
	if len(given) != 2 {
		t.Fatalf("a start after the change reached the console gave it %q", given[2:])
	}

	// Pending without a main administrator: nothing to give, and nothing left pending.
	if _, err := mark(); err != nil {
		t.Fatal(err)
	}
	followPendingConsole(ctx, dir, consoleHashStore{}, give)
	if len(given) != 2 || pending() {
		t.Fatalf("gave %q, pending %v", given, pending())
	}

	// A change that cannot be recorded pending fails.
	unwritable, _ := pendingConsole(filepath.Join(dir, "missing"), nil)
	if _, err := unwritable(); err == nil {
		t.Fatal("recorded a change pending where its record cannot be written")
	}
}

// The console unit reads the hash from a root-only file, not from systemd-run --pipe, whose pipes SELinux keeps from
// dbus-broker (#635); the file is gone once the unit ends, and the unit's failure is the helper's.
func TestConsolePasswordUnitReadsTheHashFromAFile(t *testing.T) {
	dir := t.TempDir()
	hash := []byte("$6$rounds=500000$qTzkW4jn36Xn2mkG$x")
	failed := errors.New("exit status 1")
	var path string
	run := func(_ context.Context, name string, args ...string) error {
		if name != "/usr/bin/systemd-run" || slices.Contains(args, "--pipe") || !slices.Contains(args, "--wait") {
			t.Fatalf("runs %s %q", name, args)
		}
		i := slices.IndexFunc(args, func(a string) bool { return strings.HasPrefix(a, "StandardInput=file:") })
		if i < 0 {
			t.Fatalf("no file on standard input: %q", args)
		}
		path = strings.TrimPrefix(args[i], "StandardInput=file:")
		if filepath.Dir(path) != dir {
			t.Fatalf("file %s, not in %s", path, dir)
		}
		info, err := os.Stat(path)
		if err != nil || info.Mode().Perm() != 0o600 {
			t.Fatalf("file %v, %v", info, err)
		}
		if got, err := os.ReadFile(path); err != nil || string(got) != string(hash) {
			t.Fatalf("file holds %q, %v", got, err)
		}
		return failed
	}
	if err := consolePasswordUnit(dir, run)(context.Background(), hash); !errors.Is(err, failed) {
		t.Fatalf("err = %v, want the helper's", err)
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("hash file left: %v", err)
	}
}
