package engine

import (
	"context"
	"errors"
	"os"
	"path/filepath"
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
	marker := filepath.Join(dir, consolePendingName)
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
