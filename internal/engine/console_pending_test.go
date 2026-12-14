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
}

func (s consoleHashStore) ConsolePasswordHash(context.Context) ([]byte, error) { return s.hash, nil }

// The engine's start gives the console the stored hash only after a change that did not reach it (#538).
func TestPendingConsoleIsGivenAgainOnlyAfterAFailure(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	marker := filepath.Join(dir, consolePendingName)
	pending := func() bool {
		_, err := os.Stat(marker)
		return err == nil
	}
	var given []string
	fail := true
	run := func(_ context.Context, hash []byte) error {
		given = append(given, string(hash))
		if fail {
			return errors.New("chpasswd failed")
		}
		return nil
	}
	store := consoleHashStore{hash: []byte("stored")}

	// Nothing pending: a start leaves the console alone.
	followPendingConsole(ctx, dir, store, run)
	if len(given) != 0 {
		t.Fatalf("a start with nothing pending gave the console %q", given)
	}

	// A change that fails stays pending, and the next start gives the stored hash.
	if err := pendingConsole(dir, run)(ctx, []byte("new")); err == nil || !pending() {
		t.Fatalf("a failed change is not pending: %v", err)
	}
	fail = false
	followPendingConsole(ctx, dir, store, run)
	if len(given) != 2 || given[1] != "stored" || pending() {
		t.Fatalf("the start gave %q, pending %v", given, pending())
	}

	// Once given, the next start leaves the console alone.
	followPendingConsole(ctx, dir, store, run)
	if len(given) != 2 {
		t.Fatalf("a start after the change reached the console gave it %q", given[2:])
	}

	// A change that reaches the console leaves nothing pending.
	if err := pendingConsole(dir, run)(ctx, []byte("next")); err != nil || pending() {
		t.Fatalf("a change that reached the console is pending: %v", err)
	}

	// Pending without a main administrator: nothing to give, and nothing left pending.
	if err := os.WriteFile(marker, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	followPendingConsole(ctx, dir, consoleHashStore{}, run)
	if len(given) != 3 || pending() {
		t.Fatalf("gave %q, pending %v", given, pending())
	}
}
