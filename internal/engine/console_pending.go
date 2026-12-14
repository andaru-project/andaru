package engine

import (
	"context"
	"errors"
	"log/slog"
	"os"
	"path/filepath"

	"github.com/andaru-project/andaru/internal/identity"
)

// consolePendingName is the state directory's file that says a console password change may not have reached the
// console (#538). It is written before the identity change that carries the console's hash commits, and removed once
// the helper succeeds, so a crash after the commit, a failed hash lookup and a failed helper all leave it. The engine's
// start gives the console the stored hash only while it exists, so a console password changed outside Andaru otherwise
// stays.
const consolePendingName = "console-password.pending"

// pendingConsole is mark, which records a console change pending before its identity change commits, and give, which
// wraps run, the console helper, to clear the record once the console took the hash. mark's undo takes the record back
// when the change does not commit, unless an earlier change left it.
func pendingConsole(stateDir string, run func(context.Context, []byte) error) (mark func() (undo func(), err error), give func(context.Context, []byte) error) {
	path := filepath.Join(stateDir, consolePendingName)
	mark = func() (func(), error) { return markConsolePending(path) }
	give = func(ctx context.Context, hash []byte) error {
		if err := run(ctx, hash); err != nil {
			return err
		}
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			slog.WarnContext(ctx, "clear the pending console password change", "error", err)
		}
		return nil
	}
	return mark, give
}

// markConsole runs mark, if any: a change that cannot be recorded pending fails before it commits. Its undo, for a
// change that did not commit, is never nil.
func markConsole(mark func() (func(), error)) (func(), error) {
	if mark == nil {
		return func() {}, nil
	}
	return mark()
}

func markConsolePending(path string) (func(), error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if errors.Is(err, os.ErrExist) {
		// An earlier change has not reached the console yet: it stays pending whatever this one does.
		return func() {}, nil
	}
	if err != nil {
		return nil, err
	}
	if err = f.Close(); err != nil {
		return nil, err
	}
	undo := func() {
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			slog.Warn("clear the pending console password change", "error", err)
		}
	}
	if err = syncStateDir(filepath.Dir(path)); err != nil {
		undo()
		return nil, err
	}
	return undo, nil
}

// followPendingConsole gives the console the stored hash at the engine's start, when a change may not have reached it.
// give is pendingConsole's.
func followPendingConsole(ctx context.Context, stateDir string, identities identity.Store, give func(context.Context, []byte) error) {
	path := filepath.Join(stateDir, consolePendingName)
	if _, err := os.Stat(path); err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			slog.WarnContext(ctx, "read the pending console password change", "error", err)
		}
		return
	}
	hash, err := identities.ConsolePasswordHash(ctx)
	if err != nil {
		slog.WarnContext(ctx, "the console account admin keeps its old password", "error", err)
		return
	}
	if hash == nil {
		// No main administrator: nothing to give, and nothing pending once one is made.
		if err = os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			slog.WarnContext(ctx, "clear the pending console password change", "error", err)
		}
		return
	}
	followConsole(ctx, give, hash)
}
