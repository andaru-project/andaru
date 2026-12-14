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
// console (#538). It is written before the helper runs and removed once the helper succeeds. The engine's start gives
// the console the stored hash only while it exists, so a console password changed outside Andaru otherwise stays.
const consolePendingName = "console-password.pending"

// pendingConsole wraps run, the console helper, so a change that does not reach the console is given again at the
// next start.
func pendingConsole(stateDir string, run func(context.Context, []byte) error) func(context.Context, []byte) error {
	path := filepath.Join(stateDir, consolePendingName)
	return func(ctx context.Context, hash []byte) error {
		if err := markConsolePending(path); err != nil {
			slog.WarnContext(ctx, "mark the console password change pending", "error", err)
		}
		if err := run(ctx, hash); err != nil {
			return err
		}
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			slog.WarnContext(ctx, "clear the pending console password change", "error", err)
		}
		return nil
	}
}

func markConsolePending(path string) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	if err = f.Close(); err != nil {
		return err
	}
	return syncStateDir(filepath.Dir(path))
}

// followPendingConsole gives the console the stored hash at the engine's start, when a change may not have reached it.
func followPendingConsole(ctx context.Context, stateDir string, identities identity.Store, run func(context.Context, []byte) error) {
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
	followConsole(ctx, pendingConsole(stateDir, run), hash)
}
