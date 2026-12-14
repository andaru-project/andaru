package engine

import (
	"context"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"time"

	"github.com/andaru-project/andaru/internal/identity"
)

// ConsolePendingName is the state directory's file that says a console password change may not have reached the
// console (#538). It is written before the identity change that carries the console's hash commits (and by the boot
// realizer, before the install seed's move, when its console write failed: #637), and removed once the helper succeeds, so a crash after the commit, a failed hash lookup and a failed helper all leave it. The engine's
// start gives the console the stored hash only while it exists, so a console password changed outside Andaru otherwise
// stays.
const ConsolePendingName = "console-password.pending"

// pendingConsole is mark, which records a console change pending before its identity change commits, and give, which
// wraps run, the console helper, to clear the record once the console took the hash. mark's undo takes the record back
// when the change does not commit, unless an earlier change left it.
func pendingConsole(stateDir string, run func(context.Context, []byte) error) (mark func() (undo func(), err error), give func(context.Context, []byte) error) {
	path := filepath.Join(stateDir, ConsolePendingName)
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
	path := filepath.Join(stateDir, ConsolePendingName)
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

// consolePasswordUnit gives the console account admin a hash with andaru realize console-password, in a transient
// unit that reads the hash from a root-only file in dir, the engine's runtime directory, never from a command line.
// Not systemd-run --pipe: it hands its pipes to PID 1 over D-Bus, and SELinux denies dbus-broker reading them
// (fifo_file, dontaudit'ed), so the unit never started on an enforcing box (#635, as #468). run is runHelper: a failed
// helper fails with its exit status.
func consolePasswordUnit(dir string, run func(ctx context.Context, name string, args ...string) error) func(context.Context, []byte) error {
	return func(ctx context.Context, hash []byte) error {
		// It runs under the authorization lock, which keeps the console's password the last one set: briefly.
		ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
		defer cancel()
		f, err := os.CreateTemp(dir, "console-password-*")
		if err != nil {
			return err
		}
		defer os.Remove(f.Name())
		_, err = f.Write(hash)
		if err = errors.Join(err, f.Close()); err != nil {
			return err
		}
		return run(ctx, "/usr/bin/systemd-run", "--quiet", "--collect", "--wait", "--unit=andaru-realize-console-password",
			"-p", "RuntimeMaxSec=15", "-p", "StandardInput=file:"+f.Name(), andaruBinary, "realize", "console-password")
	}
}
