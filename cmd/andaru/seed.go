package main

import (
	"context"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"syscall"

	"github.com/andaru-project/andaru/internal/config"
	"github.com/andaru-project/andaru/internal/engine"
)

// stagedSeed is where the ISO's installer leaves the first settings (docs/dev/install-seed.md); tests replace it.
var stagedSeed = "/var/andaru-install/install-seed.json"

// moveSeed moves the installer's seed into the state directory: written there under a temporary name, synced and
// renamed, the directories synced, and only then the staged copy removed. A staged copy next to an existing target is
// stale and discarded. The temporary file is created in the state directory, so it takes that directory's label.
// Before a move, it gives the console account admin the seed's console password (#535); a power cut before the move
// gives it again at the next boot. A seed the engine will refuse leaves admin with no console password; a failed write
// leaves the console change pending for the engine's start to retry.
func moveSeed(stateDir string) error {
	body, err := os.ReadFile(stagedSeed)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	target := filepath.Join(stateDir, "install-seed.json")
	// A target already there wins; it is still synced below, as an earlier move may have failed after its rename.
	if _, err = os.Lstat(target); os.IsNotExist(err) {
		// A fresh install has no state directory yet: create it as the engine unit's StateDirectoryMode would.
		if err = os.Mkdir(stateDir, 0o700); err != nil && !os.IsExist(err) {
			return err
		}
		if seed, refused := config.ReadInstallSeed(body); refused != nil {
			slog.Warn("the install seed is refused; the console account admin gets no password", "error", refused)
		} else if err = setConsolePassword(context.Background(), []byte(seed.AdminConsoleHash)); err != nil {
			slog.Warn("the console account admin gets no password yet: the engine gives it at its start", "error", err)
			// The engine imports the seed's console hash and, while this marker exists, retries the console at each
			// start (#637). Durable before the move: a seed moved with no marker would never be retried.
			marker := filepath.Join(stateDir, engine.ConsolePendingName)
			if err = errors.Join(os.WriteFile(marker, nil, 0o600), syncDir(stateDir)); err != nil {
				return err
			}
		} else {
			// On disk before the seed's move is: a power cut must not keep the move and lose the password.
			syscall.Sync()
		}
		// A temporary file left by a power cut mid-move would make commitRendered's exclusive create fail.
		if err = os.Remove(target + ".andaru-tmp"); err != nil && !os.IsNotExist(err) {
			return err
		}
		if err = commitRendered(target, body, 0o600); err != nil {
			return err
		}
	} else if err != nil {
		return err
	}
	// The parent too, for a state directory the move created.
	if err = errors.Join(syncDir(stateDir), syncDir(filepath.Dir(stateDir))); err != nil {
		return err
	}
	return os.Remove(stagedSeed)
}

func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	return errors.Join(d.Sync(), d.Close())
}
