package engine

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"time"

	"github.com/andaru-project/andaru/internal/authz"
	"github.com/andaru-project/andaru/internal/config"
	"github.com/andaru-project/andaru/internal/generation"
)

// startLockWait is how long the engine waits at start for an activation, which restarts it when the web interface's
// addresses change, to release the generation lock: realizeRuntime's RuntimeMaxSec (180 s), which that activation,
// started before the engine, cannot outlast, and systemd's default 90 s for it to stop.
const startLockWait = 5 * time.Minute

var errLiveAuthorizationUnavailable = errors.New("live authorization is unavailable")

func initializeAuthorizationState(ctx context.Context, stateDir string) error {
	if os.Geteuid() != 0 {
		return nil
	}
	return generation.ObserveWithin(ctx, generation.Dir(stateDir), startLockWait, func(observed generation.Observation) error {
		digest := ""
		if observed.Live != nil {
			live, err := generation.Read(generation.Dir(stateDir), *observed.Live)
			if err != nil {
				return err
			}
			digest = live.AuthorizationDigest
		}
		lock, err := authz.Acquire(ctx, stateDir)
		if err != nil {
			return err
		}
		defer lock.Close()
		before, readErr := lock.Read()
		// A live digest the state does not hold (a legacy manifest without one, or an activation cut short) moves the
		// epoch on: every session ends and people sign in again, instead of no one getting in.
		after, err := lock.Advance(digest)
		if err == nil && readErr == nil && after.AuthorizationEpoch != before.AuthorizationEpoch {
			slog.WarnContext(ctx, "live authorization digest differed from the recorded one; every session has ended",
				"recorded", before.LiveDigest, "live", digest, "epoch", after.AuthorizationEpoch)
		}
		return err
	})
}

// LiveAuthorization returns the role snapshot named by Pointers.Live and its
// monotonic epoch. It acquires the authorization lock; callers must not already hold it.
func LiveAuthorization(ctx context.Context, stateDir string, configuration *config.Store) (authz.Snapshot, uint64, error) {
	if configuration == nil {
		return authz.Snapshot{}, 0, errLiveAuthorizationUnavailable
	}
	lock, err := authz.Acquire(ctx, stateDir)
	if err != nil {
		return authz.Snapshot{}, 0, err
	}
	defer lock.Close()
	return liveAuthorizationLocked(ctx, stateDir, configuration, lock)
}

func liveRoleSnapshot(ctx context.Context, stateDir string, configuration *config.Store) (authz.Snapshot, generation.Generation, error) {
	if configuration == nil {
		return authz.Snapshot{}, generation.Generation{}, errLiveAuthorizationUnavailable
	}
	pointers, err := generation.ReadPointers(generation.Dir(stateDir))
	if err != nil {
		return authz.Snapshot{}, generation.Generation{}, errors.Join(errLiveAuthorizationUnavailable, err)
	}
	if pointers.Live == nil {
		// On a brand-new appliance before the first generation is applied, built-in roles apply;
		// liveAuthorizationLocked still checks that state.LiveDigest is empty.
		snapshot, snapErr := authz.NewSnapshot(nil)
		if snapErr != nil {
			return authz.Snapshot{}, generation.Generation{}, errors.Join(errLiveAuthorizationUnavailable, snapErr)
		}
		return snapshot, generation.Generation{}, nil
	}
	live, err := generation.Read(generation.Dir(stateDir), *pointers.Live)
	if err != nil {
		return authz.Snapshot{}, generation.Generation{}, errors.Join(errLiveAuthorizationUnavailable, err)
	}
	roles, err := configuration.Roles(ctx, config.Version(live.SavedVersion))
	if err != nil {
		return authz.Snapshot{}, generation.Generation{}, errors.Join(errLiveAuthorizationUnavailable, err)
	}
	// Not checked against live.AuthorizationDigest: a saved version's roles never change, but the digest of a
	// generation applied by an older release may have been computed differently.
	snapshot, err := customRoleSnapshot(roles)
	if err != nil {
		return authz.Snapshot{}, generation.Generation{}, errors.Join(errLiveAuthorizationUnavailable, err)
	}
	return snapshot, live, nil
}

// customRoleSnapshot resolves a saved version's roles: the built-in ones among them come from this software.
func customRoleSnapshot(roles []authz.Role) (authz.Snapshot, error) {
	custom := make([]authz.Role, 0, len(roles))
	for _, role := range roles {
		if role.BuiltIn == "" {
			custom = append(custom, role)
		}
	}
	return authz.NewSnapshot(custom)
}

func liveAuthorizationLocked(ctx context.Context, stateDir string, configuration *config.Store, lock *authz.StateLock) (authz.Snapshot, uint64, error) {
	snapshot, live, err := liveRoleSnapshot(ctx, stateDir, configuration)
	if err != nil {
		return authz.Snapshot{}, 0, err
	}
	state, err := lock.Read()
	if err != nil {
		return authz.Snapshot{}, 0, errors.Join(errLiveAuthorizationUnavailable, err)
	}
	if state.LiveDigest != live.AuthorizationDigest {
		return authz.Snapshot{}, 0, fmt.Errorf("%w: live authorization digest mismatch", errLiveAuthorizationUnavailable)
	}
	return snapshot, state.AuthorizationEpoch, nil
}
