package engine

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"time"

	"github.com/andaru-project/andaru/internal/audit"
	"github.com/andaru-project/andaru/internal/authz"
	"github.com/andaru-project/andaru/internal/config"
	"github.com/andaru-project/andaru/internal/identity"
)

// ensureInitialAdmin gives a box with no account its first administrator, admin, with the password the operator chose
// in the installer or for a factory reset: the install seed carries its hash. A reset's seed is audited before it. A box with no account and no seed (its data was lost) gets
// none: nobody can sign in until an administrator password is set on the console (andaru ctl users admin-password).
// It fails the engine's start when the seed cannot be read or the store cannot create admin, before the seed's save
// drops the hash, so the next start tries again; a hash the store refuses leaves the box with no administrator, for
// the console to set one.
func ensureInitialAdmin(ctx context.Context, stateDir string, identities identity.Store, audits interface {
	Append(context.Context, audit.Event) (audit.Event, error)
	ListEvents(context.Context, uint64, int) ([]audit.Event, error)
}) error {
	revision, err := identities.Revision(ctx)
	if err != nil || revision != 0 {
		return err
	}
	hashes, reset, err := readSeedAdmin(stateDir)
	if err != nil {
		return fmt.Errorf("read the install seed's admin password: %w", err)
	}
	if hashes.Verifier == nil {
		slog.WarnContext(ctx, "no administrator and no admin password in an install seed to create one from: set its password on the console with andaru ctl users admin-password")
		return nil
	}
	if reset != nil {
		// A start cut short since wrote it already: nothing else writes to this store before the account is there.
		if events, err := audits.ListEvents(ctx, 0, 1); err != nil || len(events) == 0 {
			auditReset(ctx, reset, audits.Append)
		}
	}
	account, _, _, err := identities.ResetAdminPassword(ctx, hashes)
	if errors.Is(err, identity.ErrInvalid) {
		// A broken hash never gets better: the box starts, and the console sets the password.
		slog.ErrorContext(ctx, "the install seed's admin password hash is invalid: set the password on the console with andaru ctl users admin-password")
		return nil
	}
	if err != nil {
		return fmt.Errorf("create the first administrator: %w", err)
	}
	if _, err = audits.Append(ctx, audit.Event{
		Actor: authz.Actor{Kind: authz.ActorSystem, ID: "root"}, Source: "local", Action: audit.ActionAccountCreated,
		Target: account.ID, Result: audit.ResultSuccess, Category: audit.CategoryProtected,
	}); err != nil {
		slog.ErrorContext(ctx, "audit the first administrator", "error", err)
	}
	return nil
}

// auditReset records who asked for the factory reset that wrote the seed, at the time they did: the old audit store
// went with the old installation.
func auditReset(ctx context.Context, r *config.SeedReset, record func(context.Context, audit.Event) (audit.Event, error)) {
	reason := audit.ReasonFactoryResetBackupSkipped
	if *r.Backup {
		reason = audit.ReasonFactoryResetBackupWritten
	}
	event := audit.Event{
		At: r.At, Actor: authz.Actor(r.Actor), Source: r.Source, Action: audit.ActionFactoryResetStarted,
		Result: audit.ResultSuccess, Category: audit.CategoryProtected, Metadata: map[string]string{audit.MetadataReasonCode: reason},
	}
	if err := recordAt(ctx, event, record); err != nil {
		// The seed goes once it is saved; the system log keeps who asked.
		slog.ErrorContext(ctx, "record who started the factory reset", "error", err, "actor_kind", r.Actor.Kind, "actor_id", r.Actor.ID, "source", r.Source)
	}
}

// recordAt records an event of before this start of the engine.
func recordAt(ctx context.Context, event audit.Event, record func(context.Context, audit.Event) (audit.Event, error)) error {
	_, err := record(ctx, event)
	if errors.Is(err, audit.ErrInvalid) {
		// A box without a battery for its clock can be behind the event's time, which the store refuses: the time is now.
		event.At = time.Time{}
		_, err = record(ctx, event)
	}
	return err
}

// readSeedAdmin reads the admin password's hashes from the install seed, and the factory reset that wrote it, if one
// did. The verifier is nil when there is no seed, or config.ReadInstallSeed refuses it: the seed's save reports a
// broken seed. The seed is still there: its save comes after this.
func readSeedAdmin(stateDir string) (identity.AdminHashes, *config.SeedReset, error) {
	raw, err := os.ReadFile(filepath.Join(stateDir, seedFile))
	if errors.Is(err, fs.ErrNotExist) {
		return identity.AdminHashes{}, nil, nil
	}
	if err != nil {
		return identity.AdminHashes{}, nil, err
	}
	// Only from a seed the boot path took too, which gave the console its password from it (#538).
	seed, refused := config.ReadInstallSeed(raw)
	if refused != nil {
		return identity.AdminHashes{}, nil, nil
	}
	return identity.AdminHashes{Verifier: []byte(seed.AdminPasswordHash), Console: []byte(seed.AdminConsoleHash)}, seed.Reset, nil
}
