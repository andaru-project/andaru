package engine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"

	"github.com/andaru-project/andaru/internal/audit"
	"github.com/andaru-project/andaru/internal/authz"
	"github.com/andaru-project/andaru/internal/identity"
)

// ensureInitialAdmin gives a box with no account its first administrator, admin, with the password the operator chose
// in the installer: the install seed carries its hash. A box with no account and no seed (its data was lost) gets
// none: nobody can sign in until an administrator password is set on the console (andaru ctl users admin-password).
// It fails the engine's start when the seed cannot be read or the store cannot create admin, before the seed's save
// drops the hash, so the next start tries again; a hash the store refuses leaves the box with no administrator, for
// the console to set one.
func ensureInitialAdmin(ctx context.Context, stateDir string, identities identity.Store, audits interface {
	Append(context.Context, audit.Event) (audit.Event, error)
}) error {
	revision, err := identities.Revision(ctx)
	if err != nil || revision != 0 {
		return err
	}
	verifier, err := seedAdminVerifier(stateDir)
	if err != nil {
		return fmt.Errorf("read the install seed's admin password: %w", err)
	}
	if verifier == nil {
		slog.WarnContext(ctx, "no administrator and no admin password in an install seed to create one from: set its password on the console with andaru ctl users admin-password")
		return nil
	}
	account, _, _, err := identities.ResetAdminPassword(ctx, verifier)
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

// seedAdminVerifier reads the admin password's hash from the install seed. It is nil when there is no seed or it holds
// none; the seed's save checks the rest and reports a broken seed. The seed is still there: its save comes after this.
func seedAdminVerifier(stateDir string) ([]byte, error) {
	raw, err := os.ReadFile(filepath.Join(stateDir, seedFile))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var seed struct {
		AdminPasswordHash string `json:"adminPasswordHash"`
	}
	if json.Unmarshal(raw, &seed) != nil || seed.AdminPasswordHash == "" {
		return nil, nil
	}
	return []byte(seed.AdminPasswordHash), nil
}
