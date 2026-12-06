package engine

import (
	"context"
	"encoding/json"
	"errors"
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
// A failure is logged, and the next start tries again.
func ensureInitialAdmin(ctx context.Context, stateDir string, identities identity.Store, audits interface {
	Append(context.Context, audit.Event) (audit.Event, error)
}) {
	revision, err := identities.Revision(ctx)
	if err == nil && revision != 0 {
		return
	}
	var verifier []byte
	if err == nil {
		verifier, err = seedAdminVerifier(stateDir)
	}
	if err == nil && verifier == nil {
		slog.WarnContext(ctx, "no administrator and no install seed to create one from: set its password on the console with andaru ctl users admin-password")
		return
	}
	var account identity.Account
	if err == nil {
		account, _, _, err = identities.ResetAdminPassword(ctx, verifier)
	}
	if err != nil {
		slog.ErrorContext(ctx, "create the first administrator", "error", err)
		return
	}
	if _, err = audits.Append(ctx, audit.Event{
		Actor: authz.Actor{Kind: authz.ActorSystem, ID: "root"}, Source: "local", Action: audit.ActionAccountCreated,
		Target: account.ID, Result: audit.ResultSuccess, Category: audit.CategoryProtected,
	}); err != nil {
		slog.ErrorContext(ctx, "audit the first administrator", "error", err)
	}
}

// seedAdminVerifier reads the admin password's hash from the install seed, or from its record while that still holds
// the seed. It is nil when neither holds one. The seed's other fields are the seed's own to check.
func seedAdminVerifier(stateDir string) ([]byte, error) {
	for _, name := range []string{seedFile, seedRecordFile} {
		raw, err := os.ReadFile(filepath.Join(stateDir, name))
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, err
		}
		var seed struct {
			AdminPasswordHash string `json:"adminPasswordHash"`
		}
		if json.Unmarshal(raw, &seed) == nil && seed.AdminPasswordHash != "" {
			return []byte(seed.AdminPasswordHash), nil
		}
	}
	return nil, nil
}
