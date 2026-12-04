package engine

import (
	"context"
	"log/slog"

	"github.com/andaru-project/andaru/internal/audit"
	"github.com/andaru-project/andaru/internal/authz"
	"github.com/andaru-project/andaru/internal/identity"
)

// ensureInitialAdmin gives a box with no account its first administrator: admin, with the default password admin,
// which must be changed at the first sign-in before anything else. A failure is logged, and the next start tries again.
func ensureInitialAdmin(ctx context.Context, identities identity.Store, audits interface {
	Append(context.Context, audit.Event) (audit.Event, error)
}) {
	revision, err := identities.Revision(ctx)
	if err == nil && revision != 0 {
		return
	}
	var account identity.Account
	if err == nil {
		account, _, err = identities.BootstrapInitialAdmin(ctx)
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
