package engine

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"slices"

	"github.com/andaru-project/andaru/internal/audit"
	"github.com/andaru-project/andaru/internal/authz"
	"github.com/andaru-project/andaru/internal/config"
	"github.com/andaru-project/andaru/internal/identity"
)

// lockHeld is the lock of an operation whose caller holds the authorization lock already.
func lockHeld(_ context.Context, fn func() error) error { return fn() }

// reconcileProviderAccounts takes from each provider account the roles the saved settings no longer give: all of them
// when its issuer is not the configured one, and otherwise each one the mapping does not name. It never adds a role, and
// does nothing on a standby. An account that fails leaves the others reconciled. The caller holds the authorization lock
// since before the settings were saved, so no sign-in stores roles of the settings before.
func (c *securityCoordinator) reconcileProviderAccounts(ctx context.Context, configuration *config.Store) error {
	if c.standby != nil && c.standby() {
		return nil
	}
	ctx = context.WithoutCancel(ctx) // the settings are saved: a client that leaves does not stop it
	issuer, mapped, err := configuration.ProviderRoles(ctx)
	if err != nil {
		return fmt.Errorf("read the sign-in provider's roles: %w", err)
	}
	var failed error
	for after := ""; ; {
		page, err := c.identities.ListAccounts(ctx, after, identity.MaxAccountPageSize)
		if err != nil {
			return errors.Join(failed, fmt.Errorf("list the accounts: %w", err))
		}
		for _, account := range page.Items {
			if account.External == nil {
				continue
			}
			keep := mapped
			if account.External.Issuer != issuer {
				keep = nil
			}
			if !slices.ContainsFunc(account.RoleIDs, func(role string) bool { return !slices.Contains(keep, role) }) {
				continue
			}
			execution, err := c.executeUnder(ctx, lockHeld, requestActor{Actor: authz.Actor{Kind: authz.ActorSystem, ID: "root"}, Source: "local"},
				"op-"+rand.Text(), []byte("provider-roles\x00"+account.ID), audit.ActionAccountUpdated, audit.CategoryProtected, account.ID, nil,
				func(ctx context.Context) (string, any, error) {
					return account.ID, nil, c.identities.RetainProviderRoles(ctx, account.ID, keep)
				})
			if err = errors.Join(err, execution.MutationErr); err != nil {
				failed = errors.Join(failed, fmt.Errorf("take roles from account %s: %w", account.ID, err))
			}
		}
		if page.NextCursor == "" {
			return failed
		}
		after = page.NextCursor
	}
}
