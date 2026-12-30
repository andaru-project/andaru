package identity

import (
	"context"
	"database/sql"
	"errors"
	"testing"

	"github.com/ncruces/go-sqlite3"
)

// A statement or lock wait the context ended is a cancellation; the same errors under a live context, or a storage
// error under an ended one, are not.
func TestInterruptedNamesOnlyAnEndedContext(t *testing.T) {
	ended, cancel := context.WithCancel(context.Background())
	cancel()
	for _, c := range []struct {
		ctx  context.Context
		err  error
		want bool
	}{
		{ended, sqlite3.INTERRUPT, true},
		{ended, sqlite3.BUSY, true},
		{ended, sql.ErrTxDone, true},
		{context.Background(), sqlite3.INTERRUPT, false},
		{context.Background(), sqlite3.BUSY, false},
		{context.Background(), sql.ErrTxDone, false},
		{ended, sqlite3.IOERR, false},
		{ended, errors.New("other"), false},
	} {
		if got := interrupted(c.ctx, c.err); got != c.want {
			t.Errorf("interrupted(%v, %v) = %v", c.ctx.Err(), c.err, got)
		}
	}
}

// What a client that left interrupted is a cancellation to the caller of the store too, which logs any other failure.
func TestSessionRequestsNameTheEndOfTheirContext(t *testing.T) {
	store, admin, alice := providerStore(t)
	const password = "unique-falcon-river-41"
	login, err := store.AuthenticatePassword(t.Context(), admin.Login, password, "192.0.2.10", 1)
	if err != nil {
		t.Fatal(err)
	}
	selector, secret := splitCredential(t, login.SessionCookie)
	for name, request := range map[string]func(ctx context.Context, interrupted func() error) error{
		"sign-in": func(ctx context.Context, interrupted func() error) error {
			_, err := store.AuthenticatePasswordWithIntent(ctx, admin.Login, password, "192.0.2.10", 1, func(Account) error { return interrupted() })
			return err
		},
		"provider sign-in": func(ctx context.Context, interrupted func() error) error {
			_, err := store.StartProviderSession(ctx, alice.ID, "", 1, interrupted)
			return err
		},
		"sign-out": func(ctx context.Context, interrupted func() error) error {
			return store.LogoutWithIntent(ctx, selector, secret, func(string) error { return interrupted() })
		},
		"revocation": func(ctx context.Context, interrupted func() error) error {
			return store.RevokeSessionWithIntent(ctx, admin.ID, selector, interrupted)
		},
	} {
		ctx, leave := context.WithCancel(t.Context())
		err := request(ctx, func() error { leave(); return sqlite3.INTERRUPT })
		if leave(); !errors.Is(err, context.Canceled) {
			t.Errorf("%s: %v", name, err)
		}
	}
}
