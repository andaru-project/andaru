package identity

import (
	"context"
	"errors"
	"testing"
)

func TestPasswordIntentPrecedesSessionAndOwnSessionLifecycle(t *testing.T) {
	ctx := context.Background()
	store, _ := openTestStore(t)
	admin, _, err := store.BootstrapAdmin(ctx, "rootadmin", "Administrator", []byte("unique-admin-password-41"))
	if err != nil {
		t.Fatal(err)
	}
	intentErr := errors.New("audit unavailable")
	if _, err = store.AuthenticatePasswordWithIntent(ctx, admin.Login, "unique-admin-password-41", "192.0.2.10", 7, func(Account) error {
		return intentErr
	}); !errors.Is(err, intentErr) {
		t.Fatalf("login intent failure = %v", err)
	}
	var count int
	if err = store.db.QueryRowContext(ctx, "SELECT count(*) FROM sessions").Scan(&count); err != nil || count != 0 {
		t.Fatalf("session committed before intent: count=%d err=%v", count, err)
	}
	login, err := store.AuthenticatePasswordWithIntent(ctx, admin.Login, "unique-admin-password-41", "192.0.2.10", 7, func(account Account) error {
		if account.ID != admin.ID {
			t.Fatalf("intent account = %q, want %q", account.ID, admin.ID)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	selector, secret := splitCredential(t, login.SessionCookie)
	sessions, err := store.ListSessions(ctx, admin.ID, 7)
	if err != nil || len(sessions) != 1 || sessions[0].Selector != selector || sessions[0].CreatedAt.IsZero() || sessions[0].LastSeenAt.IsZero() || sessions[0].ExpiresAt.IsZero() {
		t.Fatalf("sessions = %+v, err=%v", sessions, err)
	}
	if err = store.RevokeSession(ctx, admin.ID, selector); err != nil {
		t.Fatal(err)
	}
	if _, err = store.AuthenticateSession(ctx, selector, secret, 7, true); !errors.Is(err, ErrAuthentication) {
		t.Fatalf("revoked session authentication = %v", err)
	}
	if err = store.RevokeSession(ctx, admin.ID, selector); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing session revocation = %v", err)
	}
}

// A limiter that cannot be read or written is a storage failure, not too many attempts.
func TestSignInReportsAStorageFailureOfItsLimiter(t *testing.T) {
	const password = "unique-admin-password-41"
	refuse := func(event string) string {
		return "CREATE TRIGGER full BEFORE " + event + " ON login_limits BEGIN SELECT RAISE(ABORT,'disk full'); END"
	}
	for _, c := range []struct{ name, breaks, password string }{
		{"before the password", "DROP TABLE source_limits", password},
		{"counting a wrong password", refuse("UPDATE"), "wrong"},
		{"clearing after the right one", refuse("DELETE"), password},
	} {
		t.Run(c.name, func(t *testing.T) {
			store, _ := openTestStore(t)
			admin, _, err := store.BootstrapAdmin(t.Context(), "rootadmin", "Administrator", []byte(password))
			if err != nil {
				t.Fatal(err)
			}
			if _, err = store.AuthenticatePassword(t.Context(), admin.Login, "wrong", "192.0.2.10", 1); !errors.Is(err, ErrAuthentication) {
				t.Fatal(err)
			}
			if _, err = store.db.ExecContext(t.Context(), c.breaks); err != nil {
				t.Fatal(err)
			}
			if _, err = store.AuthenticatePassword(t.Context(), admin.Login, c.password, "192.0.2.10", 1); err == nil || errors.Is(err, ErrRateLimited) || errors.Is(err, ErrAuthentication) {
				t.Fatalf("sign-in = %v, want the storage failure", err)
			}
		})
	}
}

// A request that read the authorization before an apply changed it does not end the sessions started since.
func TestAnOlderEpochKeepsNewerSessions(t *testing.T) {
	const password = "unique-admin-password-41"
	store, _ := openTestStore(t)
	admin, _, err := store.BootstrapAdmin(t.Context(), "rootadmin", "Administrator", []byte(password))
	if err != nil {
		t.Fatal(err)
	}
	signIn := func(epoch uint64) (selector, secret string) {
		t.Helper()
		login, err := store.AuthenticatePassword(t.Context(), admin.Login, password, "192.0.2.10", epoch)
		if err != nil {
			t.Fatal(err)
		}
		return splitCredential(t, login.SessionCookie)
	}
	signIn(7)
	newer, secret := signIn(8)
	if _, err = store.ListSessions(t.Context(), admin.ID, 7); err != nil {
		t.Fatal(err)
	}
	if _, err = store.AuthenticateSession(t.Context(), newer, secret, 8, true); err != nil {
		t.Errorf("the newer session after a delayed list: %v", err)
	}
	for range maxAccountSessions - 1 {
		signIn(8)
	}
	signIn(7) // the account has as many sessions as it may
	if _, err = store.AuthenticateSession(t.Context(), newer, secret, 8, true); err != nil {
		t.Fatalf("the newer session after a delayed sign-in: %v", err)
	}
	sessions, err := store.ListSessions(t.Context(), admin.ID, 8)
	if err != nil || len(sessions) != maxAccountSessions {
		t.Fatalf("%d sessions, %v; want the %d newer ones", len(sessions), err, maxAccountSessions)
	}
}
