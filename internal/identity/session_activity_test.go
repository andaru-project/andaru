package identity

import (
	"context"
	"encoding/base64"
	"errors"
	"testing"
)

// A clock that is set back must not lengthen a session: how long it went unused is unknown then. A minute is allowed, as a
// clock that is kept right is set back a little now and then.
func TestASessionLastUsedInTheFutureIsOver(t *testing.T) {
	ctx := t.Context()
	store, _ := openTestStore(t)
	admin, _, err := store.BootstrapAdmin(ctx, "rootadmin", "Administrator", []byte("unique-admin-password-41"))
	if err != nil {
		t.Fatal(err)
	}
	signIn := func(ahead int) (selector, secret, csrfSelector, csrfSecret string) {
		t.Helper()
		login, err := store.AuthenticatePassword(ctx, admin.Login, "unique-admin-password-41", "192.0.2.10", 7)
		if err != nil {
			t.Fatal(err)
		}
		selector, secret = splitCredential(t, login.SessionCookie)
		csrfSelector, csrfSecret = splitCredential(t, login.CSRFSecret)
		selectorBytes, _ := base64.RawURLEncoding.DecodeString(selector)
		if _, err = store.db.ExecContext(ctx, "UPDATE sessions SET last_seen_at=unixepoch()+? WHERE session_selector=?", ahead, selectorBytes); err != nil {
			t.Fatal(err)
		}
		return selector, secret, csrfSelector, csrfSecret
	}
	// Set back by half the allowance, which leaves the test's own time out of it.
	selector, secret, csrfSelector, csrfSecret := signIn(30)
	if err = store.ValidateCSRF(ctx, selector, secret, csrfSelector, csrfSecret); err != nil {
		t.Errorf("a token after a small correction: %v", err)
	}
	if _, err = store.AuthenticateSession(ctx, selector, secret, 7, false); err != nil {
		t.Errorf("a session after a small correction: %v", err)
	}
	selector, secret, csrfSelector, csrfSecret = signIn(3600)
	if err = store.ValidateCSRF(ctx, selector, secret, csrfSelector, csrfSecret); !errors.Is(err, ErrAuthentication) {
		t.Errorf("a token of a session last used an hour from now: %v", err)
	}
	if _, err = store.AuthenticateSession(ctx, selector, secret, 7, true); !errors.Is(err, ErrAuthentication) {
		t.Errorf("a session last used an hour from now: %v", err)
	}
	signIn(3600)
	if sessions, err := store.ListSessions(ctx, admin.ID, 7); err != nil || len(sessions) != 1 {
		t.Errorf("sessions listed: %+v, %v; want the first alone", sessions, err)
	}
}

func TestOnlyActivityKeepsASessionAlive(t *testing.T) {
	ctx := context.Background()
	store, _ := openTestStore(t)
	admin, _, err := store.BootstrapAdmin(ctx, "rootadmin", "Administrator", []byte("unique-admin-password-41"))
	if err != nil {
		t.Fatal(err)
	}
	login, err := store.AuthenticatePassword(ctx, admin.Login, "unique-admin-password-41", "192.0.2.10", 7)
	if err != nil {
		t.Fatal(err)
	}
	selector, secret := splitCredential(t, login.SessionCookie)
	selectorBytes, _ := base64.RawURLEncoding.DecodeString(selector)
	idleFor := func(seconds int) {
		t.Helper()
		if _, err := store.db.ExecContext(ctx, "UPDATE sessions SET last_seen_at=unixepoch()-? WHERE session_selector=?", seconds, selectorBytes); err != nil {
			t.Fatal(err)
		}
	}
	idleFor(1700)
	if _, err = store.AuthenticateSession(ctx, selector, secret, 7, false); err != nil {
		t.Fatalf("poll within the idle time: %v", err)
	}
	// 101 seconds pass, so the session is idle for good unless the poll reset its time.
	if _, err = store.db.ExecContext(ctx, "UPDATE sessions SET last_seen_at=last_seen_at-101 WHERE session_selector=?", selectorBytes); err != nil {
		t.Fatal(err)
	}
	if _, err = store.AuthenticateSession(ctx, selector, secret, 7, false); !errors.Is(err, ErrAuthentication) {
		t.Fatalf("polls kept an idle session alive: %v", err)
	}

	login, err = store.AuthenticatePassword(ctx, admin.Login, "unique-admin-password-41", "192.0.2.10", 7)
	if err != nil {
		t.Fatal(err)
	}
	selector, secret = splitCredential(t, login.SessionCookie)
	selectorBytes, _ = base64.RawURLEncoding.DecodeString(selector)
	for name, activity := range map[string]func() error{
		"a request of the user's": func() error {
			_, err := store.AuthenticateSession(ctx, selector, secret, 7, true)
			return err
		},
		"a page that loads": func() error {
			_, err := store.SessionCSRF(ctx, selector, secret, 7)
			return err
		},
	} {
		idleFor(1700)
		if err := activity(); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		var recent bool
		if err := store.db.QueryRowContext(ctx, "SELECT last_seen_at>unixepoch()-60 FROM sessions WHERE session_selector=?", selectorBytes).Scan(&recent); err != nil || !recent {
			t.Fatalf("%s did not reset the idle time: recent=%v err=%v", name, recent, err)
		}
	}
}
