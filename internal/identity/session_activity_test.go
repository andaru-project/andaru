package identity

import (
	"context"
	"encoding/base64"
	"errors"
	"testing"
	"testing/synctest"
)

func TestSessionOver(t *testing.T) {
	const now, later = int64(1_800_000_000), int64(1_800_040_000)
	for _, c := range []struct {
		name              string
		lastSeen, expires int64
		over              bool
	}{
		{"just used", now, later, false},
		{"one second of its idle time left", now - 1799, later, false},
		{"idle", now - 1800, later, true},
		{"one second left at all", now, now + 1, false},
		{"expired", now, now, true},
		{"used just before the clock went back a little", now + 60, later, false},
		{"last used in the future", now + 61, later, true},
	} {
		if sessionOver(now, c.lastSeen, c.expires) != c.over {
			t.Errorf("%s: over = %v", c.name, !c.over)
		}
	}
}

// A clock that is set back ends the sessions used just before, wherever a session is looked at.
func TestASessionLastUsedInTheFutureIsOver(t *testing.T) { synctest.Test(t, testASessionLastUsedInTheFutureIsOver) }

func testASessionLastUsedInTheFutureIsOver(t *testing.T) {
	ctx := t.Context()
	store, _ := openTestStore(t)
	admin, _, err := store.BootstrapAdmin(ctx, "rootadmin", "Administrator", []byte("unique-admin-password-41"))
	if err != nil {
		t.Fatal(err)
	}
	signIn := func() LoginResult {
		t.Helper()
		login, err := store.AuthenticatePassword(ctx, admin.Login, "unique-admin-password-41", "192.0.2.10", 7)
		if err != nil {
			t.Fatal(err)
		}
		return login
	}
	setBack := func(sessions ...LoginResult) {
		t.Helper()
		for _, login := range sessions {
			selector, _ := splitCredential(t, login.SessionCookie)
			selectorBytes, _ := base64.RawURLEncoding.DecodeString(selector)
			if _, err := store.db.ExecContext(ctx, "UPDATE sessions SET last_seen_at=last_seen_at+3600 WHERE session_selector=?", selectorBytes); err != nil {
				t.Fatal(err)
			}
		}
	}
	// A sign-in drops them before it counts, or they would push out the session that is not over.
	kept := signIn()
	setBack(signIn(), signIn(), signIn(), signIn())
	last := signIn()
	selector, secret := splitCredential(t, kept.SessionCookie)
	if _, err = store.AuthenticateSession(ctx, selector, secret, 7, false); err != nil {
		t.Errorf("a sign-in pushed out a live session: %v", err)
	}
	setBack(last)
	selector, secret = splitCredential(t, last.SessionCookie)
	csrfSelector, csrfSecret := splitCredential(t, last.CSRFSecret)
	if err = store.ValidateCSRF(ctx, selector, secret, csrfSelector, csrfSecret); !errors.Is(err, ErrAuthentication) {
		t.Errorf("its token: %v", err)
	}
	if _, err = store.AuthenticateSession(ctx, selector, secret, 7, true); !errors.Is(err, ErrAuthentication) {
		t.Errorf("a request with it: %v", err)
	}
	setBack(signIn())
	if sessions, err := store.ListSessions(ctx, admin.ID, 7); err != nil || len(sessions) != 1 {
		t.Errorf("sessions listed: %+v, %v; want the live one alone", sessions, err)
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
