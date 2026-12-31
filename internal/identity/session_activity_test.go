package identity

import (
	"context"
	"encoding/base64"
	"errors"
	"testing"
	"testing/synctest"
	"time"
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
func TestASessionLastUsedInTheFutureIsOver(t *testing.T) {
	synctest.Test(t, testASessionLastUsedInTheFutureIsOver)
}

func testASessionLastUsedInTheFutureIsOver(t *testing.T) {
	ctx := t.Context()
	store, _ := openTestStore(t)
	admin, _, err := store.BootstrapAdmin(ctx, "rootadmin", "Administrator", []byte("unique-admin-password-41"))
	if err != nil {
		t.Fatal(err)
	}
	signIn := func() LoginResult {
		t.Helper()
		time.Sleep(time.Second) // the order of the sessions follows their times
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

// Limits of before the clock was set back end, or they would last as long as the step, and no wrong password would count
// until then.
func TestAClockSetBackEndsTheLimits(t *testing.T) {
	ctx := t.Context()
	const before = int64(1_800_000_000)
	s, _ := openTestStore(t)
	login, account := s.loginBucketHash("rootadmin"), s.bucketHash("prompt", []byte("account"))
	sources, count, err := s.sourceBuckets("192.0.2.10")
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name  string
		fail  func(now int64) error
		begin func(now int64) error
	}{
		{"sign-in", func(now int64) error { return s.recordLoginFailure(ctx, login, sources, count, now) },
			func(now int64) error { return s.beginLogin(ctx, login, sources, count, at(now)) }},
		{"source", func(now int64) error { return s.recordLoginFailure(ctx, login, sources, count, now) },
			func(now int64) error { return s.beginLogin(ctx, s.loginBucketHash("another"), sources, count, at(now)) }},
		{"prompt", func(now int64) error { return s.recordPrompt(ctx, account, false, now) },
			func(now int64) error { return s.beginPrompt(ctx, account, at(now)) }},
	} {
		now := before
		for _, back := range []int64{0, 3 * 24 * 60 * 60} {
			now -= back
			if err := c.begin(now); err != nil {
				t.Errorf("%s, %d s back: %v", c.name, back, err)
			}
			for range failureWindowSlots {
				if err := c.fail(now); err != nil {
					t.Fatal(err)
				}
			}
			for _, at := range []int64{now, now - sessionAheadSeconds} { // a clock that is kept right goes back a little
				if err := c.begin(at); !errors.Is(err, ErrRateLimited) {
					t.Errorf("%s, %d s back, after the failures: %v", c.name, back, err)
				}
			}
		}
		if _, err := s.db.ExecContext(ctx, "DELETE FROM login_limits; DELETE FROM source_limits"); err != nil {
			t.Fatal(err)
		}
	}
}

func at(now int64) func() time.Time { return func() time.Time { return time.Unix(now, 0) } }

func TestAClockSetBackEndsTheLimitsOfTheProvidersSignIn(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const source = "192.0.2.10"
		s, _ := openTestStore(t)
		for range failureWindowSlots {
			if err := s.ProviderSignInFailed(t.Context(), source); err != nil {
				t.Fatal(err)
			}
		}
		if err := s.BeginProviderSignIn(t.Context(), source); !errors.Is(err, ErrRateLimited) {
			t.Fatalf("after the failures: %v", err)
		}
		if _, err := s.db.ExecContext(t.Context(), "UPDATE source_limits SET backoff_until=backoff_until+86400,expires_at=expires_at+86400"); err != nil {
			t.Fatal(err)
		}
		if err := s.BeginProviderSignIn(t.Context(), source); err != nil {
			t.Fatalf("a day back: %v", err)
		}
	})
}

// A sign-in or prompt that waited for the database takes the limits that came meanwhile for what they are.
func TestABeginThatWaitsEndsNoLimit(t *testing.T) {
	for name, begin := range map[string]func(ctx context.Context, s *store) error{
		"sign-in": func(ctx context.Context, s *store) error {
			return s.beginLogin(ctx, s.loginBucketHash("another"), [2]sourceBucket{}, 0, time.Now)
		},
		"prompt": func(ctx context.Context, s *store) error {
			return s.beginPrompt(ctx, s.bucketHash("prompt", []byte("another")), time.Now)
		},
	} {
		synctest.Test(t, func(t *testing.T) {
			ctx := t.Context()
			s, _ := openTestStore(t)
			login := s.loginBucketHash("rootadmin")
			tx, err := s.db.BeginTx(ctx, nil)
			if err != nil {
				t.Fatal(err)
			}
			defer tx.Rollback()
			began := make(chan error, 1)
			go func() { began <- begin(ctx, s) }()
			synctest.Wait()
			time.Sleep(90 * time.Second)
			for range failureWindowSlots {
				if err = recordLoginBucketFailure(ctx, tx, login, "login", time.Now().Unix()); err != nil {
					t.Fatal(err)
				}
			}
			if err = errors.Join(tx.Commit(), <-began); err != nil {
				t.Fatal(err)
			}
			if err = s.beginLogin(ctx, login, [2]sourceBucket{}, 0, time.Now); !errors.Is(err, ErrRateLimited) {
				t.Errorf("%s: the limit ended: %v", name, err)
			}
		})
	}
}

// A sign-in that waited for the database looks at the clock after the wait: another session's use meanwhile is not ahead.
func TestASignInThatWaitsEndsNoSessionInUse(t *testing.T) {
	synctest.Test(t, testASignInThatWaitsEndsNoSessionInUse)
}

func testASignInThatWaitsEndsNoSessionInUse(t *testing.T) {
	ctx := t.Context()
	s, _, admin := promptStore(t)
	used, err := s.AuthenticatePassword(ctx, admin.Login, promptPassword, "192.0.2.10", 7)
	if err != nil {
		t.Fatal(err)
	}
	accountEpoch, passwordEpoch := int64(0), int64(0)
	if err = s.db.QueryRowContext(ctx, "SELECT account_epoch,password_epoch FROM sessions").Scan(&accountEpoch, &passwordEpoch); err != nil {
		t.Fatal(err)
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	signedIn := make(chan error, 1)
	go func() {
		_, err := s.createSession(ctx, admin.ID, "", uint64(accountEpoch), uint64(passwordEpoch), 7)
		signedIn <- err
	}()
	synctest.Wait()
	time.Sleep(90 * time.Second)
	if _, err = tx.ExecContext(ctx, "UPDATE sessions SET last_seen_at=?", time.Now().Unix()); err != nil {
		t.Fatal(err)
	}
	if err = tx.Commit(); err != nil {
		t.Fatal(err)
	}
	if err = <-signedIn; err != nil {
		t.Fatal(err)
	}
	selector, secret := splitCredential(t, used.SessionCookie)
	if _, err = s.AuthenticateSession(ctx, selector, secret, 7, false); err != nil {
		t.Errorf("the session in use ended: %v", err)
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
