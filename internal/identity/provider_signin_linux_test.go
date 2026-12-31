package identity

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"testing"
	"testing/synctest"
	"time"
)

func TestStartProviderSession(t *testing.T) {
	ctx := t.Context()
	s, admin, alice := providerStore(t)
	// A restore raises the password epoch of every account, also of one without a password.
	if _, err := s.db.ExecContext(ctx, "UPDATE metadata SET value=value+1 WHERE key=?", "password_epoch:"+alice.ID); err != nil {
		t.Fatal(err)
	}
	before := 0
	intent := func() error { before++; return nil }
	result, err := s.StartProviderSession(ctx, alice.ID, "", 3, intent)
	if err != nil || before != 1 || result.Account.ID != alice.ID {
		t.Fatalf("%+v, %v, %d intents", result.Account, err, before)
	}
	sessions := func() (count int) {
		t.Helper()
		if err := s.db.QueryRowContext(ctx, "SELECT count(*) FROM sessions").Scan(&count); err != nil {
			t.Fatal(err)
		}
		return count
	}
	if sessions() != 1 {
		t.Fatal("no session")
	}
	failure := errors.New("audit")
	if _, err = s.StartProviderSession(ctx, alice.ID, "", 3, func() error { return failure }); !errors.Is(err, failure) || sessions() != 1 {
		t.Fatalf("a failed intent: %v", err)
	}
	// A change between the check and the session refuses it.
	if _, err = s.StartProviderSession(ctx, alice.ID, "", 3, func() error {
		return s.DisableAccount(ctx, alice.ID, revisionOf(t, s))
	}); !errors.Is(err, ErrAuthentication) || sessions() != 0 {
		t.Fatalf("disabled meanwhile: %v, %d sessions", err, sessions())
	}
	enabled := true
	if _, _, err = s.UpdateAccount(ctx, alice.ID, revisionOf(t, s), UpdateAccountInput{Enabled: &enabled}); err != nil {
		t.Fatal(err)
	}
	none := providerPerson
	none.RoleIDs = nil
	if _, err = s.SyncProviderAccount(ctx, none); err != nil {
		t.Fatal(err)
	}
	for name, id := range map[string]string{"local": admin.ID, "no role": alice.ID} {
		if _, err = s.StartProviderSession(ctx, id, "", 3, intent); !errors.Is(err, ErrAuthentication) || before != 1 || sessions() != 0 {
			t.Fatalf("%s: %v", name, err)
		}
	}
}

// Failures of one way to sign in never limit the other, from one source or with its rows full.
func TestProviderSignInsAreLimitedApart(t *testing.T) {
	synctest.Test(t, testProviderSignInsAreLimitedApart)
}

func testProviderSignInsAreLimitedApart(t *testing.T) {
	ctx := t.Context()
	const password, source = "unique-falcon-river-41", "2001:db8::7"
	s, _, _ := providerStore(t)
	signIn := func() error {
		_, err := s.AuthenticatePassword(ctx, AdminLogin, password, source, 1)
		return err
	}
	for range 5 {
		if err := s.BeginProviderSignIn(ctx, source); err != nil {
			t.Fatal(err)
		}
		if err := s.ProviderSignInFailed(ctx, source); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.BeginProviderSignIn(ctx, source); !errors.Is(err, ErrRateLimited) {
		t.Fatalf("five failures: %v", err)
	}
	if err := s.BeginProviderSignIn(ctx, "2001:db8::8"); !errors.Is(err, ErrRateLimited) {
		t.Fatalf("their /64: %v", err)
	}
	if err := s.BeginProviderSignIn(ctx, "192.0.2.7"); err != nil {
		t.Fatalf("another source: %v", err)
	}
	if err := signIn(); err != nil {
		t.Fatalf("password: %v", err)
	}

	// The password's rows are full too, with one of this source, which therefore still signs in: until its own flag says
	// a new source found them full.
	fillSources(t, s, "exact", MaxSourceLimitRows-1)
	const known = "192.0.2.50"
	if _, err := s.AuthenticatePassword(ctx, AdminLogin, "wrong", known, 1); !errors.Is(err, ErrAuthentication) {
		t.Fatal(err)
	}
	fillSources(t, s, "sso_exact", MaxSourceLimitRows)
	if err := s.ProviderSignInFailed(ctx, "192.0.2.7"); err != nil {
		t.Fatal(err)
	}
	if err := s.BeginProviderSignIn(ctx, "192.0.2.7"); !errors.Is(err, ErrRateLimited) {
		t.Fatalf("provider's rows full: %v", err)
	}
	if _, err := s.AuthenticatePassword(ctx, AdminLogin, password, known, 1); err != nil {
		t.Fatalf("password, provider's rows full: %v", err)
	}
	if _, err := s.db.ExecContext(ctx, "DELETE FROM source_limits WHERE bucket_kind LIKE 'sso_%'"); err != nil {
		t.Fatal(err)
	}
	if err := signIn(); !errors.Is(err, ErrRateLimited) {
		t.Fatalf("password, its rows full: %v", err)
	}
	if err := s.BeginProviderSignIn(ctx, source); err != nil {
		t.Fatalf("password's rows full: %v", err)
	}
}

// fillSources leaves exactly rows sources of kind, all of them strangers.
func fillSources(t *testing.T, s *store, kind string, rows int) {
	t.Helper()
	if _, err := s.db.ExecContext(t.Context(), "DELETE FROM source_limits WHERE bucket_kind=?", kind); err != nil {
		t.Fatal(err)
	}
	now := time.Now().Unix()
	fillRows(t, s, "INSERT INTO source_limits(bucket_hash,bucket_kind,failures,failure_times,window_started_at,backoff_level,backoff_until,last_seen_at,expires_at) VALUES(?,?,1,?,?,0,0,?,?)",
		rows, kind, encodeFailureTimes(failureTimes{now}), now, now, now+86400)
}

// fillRows runs insert rows times, each with a hash of its own, which args follow.
func fillRows(t *testing.T, s *store, insert string, rows int, args ...any) {
	t.Helper()
	tx, err := s.db.BeginTx(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	for i := range rows {
		hash := sha256.Sum256(fmt.Append(nil, args[0], i))
		if _, err = tx.ExecContext(t.Context(), insert, append([]any{hash[:]}, args...)...); err != nil {
			t.Fatal(err)
		}
	}
	if err = tx.Commit(); err != nil {
		t.Fatal(err)
	}
}

// A login refused because the logins are full leaves the sources' flag alone: a known login still signs in from a known
// source.
func TestFullLoginsLeaveTheSourcesOpen(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx := t.Context()
		const known = "192.0.2.50"
		s, _, _ := providerStore(t)
		fillSources(t, s, "exact", MaxSourceLimitRows-1)
		now := time.Now().Unix()
		fillRows(t, s, "INSERT INTO login_limits(bucket_hash,bucket_kind,failures,failure_times,window_started_at,expires_at,backoff_level,backoff_until) VALUES(?,?,1,?,?,?,0,0)",
			MaxLoginLimitRows-1, "login", encodeFailureTimes(failureTimes{now}), now, now+loginWindowSeconds)
		if _, err := s.AuthenticatePassword(ctx, AdminLogin, "wrong", known, 1); !errors.Is(err, ErrAuthentication) {
			t.Fatal(err)
		}
		if _, err := s.AuthenticatePassword(ctx, "stranger", "wrong", "192.0.2.51", 1); !errors.Is(err, ErrRateLimited) {
			t.Fatalf("a new login, the logins full: %v", err)
		}
		if _, err := s.AuthenticatePassword(ctx, AdminLogin, "unique-falcon-river-41", known, 1); err != nil {
			t.Fatalf("a known login from a known source: %v", err)
		}
	})
}
