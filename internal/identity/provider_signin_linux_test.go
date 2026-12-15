package identity

import (
	"encoding/binary"
	"errors"
	"testing"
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
	result, err := s.StartProviderSession(ctx, alice.ID, 3, intent)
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
	if _, err = s.StartProviderSession(ctx, alice.ID, 3, func() error { return failure }); !errors.Is(err, failure) || sessions() != 1 {
		t.Fatalf("a failed intent: %v", err)
	}
	// A change between the check and the session refuses it.
	if _, err = s.StartProviderSession(ctx, alice.ID, 3, func() error {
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
		if _, err = s.StartProviderSession(ctx, id, 3, intent); !errors.Is(err, ErrAuthentication) || before != 1 || sessions() != 0 {
			t.Fatalf("%s: %v", name, err)
		}
	}
}

// Failures of one way to sign in never limit the other, from one source or with its rows full.
func TestProviderSignInsAreLimitedApart(t *testing.T) {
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

	now := time.Now().Unix()
	fill := func(kind string, first int) {
		t.Helper()
		if _, err := s.db.ExecContext(ctx, "DELETE FROM source_limits WHERE bucket_kind=?", kind); err != nil {
			t.Fatal(err)
		}
		tx, err := s.db.BeginTx(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback()
		for i := range MaxSourceLimitRows {
			bucket := make([]byte, 32)
			binary.BigEndian.PutUint64(bucket[24:], uint64(first+i))
			if _, err = tx.ExecContext(ctx, "INSERT INTO source_limits(bucket_hash,bucket_kind,failures,failure_times,window_started_at,backoff_level,backoff_until,last_seen_at,expires_at) VALUES(?,?,1,?,?,0,0,?,?)",
				bucket, kind, encodeFailureTimes(failureTimes{now}), now, now, now+86400); err != nil {
				t.Fatal(err)
			}
		}
		if err = tx.Commit(); err != nil {
			t.Fatal(err)
		}
	}
	// The password's rows are full too, with one of this source, which therefore still signs in: until its own flag says
	// a new source found them full.
	fill("exact", 1)
	if _, err := s.db.ExecContext(ctx, "DELETE FROM source_limits WHERE bucket_hash=(SELECT min(bucket_hash) FROM source_limits WHERE bucket_kind='exact')"); err != nil {
		t.Fatal(err)
	}
	const known = "192.0.2.50"
	if _, err := s.AuthenticatePassword(ctx, AdminLogin, "wrong", known, 1); !errors.Is(err, ErrAuthentication) {
		t.Fatal(err)
	}
	fill("sso_exact", MaxSourceLimitRows+1)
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
