package identity

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

const promptPassword = "unique-admin-password-41"

// hashes counts the password hashes computed from here to the end of the test.
func hashes(t *testing.T) *atomic.Int64 {
	t.Helper()
	var count atomic.Int64
	previous := verifyKey
	verifyKey = func(password, salt []byte, time, memory uint32, threads uint8, keyLen uint32) []byte {
		count.Add(1)
		return previous(password, salt, time, memory, threads, keyLen)
	}
	t.Cleanup(func() { verifyKey = previous })
	return &count
}

func promptStore(t *testing.T) (*store, string, Account) {
	t.Helper()
	s, stateDir := openTestStore(t)
	admin, _, err := s.BootstrapAdmin(t.Context(), "rootadmin", "Administrator", []byte(promptPassword))
	if err != nil {
		t.Fatal(err)
	}
	return s, stateDir, admin
}

func prompt(t *testing.T, s *store, id, password string, want bool, wantErr error) {
	t.Helper()
	if ok, err := s.VerifyPassword(t.Context(), id, []byte(password)); ok != want || !errors.Is(err, wantErr) {
		t.Fatalf("prompt answered %v, %v; want %v, %v", ok, err, want, wantErr)
	}
}

// Five wrong answers within 15 minutes limit the account's prompts: the right password is refused too, unhashed, until
// the backoff passes, across a restart. Signing in is not limited, nor does it end the prompt's limit, and another
// account's prompts go on.
func TestPasswordPromptLimit(t *testing.T) { synctest.Test(t, testPasswordPromptLimit) }

func testPasswordPromptLimit(t *testing.T) {
	s, stateDir, admin := promptStore(t)
	other, revision, err := s.CreateAccount(t.Context(), CreateAccountInput{Login: "second", Kind: Human, Enabled: true}, 1)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.SetPassword(t.Context(), other.ID, revision, []byte("another-unique-password-42"), nil); err != nil {
		t.Fatal(err)
	}
	for range 4 {
		prompt(t, s, admin.ID, "wrong", false, nil)
	}
	prompt(t, s, admin.ID, promptPassword, true, nil) // clears the count
	for range 4 {
		prompt(t, s, admin.ID, "wrong", false, nil)
	}
	prompt(t, s, admin.ID, strings.Repeat("x", 513), false, nil) // longer than any password: wrong, and counted
	count := hashes(t)
	prompt(t, s, admin.ID, promptPassword, false, ErrRateLimited)
	if count.Load() != 0 {
		t.Fatal("a limited prompt computed a password hash")
	}
	prompt(t, s, other.ID, "another-unique-password-42", true, nil)
	if _, err = s.AuthenticatePassword(t.Context(), "rootadmin", promptPassword, "192.0.2.1", 1); err != nil {
		t.Fatalf("a limited prompt limited signing in: %v", err)
	}
	prompt(t, s, admin.ID, promptPassword, false, ErrRateLimited)

	if err = s.Close(); err != nil {
		t.Fatal(err)
	}
	if s, err = Open(t.Context(), stateDir); err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	prompt(t, s, admin.ID, promptPassword, false, ErrRateLimited)
	time.Sleep(8 * time.Second)
	prompt(t, s, admin.ID, "wrong", false, nil)
	time.Sleep(15 * time.Second)
	prompt(t, s, admin.ID, promptPassword, false, ErrRateLimited) // the backoff doubled
	time.Sleep(time.Second)
	prompt(t, s, admin.ID, promptPassword, true, nil)
}

// Wrong passwords at sign-in do not limit the account's prompts.
func TestSignInLimitLeavesPrompts(t *testing.T) { synctest.Test(t, testSignInLimitLeavesPrompts) }

func testSignInLimitLeavesPrompts(t *testing.T) {
	s, _, admin := promptStore(t)
	for range 5 {
		if _, err := s.AuthenticatePassword(t.Context(), "rootadmin", "wrong", "192.0.2.1", 1); !errors.Is(err, ErrAuthentication) {
			t.Fatal(err)
		}
	}
	if _, err := s.AuthenticatePassword(t.Context(), "rootadmin", promptPassword, "192.0.2.2", 1); !errors.Is(err, ErrRateLimited) {
		t.Fatalf("sign-in not limited: %v", err)
	}
	prompt(t, s, admin.ID, promptPassword, true, nil)
	if _, err := s.AuthenticatePassword(t.Context(), "rootadmin", promptPassword, "192.0.2.2", 1); !errors.Is(err, ErrRateLimited) {
		t.Fatalf("a right answer at a prompt ended the sign-in limit: %v", err)
	}
}

// The rows of prompts take none of those the sign-in limiter may hold, and it being full stops no prompt's count.
func TestPasswordPromptRowsApartFromSignIn(t *testing.T) {
	synctest.Test(t, testPasswordPromptRowsApartFromSignIn)
}

func testPasswordPromptRowsApartFromSignIn(t *testing.T) {
	s, _, admin := promptStore(t)
	now := time.Now().Unix()
	if _, err := s.db.ExecContext(t.Context(), `WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i<?)
		INSERT INTO login_limits(bucket_hash,bucket_kind,failures,failure_times,window_started_at,expires_at,backoff_level,backoff_until)
		SELECT CAST(printf('%032d',i) AS BLOB),'login',1,?,?,?,0,0 FROM n`, MaxLoginLimitRows-1, encodeFailureTimes(failureTimes{now}), now, now+900); err != nil {
		t.Fatal(err)
	}
	prompt(t, s, admin.ID, "wrong", false, nil)
	// The one row left is still sign-in's: a first wrong password takes it, and then the limiter is full.
	if _, err := s.AuthenticatePassword(t.Context(), "nobody", "wrong", "192.0.2.1", 1); !errors.Is(err, ErrAuthentication) {
		t.Fatalf("a prompt's row counted against sign-in's: %v", err)
	}
	if _, err := s.AuthenticatePassword(t.Context(), "nobody2", "wrong", "192.0.2.1", 1); !errors.Is(err, ErrRateLimited) {
		t.Fatalf("the limiter is not full: %v", err)
	}
	const other = "an account that answered no prompt yet"
	for range 5 {
		prompt(t, s, other, "wrong", false, nil)
	}
	prompt(t, s, other, "wrong", false, ErrRateLimited)
}

// Answers given at once are counted one by one: five are checked, the others refused unchecked.
func TestPasswordPromptConcurrentGuesses(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s, _, admin := promptStore(t)
		count := hashes(t)
		var limited atomic.Int64
		var wg sync.WaitGroup
		for i := range 20 {
			wg.Go(func() {
				ok, err := s.VerifyPassword(t.Context(), admin.ID, fmt.Appendf(nil, "guess-%d", i))
				if errors.Is(err, ErrRateLimited) {
					limited.Add(1)
				} else if ok || err != nil {
					t.Errorf("guess answered %v, %v", ok, err)
				}
			})
		}
		wg.Wait()
		if count.Load() != 5 || limited.Load() != 15 {
			t.Fatalf("%d guesses checked and %d limited, want 5 and 15", count.Load(), limited.Load())
		}
	})
}

// A guess whose client leaves while it is checked counts all the same.
func TestPasswordPromptCanceledGuessCounts(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s, _, admin := promptStore(t)
		previous := verifyKey
		t.Cleanup(func() { verifyKey = previous })
		for range 5 {
			ctx, cancel := context.WithCancel(t.Context())
			verifyKey = func(password, salt []byte, time, memory uint32, threads uint8, keyLen uint32) []byte {
				cancel()
				return previous(password, salt, time, memory, threads, keyLen)
			}
			if ok, err := s.VerifyPassword(ctx, admin.ID, []byte("wrong")); ok || err != nil {
				t.Fatalf("guess answered %v, %v", ok, err)
			}
		}
		verifyKey = previous
		prompt(t, s, admin.ID, promptPassword, false, ErrRateLimited)
	})
}
