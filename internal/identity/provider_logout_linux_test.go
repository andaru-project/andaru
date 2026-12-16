package identity

import (
	"errors"
	"slices"
	"strings"
	"testing"
)

// Which sessions a logout at the provider names: the issuer's accounts' alone, whatever other accounts' sessions hold.
func TestProviderSessions(t *testing.T) {
	ctx := t.Context()
	s, admin, alice := providerStore(t)
	account := func(external ExternalIdentity) string {
		t.Helper()
		in := providerPerson
		in.External = external
		a, err := s.SyncProviderAccount(ctx, in)
		if err != nil {
			t.Fatal(err)
		}
		return a.ID
	}
	issuer := providerPerson.External.Issuer
	bob := account(ExternalIdentity{Issuer: issuer, Subject: "bob"})
	elsewhere := account(ExternalIdentity{Issuer: "https://other.example.net", Subject: providerPerson.External.Subject})
	start := func(id, sid string) string {
		t.Helper()
		result, err := s.StartProviderSession(ctx, id, sid, 3, func() error { return nil })
		if err != nil {
			t.Fatal(err)
		}
		selector, _, _ := strings.Cut(result.SessionCookie, ".")
		return selector
	}
	a1, a2, aNone := start(alice.ID, "s1"), start(alice.ID, "s2"), start(alice.ID, "")
	b1, bNone := start(bob, "s1"), start(bob, "")
	start(elsewhere, "s1")
	// A local account's session is never found, whatever its ID.
	if _, err := s.createSession(ctx, admin.ID, "s1", 0, 0, 3); err != nil {
		t.Fatal(err)
	}
	who := func(subject string) ExternalIdentity { return ExternalIdentity{Issuer: issuer, Subject: subject} }
	for _, tc := range []struct {
		name, subject, sid string
		want               []string
	}{
		{"sid", "", "s1", []string{a1, b1}},
		{"sid and sub", providerPerson.External.Subject, "s1", []string{a1}},
		{"sub", providerPerson.External.Subject, "", []string{a1, a2, aNone}},
		{"sub of another", "bob", "", []string{b1, bNone}},
		{"another sid", "", "s3", nil},
		{"another's sid", "bob", "s2", nil},
		{"a stranger", "mallory", "", nil},
	} {
		found, err := s.ProviderSessions(ctx, who(tc.subject), tc.sid)
		if err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, session := range found {
			got = append(got, session.Selector)
			if session.AccountID != alice.ID && session.AccountID != bob || session.Subject == "" {
				t.Fatalf("%s: %+v", tc.name, session)
			}
		}
		slices.Sort(got)
		slices.Sort(tc.want)
		if !slices.Equal(got, tc.want) {
			t.Errorf("%s: %q, want %q", tc.name, got, tc.want)
		}
	}
	// Neither would be every session of the issuer's accounts.
	if found, err := s.ProviderSessions(ctx, who(""), ""); !errors.Is(err, ErrInvalid) || found != nil {
		t.Fatalf("neither: %v, %v", found, err)
	}
}

// A session ID the store does not take costs the session its logout, not the person their sign-in.
func TestUnusableProviderSessionID(t *testing.T) {
	ctx := t.Context()
	s, _, alice := providerStore(t)
	for _, tc := range []struct {
		sid  string
		kept bool
	}{
		{strings.Repeat("a", 255), true}, {strings.Repeat("a", 256), false}, {"", false}, {"\x00a", false}, {"a\nb", false}, {"é", false},
	} {
		if _, err := s.StartProviderSession(ctx, alice.ID, tc.sid, 3, func() error { return nil }); err != nil {
			t.Fatalf("%q: %v", tc.sid, err)
		}
		var kept *string
		if err := s.db.QueryRowContext(ctx, "SELECT provider_sid FROM sessions ORDER BY created_at DESC, rowid DESC LIMIT 1").Scan(&kept); err != nil {
			t.Fatal(err)
		}
		if tc.kept != (kept != nil) || tc.kept && *kept != tc.sid {
			t.Errorf("%q is kept as %v", tc.sid, kept)
		}
		if _, err := s.db.ExecContext(ctx, "DELETE FROM sessions"); err != nil {
			t.Fatal(err)
		}
	}
}

// A session that cannot be read is not one that has ended: a logout would otherwise pass for done.
func TestRevokeSessionFailedRead(t *testing.T) {
	ctx := t.Context()
	s, _, alice := providerStore(t)
	result, err := s.StartProviderSession(ctx, alice.ID, "s1", 3, func() error { return nil })
	if err != nil {
		t.Fatal(err)
	}
	selector, _, _ := strings.Cut(result.SessionCookie, ".")
	if err = s.RevokeSessionWithIntent(ctx, "someone else", selector, nil); !errors.Is(err, ErrNotFound) {
		t.Fatalf("another account's: %v", err)
	}
	if _, err = s.db.ExecContext(ctx, "DROP TABLE sessions"); err != nil {
		t.Fatal(err)
	}
	if err = s.RevokeSessionWithIntent(ctx, alice.ID, selector, nil); err == nil || errors.Is(err, ErrNotFound) {
		t.Fatalf("an unreadable one: %v", err)
	}
}
