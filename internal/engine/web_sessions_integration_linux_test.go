//go:build integration

package engine

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/andaru-project/andaru/internal/config"
	"github.com/andaru-project/andaru/internal/identity"
)

// sessionStore is an accounts store whose session requests fail with fail and whose ends of a session with failEnd, and
// which runs signedIn after a sign-in.
type sessionStore struct {
	identity.Store
	fail     error
	failEnd  error
	signedIn func()
}

func (s *sessionStore) SessionCSRF(ctx context.Context, selector, secret string, epoch uint64) (string, error) {
	if s.fail != nil {
		return "", s.fail
	}
	return s.Store.SessionCSRF(ctx, selector, secret, epoch)
}

func (s *sessionStore) ValidateCSRF(ctx context.Context, selector, secret, csrfSelector, csrfSecret string) error {
	if s.fail != nil {
		return s.fail
	}
	return s.Store.ValidateCSRF(ctx, selector, secret, csrfSelector, csrfSecret)
}

func (s *sessionStore) ListSessions(ctx context.Context, account string, epoch uint64) ([]identity.Session, error) {
	if s.fail != nil {
		return nil, s.fail
	}
	return s.Store.ListSessions(ctx, account, epoch)
}

func (s *sessionStore) AuthenticatePasswordWithIntent(ctx context.Context, login, password, source string, epoch uint64, before func(identity.Account) error) (identity.LoginResult, error) {
	result, err := s.Store.AuthenticatePasswordWithIntent(ctx, login, password, source, epoch, before)
	if err == nil && s.signedIn != nil {
		s.signedIn()
	}
	return result, err
}

func (s *sessionStore) LogoutWithIntent(ctx context.Context, selector, secret string, before func(string) error) error {
	if s.failEnd != nil {
		return s.failEnd
	}
	return s.Store.LogoutWithIntent(ctx, selector, secret, before)
}

func (s *sessionStore) RevokeSessionWithIntent(ctx context.Context, account, selector string, before func() error) error {
	if s.failEnd != nil {
		return s.failEnd
	}
	return s.Store.RevokeSessionWithIntent(ctx, account, selector, before)
}

func TestSessionRequestsWhoseStorageOrBrowserFails(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("root-owned stores require root")
	}
	b := newApplyBench(t)
	configuration, err := config.Open(t.Context(), b.state)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { configuration.Close() })
	accounts, err := identity.Open(t.Context(), b.state)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { accounts.Close() })
	const password, origin = "unique-test-admin-password-73", "https://router.example"
	admin, _, err := accounts.BootstrapAdmin(t.Context(), "rootadmin", "Administrator", []byte(password))
	if err != nil {
		t.Fatal(err)
	}
	b.head = "0"
	first := b.apply(`{"savedVersion":"0"}`)
	b.decode(b.call(http.MethodPost, appliesPath+"/"+first.ID+"/confirmation", ""), http.StatusOK)

	store := &sessionStore{Store: accounts}
	browser := &webAPI{identities: store, configuration: configuration, stateDir: b.state,
		coordinator: newSecurityCoordinator(accounts, b.audited(t), b.state),
		hosts:       map[string]struct{}{"router.example": {}}, origins: map[string]struct{}{origin: {}}}
	logged := journal(t)
	epoch := b.authorizationState().AuthorizationEpoch
	call := func(ctx context.Context, session identity.LoginResult, method, path, body string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, origin+path, strings.NewReader(body))
		r.Header.Set(WebSourceHeader, "192.0.2.20")
		r.Header.Set("Origin", origin)
		r.Header.Set("Content-Type", "application/json")
		if session.SessionCookie != "" {
			r.Header.Set(webCSRFHeader, session.CSRFSecret)
			r.AddCookie(&http.Cookie{Name: webSessionCookie, Value: session.SessionCookie})
		}
		w := httptest.NewRecorder()
		browser.ServeHTTP(w, r.WithContext(context.WithValue(ctx, peerKey{}, peerIdentity{uid: 123, verified: true, web: true})))
		return w
	}

	// The browser leaves between the new session and the second look at the authorization.
	ctx, leave := context.WithCancel(t.Context())
	store.signedIn = leave
	if w := call(ctx, identity.LoginResult{}, http.MethodPost, "/api/v1/session", `{"login":"rootadmin","password":"`+password+`"}`); w.Code == http.StatusOK || ctx.Err() == nil {
		t.Fatalf("the sign-in did not see its browser leave: %d %s", w.Code, w.Body)
	}
	store.signedIn = nil
	if sessions, err := accounts.ListSessions(t.Context(), admin.ID, epoch); err != nil || len(sessions) != 0 {
		t.Errorf("sessions nobody holds: %+v %v", sessions, err)
	}

	session, err := accounts.AuthenticatePassword(t.Context(), "rootadmin", password, "192.0.2.20", epoch)
	if err != nil {
		t.Fatal(err)
	}
	full := errors.New("the disk is full")
	selector, _, _ := splitCredential(session.SessionCookie)
	for _, c := range []struct {
		method, path  string
		fail, failEnd error
	}{
		{http.MethodGet, "/api/v1/session", full, nil},
		{http.MethodDelete, "/api/v1/session", full, nil}, // its CSRF check
		{http.MethodGet, "/api/v1/sessions", full, nil},
		{http.MethodDelete, "/api/v1/session", nil, full},
		{http.MethodDelete, "/api/v1/sessions/" + selector, nil, full},
	} {
		store.fail, store.failEnd = c.fail, c.failEnd
		logged.Reset()
		assertAPIError(t, call(t.Context(), session, c.method, c.path, ""), http.StatusServiceUnavailable, "IDENTITY_UNAVAILABLE")
		if !strings.Contains(logged.String(), full.Error()) {
			t.Errorf("%s %s does not log why: %q", c.method, c.path, logged.String())
		}
	}
	store.fail, store.failEnd = nil, nil

	// With no audit, the answer does not tell a right password from a wrong one, and the log says why.
	if err := browser.coordinator.audits.Close(); err != nil {
		t.Fatal(err)
	}
	var answers []string
	for _, tried := range []string{password, "wrong"} {
		logged.Reset()
		w := call(t.Context(), identity.LoginResult{}, http.MethodPost, "/api/v1/session", `{"login":"rootadmin","password":"`+tried+`"}`)
		assertAPIError(t, w, http.StatusServiceUnavailable, "AUTHENTICATION_UNAVAILABLE")
		answers = append(answers, w.Body.String())
		if !strings.Contains(logged.String(), "authentication unavailable") {
			t.Errorf("a sign-in with no audit does not log why: %q", logged.String())
		}
	}
	if answers[0] != answers[1] {
		t.Errorf("right password %s, wrong password %s", answers[0], answers[1])
	}
	for _, path := range []string{"/api/v1/session", "/api/v1/sessions/" + selector} {
		logged.Reset()
		assertAPIError(t, call(t.Context(), session, http.MethodDelete, path, ""), http.StatusServiceUnavailable, "AUDIT_UNAVAILABLE")
		if !strings.Contains(logged.String(), "audit unavailable") {
			t.Errorf("DELETE %s does not log why: %q", path, logged.String())
		}
	}
}
