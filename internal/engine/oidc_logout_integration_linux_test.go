//go:build integration

package engine

import (
	"bufio"
	"bytes"
	"context"
	"io"
	"log/slog"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/andaru-project/andaru/internal/audit"
	"github.com/andaru-project/andaru/internal/authz"
	"github.com/andaru-project/andaru/internal/bus"
	"github.com/andaru-project/andaru/internal/identity"
	"github.com/andaru-project/andaru/internal/oidctest"
)

// providerSource is where the provider's own requests come from.
const providerSource = "192.0.2.53"

// signInAs signs in the person subject in the provider's session sid, and returns the session's cookie.
func (f *signInFixture) signInAs(t *testing.T, subject string, sid any) *http.Cookie {
	t.Helper()
	f.fake.Set(func(a *oidctest.Answers) { a.Claims["sub"], a.Claims["sid"] = subject, sid })
	code, w := f.signIn(t)
	if code != "" {
		t.Fatalf("%s, session %v: code %q", subject, sid, code)
	}
	return cookieNamed(w, webSessionCookie)
}

// post sends body to the logout URL as a provider does, with neither a cookie nor an Origin, and checks that the
// answer is one a cache leaves alone and that it says nothing but its status.
func (f *signInFixture) post(t *testing.T, body string, change func(*http.Request)) int {
	t.Helper()
	w := f.call(http.MethodPost, oidcLogoutPath, body, func(r *http.Request) {
		r.Header.Del("Origin")
		r.Header.Set(WebSourceHeader, providerSource)
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		if change != nil {
			change(r)
		}
	})
	if w.Body.Len() != 0 || w.Header().Get("Cache-Control") != "no-store" || len(w.Result().Cookies()) != 0 {
		t.Fatalf("answer %d %v %q", w.Code, w.Header(), w.Body)
	}
	return w.Code
}

func logoutForm(token string) string { return url.Values{"logout_token": {token}}.Encode() }

func (f *signInFixture) wantLogout(t *testing.T, want int, session string, changes map[string]any) {
	t.Helper()
	if code := f.post(t, logoutForm(f.fake.LogoutToken("logout+jwt", session, changes)), nil); code != want {
		t.Fatalf("logout of %q with %v: %d, want %d", session, changes, code, want)
	}
}

func (f *signInFixture) alive(cookie *http.Cookie) bool {
	return f.call(http.MethodGet, "/api/v1/session", "", func(r *http.Request) { r.AddCookie(cookie) }).Code == http.StatusOK
}

func selectorOf(cookie *http.Cookie) string {
	selector, _, _ := strings.Cut(cookie.Value, ".")
	return selector
}

// A logout ends the sessions its token names, records each, and leaves every other alone.
func TestProviderLogout(t *testing.T) {
	onlySID, onlySub := map[string]any{"sub": nil}, map[string]any{"sid": nil}
	for _, tc := range []struct {
		name, session string
		changes       map[string]any
		ends          []string
	}{
		{"sid", "s1", onlySID, []string{"alice s1", "bob s1"}},
		{"sid and sub", "s1", nil, []string{"alice s1"}},
		{"sub", "", onlySub, []string{"alice s1", "alice s2", "alice none"}},
		{"sub and an empty sid", "", nil, []string{"alice s1", "alice s2", "alice none"}},
		{"another sid", "s3", onlySID, nil},
		{"a person without an account", "", map[string]any{"sub": "stranger"}, nil},
		{"a person and another's sid", "s2", map[string]any{"sub": "bob"}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newSignInFixture(t)
			sessions := map[string]*http.Cookie{
				"alice s1": f.signInAs(t, oidctest.Subject, "s1"), "alice s2": f.signInAs(t, oidctest.Subject, "s2"), "alice none": f.signInAs(t, oidctest.Subject, nil),
				"bob s1": f.signInAs(t, "bob", "s1"),
			}
			login := f.call(http.MethodPost, "/api/v1/session", `{"login":"operator","password":"unique-admin-password-41"}`, nil)
			sessions["operator"] = cookieNamed(login, webSessionCookie)
			// The same subject and session at another issuer, as settings replaced meanwhile leave it until reconciled.
			other, err := f.store.SyncProviderAccount(t.Context(), identity.ProviderSignIn{
				External: identity.ExternalIdentity{Issuer: "https://other.example.net", Subject: oidctest.Subject}, PreferredUsername: "elsewhere", RoleIDs: []string{authz.ReadOnlyRoleID}})
			if err != nil {
				t.Fatal(err)
			}
			if err = f.web.withLiveAuthorization(t.Context(), func(_ authz.Snapshot, epoch uint64) error {
				result, err := f.store.StartProviderSession(t.Context(), other.ID, "s1", epoch, func() error { return nil })
				sessions["other issuer"] = &http.Cookie{Name: webSessionCookie, Value: result.SessionCookie}
				return err
			}); err != nil {
				t.Fatal(err)
			}
			before, revision := f.last(t), f.revision(t)

			f.wantLogout(t, http.StatusOK, tc.session, tc.changes)
			events := f.events(t, before)
			ended := map[string]string{} // whose session, by its selector
			for _, name := range tc.ends {
				subject := oidctest.Subject
				if strings.HasPrefix(name, "bob") {
					subject = "bob"
				}
				ended[selectorOf(sessions[name])] = subject
				if f.alive(sessions[name]) {
					t.Errorf("%s still works", name)
				}
				delete(sessions, name)
			}
			for name, cookie := range sessions {
				if !f.alive(cookie) {
					t.Errorf("%s ended", name)
				}
			}
			if len(events) != len(ended) || f.revision(t) != revision || f.counted.Load() != 0 {
				t.Fatalf("recorded %+v, counted %d", events, f.counted.Load())
			}
			for _, e := range events {
				want := map[string]string{audit.MetadataReasonCode: audit.ReasonProviderLogout, audit.MetadataIssuer: f.fake.Issuer, audit.MetadataSubject: ended[e.Target]}
				if e.Action != audit.ActionSessionRevoked || e.Actor.Kind != authz.ActorSystem || e.Source != providerSource || e.Result != audit.ResultSuccess || !maps.Equal(e.Metadata, want) {
					t.Errorf("recorded %+v, want %v", e, want)
				}
				delete(ended, e.Target)
			}
			// The same token again finds nothing left.
			f.wantLogout(t, http.StatusOK, tc.session, tc.changes)
		})
	}
}

// What a request must be, and that only this one path takes a request of a stranger.
func TestProviderLogoutRequests(t *testing.T) {
	f := newSignInFixture(t)
	session := f.signInAs(t, oidctest.Subject, "s1")
	form := logoutForm(f.fake.LogoutToken(nil, "s1", nil))
	padded := func(size int) string { return form + "&x=" + strings.Repeat("a", size-len(form)-3) }
	for name, tc := range map[string]struct {
		body   string
		change func(*http.Request)
	}{
		"no body":     {"", nil},
		"no token":    {"x=1", nil},
		"two tokens":  {form + "&" + form, nil},
		"too large":   {padded(16<<10 + 1), nil},
		"malformed":   {form + "&x=%zz", nil},
		"not a form":  {form, func(r *http.Request) { r.Header.Set("Content-Type", "application/json") }},
		"in the URL":  {"x=1", func(r *http.Request) { r.URL.RawQuery = form }},
		"not a token": {logoutForm("x"), nil},
	} {
		if code := f.post(t, tc.body, tc.change); code != http.StatusBadRequest {
			t.Errorf("%s: %d", name, code)
		}
	}
	if n := f.counted.Load(); n != 1 {
		t.Fatalf("%d counted, not the bad token alone", n)
	}
	if w := f.call(http.MethodGet, oidcLogoutPath, "", nil); w.Code != http.StatusMethodNotAllowed || w.Header().Get("Allow") != "POST" {
		t.Fatalf("GET: %d %v", w.Code, w.Header())
	}
	if w := f.call(http.MethodPost, oidcLogoutPath, form, func(r *http.Request) { r.Host = "other.example" }); w.Code != http.StatusMisdirectedRequest {
		t.Fatalf("another host: %d", w.Code)
	}
	for path, want := range map[string]int{
		oidcLogoutPath + "/": http.StatusNotFound, oidcLogoutPath + "x": http.StatusNotFound, oidcPath: http.StatusForbidden, "/api/v1/session": http.StatusForbidden,
		"/api/v1/users": http.StatusUnauthorized,
	} {
		if w := f.call(http.MethodPost, path, form, func(r *http.Request) { r.Header.Del("Origin") }); w.Code != want {
			t.Errorf("%s: %d, want %d", path, w.Code, want)
		}
	}
	if !f.alive(session) {
		t.Fatal("a refused request ended the session")
	}
	if code := f.post(t, padded(16<<10), nil); code != http.StatusOK || f.alive(session) {
		t.Fatalf("at the limit: %d", code)
	}
	f.save(t, nil)
	if code := f.post(t, form, nil); code != http.StatusBadRequest {
		t.Fatalf("without a provider: %d", code)
	}
}

// A browser's request, which an Origin tells from a provider's, is refused before its token is looked at: a page could
// otherwise spend the limit of whoever opens it.
func TestProviderLogoutFromAPage(t *testing.T) {
	f := newSignInFixture(t)
	session := f.signInAs(t, oidctest.Subject, "s1")
	good, bad := logoutForm(f.fake.LogoutToken(nil, "s1", nil)), logoutForm(f.fake.LogoutToken(nil, "s1", map[string]any{"jti": nil}))
	for _, origin := range []string{"https://evil.example", "https://router.example", "null", ""} {
		for name, form := range map[string]string{"good": good, "bad": bad} {
			if code := f.post(t, form, func(r *http.Request) { r.Header["Origin"] = []string{origin} }); code != http.StatusBadRequest {
				t.Errorf("a %s token from %q: %d", name, origin, code)
			}
		}
	}
	if n := f.counted.Load(); n != 0 || !f.alive(session) {
		t.Fatalf("%d counted, session alive: %v", n, f.alive(session))
	}
	if code := f.post(t, bad, nil); code != http.StatusBadRequest || f.counted.Load() != 1 {
		t.Fatalf("the bad token without an Origin: %d, %d counted", code, f.counted.Load())
	}
	if code := f.post(t, good, nil); code != http.StatusOK || f.alive(session) {
		t.Fatalf("the good token without an Origin: %d", code)
	}
}

// Bad tokens limit their source's logouts and sign-ins through the provider, and neither its passwords nor another
// source. The reason is in the log, the token is not.
func TestProviderLogoutFailuresAreLimited(t *testing.T) {
	f := newSignInFixture(t)
	session := f.signInAs(t, oidctest.Subject, "s1")
	var logs bytes.Buffer
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, nil)))
	defer slog.SetDefault(previous)
	before := f.last(t)
	from := func(r *http.Request) { r.Header.Set(WebSourceHeader, signInSource) }
	bad := f.fake.LogoutToken(nil, "s1", map[string]any{"jti": nil})
	for range 20 { // until the source is limited, whatever the clock says between two of them
		if code := f.post(t, logoutForm(bad), from); code != http.StatusBadRequest {
			t.Fatal(code)
		}
		if err := f.store.ProviderSignInFailed(t.Context(), signInSource); err != nil {
			t.Fatal(err)
		}
	}
	if n := f.counted.Load(); n == 0 || n == 20 {
		t.Fatalf("%d of 20 bad tokens counted: none, or none refused before its check", n)
	}
	counted := f.counted.Load()
	good := logoutForm(f.fake.LogoutToken(nil, "s1", nil))
	if code := f.post(t, good, from); code != http.StatusBadRequest || !f.alive(session) || f.counted.Load() != counted {
		t.Fatalf("a good token of the limited source: %d", code)
	}
	if w := f.call(http.MethodPost, oidcPath, "", nil); w.Code != http.StatusTooManyRequests {
		t.Fatalf("its sign-in: %d", w.Code)
	}
	f.password(t)
	if text := logs.String(); !strings.Contains(text, audit.ReasonTokenInvalid) || !strings.Contains(text, audit.ReasonRateLimited) || strings.Contains(text, "eyJ") {
		t.Fatalf("logs %s", text)
	}
	for _, e := range f.events(t, before) {
		if e.Action != audit.ActionLoginBackoff && e.Action != audit.ActionLoginSuccess { // of the sign-ins above
			t.Fatalf("recorded %+v", e)
		}
	}
	if code := f.post(t, good, nil); code != http.StatusOK || f.alive(session) {
		t.Fatalf("the provider's own: %d", code)
	}
}

// A provider out of reach is nobody's failure: its logout is refused and not counted.
func TestProviderLogoutUnreachable(t *testing.T) {
	f := newSignInFixture(t)
	f.fake.Set(func(a *oidctest.Answers) { a.Handle["/keys"] = http.NotFound })
	f.wantLogout(t, http.StatusBadRequest, "s1", nil)
	if n := f.counted.Load(); n != 0 || f.fake.Asked("/keys") == 0 {
		t.Fatalf("%d counted", n)
	}
	f.fake.Set(func(a *oidctest.Answers) { delete(a.Handle, "/keys") })
	f.wantLogout(t, http.StatusOK, "s1", nil)
	f.fake.Set(func(a *oidctest.Answers) { a.Handle["/keys"] = http.NotFound })
	f.wantLogout(t, http.StatusOK, "s1", nil) // its key is in memory
}

// Logouts share the places to wait for the provider with sign-ins: with eight of those waiting, one is refused at once
// and not counted, and a password does not wait.
func TestProviderLogoutWhileSignInsWait(t *testing.T) {
	f := newSignInFixture(t)
	session := f.signInAs(t, oidctest.Subject, "s1")
	type browser struct {
		cookie *http.Cookie
		query  url.Values
	}
	var browsers []browser
	for range 8 {
		cookie, query := f.start(t)
		browsers = append(browsers, browser{cookie, query})
	}
	arrived, release := make(chan struct{}, 8), make(chan struct{})
	open := sync.OnceFunc(func() { close(release) })
	defer open()
	f.fake.Set(func(a *oidctest.Answers) {
		a.Handle["/token"] = func(w http.ResponseWriter, _ *http.Request) {
			arrived <- struct{}{}
			<-release
			w.WriteHeader(http.StatusBadGateway)
		}
	})
	done := make(chan struct{}, 8)
	for _, b := range browsers {
		go func() {
			f.call(http.MethodGet, oidcCallbackPath+"?"+b.query.Encode(), "", func(r *http.Request) { r.AddCookie(b.cookie) })
			done <- struct{}{}
		}()
	}
	for range 8 {
		<-arrived
	}
	f.wantLogout(t, http.StatusBadRequest, "s1", nil)
	if n := f.counted.Load(); n != 0 || !f.alive(session) {
		t.Fatalf("%d counted", n)
	}
	f.password(t)
	open()
	for range 8 {
		<-done
	}
	f.wantLogout(t, http.StatusOK, "s1", nil)
	if f.alive(session) {
		t.Fatal("the session outlives its logout")
	}
}

// A standby ends its own sessions: it writes no account for it.
func TestProviderLogoutOnAStandby(t *testing.T) {
	f := newSignInFixture(t)
	session := f.signInAs(t, oidctest.Subject, "s1")
	if err := f.sync.setRole(syncRoleStandby); err != nil {
		t.Fatal(err)
	}
	revision := f.revision(t)
	f.wantLogout(t, http.StatusOK, "s1", nil)
	if f.alive(session) || f.revision(t) != revision {
		t.Fatalf("the session works: %v, revision %d to %d", f.alive(session), revision, f.revision(t))
	}
}

// failingStore does not revoke the session selector.
type failingStore struct {
	identity.Store
	selector string
}

func (s failingStore) RevokeSessionWithIntent(ctx context.Context, account, selector string, before func() error) error {
	if selector == s.selector {
		return io.ErrUnexpectedEOF
	}
	return s.Store.RevokeSessionWithIntent(ctx, account, selector, before)
}

// A session that cannot be ended keeps no other from it, and the provider hears that the logout failed. A provider that
// leaves while its token is checked keeps none.
func TestProviderLogoutEndsWhatItCan(t *testing.T) {
	f := newSignInFixture(t)
	whole := f.web.identities
	for stuck := range 2 { // whichever the store lists first
		sessions := []*http.Cookie{f.signInAs(t, oidctest.Subject, "s1"), f.signInAs(t, oidctest.Subject, "s2")}
		f.web.identities = failingStore{whole, selectorOf(sessions[stuck])}
		f.wantLogout(t, http.StatusBadRequest, "", map[string]any{"sid": nil})
		if !f.alive(sessions[stuck]) || f.alive(sessions[1-stuck]) {
			t.Fatalf("session %d could not end: the first works %v, the second %v", stuck, f.alive(sessions[0]), f.alive(sessions[1]))
		}
		f.web.identities = whole
	}

	session := f.signInAs(t, oidctest.Subject, "s1")
	ctx, cancel := context.WithCancel(t.Context())
	f.web.identities = leavingLogout{whole, cancel}
	f.post(t, logoutForm(f.fake.LogoutToken(nil, "s1", nil)), func(r *http.Request) { *r = *r.WithContext(ctx) })
	if ctx.Err() == nil || f.alive(session) {
		t.Fatal("the session outlives a provider that left")
	}
}

// leavingLogout is a store from whose answer on the provider leaves.
type leavingLogout struct {
	identity.Store
	leave context.CancelFunc
}

func (s leavingLogout) ProviderSessions(ctx context.Context, external identity.ExternalIdentity, sid string) ([]identity.ProviderSession, error) {
	sessions, err := s.Store.ProviderSessions(ctx, external, sid)
	s.leave()
	return sessions, err
}

// An open event stream ends with its session, and another person's goes on.
func TestProviderLogoutEndsTheStream(t *testing.T) {
	f := newSignInFixture(t)
	defer func(previous time.Duration) { eventsHeartbeat = previous }(eventsHeartbeat)
	eventsHeartbeat = 50 * time.Millisecond
	events, err := bus.Open(bus.Options{Path: filepath.Join(t.TempDir(), "bus.db")})
	if err != nil {
		t.Fatal(err)
	}
	defer events.Close()
	f.web.events = events
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.web.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), peerKey{}, peerIdentity{uid: 123, verified: true, web: true})))
	}))
	defer server.Close()
	stream := func(cookie *http.Cookie) io.ReadCloser {
		t.Helper()
		// The deadline only ends a stream that stays open.
		ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
		t.Cleanup(cancel)
		r, err := http.NewRequestWithContext(ctx, http.MethodGet, server.URL+eventsPath, nil)
		if err != nil {
			t.Fatal(err)
		}
		r.Host = "router.example"
		r.Header.Set(WebSourceHeader, signInSource)
		r.AddCookie(cookie)
		response, err := http.DefaultClient.Do(r)
		if err != nil || response.StatusCode != http.StatusOK {
			t.Fatalf("stream: %v, %v", response, err)
		}
		return response.Body
	}
	alice := stream(f.signInAs(t, oidctest.Subject, "s1"))
	defer alice.Close()
	bob := stream(f.signInAs(t, "bob", "s2"))
	defer bob.Close()
	f.wantLogout(t, http.StatusOK, "s1", nil)
	if _, err = io.Copy(io.Discard, alice); err != nil {
		t.Fatalf("the stream did not end: %v", err)
	}
	payload, err := bus.NewEvent("apply.changed", "realize", map[string]int{"id": 3})
	if err == nil {
		err = events.Publish("apply/3", payload, false)
	}
	if err != nil {
		t.Fatal(err)
	}
	for lines := bufio.NewScanner(bob); ; {
		if !lines.Scan() {
			t.Fatalf("the other stream ended: %v", lines.Err())
		}
		if strings.HasPrefix(lines.Text(), "data: ") {
			return
		}
	}
}
