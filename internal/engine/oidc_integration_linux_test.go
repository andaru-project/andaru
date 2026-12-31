//go:build integration

package engine

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"maps"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/andaru-project/andaru/internal/audit"
	"github.com/andaru-project/andaru/internal/authz"
	"github.com/andaru-project/andaru/internal/identity"
	"github.com/andaru-project/andaru/internal/msg"
	"github.com/andaru-project/andaru/internal/oidc"
	"github.com/andaru-project/andaru/internal/oidctest"
	"github.com/andaru-project/andaru/internal/relay"
	"github.com/andaru-project/andaru/internal/update"
)

const (
	signInOrigin = "https://router.example"
	signInSource = "192.0.2.20"
)

// signInInstant is the time at the provider, and for the engine's checks of what it answers.
var signInInstant = time.Unix(1_800_000_000, 0)

func signInNow() time.Time { return signInInstant }

// countingStore counts the failures counted against a source.
type countingStore struct {
	identity.Store
	counted atomic.Int64
}

func (s *countingStore) ProviderSignInFailed(ctx context.Context, source string) error {
	s.counted.Add(1)
	return s.Store.ProviderSignInFailed(ctx, source)
}

// signInFixture is the web API with a saved provider, which it reaches through a relay as the engine does. Group g0
// gives the Administrator role, and g1 the read-only one.
type signInFixture struct {
	*providerFixture
	store identity.Store
	// counted is how many failures the web API counted against a source.
	counted *atomic.Int64
	web     *webAPI
	fake    *oidctest.Provider
}

func newSignInFixture(t *testing.T) *signInFixture {
	t.Helper()
	requireRoot(t)
	p := withProviders(t, newSyncFixture(t))
	liveGenerationFixture(t, t.Context(), p.stateDir, p.syncFixture.store)

	socket := filepath.Join(t.TempDir(), "relay.sock")
	ctx, cancel := context.WithCancel(context.Background())
	served := make(chan error, 1)
	go func() { served <- relay.Serve(ctx, socket) }()
	t.Cleanup(func() {
		cancel()
		if err := <-served; err != nil {
			t.Errorf("relay: %v", err)
		}
	})
	// Serve says nothing when it listens; the deadline only ends a wait for a socket that never comes.
	for deadline := time.Now().Add(30 * time.Second); ; time.Sleep(5 * time.Millisecond) {
		if c, err := net.Dial("unix", socket); err == nil {
			_ = c.Close()
			break
		} else if time.Now().After(deadline) {
			t.Fatal(err)
		}
	}

	f := &signInFixture{providerFixture: p, store: p.identities.(identity.Store), fake: oidctest.New(t, "/andaru/", signInNow)}
	counting := &countingStore{Store: f.store}
	f.counted = &counting.counted
	f.web = &webAPI{identities: counting, configuration: p.syncFixture.store, coordinator: p.coordinator, stateDir: p.stateDir,
		origins: map[string]struct{}{signInOrigin: {}}, hosts: map[string]struct{}{"router.example": {}},
		SignIns: oidc.New(func(ca string) *http.Client { return relay.Client(socket, ca) }, signInNow)}
	p.save(t, f.settings(authz.AdministratorRoleID, authz.ReadOnlyRoleID))
	f.groups("g0")
	return f
}

func (f *signInFixture) settings(roles ...string) map[string]any {
	value := oidcValue(f.fake.Issuer, roles...)
	value["caCertificate"] = f.fake.CA
	value["clientSecret"].(map[string]any)["set"] = oidctest.ClientSecret
	return value
}

func (f *signInFixture) groups(names ...string) {
	f.fake.Set(func(a *oidctest.Answers) { a.Claims["groups"] = append([]string{}, names...) })
}

func (f *signInFixture) call(method, target, body string, change func(*http.Request)) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, signInOrigin+target, strings.NewReader(body))
	r.Header.Set(WebSourceHeader, signInSource)
	if body != "" {
		r.Header.Set("Content-Type", "application/json")
	}
	if method != http.MethodGet {
		r.Header.Set("Origin", signInOrigin)
	}
	if change != nil {
		change(r)
	}
	w := httptest.NewRecorder()
	f.web.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), peerKey{}, peerIdentity{uid: 123, verified: true, web: true})))
	return w
}

func (f *signInFixture) password(t *testing.T) {
	t.Helper()
	if w := f.call(http.MethodPost, "/api/v1/session", `{"login":"operator","password":"unique-admin-password-41"}`, nil); w.Code != http.StatusOK || strings.Contains(w.Body.String(), "external") {
		t.Fatalf("password sign-in: %d %s", w.Code, w.Body)
	}
}

func cookieNamed(w *httptest.ResponseRecorder, name string) *http.Cookie {
	for _, c := range w.Result().Cookies() {
		if c.Name == name {
			return c
		}
	}
	return nil
}

// start begins a sign-in, and returns the browser's cookie and what the provider sends it back with.
func (f *signInFixture) start(t *testing.T) (*http.Cookie, url.Values) {
	t.Helper()
	w := f.call(http.MethodPost, oidcPath, "", nil)
	var answer map[string]string
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &answer) != nil || len(answer) != 1 {
		t.Fatalf("start: %d %s", w.Code, w.Body)
	}
	return cookieNamed(w, webAttemptCookie), f.fake.SignIn(t, answer["authorizationUrl"])
}

// back is the browser coming back from the provider. It returns the code the sign-in page gets, or "" signed in.
func (f *signInFixture) back(t *testing.T, cookie *http.Cookie, query url.Values) (string, *httptest.ResponseRecorder) {
	t.Helper()
	w := f.call(http.MethodGet, oidcCallbackPath+"?"+query.Encode(), "", func(r *http.Request) {
		if cookie != nil {
			r.AddCookie(cookie)
		}
	})
	location := w.Header().Get("Location")
	code, refused := strings.CutPrefix(location, "/?signIn=")
	if w.Code != http.StatusSeeOther || !refused && location != "/" || refused != (cookieNamed(w, webSessionCookie) == nil) || w.Body.Len() != 0 {
		t.Fatalf("callback: %d to %q with %v: %s", w.Code, location, w.Result().Cookies(), w.Body)
	}
	if c := cookieNamed(w, webAttemptCookie); c == nil || c.MaxAge != -1 || c.Value != "" {
		t.Fatalf("the attempt's cookie stays: %+v", c)
	}
	if !refused {
		code = ""
	}
	return code, w
}

func (f *signInFixture) signIn(t *testing.T) (string, *httptest.ResponseRecorder) {
	t.Helper()
	cookie, query := f.start(t)
	return f.back(t, cookie, query)
}

func (f *signInFixture) wantCode(t *testing.T, want string) {
	t.Helper()
	if code, _ := f.signIn(t); code != want {
		t.Fatalf("code %q, want %q", code, want)
	}
}

func (f *signInFixture) alice(t *testing.T) identity.Account {
	t.Helper()
	account, err := f.store.AccountByExternal(t.Context(), identity.ExternalIdentity{Issuer: f.fake.Issuer, Subject: oidctest.Subject})
	if err != nil {
		t.Fatal(err)
	}
	return account
}

func (f *signInFixture) revision(t *testing.T) int64 {
	t.Helper()
	revision, err := f.store.Revision(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	return revision
}

// events are the audit records after the event after, oldest first, without those of an operation's start.
func (f *signInFixture) events(t *testing.T, after uint64) (events []audit.Event) {
	t.Helper()
	all, err := f.audits.ListEvents(t.Context(), 0, 100)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range all {
		if e.ID > after && e.Result != audit.ResultPending {
			events = append(events, e)
		}
	}
	slices.SortFunc(events, func(a, b audit.Event) int { return int(a.ID) - int(b.ID) })
	return events
}

func (f *signInFixture) last(t *testing.T) uint64 {
	t.Helper()
	events := f.events(t, 0)
	if len(events) == 0 {
		return 0
	}
	return events[len(events)-1].ID
}

// wantFailure checks that the one record after after is a refusal for reason.
func (f *signInFixture) wantFailure(t *testing.T, after uint64, reason, subject string) {
	t.Helper()
	want := map[string]string{audit.MetadataReasonCode: reason, audit.MetadataIssuer: f.fake.Issuer}
	if subject != "" {
		want[audit.MetadataSubject] = subject
	}
	events := f.events(t, after)
	if len(events) != 1 || events[0].Action != audit.ActionLoginFailure || events[0].Source != signInSource || !maps.Equal(events[0].Metadata, want) {
		t.Fatalf("recorded %+v, want %v", events, want)
	}
}

// A person's sign-ins: the first creates their account, and each gives it the roles of their groups.
func TestProviderSignIn(t *testing.T) {
	f := newSignInFixture(t)
	if w := f.call(http.MethodGet, oidcPath, "", nil); w.Code != http.StatusOK || strings.TrimSpace(w.Body.String()) != `{"configured":true}` {
		t.Fatalf("status: %d %s", w.Code, w.Body)
	}
	before := f.last(t)
	cookie, query := f.start(t)
	if cookie.Path != "/" || !cookie.Secure || !cookie.HttpOnly || cookie.SameSite != http.SameSiteLaxMode || cookie.MaxAge != 600 || cookie.Domain != "" {
		t.Fatalf("attempt cookie %+v", cookie)
	}
	code, w := f.back(t, cookie, query)
	session := cookieNamed(w, webSessionCookie)
	if code != "" || session.SameSite != http.SameSiteStrictMode || !session.HttpOnly || !session.Secure {
		t.Fatalf("code %q, session %+v", code, session)
	}
	alice := f.alice(t)
	if alice.Login != "alice" || alice.DisplayName != "Alice Example" || !slices.Equal(alice.RoleIDs, []string{authz.AdministratorRoleID}) {
		t.Fatalf("account %+v", alice)
	}
	current := func(cookie *http.Cookie) int {
		return f.call(http.MethodGet, "/api/v1/session", "", func(r *http.Request) { r.AddCookie(cookie) }).Code
	}
	var signedIn webSessionResponse
	if w := f.call(http.MethodGet, "/api/v1/session", "", func(r *http.Request) { r.AddCookie(session) }); w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &signedIn) != nil {
		t.Fatalf("the session does not work: %d %s", w.Code, w.Body)
	}
	if e := signedIn.Account.External; e == nil || e.Issuer != f.fake.Issuer || e.Subject != oidctest.Subject {
		t.Fatalf("the session's account %+v", signedIn.Account)
	}
	who := map[string]string{audit.MetadataIssuer: f.fake.Issuer, audit.MetadataSubject: oidctest.Subject}
	events := f.events(t, before)
	if len(events) != 2 || events[0].Action != audit.ActionAccountCreated || events[0].Target != alice.ID || events[0].Actor.Kind != authz.ActorSystem || !maps.Equal(events[0].Metadata, who) ||
		events[1].Action != audit.ActionLoginSuccess || events[1].Target != alice.ID || events[1].Actor.ID != alice.ID || !maps.Equal(events[1].Metadata, who) {
		t.Fatalf("recorded %+v", events)
	}

	// Unchanged roles: a session and nothing else.
	before, revision := f.last(t), f.revision(t)
	f.wantCode(t, "")
	if events = f.events(t, before); f.revision(t) != revision || len(events) != 1 || events[0].Action != audit.ActionLoginSuccess || current(session) != http.StatusOK {
		t.Fatalf("revision %d to %d, recorded %+v", revision, f.revision(t), events)
	}
	// Other groups: other roles, and the sessions before end.
	f.groups("g1", "other", "g1")
	before = f.last(t)
	code, w = f.signIn(t)
	f.holds(t, alice.ID, authz.ReadOnlyRoleID)
	if events = f.events(t, before); code != "" || current(session) != http.StatusUnauthorized || len(events) != 2 || events[0].Action != audit.ActionAccountUpdated ||
		events[0].Target != alice.ID || !maps.Equal(events[0].Metadata, map[string]string{audit.MetadataChanged: "true"}) {
		t.Fatalf("code %q, recorded %+v", code, events)
	}
	session = cookieNamed(w, webSessionCookie)
	// No group of the mapping: the roles and sessions go, the account stays, and nobody signs in.
	f.groups("other")
	for range 2 {
		f.wantCode(t, signInNoAccess)
		f.holds(t, alice.ID)
	}
	if current(session) != http.StatusUnauthorized {
		t.Fatal("a session outlives the last role")
	}
	// Disabled: refused, whatever the provider says, and the roles are not touched.
	if err := f.store.DisableAccount(t.Context(), alice.ID, f.revision(t)); err != nil {
		t.Fatal(err)
	}
	f.groups("g0")
	before, revision = f.last(t), f.revision(t)
	f.wantCode(t, signInNoAccess)
	f.wantFailure(t, before, audit.ReasonAccountDisabled, oidctest.Subject)
	f.holds(t, alice.ID)
	// A stranger without a group: no account.
	f.groups("other")
	f.fake.Set(func(a *oidctest.Answers) { a.Claims["sub"] = "stranger" })
	before = f.last(t)
	f.wantCode(t, signInNoAccess)
	f.wantFailure(t, before, audit.ReasonNoMappedRole, "stranger")
	if f.revision(t) != revision {
		t.Fatal("a refused sign-in changed an account")
	}
}

func TestProviderSignInRequests(t *testing.T) {
	f := newSignInFixture(t)
	withCookie := func(r *http.Request) {
		r.AddCookie(&http.Cookie{Name: webSessionCookie, Value: "a"})
		r.AddCookie(&http.Cookie{Name: webSessionCookie, Value: "b"})
	}
	for name, tc := range map[string]struct {
		method, path, body string
		change             func(*http.Request)
		code               int
	}{
		"no origin":       {http.MethodPost, oidcPath, "", func(r *http.Request) { r.Header.Del("Origin") }, http.StatusForbidden},
		"another origin":  {http.MethodPost, oidcPath, "", func(r *http.Request) { r.Header.Set("Origin", "https://other.example") }, http.StatusForbidden},
		"another host":    {http.MethodPost, oidcPath, "", func(r *http.Request) { r.Host = "other.example" }, http.StatusMisdirectedRequest},
		"a credential":    {http.MethodPost, oidcPath, "", withCookie, http.StatusBadRequest},
		"a query":         {http.MethodPost, oidcPath + "?x=1", "", nil, http.StatusBadRequest},
		"a body":          {http.MethodPost, oidcPath, "{}", nil, http.StatusBadRequest},
		"delete":          {http.MethodDelete, oidcPath, "", nil, http.StatusMethodNotAllowed},
		"posted callback": {http.MethodPost, oidcCallbackPath, "", nil, http.StatusMethodNotAllowed},
	} {
		if w := f.call(tc.method, tc.path, tc.body, tc.change); w.Code != tc.code || len(w.Result().Cookies()) != 0 {
			t.Errorf("%s: %d %s", name, w.Code, w.Body)
		}
	}
	p := f.providerFixture
	p.save(t, nil)
	if w := f.call(http.MethodGet, oidcPath, "", nil); w.Code != http.StatusOK || strings.TrimSpace(w.Body.String()) != `{"configured":false}` {
		t.Fatalf("status: %d %s", w.Code, w.Body)
	}
	if w := f.call(http.MethodPost, oidcPath, "", nil); w.Code != http.StatusNotFound || !strings.Contains(w.Body.String(), string(webOidcNotConfigured)) {
		t.Fatalf("start without a provider: %d %s", w.Code, w.Body)
	}
}

// Without a valid attempt a callback is neither recorded nor counted.
func TestCallbackWithoutAnAttempt(t *testing.T) {
	f := newSignInFixture(t)
	before := f.last(t)
	expired := func(name string, cookie *http.Cookie, query url.Values) {
		t.Helper()
		if code, _ := f.back(t, cookie, query); code != signInExpired {
			t.Fatalf("%s: code %q", name, code)
		}
	}
	cookie, query := f.start(t)
	_, other := f.start(t)
	expired("no cookie", nil, query)
	expired("another cookie", &http.Cookie{Name: webAttemptCookie, Value: "x"}, query)
	expired("another state", cookie, other)
	expired("used", cookie, query)
	cookie, query = f.start(t)
	f.save(t, f.settings(authz.AdministratorRoleID))
	expired("other settings", cookie, query)
	cookie, query = f.start(t)
	f.save(t, nil)
	expired("no settings", cookie, query)
	for _, e := range f.events(t, before) {
		if e.Action == audit.ActionLoginFailure || e.Action == audit.ActionLoginBackoff {
			t.Fatalf("recorded %+v", e)
		}
	}
	if n := f.counted.Load(); n != 0 {
		t.Fatalf("%d counted", n)
	}
}

// A limited source starts and finishes no sign-in through the provider, and still signs in with a password.
func TestProviderSignInFailuresAreLimited(t *testing.T) {
	f := newSignInFixture(t)
	waiting, query := f.start(t)
	for range 20 { // the longest backoff, a quarter of an hour, which the rest of the test does not outlast
		if err := f.store.ProviderSignInFailed(t.Context(), signInSource); err != nil {
			t.Fatal(err)
		}
	}
	before := f.last(t)
	if code, _ := f.back(t, waiting, query); code != signInFailed || f.fake.Asked("/token") != 0 {
		t.Fatalf("a limited callback: %q, %d requests", code, f.fake.Asked("/token"))
	}
	if w := f.call(http.MethodPost, oidcPath, "", nil); w.Code != http.StatusTooManyRequests || !strings.Contains(w.Body.String(), string(webOidcRateLimited)) {
		t.Fatalf("start: %d %s", w.Code, w.Body)
	}
	events := f.events(t, before)
	if len(events) == 0 {
		t.Fatal("nothing recorded")
	}
	for _, e := range events {
		if e.Action != audit.ActionLoginBackoff || e.Metadata[audit.MetadataReasonCode] != audit.ReasonRateLimited {
			t.Fatalf("recorded %+v", e)
		}
	}
	f.password(t)
}

// Which refusals count against the source: those the provider's answer is at fault for, and no other.
func TestWhatCountsAgainstTheSource(t *testing.T) {
	for _, tc := range []struct {
		reason, code string
		counted      int64
		change       func(*testing.T, *signInFixture)
	}{
		{audit.ReasonProviderRefused, signInFailed, 1, func(_ *testing.T, f *signInFixture) {
			f.fake.Set(func(a *oidctest.Answers) {
				a.Handle["/token"] = func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusBadRequest) }
			})
		}},
		{audit.ReasonTokenExpired, signInFailed, 1, func(_ *testing.T, f *signInFixture) {
			f.fake.Set(func(a *oidctest.Answers) { a.Claims["exp"] = signInInstant.Unix() - 1 })
		}},
		{audit.ReasonTokenInvalid, signInFailed, 1, func(_ *testing.T, f *signInFixture) {
			f.fake.Set(func(a *oidctest.Answers) { a.Claims["nonce"] = "other" })
		}},
		{audit.ReasonNoMappedRole, signInNoAccess, 0, func(_ *testing.T, f *signInFixture) { f.groups("other") }},
		{audit.ReasonAccountDisabled, signInNoAccess, 0, func(t *testing.T, f *signInFixture) {
			f.wantCode(t, "")
			if err := f.store.DisableAccount(t.Context(), f.alice(t).ID, f.revision(t)); err != nil {
				t.Fatal(err)
			}
		}},
		{audit.ReasonStandbyAccount, signInStandby, 0, func(t *testing.T, f *signInFixture) {
			if err := f.sync.setRole(syncRoleStandby); err != nil {
				t.Fatal(err)
			}
		}},
		{audit.ReasonProviderUnreachable, signInUnavailable, 0, func(_ *testing.T, f *signInFixture) {
			f.fake.Set(func(a *oidctest.Answers) {
				a.Handle["/token"] = func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusBadGateway) }
			})
		}},
	} {
		t.Run(tc.reason, func(t *testing.T) {
			f := newSignInFixture(t)
			tc.change(t, f)
			before := f.last(t)
			f.wantCode(t, tc.code)
			events := f.events(t, before)
			if len(events) != 1 || events[0].Metadata[audit.MetadataReasonCode] != tc.reason || f.counted.Load() != tc.counted {
				t.Fatalf("recorded %+v, counted %d, want %d", events, f.counted.Load(), tc.counted)
			}
		})
	}
}

// A provider that cannot be reached is not the person's failure, and passwords work meanwhile.
func TestProviderUnreachable(t *testing.T) {
	f := newSignInFixture(t)
	cookie, query := f.start(t)
	broken := func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusBadGateway) }
	f.fake.Set(func(a *oidctest.Answers) {
		a.Handle["/token"], a.Handle["/andaru/.well-known/openid-configuration"] = broken, broken
	})
	before := f.last(t)
	if code, _ := f.back(t, cookie, query); code != signInUnavailable {
		t.Fatalf("code %q", code)
	}
	f.wantFailure(t, before, audit.ReasonProviderUnreachable, "")
	value := f.settings(authz.ReadOnlyRoleID) // other settings, whose metadata is not in memory
	f.save(t, value)
	if w := f.call(http.MethodPost, oidcPath, "", nil); w.Code != http.StatusServiceUnavailable || !strings.Contains(w.Body.String(), string(webOidcUnavailable)) || len(w.Result().Cookies()) != 0 || f.counted.Load() != 0 {
		t.Fatalf("start: %d %s, counted %d", w.Code, w.Body, f.counted.Load())
	}
	f.password(t)
}

// Eight sign-ins may wait for the provider; the ninth is told at once, and a password does not wait.
func TestProviderSignInsWaiting(t *testing.T) {
	f := newSignInFixture(t)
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
	codes := make(chan string, 8)
	for _, b := range browsers {
		go func() {
			w := f.call(http.MethodGet, oidcCallbackPath+"?"+b.query.Encode(), "", func(r *http.Request) { r.AddCookie(b.cookie) })
			codes <- w.Header().Get("Location")
		}()
	}
	for range 8 {
		<-arrived
	}
	f.wantCode(t, signInUnavailable)
	if n := f.fake.Asked("/token"); n != 8 {
		t.Fatalf("%d requests, the ninth's included", n)
	}
	f.password(t)
	open()
	for range 8 {
		if location := <-codes; location != "/?signIn="+signInUnavailable {
			t.Fatalf("to %q", location)
		}
	}
}

// A browser that leaves while the provider is silent is no failure of the provider: nothing is recorded. One that leaves
// once the provider's answer is refused does not keep that from being recorded and counted.
func TestBrowserLeavesDuringASignIn(t *testing.T) {
	f := newSignInFixture(t)
	release := make(chan struct{})
	defer close(release)
	ctx, cancel := context.WithCancel(t.Context())
	f.fake.Set(func(a *oidctest.Answers) {
		a.Handle["/token"] = func(http.ResponseWriter, *http.Request) {
			cancel()
			<-release
		}
	})
	cookie, query := f.start(t)
	before := f.last(t)
	f.call(http.MethodGet, oidcCallbackPath+"?"+query.Encode(), "", func(r *http.Request) {
		r.AddCookie(cookie)
		*r = *r.WithContext(ctx)
	})
	if events := f.events(t, before); len(events) != 0 {
		t.Fatalf("recorded %+v", events)
	}
	provider, err := f.web.configuration.Provider(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	f.web.refuseProviderSignIn(ctx, signInSource, provider, &oidc.Error{Reason: audit.ReasonTokenInvalid})
	f.wantFailure(t, before, audit.ReasonTokenInvalid, "")
	if n := f.counted.Load(); n != 1 {
		t.Fatalf("%d counted", n)
	}
	before = f.last(t)
	f.web.refuseProviderSignIn(ctx, signInSource, provider, &oidc.Error{Reason: audit.ReasonProviderUnreachable, Status: http.StatusBadGateway})
	f.wantFailure(t, before, audit.ReasonProviderUnreachable, "")
}

// leavingStore is a store during whose write of an account the browser leaves.
type leavingStore struct {
	identity.Store
	leave context.CancelFunc
}

func (s leavingStore) SyncProviderAccount(ctx context.Context, in identity.ProviderSignIn) (identity.Account, error) {
	account, err := s.Store.SyncProviderAccount(ctx, in)
	s.leave()
	return account, err
}

// A browser that leaves while its account is written does not leave the operation without an outcome.
func TestBrowserLeavesDuringTheAccountsWrite(t *testing.T) {
	f := newSignInFixture(t)
	ctx, cancel := context.WithCancel(t.Context())
	f.coordinator.identities = leavingStore{f.coordinator.identities, cancel}
	cookie, query := f.start(t)
	before := f.last(t)
	f.call(http.MethodGet, oidcCallbackPath+"?"+query.Encode(), "", func(r *http.Request) {
		r.AddCookie(cookie)
		*r = *r.WithContext(ctx)
	})
	if events := f.events(t, before); len(events) != 1 || events[0].Action != audit.ActionAccountCreated || events[0].Result != audit.ResultSuccess || events[0].Target != f.alice(t).ID {
		t.Fatalf("recorded %+v", events)
	}
}

// A standby signs in whom the active node has stored as they are, and writes no account.
func TestProviderSignInOnAStandby(t *testing.T) {
	f := newSignInFixture(t)
	f.wantCode(t, "")
	alice := f.alice(t)
	if err := f.sync.setRole(syncRoleStandby); err != nil {
		t.Fatal(err)
	}
	revision := f.revision(t)
	f.wantCode(t, "")
	for _, tc := range []struct {
		name, subject, code, reason string
		groups                      []string
	}{
		{"changed roles", oidctest.Subject, signInStandby, audit.ReasonStandbyAccount, []string{"g1"}},
		{"no role left", oidctest.Subject, signInNoAccess, audit.ReasonNoMappedRole, nil},
		{"a new person", "new", signInStandby, audit.ReasonStandbyAccount, []string{"g0"}},
		{"a new person without a role", "new", signInNoAccess, audit.ReasonNoMappedRole, nil},
	} {
		f.groups(tc.groups...)
		f.fake.Set(func(a *oidctest.Answers) { a.Claims["sub"] = tc.subject })
		before := f.last(t)
		f.wantCode(t, tc.code)
		f.wantFailure(t, before, tc.reason, tc.subject)
		if f.revision(t) != revision {
			t.Fatalf("%s: the standby wrote an account", tc.name)
		}
	}
	f.holds(t, alice.ID, authz.AdministratorRoleID)
	f.password(t)
}

// While an update is on trial, a sign-in writes no account either: it would be lost if the box went back.
func TestProviderSignInDuringATrial(t *testing.T) {
	for _, refusal := range []*msg.Error{update.ErrTrial, update.ErrUnreadable} {
		f := newSignInFixture(t)
		f.wantCode(t, "")
		f.coordinator.onTrial = func() *msg.Error { return refusal }
		revision := f.revision(t)
		f.wantCode(t, "")
		for _, tc := range []struct {
			name, subject, code, reason string
			groups                      []string
		}{
			{"changed roles", oidctest.Subject, signInTrial, audit.ReasonTrialAccount, []string{"g1"}},
			{"no role left", oidctest.Subject, signInNoAccess, audit.ReasonNoMappedRole, nil},
			{"a new person", "new", signInTrial, audit.ReasonTrialAccount, []string{"g0"}},
		} {
			f.groups(tc.groups...)
			f.fake.Set(func(a *oidctest.Answers) { a.Claims["sub"] = tc.subject })
			before := f.last(t)
			f.wantCode(t, tc.code)
			f.wantFailure(t, before, tc.reason, tc.subject)
			if f.revision(t) != revision {
				t.Fatalf("%s: an account was written: %v", tc.name, refusal)
			}
		}
	}
}

// A token endpoint that answers with the client secret and a token puts them in no log, answer or record.
func TestProviderSignInShowsNoSecret(t *testing.T) {
	f := newSignInFixture(t)
	var logs bytes.Buffer
	before := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug})))
	defer slog.SetDefault(before)
	var sent []string
	f.fake.Set(func(a *oidctest.Answers) {
		a.Handle["/token"] = func(w http.ResponseWriter, r *http.Request) {
			_ = r.ParseForm()
			_, password, _ := r.BasicAuth()
			sent = []string{oidctest.ClientSecret, oidctest.AccessToken, password, r.PostForm.Get("code"), r.PostForm.Get("code_verifier")}
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": strings.Join(sent, " "), "error_description": strings.Join(sent, " ")})
		}
	})
	last := f.last(t)
	cookie, query := f.start(t)
	code, w := f.back(t, cookie, query)
	f.wantFailure(t, last, audit.ReasonProviderRefused, "")
	if code != signInFailed || !strings.Contains(logs.String(), "redeeming the code") || !strings.Contains(logs.String(), "status=400") {
		t.Fatalf("code %q, logs %s", code, logs.String())
	}
	shown := logs.String() + fmt.Sprintf("%+v %+v %s %+v", f.events(t, 0), w.Header(), w.Body, f.web)
	for _, secret := range append(sent, cookie.Value, query.Get("state")) {
		if secret == "" || strings.Contains(shown, secret) {
			t.Fatalf("%q is shown", secret)
		}
	}
}

// heldStore holds a sign-in at its last write.
type heldStore struct {
	identity.Store
	arrived, release chan struct{}
}

func (s heldStore) StartProviderSession(ctx context.Context, id, sid string, epoch uint64, before func() error) (identity.LoginResult, error) {
	result, err := s.Store.StartProviderSession(ctx, id, sid, epoch, before)
	s.arrived <- struct{}{}
	<-s.release
	return result, err
}

// Settings saved while a sign-in is at the provider refuse it; a save that begins during its last step waits for it, and
// then takes away the roles it stored.
func TestProviderSaveAgainstASignIn(t *testing.T) {
	f := newSignInFixture(t)
	held := heldStore{f.store, make(chan struct{}, 2), make(chan struct{}, 2)}
	defer close(held.release) // lets go of what a failed check leaves held
	cookie, query := f.start(t)
	codes := make(chan string, 1)
	back := func() {
		w := f.call(http.MethodGet, oidcCallbackPath+"?"+query.Encode(), "", func(r *http.Request) { r.AddCookie(cookie) })
		codes <- w.Header().Get("Location")
	}
	f.fake.Set(func(a *oidctest.Answers) {
		// The ID token lacks the groups, so the sign-in's last request is to UserInfo, after every check of the token.
		a.Claims["groups"] = nil
		a.Handle["/userinfo"] = func(w http.ResponseWriter, _ *http.Request) {
			held.arrived <- struct{}{}
			<-held.release
			_, _ = w.Write([]byte(`{"sub":"` + oidctest.Subject + `","groups":["g0"]}`))
		}
	})
	go back()
	<-held.arrived
	revision := f.revision(t)
	f.save(t, f.settings(authz.ReadOnlyRoleID))
	held.release <- struct{}{}
	if location := <-codes; location != "/?signIn="+signInExpired || f.revision(t) != revision {
		t.Fatalf("saved before the last step: to %q, revision %d to %d", location, revision, f.revision(t))
	}

	f.save(t, f.settings(authz.AdministratorRoleID))
	f.fake.Set(func(a *oidctest.Answers) { delete(a.Handle, "/userinfo") })
	f.groups("g0")
	f.web.identities = held
	before := f.version(t)
	cookie, query = f.start(t)
	go back()
	<-held.arrived
	saved := make(chan *httptest.ResponseRecorder, 1)
	go func() { saved <- f.send(t, nil, false, f.settings(authz.ReadOnlyRoleID)) }()
	waitForLockWaiter(t, f.stateDir)
	f.holds(t, f.alice(t).ID, authz.AdministratorRoleID)
	if f.version(t) != before {
		t.Fatal("the settings were published while a sign-in held the lock")
	}
	held.release <- struct{}{}
	if location := <-codes; location != "/" {
		t.Fatalf("to %q", location)
	}
	if w := <-saved; w.Code != http.StatusOK || f.version(t) == before {
		t.Fatalf("save: %d %s", w.Code, w.Body)
	}
	f.holds(t, f.alice(t).ID)
}
