//go:build integration

package engine

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

const ownPreferences = "/api/v1/session/preferences"

// browserTab is a page of a browser: it sends the browser's cookie, which every tab shares, and the CSRF token that the
// engine gave this page.
type browserTab struct {
	f      *signInFixture
	cookie *http.Cookie
	token  string
}

// open is a new tab, which reads the session as the web UI does when it loads.
func (b *browserTab) open(t *testing.T) *browserTab {
	t.Helper()
	tab := &browserTab{f: b.f, cookie: b.cookie}
	tab.token = tab.session(t).CSRFToken
	return tab
}

func (b *browserTab) session(t *testing.T) (session webSessionResponse) {
	t.Helper()
	w := b.send(http.MethodGet, "/api/v1/session", "")
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &session) != nil {
		t.Fatalf("read the session: %d %s", w.Code, w.Body)
	}
	return session
}

// send sends a request with the page's token, if it has one.
func (b *browserTab) send(method, path, body string) *httptest.ResponseRecorder {
	return b.f.call(method, path, body, func(r *http.Request) {
		r.AddCookie(b.cookie)
		if b.token != "" {
			r.Header.Set(webCSRFHeader, b.token)
		}
	})
}

// signedIn is the tab in which operator signed in.
func (f *signInFixture) signedIn(t *testing.T) *browserTab {
	t.Helper()
	w := f.call(http.MethodPost, "/api/v1/session", `{"login":"operator","password":"unique-admin-password-41"}`, nil)
	var session webSessionResponse
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &session) != nil {
		t.Fatalf("sign-in: %d %s", w.Code, w.Body)
	}
	return &browserTab{f: f, cookie: sessionCookie(t, w), token: session.CSRFToken}
}

func sessionCookie(t *testing.T, w *httptest.ResponseRecorder) *http.Cookie {
	t.Helper()
	cookie := cookieNamed(w, webSessionCookie)
	if cookie == nil {
		t.Fatalf("a sign-in gave no session: %d %s", w.Code, w.Body)
	}
	return cookie
}

func wantStatus(t *testing.T, what string, w *httptest.ResponseRecorder, want int) {
	t.Helper()
	if w.Code != want {
		t.Errorf("%s: %d %s, want %d", what, w.Code, w.Body, want)
	}
}

// Every tab of a session can save, whichever loaded last, and signing out ends them all.
func TestTabsOfOneSessionCanAllSave(t *testing.T) {
	f := newSignInFixture(t)
	first := f.signedIn(t)
	second := first.open(t)
	wantStatus(t, "a save in the first tab", first.send(http.MethodPut, ownPreferences, `{"tab":1}`), http.StatusOK)
	wantStatus(t, "a save in the second tab", second.send(http.MethodPut, ownPreferences, `{"tab":2}`), http.StatusOK)
	wantStatus(t, "signing out in the first tab", first.send(http.MethodDelete, "/api/v1/session", ""), http.StatusNoContent)
	wantStatus(t, "a save after it", second.send(http.MethodPut, ownPreferences, `{"tab":2}`), http.StatusUnauthorized)
}

// A sign-out changes the cookie only if it ended the session: the answer to one that came second may arrive after
// somebody has signed in again, whose cookie it would clear.
func TestALateSignOutLeavesTheNextSessionsCookie(t *testing.T) {
	f := newSignInFixture(t)
	first := f.signedIn(t)
	second := first.open(t)
	done := first.send(http.MethodDelete, "/api/v1/session", "")
	wantStatus(t, "signing out", done, http.StatusNoContent)
	if cookieNamed(done, webSessionCookie) == nil {
		t.Error("a sign-out leaves its session's cookie")
	}
	late := second.send(http.MethodDelete, "/api/v1/session", "")
	wantStatus(t, "signing out again", late, http.StatusNoContent)
	if cookieNamed(late, webSessionCookie) != nil {
		t.Error("a sign-out of a session that was over changes the cookie")
	}

	// Both sign-outs are past their checks when the first ends the session.
	first = f.signedIn(t)
	second = first.open(t)
	store := f.web.identities
	f.web.identities = &duringSave{Store: store, checked: func() {
		f.web.identities = store
		wantStatus(t, "signing out", first.send(http.MethodDelete, "/api/v1/session", ""), http.StatusNoContent)
	}}
	late = second.send(http.MethodDelete, "/api/v1/session", "")
	wantStatus(t, "signing out at the same time", late, http.StatusNoContent)
	if cookieNamed(late, webSessionCookie) != nil {
		t.Error("a sign-out that another came before changes the cookie")
	}
}

// A page whose browser now holds another session gets and saves nothing with it, whoever signed in.
func TestAPageOfAnEndedSessionGetsNothingFromTheNextOne(t *testing.T) {
	f := newSignInFixture(t)
	for _, next := range []struct {
		name   string
		signIn func(t *testing.T) *http.Cookie
	}{
		{"another account", func(t *testing.T) *http.Cookie { _, w := f.signIn(t); return sessionCookie(t, w) }},
		{"the same account", func(t *testing.T) *http.Cookie { return f.signedIn(t).cookie }},
	} {
		t.Run(next.name, func(t *testing.T) {
			first := f.signedIn(t)
			second := first.open(t)
			wantStatus(t, "the first account's save", first.send(http.MethodPut, ownPreferences, `{"of":"operator"}`), http.StatusOK)
			wantStatus(t, "signing out", second.send(http.MethodDelete, "/api/v1/session", ""), http.StatusNoContent)
			*first.cookie = *next.signIn(t)
			second = second.open(t)
			wantStatus(t, "the next account's save", second.send(http.MethodPut, ownPreferences, `{"of":"next"}`), http.StatusOK)

			assertAPIError(t, first.send(http.MethodPut, ownPreferences, `{"of":"the old page"}`), http.StatusForbidden, "CSRF_FAILED")
			refused := first.send(http.MethodDelete, "/api/v1/session", "")
			assertAPIError(t, refused, http.StatusForbidden, "CSRF_FAILED")
			if cookieNamed(refused, webSessionCookie) != nil {
				t.Error("the old page's refused sign-out changes the next session's cookie")
			}
			for _, path := range []string{ownPreferences, "/api/v1/session", "/api/v1/sessions", updateTrialPath, appliesPath} {
				assertAPIError(t, first.send(http.MethodGet, path, ""), http.StatusForbidden, "CSRF_FAILED")
			}
			if w := second.send(http.MethodGet, ownPreferences, ""); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"next"`) {
				t.Errorf("the next account's preferences: %d %s", w.Code, w.Body)
			}
		})
	}
}

// A write needs the token of the session that its cookie names: not none, and not another session's, though both are live.
func TestASaveNeedsTheTokenOfItsOwnSession(t *testing.T) {
	f := newSignInFixture(t)
	own, other := f.signedIn(t), f.signedIn(t)
	otherSelector, _, _ := splitCredential(other.cookie.Value)
	for _, token := range []string{"", other.token} {
		page := &browserTab{f: f, cookie: own.cookie, token: token}
		assertAPIError(t, page.send(http.MethodPut, ownPreferences, `{"of":"nobody"}`), http.StatusForbidden, "CSRF_FAILED")
		assertAPIError(t, page.send(http.MethodDelete, "/api/v1/session", ""), http.StatusForbidden, "CSRF_FAILED")
		assertAPIError(t, page.send(http.MethodDelete, "/api/v1/sessions/"+otherSelector, ""), http.StatusForbidden, "CSRF_FAILED")
	}
	wantStatus(t, "a save in the first session", own.send(http.MethodPut, ownPreferences, `{}`), http.StatusOK)
	wantStatus(t, "a save in the second session", other.send(http.MethodPut, ownPreferences, `{}`), http.StatusOK)
}
