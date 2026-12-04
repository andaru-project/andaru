//go:build integration

package engine

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/andaru-project/andaru/internal/audit"
	"github.com/andaru-project/andaru/internal/authz"
	"github.com/andaru-project/andaru/internal/config"
	"github.com/andaru-project/andaru/internal/identity"
)

// The first administrator signs in with admin/admin and may then only read its account and change its password.
func TestInitialAdminMustChangeItsPasswordFirst(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("root-owned stores require root")
	}
	ctx := context.Background()
	stateDir := t.TempDir() + "/state"
	configuration, err := config.Open(ctx, stateDir)
	if err != nil {
		t.Fatal(err)
	}
	defer configuration.Close()
	store, err := identity.Open(ctx, stateDir)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	audits, err := audit.Open(ctx, stateDir)
	if err != nil {
		t.Fatal(err)
	}
	defer audits.Close()
	ensureInitialAdmin(ctx, store, audits)
	ensureInitialAdmin(ctx, store, audits)
	if revision, err := store.Revision(ctx); err != nil || revision != 1 {
		t.Fatalf("the first administrator was not created once: revision %d, %v", revision, err)
	}
	events, err := audits.ListEvents(ctx, 0, 100)
	if err != nil || len(events) != 1 || events[0].Action != audit.ActionAccountCreated || events[0].Actor != (authz.Actor{Kind: authz.ActorSystem, ID: "root"}) {
		t.Fatalf("the first administrator's creation is not audited once: %+v, %v", events, err)
	}
	liveGenerationFixture(t, ctx, stateDir, configuration)
	const origin = "https://router.example"
	passed := 0
	handler := &webAPI{identities: store, configuration: configuration, coordinator: newSecurityCoordinator(store, audits, stateDir), stateDir: stateDir, origins: map[string]struct{}{origin: {}}, hosts: map[string]struct{}{"router.example": {}},
		rootAPI: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { passed++; w.WriteHeader(http.StatusNoContent) })}
	var login identity.LoginResult
	if err = handler.withLiveAuthorization(ctx, func(_ authz.Snapshot, epoch uint64) error {
		var loginErr error
		login, loginErr = store.AuthenticatePassword(ctx, "admin", "admin", "192.0.2.20", epoch)
		return loginErr
	}); err != nil || !login.PasswordChangeRequired {
		t.Fatalf("admin/admin: change required %v, %v", login.PasswordChangeRequired, err)
	}
	call := func(method, path string) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequest(method, origin+path, strings.NewReader(""))
		r.Host = "router.example"
		r.Header.Set(WebSourceHeader, "192.0.2.20")
		r.AddCookie(&http.Cookie{Name: webSessionCookie, Value: login.SessionCookie})
		if method != http.MethodGet {
			r.Header.Set("Origin", origin)
			r.Header.Set(webCSRFHeader, login.CSRFSecret)
		}
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, r.WithContext(context.WithValue(r.Context(), peerKey{}, peerIdentity{uid: 123, verified: true, web: true})))
		return response
	}
	response := call(http.MethodGet, "/api/v1/session")
	var current webSessionResponse
	if response.Code != http.StatusOK || json.Unmarshal(response.Body.Bytes(), &current) != nil || !current.PasswordChangeRequired {
		t.Fatalf("session: %d %s", response.Code, response.Body)
	}
	// Reading the session rotates its CSRF token.
	login.CSRFSecret = current.CSRFToken
	own := "/api/v1/users/" + login.Account.ID
	for _, refused := range [][2]string{{http.MethodGet, "/api/v1/users"}, {http.MethodGet, "/api/v1/session/preferences"}, {http.MethodGet, "/api/v1/sessions"}, {http.MethodPatch, own}} {
		if response := call(refused[0], refused[1]); response.Code != http.StatusForbidden || !strings.Contains(response.Body.String(), "PASSWORD_CHANGE_REQUIRED") {
			t.Fatalf("%s %s: %d %s", refused[0], refused[1], response.Code, response.Body)
		}
	}
	for _, allowed := range [][2]string{{http.MethodGet, own}, {http.MethodPut, own + "/password"}} {
		if response := call(allowed[0], allowed[1]); response.Code != http.StatusNoContent {
			t.Fatalf("%s %s: %d %s", allowed[0], allowed[1], response.Code, response.Body)
		}
	}
	if passed != 2 {
		t.Fatalf("%d requests reached the API, want 2", passed)
	}
	// A token root issued for the account is held to the same change, own account included.
	read := []authz.Capability{authz.ConfigurationRead}
	token, err := store.IssueToken(ctx, authz.Actor{Kind: authz.ActorSystem, ID: "root"}, read, read, identity.TokenIssue{AccountID: login.Account.ID, Name: "automation", Scope: read})
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"/api/v1/config/aliases/search", own} {
		r := httptest.NewRequest(http.MethodGet, origin+path, nil)
		r.Host = "router.example"
		r.Header.Set(WebSourceHeader, "192.0.2.20")
		r.Header.Set("Authorization", "Bearer "+token.Selector+"."+token.Secret)
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, r.WithContext(context.WithValue(r.Context(), peerKey{}, peerIdentity{uid: 123, verified: true, web: true})))
		if response.Code != http.StatusForbidden || !strings.Contains(response.Body.String(), "PASSWORD_CHANGE_REQUIRED") || passed != 2 {
			t.Fatalf("token GET %s: %d %s", path, response.Code, response.Body)
		}
	}
	if response := call(http.MethodDelete, "/api/v1/session"); response.Code != http.StatusNoContent {
		t.Fatalf("sign out: %d %s", response.Code, response.Body)
	}
}
