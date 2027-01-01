//go:build integration

package engine

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/andaru-project/andaru/internal/audit"
	"github.com/andaru-project/andaru/internal/authz"
	"github.com/andaru-project/andaru/internal/config"
	"github.com/andaru-project/andaru/internal/identity"
)

// A box with no account and no install seed has no administrator: the web UI signs nobody in and says the console is
// needed. With the seed's hash, the engine creates admin once, with the password the installer was given, and that
// password signs in with nothing held back.
func TestInitialAdminComesFromTheInstallSeed(t *testing.T) {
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
	liveGenerationFixture(t, ctx, stateDir, configuration)
	const origin = "https://router.example"
	passed := 0
	handler := &webAPI{identities: store, configuration: configuration, coordinator: newSecurityCoordinator(store, audits, stateDir), stateDir: stateDir, origins: map[string]struct{}{origin: {}}, hosts: map[string]struct{}{"router.example": {}},
		rootAPI: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { passed++; w.WriteHeader(http.StatusNoContent) })}
	call := func(method, path, body string, cookie *http.Cookie, csrf string) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequest(method, origin+path, strings.NewReader(body))
		r.Host = "router.example"
		r.Header.Set(WebSourceHeader, "192.0.2.20")
		if body != "" {
			r.Header.Set("Content-Type", "application/json")
		}
		if cookie != nil {
			r.AddCookie(cookie)
		}
		if method != http.MethodGet {
			r.Header.Set("Origin", origin)
		}
		if csrf != "" {
			r.Header.Set(webCSRFHeader, csrf)
		}
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, r.WithContext(context.WithValue(r.Context(), peerKey{}, peerIdentity{uid: 123, verified: true, web: true})))
		return response
	}
	const password = "violet-lemur-session-key-2026"
	signIn := func() *httptest.ResponseRecorder {
		t.Helper()
		return call(http.MethodPost, "/api/v1/session", `{"login":" admin ","password":"`+password+`"}`, nil, "")
	}

	if err := ensureInitialAdmin(ctx, stateDir, store, audits); err != nil {
		t.Fatal(err)
	}
	if revision, err := store.Revision(ctx); err != nil || revision != 0 {
		t.Fatalf("an administrator with no seed: revision %d, %v", revision, err)
	}
	if response := signIn(); response.Code != http.StatusServiceUnavailable || !strings.Contains(response.Body.String(), `"ADMIN_PASSWORD_UNSET"`) || !strings.Contains(response.Body.String(), string(webAdminPasswordUnset)) {
		t.Fatalf("sign-in with no administrator: %d %s", response.Code, response.Body)
	}

	writeSeed := func(hash, console string) {
		t.Helper()
		seed, _ := json.Marshal(map[string]any{"version": 1, "management": map[string]string{"mac": "52:54:00:aa:bb:01", "address": "192.168.1.1/24"}, "dhcp": map[string]any{"enabled": true, "first": "192.168.1.100", "last": "192.168.1.199"}, "adminPasswordHash": hash, "adminConsoleHash": console})
		if err := os.WriteFile(filepath.Join(stateDir, seedFile), seed, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	// A seed that cannot be read stops the start, before its save could drop the hash.
	if err := os.Mkdir(filepath.Join(stateDir, seedFile), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := ensureInitialAdmin(ctx, stateDir, store, audits); err == nil {
		t.Fatal("an unreadable seed did not stop the start")
	}
	if err := os.Remove(filepath.Join(stateDir, seedFile)); err != nil {
		t.Fatal(err)
	}
	// A broken hash leaves the box with no administrator, but starting: the console sets the password.
	writeSeed("$argon2id$v=19$broken", "")
	if err := ensureInitialAdmin(ctx, stateDir, store, audits); err != nil {
		t.Fatalf("a broken seed hash stopped the start: %v", err)
	}
	if revision, err := store.Revision(ctx); err != nil || revision != 0 {
		t.Fatalf("an administrator from a broken hash: revision %d, %v", revision, err)
	}
	hashes, err := identity.HashAdminPassword(ctx, []byte(password))
	if err != nil {
		t.Fatal(err)
	}
	// A seed the boot path refused, here for want of a console hash, gave the console nothing: the engine takes
	// nothing from it either (#538).
	writeSeed(string(hashes.Verifier), "")
	if err := ensureInitialAdmin(ctx, stateDir, store, audits); err != nil {
		t.Fatalf("a refused seed stopped the start: %v", err)
	}
	if revision, err := store.Revision(ctx); err != nil || revision != 0 {
		t.Fatalf("an administrator from a refused seed: revision %d, %v", revision, err)
	}
	writeSeed(string(hashes.Verifier), string(hashes.Console))
	for range 2 {
		if err := ensureInitialAdmin(ctx, stateDir, store, audits); err != nil {
			t.Fatal(err)
		}
	}
	if revision, err := store.Revision(ctx); err != nil || revision != 1 {
		t.Fatalf("the first administrator was not created once: revision %d, %v", revision, err)
	}
	events, err := audits.ListEvents(ctx, 0, 100)
	if err != nil || len(events) != 1 || events[0].Action != audit.ActionAccountCreated || events[0].Actor != (authz.Actor{Kind: authz.ActorSystem, ID: "root"}) {
		t.Fatalf("the first administrator's creation is not audited once: %+v, %v", events, err)
	}
	response := signIn()
	var session webSessionResponse
	if response.Code != http.StatusOK || json.Unmarshal(response.Body.Bytes(), &session) != nil || session.Account.Login != identity.AdminLogin {
		t.Fatalf("sign-in with the installer's password: %d %s", response.Code, response.Body)
	}
	if strings.Contains(response.Body.String(), "passwordChangeRequired") {
		t.Fatalf("the session still speaks of a forced change: %s", response.Body)
	}
	var cookie *http.Cookie
	for _, c := range response.Result().Cookies() {
		if c.Name == webSessionCookie {
			cookie = c
		}
	}
	if response := call(http.MethodGet, "/api/v1/users", "", cookie, ""); response.Code != http.StatusNoContent || passed != 1 {
		t.Fatalf("admin reads the accounts: %d %s", response.Code, response.Body)
	}
	if response := call(http.MethodDelete, "/api/v1/session", "", cookie, session.CSRFToken); response.Code != http.StatusNoContent {
		t.Fatalf("sign out: %d %s", response.Code, response.Body)
	}
}
