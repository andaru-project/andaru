package engine

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strconv"
	"strings"
	"testing"

	"github.com/andaru-project/andaru/internal/authz"
	"github.com/andaru-project/andaru/internal/config"
	"github.com/andaru-project/andaru/internal/identity"
)

// What the API refuses of a provider account, whoever asks, and what it allows (OIDC design, section 4).
func TestProviderAccountAPI(t *testing.T) {
	f := newSyncFixture(t)
	backups, audits := f.restoreAPI(t)
	identities := f.identities.(identity.Store)
	handler := newIdentityAPI(identities, f.store, newSecurityCoordinator(identities, audits, f.stateDir), nil, nil)
	alice := f.providerAdministrator(t)
	worker, _, err := identities.CreateAccount(t.Context(), identity.CreateAccountInput{Login: "worker", Kind: identity.Service, Enabled: true, RoleIDs: []string{authz.AdministratorRoleID}}, f.revision+1)
	if err != nil {
		t.Fatal(err)
	}
	person, _, err := identities.CreateAccount(t.Context(), identity.CreateAccountInput{Login: "person", Kind: identity.Human, Enabled: true}, f.revision+2)
	if err != nil {
		t.Fatal(err)
	}
	session, _ := restoreActors(f.admin.ID)
	own, _ := restoreActors(alice.ID)
	admin, provider := session(authz.Catalog()...), own(authz.Catalog()...)
	operations := 0
	call := func(h http.Handler, actor *requestActor, method, path string, fields map[string]any) *httptest.ResponseRecorder {
		t.Helper()
		raw, err := json.Marshal(fields)
		if err != nil {
			t.Fatal(err)
		}
		r := httptest.NewRequest(method, path, strings.NewReader(string(raw)))
		if method == http.MethodGet {
			r = httptest.NewRequest(method, path, nil)
		} else {
			r.Header.Set("Content-Type", "application/json")
		}
		operations++
		r.Header.Set("Idempotency-Key", "provider-"+strconv.Itoa(operations))
		w := httptest.NewRecorder()
		h.ServeHTTP(w, asActor(r, actor))
		return w
	}
	revision := func() int64 {
		t.Helper()
		revision, err := identities.Revision(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		return revision
	}
	before := revision()
	const password, fresh = "unique-admin-password-41", "amber-falcon-river-2026"
	user := "/api/v1/users/" + alice.ID
	token := func(account string, scope []authz.Capability, password string) map[string]any {
		fields := map[string]any{"accountId": account, "name": "ci", "scope": scope}
		if password != "" {
			fields["password"] = password
		}
		return fields
	}
	all, narrow := authz.Catalog(), []authz.Capability{authz.StatusRead}
	for _, tc := range []struct {
		name         string
		handler      http.Handler
		actor        *requestActor
		method, path string
		fields       map[string]any
		status       int
		refusal      string
	}{
		{"login", handler, admin, http.MethodPatch, user, map[string]any{"login": "bob", "expectedRevision": before}, http.StatusConflict, string(identityProviderAccount)},
		{"display name", handler, admin, http.MethodPatch, user, map[string]any{"displayName": "Bob", "expectedRevision": before}, http.StatusConflict, string(identityProviderAccount)},
		{"kind", handler, nil, http.MethodPatch, user, map[string]any{"kind": "service", "expectedRevision": before}, http.StatusConflict, string(identityProviderAccount)},
		{"roles", handler, nil, http.MethodPatch, user, map[string]any{"roleIds": []string{authz.ReadOnlyRoleID}, "expectedRevision": before}, http.StatusConflict, string(identityProviderAccount)},
		{"password by root", handler, nil, http.MethodPut, user + "/password", map[string]any{"newPassword": fresh, "expectedRevision": before}, http.StatusConflict, string(identityProviderAccount)},
		{"password by an administrator", handler, admin, http.MethodPut, user + "/password", map[string]any{"currentPassword": password, "newPassword": fresh, "expectedRevision": before}, http.StatusConflict, string(identityProviderAccount)},
		{"own password", handler, provider, http.MethodPut, user + "/password", map[string]any{"currentPassword": password, "newPassword": fresh, "expectedRevision": before}, http.StatusConflict, string(identityProviderAccount)},
		{"token by root", handler, nil, http.MethodPost, "/api/v1/tokens", token(alice.ID, narrow, ""), http.StatusConflict, string(identityProviderAccountToken)},
		{"token by an administrator", handler, admin, http.MethodPost, "/api/v1/tokens", token(alice.ID, narrow, ""), http.StatusConflict, string(identityProviderAccountToken)},
		{"own token", handler, provider, http.MethodPost, "/api/v1/tokens", token(alice.ID, narrow, ""), http.StatusConflict, string(identityProviderAccountToken)},
		{"own token that asks for a password", handler, provider, http.MethodPost, "/api/v1/tokens", token(alice.ID, all, ""), http.StatusConflict, string(identityProviderAccountToken)},

		// The operations that ask for the password again are for local accounts; TestArchiveRestoreAuthorization and
		// TestFactoryResetAuthorization have the archive restore and the factory reset.
		{"a service account's full token", handler, provider, http.MethodPost, "/api/v1/tokens", token(worker.ID, all, password), http.StatusForbidden, "PASSWORD_INCORRECT"},
		{"another account's password", handler, provider, http.MethodPut, "/api/v1/users/" + person.ID + "/password", map[string]any{"currentPassword": password, "newPassword": fresh, "expectedRevision": before}, http.StatusUnauthorized, string(identityPasswordAuthFailed)},
		{"secrets' export", backups.backups, provider, http.MethodPost, backupPath, map[string]any{"includeSecrets": true, "passphrase": syncTestPassphrase, "password": password}, http.StatusForbidden, string(backupSecretExportForbidden)},
		{"settings sync's identity", backups, provider, http.MethodPost, "/api/v1/sync/identity", map[string]any{"password": password}, http.StatusForbidden, "PASSWORD_INCORRECT"},
		{"settings sync's import", backups, provider, http.MethodPost, "/api/v1/sync/keep", map[string]any{"password": password, "expectedHead": strings.Repeat("a", 40)}, http.StatusForbidden, "PASSWORD_INCORRECT"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := call(tc.handler, tc.actor, tc.method, tc.path, tc.fields)
			if w.Code != tc.status || !strings.Contains(w.Body.String(), tc.refusal) {
				t.Fatalf("%d %s, want %d %s", w.Code, w.Body, tc.status, tc.refusal)
			}
		})
	}
	if revision() != before {
		t.Fatal("a refusal changed the identity store")
	}

	if w := call(handler, provider, http.MethodPost, "/api/v1/tokens", token(worker.ID, narrow, "")); w.Code != http.StatusCreated {
		t.Fatalf("a service account's token: %d %s", w.Code, w.Body)
	}
	// The list and the account itself say which accounts are the provider's, and whose.
	var page struct {
		Items []map[string]any `json:"items"`
	}
	if w := call(handler, admin, http.MethodGet, "/api/v1/users", nil); json.Unmarshal(w.Body.Bytes(), &page) != nil || len(page.Items) != 4 {
		t.Fatalf("list: %d %s", w.Code, w.Body)
	}
	var one map[string]any
	if w := call(handler, admin, http.MethodGet, user, nil); json.Unmarshal(w.Body.Bytes(), &one) != nil {
		t.Fatalf("account: %d %s", w.Code, w.Body)
	}
	who := map[string]any{"issuer": "https://auth.example.net", "subject": "alice"}
	for _, item := range append(page.Items, one) {
		if external, ok := item["external"]; ok != (item["id"] == alice.ID) || ok && !reflect.DeepEqual(external, who) {
			t.Fatalf("account %v", item)
		}
	}
	for _, enabled := range []bool{false, true} {
		if w := call(handler, admin, http.MethodPatch, user, map[string]any{"enabled": enabled, "expectedRevision": revision()}); w.Code != http.StatusOK {
			t.Fatalf("enabled=%t: %d %s", enabled, w.Code, w.Body)
		}
	}
	r := httptest.NewRequest(http.MethodDelete, user, nil)
	r.Header.Set("Idempotency-Key", "provider-delete")
	r.Header.Set("If-Match", strconv.Quote(strconv.FormatInt(revision(), 10)))
	w := httptest.NewRecorder()
	if handler.ServeHTTP(w, asActor(r, admin)); w.Code != http.StatusOK {
		t.Fatalf("delete: %d %s", w.Code, w.Body)
	}
}

// An import that would put a token this node keeps on a provider account stays pending with its error.
func TestSyncImportRefusesATokenOnAProviderAccount(t *testing.T) {
	f := newImportFixture(t)
	identities := f.identities.(identity.Store)
	worker, _, err := identities.CreateAccount(t.Context(), identity.CreateAccountInput{Login: "worker", Kind: identity.Human, Enabled: true, RoleIDs: []string{authz.ReadOnlyRoleID}}, f.revision)
	if err != nil {
		t.Fatal(err)
	}
	head := f.otherSaveTree(t, func(map[string]any) {}, func(tree config.SyncTree) {
		var users map[string]any
		if err := json.Unmarshal(tree[syncUsersPath], &users); err != nil {
			t.Fatal(err)
		}
		for _, account := range users["accounts"].([]any) {
			if account := account.(map[string]any); account["id"] == worker.ID {
				account["external"] = map[string]any{"issuer": "https://auth.example.net", "subject": "worker"}
			}
		}
		raw, err := json.Marshal(users)
		if err != nil {
			t.Fatal(err)
		}
		tree[syncUsersPath] = raw
	})
	f.pull(t, f.remote, false)
	// Without a token the import can be accepted; the token alone is what refuses it.
	if p := f.preview(t); len(p.Errors) != 0 || p.Head != head || len(p.Accounts) != 1 || p.Accounts[0].ID != worker.ID {
		t.Fatalf("preview without a token %+v", p)
	}
	if _, err = identities.IssueToken(t.Context(), authz.Actor{Kind: authz.ActorSystem, ID: "root"}, nil, nil, identity.TokenIssue{AccountID: worker.ID, Name: "ci"}); err != nil {
		t.Fatal(err)
	}
	p := f.preview(t)
	if len(p.Errors) == 0 || p.Head != head {
		t.Fatalf("preview %+v", p)
	}
	revision, err := identities.Revision(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if code, body := f.accept(t, p, "accept-provider", map[string]any{"expectedSavedVersion": string(f.saved(t)), "expectedIdentityRevision": revision}); code != http.StatusBadRequest {
		t.Fatalf("accept: %d %s", code, body)
	}
	if st := f.state(t); st.Held == nil || st.Held.Head != head || st.reserved() {
		t.Fatalf("held %+v", st.Held)
	}
	if got, err := identities.GetAccount(t.Context(), worker.ID); err != nil || got.External != nil {
		t.Fatalf("account %+v, %v", got, err)
	}
}
