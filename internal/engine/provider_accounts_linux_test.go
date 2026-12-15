package engine

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/andaru-project/andaru/internal/audit"
	"github.com/andaru-project/andaru/internal/authz"
	"github.com/andaru-project/andaru/internal/config"
	"github.com/andaru-project/andaru/internal/identity"
)

const testIssuer = "https://auth.example.net"

// oidcValue is a saved provider of issuer, whose group g0, g1 and so on gives each of roles.
func oidcValue(issuer string, roles ...string) map[string]any {
	var pairs []any
	for i, role := range roles {
		pairs = append(pairs, map[string]any{"group": "g" + string(rune('0'+i)), "role": role})
	}
	return map[string]any{"issuer": issuer, "clientId": "andaru", "roles": pairs,
		"clientSecret": map[string]any{"secret": "oidc_client", "set": "s3cret-client-value", "expectedVersion": "0"}}
}

// providerFixture is a sync fixture with the configuration API as the engine serves it, reconciling as it does.
type providerFixture struct {
	*syncFixture
	audits        *audit.Store
	api           *syncAPI
	coordinator   *securityCoordinator
	configuration http.Handler
}

func withProviders(t *testing.T, f *syncFixture) *providerFixture {
	t.Helper()
	api, _ := f.restoreAPI(t)
	return withProvidersOn(f, api)
}

func withProvidersOn(f *syncFixture, api *syncAPI) *providerFixture {
	p := &providerFixture{syncFixture: f, audits: api.backups.security.audits, api: api, coordinator: api.backups.security}
	p.coordinator.standby = f.sync.standby
	api.reconcile = func(ctx context.Context) error { return p.coordinator.reconcileProviderAccounts(ctx, f.store) }
	p.configuration = newConfigurationHandlerWithPKI(f.store, &pkiAPI{store: f.store, coordinator: p.coordinator})
	return p
}

// person signs subject in through issuer's provider with roles.
func (p *providerFixture) person(t *testing.T, issuer, subject string, roles ...string) string {
	t.Helper()
	account, err := p.identities.(identity.Store).SyncProviderAccount(t.Context(), identity.ProviderSignIn{
		External: identity.ExternalIdentity{Issuer: issuer, Subject: subject}, PreferredUsername: subject, RoleIDs: roles})
	if err != nil {
		t.Fatal(err)
	}
	return account.ID
}

func (p *providerFixture) holds(t *testing.T, id string, roles ...string) {
	t.Helper()
	account, err := p.identities.(identity.Store).GetAccount(t.Context(), id)
	slices.Sort(roles)
	if err != nil || !slices.Equal(account.RoleIDs, roles) {
		t.Fatalf("%s holds %v, want %v (%v)", account.Login, account.RoleIDs, roles, err)
	}
}

func (p *providerFixture) version(t *testing.T) string {
	t.Helper()
	v, _, err := p.store.Get(t.Context(), "oidc", "oidc")
	if err != nil {
		t.Fatal(err)
	}
	return string(v.Version)
}

// send changes the provider as actor (nil is root): value nil removes it. A batch carries the change when batch is set.
func (p *providerFixture) send(t *testing.T, actor *requestActor, batch bool, value map[string]any) *httptest.ResponseRecorder {
	t.Helper()
	if current, _, err := p.store.Get(t.Context(), "oidc", "oidc"); err != nil {
		t.Fatal(err)
	} else if value != nil && string(current.Value) != "null" {
		value["clientSecret"] = map[string]any{} // the stored one is kept
	}
	method, path := http.MethodPut, "/api/v1/config/oidc"
	body := any(value)
	if value == nil {
		method, body = http.MethodDelete, nil
	}
	if batch {
		op := map[string]any{"op": "delete", "collection": "oidc", "expectedVersion": p.version(t)}
		if value != nil {
			op["op"], op["value"] = "replace", value
		}
		method, path, body = http.MethodPost, "/api/v1/config/changes", map[string]any{"operations": []any{op}}
	}
	var raw []byte
	if body != nil {
		var err error
		if raw, err = json.Marshal(body); err != nil {
			t.Fatal(err)
		}
	}
	r := httptest.NewRequest(method, path, bytes.NewReader(raw))
	if raw != nil {
		r.Header.Set("Content-Type", "application/json")
	}
	if !batch {
		r.Header.Set("If-Match", `"oidc.`+p.version(t)+`"`)
	}
	w := httptest.NewRecorder()
	p.configuration.ServeHTTP(w, asActor(r, actor))
	return w
}

func (p *providerFixture) save(t *testing.T, value map[string]any) {
	t.Helper()
	if w := p.send(t, nil, false, value); w.Code != http.StatusOK && w.Code != http.StatusNoContent {
		t.Fatalf("save: %d %s", w.Code, w.Body)
	}
}

// updates are the targets of the audited account.updated outcomes of actor system.
func (p *providerFixture) updates(t *testing.T) (targets []string) {
	t.Helper()
	events, err := p.audits.ListEvents(t.Context(), 0, 100)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range events {
		if e.Action == audit.ActionAccountUpdated && e.Actor.Kind == authz.ActorSystem && e.Result == audit.ResultSuccess {
			targets = append(targets, e.Target)
		}
	}
	return targets
}

// Creating, changing and removing the provider takes root or a signed-in session with users.manage, whichever route
// carries it, and no answer holds the secret.
func TestProviderNeedsASessionWithUsersManage(t *testing.T) {
	p := withProviders(t, newSyncFixture(t))
	for _, method := range []string{http.MethodPut, http.MethodDelete} {
		if route, ok := routeForRequest(method, "/api/v1/config/oidc"); !ok || route.Capability != authz.ConfigurationWrite {
			t.Fatalf("%s: %+v %v", method, route, ok)
		}
	}
	if route, ok := routeForRequest(http.MethodGet, "/api/v1/config/oidc"); !ok || route.Capability != authz.ConfigurationRead {
		t.Fatalf("GET: %+v %v", route, ok)
	}
	session, token := restoreActors(p.admin.ID)
	narrow := session(authz.ConfigurationRead, authz.ConfigurationWrite)
	manager := session(authz.ConfigurationRead, authz.ConfigurationWrite, authz.UsersManage)
	for _, batch := range []bool{false, true} {
		for _, value := range []map[string]any{oidcValue(testIssuer, authz.AdministratorRoleID), oidcValue(testIssuer, authz.ReadOnlyRoleID), nil} {
			before := p.version(t)
			for name, actor := range map[string]*requestActor{"token": token([]string{authz.AdministratorRoleID}, authz.Catalog()), "session without users.manage": narrow} {
				if w := p.send(t, actor, batch, value); w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), string(configOidcForbidden)) {
					t.Fatalf("%s, batch %v: %d %s", name, batch, w.Code, w.Body)
				}
			}
			if p.version(t) != before {
				t.Fatal("a refused change was saved")
			}
			w := p.send(t, manager, batch, value)
			if w.Code != http.StatusOK && w.Code != http.StatusNoContent || strings.Contains(w.Body.String(), "s3cret") {
				t.Fatalf("session, batch %v: %d %s", batch, w.Code, w.Body)
			}
		}
	}
	p.save(t, oidcValue(testIssuer, authz.ReadOnlyRoleID))
	for _, path := range []string{"/api/v1/config/oidc", "/api/v1/config"} {
		w := httptest.NewRecorder()
		p.configuration.ServeHTTP(w, asActor(httptest.NewRequest(http.MethodGet, path, nil), manager))
		if w.Code != http.StatusOK || strings.Contains(w.Body.String(), "s3cret") || !strings.Contains(w.Body.String(), `"isSet":true`) {
			t.Fatalf("%s: %d %s", path, w.Code, w.Body)
		}
	}
}

// A save takes from provider accounts the roles the new settings do not give, once and audited, and adds none.
func TestProviderSaveReconcilesAccounts(t *testing.T) {
	const admins, readers = authz.AdministratorRoleID, authz.ReadOnlyRoleID
	p := withProviders(t, newSyncFixture(t))
	alice := p.person(t, testIssuer, "alice", admins, readers)
	bob := p.person(t, testIssuer, "bob", readers)
	carol := p.person(t, testIssuer+"/", "carol", readers) // another issuer: they are compared exactly
	p.save(t, oidcValue(testIssuer, readers))
	p.holds(t, alice, readers)
	p.holds(t, bob, readers)
	p.holds(t, carol)
	p.holds(t, p.admin.ID, admins)
	changed := []string{alice, carol}
	if got := p.updates(t); !slices.Equal(got, changed) {
		t.Fatalf("audited %v, want %v", got, changed)
	}
	// Saved again, and with a role named again, it changes no account.
	p.save(t, oidcValue(testIssuer, readers))
	p.save(t, oidcValue(testIssuer, readers, admins))
	p.holds(t, alice, readers)
	if got := p.updates(t); !slices.Equal(got, changed) {
		t.Fatalf("audited %v, want %v", got, changed)
	}
	if w := p.send(t, nil, true, nil); w.Code != http.StatusOK {
		t.Fatalf("remove: %d %s", w.Code, w.Body)
	}
	p.holds(t, alice)
	p.holds(t, bob)
}

// A standby takes no role away; made active, it catches up.
func TestStandbyReconcilesOnceActive(t *testing.T) {
	p := withProviders(t, newSyncFixture(t))
	alice := p.person(t, testIssuer, "alice", authz.AdministratorRoleID)
	if err := p.sync.setRole(syncRoleStandby); err != nil {
		t.Fatal(err)
	}
	p.save(t, oidcValue(testIssuer, authz.ReadOnlyRoleID))
	p.holds(t, alice, authz.AdministratorRoleID)
	if w := p.call(p.api, http.MethodPut, "/api/v1/sync/role", `{"role":"standby"}`); w.Code != http.StatusOK {
		t.Fatalf("standby: %d %s", w.Code, w.Body)
	}
	p.holds(t, alice, authz.AdministratorRoleID)
	if w := p.call(p.api, http.MethodPut, "/api/v1/sync/role", `{"role":"active"}`); w.Code != http.StatusOK {
		t.Fatalf("active: %d %s", w.Code, w.Body)
	}
	p.holds(t, alice)
}

// An accepted import brings the other node's provider, and takes away the roles it does not give.
func TestImportReconcilesProviderAccounts(t *testing.T) {
	f := newImportFixture(t)
	p := withProvidersOn(f.syncFixture, f.api)
	alice := p.person(t, testIssuer, "alice", authz.AdministratorRoleID, authz.ReadOnlyRoleID)
	value := oidcValue(testIssuer, authz.ReadOnlyRoleID)
	value["clientSecret"] = map[string]any{"secret": "oidc_client", "unresolved": true}
	f.otherSave(t, func(d map[string]any) { d["oidc"] = value })
	f.pull(t, f.remote, false)
	preview := f.preview(t)
	if i := slices.IndexFunc(preview.Changes, func(c config.RestoreChange) bool { return c.Collection == "oidc" }); i < 0 || !preview.Changes[i].OnSave {
		t.Fatalf("changes %+v", preview.Changes)
	}
	p.holds(t, alice, authz.AdministratorRoleID, authz.ReadOnlyRoleID)
	if code, body := f.accept(t, preview, "accept-oidc", nil); code != http.StatusOK {
		t.Fatalf("accept: %d %s", code, body)
	}
	p.holds(t, alice, authz.ReadOnlyRoleID)
}

// brokenRoles is an identity store that cannot take a role away.
type brokenRoles struct{ identity.Store }

func (brokenRoles) RetainProviderRoles(context.Context, string, []string) error {
	return errors.New("disk full")
}

// A save whose roles could not be taken away says so, and the same settings saved again take them.
func TestProviderSaveSaysWhenAccountsKeepRoles(t *testing.T) {
	p := withProviders(t, newSyncFixture(t))
	alice := p.person(t, testIssuer, "alice", authz.AdministratorRoleID)
	identities := p.coordinator.identities
	p.coordinator.identities = brokenRoles{identities}
	w := p.send(t, nil, false, oidcValue(testIssuer, authz.ReadOnlyRoleID))
	if w.Code != http.StatusServiceUnavailable || !strings.Contains(w.Body.String(), string(configOidcNotReconciled)) || p.version(t) == "0" {
		t.Fatalf("save: %d %s, version %s", w.Code, w.Body, p.version(t))
	}
	p.holds(t, alice, authz.AdministratorRoleID)
	p.coordinator.identities = identities
	saved := p.version(t)
	p.save(t, oidcValue(testIssuer, authz.ReadOnlyRoleID))
	p.holds(t, alice)
	if p.version(t) != saved {
		t.Fatal("the same settings made a new version")
	}
}
