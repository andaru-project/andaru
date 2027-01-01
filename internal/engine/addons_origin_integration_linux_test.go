//go:build integration

package engine

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/andaru-project/andaru/internal/addon"
	"github.com/andaru-project/andaru/internal/authz"
	"github.com/andaru-project/andaru/internal/config"
	"github.com/andaru-project/andaru/internal/identity"
)

// Removing a configured management origin across restarts revokes all active browser sessions so a retired
// host's __Host-andaru_session cookie cannot be replayed if that host is later reassigned to an add-on WebUI.
func TestReconcileManagementOriginsRevokesSessionsOnOriginRemoval(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("identity store requires root")
	}
	ctx := t.Context()
	stateDir := t.TempDir()
	if err := os.Chmod(stateDir, 0o700); err != nil {
		t.Fatal(err)
	}
	identities, err := identity.Open(ctx, stateDir)
	if err != nil {
		t.Fatal(err)
	}
	defer identities.Close()

	if _, _, err := identities.BootstrapAdmin(ctx, "admin", "Admin", []byte("CorrectHorseBatteryStaple1!")); err != nil {
		t.Fatal(err)
	}
	// Pre-upgrade session existing before management-origins.json is created must be revoked once.
	preUpgrade, err := identities.AuthenticatePassword(ctx, "admin", "CorrectHorseBatteryStaple1!", "127.0.0.1", 0)
	if err != nil {
		t.Fatal(err)
	}
	preSel, preSec, ok := splitCredential(preUpgrade.SessionCookie)
	if !ok {
		t.Fatal("invalid session cookie format")
	}
	revoked, err := reconcileManagementOrigins(ctx, stateDir, identities, []string{"https://fw.lan", "https://admin.corp:8443"})
	if err != nil || !revoked {
		t.Fatalf("first reconcile with pre-upgrade session: revoked=%v err=%v", revoked, err)
	}
	if _, err := identities.AuthenticateSession(ctx, preSel, preSec, 0, false); err == nil {
		t.Fatal("pre-upgrade session survived initial management-origins.json creation")
	}

	// Sign in after management-origins.json exists.
	loginRes, err := identities.AuthenticatePassword(ctx, "admin", "CorrectHorseBatteryStaple1!", "127.0.0.1", 0)
	if err != nil {
		t.Fatal(err)
	}
	sel, sec, ok := splitCredential(loginRes.SessionCookie)
	if !ok {
		t.Fatal("invalid session cookie format")
	}

	// Unchanged restart keeps active sessions intact.
	revoked, err = reconcileManagementOrigins(ctx, stateDir, identities, []string{"https://fw.lan", "https://admin.corp:8443"})
	if err != nil || revoked {
		t.Fatalf("unchanged reconcile: revoked=%v err=%v", revoked, err)
	}
	if _, err := identities.AuthenticateSession(ctx, sel, sec, 0, false); err != nil {
		t.Fatalf("session unexpectedly revoked on unchanged restart: %v", err)
	}

	// Adding a third origin keeps active sessions intact.
	revoked, err = reconcileManagementOrigins(ctx, stateDir, identities, []string{"https://fw.lan", "https://admin.corp:8443", "https://mgmt3.lan"})
	if err != nil || revoked {
		t.Fatalf("add-origin reconcile: revoked=%v err=%v", revoked, err)
	}
	if _, err := identities.AuthenticateSession(ctx, sel, sec, 0, false); err != nil {
		t.Fatalf("session unexpectedly revoked on origin addition: %v", err)
	}

	// Dropping https://admin.corp:8443 MUST revoke all active browser sessions!
	revoked, err = reconcileManagementOrigins(ctx, stateDir, identities, []string{"https://fw.lan", "https://mgmt3.lan"})
	if err != nil || !revoked {
		t.Fatalf("drop-origin reconcile: revoked=%v err=%v; want revoked=true", revoked, err)
	}
	if _, err := identities.AuthenticateSession(ctx, sel, sec, 0, false); err == nil {
		t.Fatal("session survived management origin removal")
	}
}

// Multi-origin separation: saving an add-on whose WebUI hostname matches a second configured management origin
// (regardless of port) is rejected at save time.
func TestMultiOriginWebUISeparationRejectedOnSave(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("config store requires root")
	}
	ctx := t.Context()
	stateDir := t.TempDir()
	if err := os.Chmod(stateDir, 0o700); err != nil {
		t.Fatal(err)
	}
	store, err := config.Open(ctx, stateDir)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	store.SetCatalog(addon.NewCatalogSource(testAPIAddonCatalog(t)))
	store.SetManagementOrigins([]string{"https://fw.lan", "https://admin.corp:8443"})

	actor := authz.Actor{Kind: authz.ActorSystem, ID: "root"}
	// Matching the second management origin (different port) MUST be rejected.
	if _, err := store.Save(ctx, actor, config.Changes{Operations: []config.Operation{{
		Op:         "create",
		Collection: "addons",
		Value:      json.RawMessage(`{"id":"org.andaru.sample","enabled":false,"settings":{"uiHost":"admin.corp"}}`),
	}}}); err == nil {
		t.Fatal("expected rejection when add-on WebUI hostname matches second management origin")
	}
	// Distinct hostname succeeds.
	if _, err := store.Save(ctx, actor, config.Changes{Operations: []config.Operation{{
		Op:         "create",
		Collection: "addons",
		Value:      json.RawMessage(`{"id":"org.andaru.sample","enabled":false,"settings":{"uiHost":"sample.lan"}}`),
	}}}); err != nil {
		t.Fatalf("expected distinct WebUI hostname to save: %v", err)
	}
}

// Config HTTP routes expose /api/v1/config/addons and /api/v1/config/addons/{id} with optimistic locking.
func TestConfigAPIAddonsCRUD(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("config store requires root")
	}
	ctx := t.Context()
	stateDir := t.TempDir()
	if err := os.Chmod(stateDir, 0o700); err != nil {
		t.Fatal(err)
	}
	store, err := config.Open(ctx, stateDir)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	source := addon.NewCatalogSource(testAPIAddonCatalog(t))
	store.SetCatalog(source)

	h := newConfigurationHandlerWithPKI(store, nil)

	// An install names the catalog entry that was seen: another one is refused, and so is a grant that is none.
	sample, _ := source.Current().ByID("org.andaru.sample")
	for query, want := range map[string]int{"?manifest=" + strings.Repeat("0", 64): http.StatusPreconditionFailed, "?grants=systemAccess": http.StatusBadRequest,
		"?manifest=" + sample.Digest() + "&grants=root": http.StatusBadRequest} {
		refused := httptest.NewRecorder()
		h.ServeHTTP(refused, withActor(httptest.NewRequest(http.MethodPost, "/api/v1/config/addons"+query, strings.NewReader(`{"id":"org.andaru.sample","enabled":false}`)), authz.ConfigurationWrite))
		if refused.Code != want {
			t.Fatalf("POST /api/v1/config/addons%s = %d, not %d: %s", query, refused.Code, want, refused.Body)
		}
	}

	// Create
	req := withActor(httptest.NewRequest(http.MethodPost, "/api/v1/config/addons?manifest="+sample.Digest()+"&grants=journalAccess,pfblockerngAccess", bytes.NewReader([]byte(`{"id":"org.andaru.sample","enabled":false,"settings":{"uiHost":"sample.lan"}}`))), authz.ConfigurationWrite)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("POST /api/v1/config/addons = %d: %s", rec.Code, rec.Body.String())
	}

	// Read object
	req = withActor(httptest.NewRequest(http.MethodGet, "/api/v1/config/addons/org.andaru.sample", nil), authz.ConfigurationRead)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/config/addons/org.andaru.sample = %d: %s", rec.Code, rec.Body.String())
	}
	var obj struct {
		Version string `json:"version"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &obj); err != nil || obj.Version == "" {
		t.Fatalf("decode saved addon object: %s (%v)", rec.Body.String(), err)
	}

	// Replace with If-Match
	req = withActor(httptest.NewRequest(http.MethodPut, "/api/v1/config/addons/org.andaru.sample", bytes.NewReader([]byte(`{"id":"org.andaru.sample","enabled":true,"settings":{"uiHost":"sample2.lan"}}`))), authz.ConfigurationWrite)
	req.Header.Set("If-Match", `"org.andaru.sample.`+obj.Version+`"`)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("PUT /api/v1/config/addons/org.andaru.sample = %d: %s", rec.Code, rec.Body.String())
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &obj); err != nil || obj.Version == "" {
		t.Fatalf("decode updated addon object: %s (%v)", rec.Body.String(), err)
	}

	// Uninstall with If-Match: the client must choose whether the settings stay.
	uninstall := func(query string) *httptest.ResponseRecorder {
		req := withActor(httptest.NewRequest(http.MethodDelete, "/api/v1/config/addons/org.andaru.sample"+query, nil), authz.ConfigurationWrite)
		req.Header.Set("If-Match", `"org.andaru.sample.`+obj.Version+`"`)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}
	for _, query := range []string{"", "?settings=", "?settings=maybe"} {
		if rec := uninstall(query); rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "settings=keep") {
			t.Fatalf("DELETE%s = %d: %s", query, rec.Code, rec.Body.String())
		}
	}
	if rec = uninstall("?settings=keep"); rec.Code != http.StatusOK {
		t.Fatalf("DELETE ?settings=keep = %d: %s", rec.Code, rec.Body.String())
	}
	req = withActor(httptest.NewRequest(http.MethodGet, "/api/v1/config/addons/org.andaru.sample", nil), authz.ConfigurationRead)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"installed":false`) || !strings.Contains(rec.Body.String(), `"uiHost":"sample2.lan"`) {
		t.Fatalf("kept add-on: %d %s", rec.Code, rec.Body.String())
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &obj); err != nil {
		t.Fatal(err)
	}
	// Kept settings are deleted even once the catalog no longer lists the add-on.
	source.Store(addon.EmptyCatalog())
	if rec = uninstall("?settings=delete"); rec.Code != http.StatusOK {
		t.Fatalf("DELETE ?settings=delete = %d: %s", rec.Code, rec.Body.String())
	}
	req = withActor(httptest.NewRequest(http.MethodGet, "/api/v1/config/addons/org.andaru.sample", nil), authz.ConfigurationRead)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("deleted add-on: %d %s", rec.Code, rec.Body.String())
	}
}

// Optional add-on secrets can be created with expectedVersion:"0", removed on replace (pruning secrets.db),
// and cleanly re-added with expectedVersion:"0"; forged unresolved:true is rejected.
func TestAddonOptionalSecretPruneAndUnresolvedGuard(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("config store requires root")
	}
	ctx := t.Context()
	stateDir := t.TempDir()
	if err := os.Chmod(stateDir, 0o700); err != nil {
		t.Fatal(err)
	}
	catDir := t.TempDir()
	slugDir := catDir + "/sec"
	if err := os.MkdirAll(slugDir, 0o755); err != nil {
		t.Fatal(err)
	}
	manifest := `{
  "manifestVersion": 1, "description": "Test add-on.",
  "requires": [{"name": "andaru.extension-api", "version": ">=1.0.0 <2.0.0"}],
  "id": "org.andaru.sec",
  "slug": "sec",
  "name": "Sec Add-on",
  "version": "1.0.0",
  "application": {"name": "Sec", "version": "1.0"},
  "permissions": [{"name": "read", "title": "Read"}],
  "runtime": {"image": "` + testAPIAddonDigest + `", "imageTag": "v1.0", "network": "host"},
  "properties": [{"name": "authKey", "type": "secret-reference", "title": "Auth Key"}]
}`
	if err := os.WriteFile(slugDir+"/manifest.json", []byte(manifest), 0o644); err != nil {
		t.Fatal(err)
	}
	cat, err := addon.LoadCatalog(catDir)
	if err != nil {
		t.Fatal(err)
	}
	store, err := config.Open(ctx, stateDir)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	store.SetCatalog(addon.NewCatalogSource(cat))
	actor := authz.Actor{Kind: authz.ActorSystem, ID: "root"}

	// Forged unresolved:true on create is rejected.
	if _, err := store.Save(ctx, actor, config.Changes{Operations: []config.Operation{{
		Op:         "create",
		Collection: "addons",
		Value:      json.RawMessage(`{"id":"org.andaru.sec","enabled":false,"settings":{"authKey":{"secret":"authKey","unresolved":true}}}`),
	}}}); err == nil {
		t.Fatal("expected forged unresolved:true on add-on create to be rejected")
	}

	// Create with unconfigured secret using expectedVersion:"0".
	res1, err := store.Save(ctx, actor, config.Changes{Operations: []config.Operation{{
		Op:         "create",
		Collection: "addons",
		Value:      json.RawMessage(`{"id":"org.andaru.sec","enabled":false,"settings":{"authKey":{"secret":"authKey","set":"secret-1","expectedVersion":"0"}}}`),
	}}})
	if err != nil {
		t.Fatalf("create with new secret: %v", err)
	}

	// Remove optional secret on replace -> prunes addon:<id> scope entry.
	v1 := res1.SavedVersion
	res2, err := store.Save(ctx, actor, config.Changes{Operations: []config.Operation{{
		Op:              "replace",
		Collection:      "addons",
		ID:              "org.andaru.sec",
		ExpectedVersion: &v1,
		Value:           json.RawMessage(`{"id":"org.andaru.sec","enabled":false}`),
	}}})
	if err != nil {
		t.Fatalf("replace removing secret: %v", err)
	}

	// Re-adding the removed secret with expectedVersion:"0" must succeed (not 412!).
	v2 := res2.SavedVersion
	if _, err := store.Save(ctx, actor, config.Changes{Operations: []config.Operation{{
		Op:              "replace",
		Collection:      "addons",
		ID:              "org.andaru.sec",
		ExpectedVersion: &v2,
		Value:           json.RawMessage(`{"id":"org.andaru.sec","enabled":false,"settings":{"authKey":{"secret":"authKey","set":"secret-2","expectedVersion":"0"}}}`),
	}}}); err != nil {
		t.Fatalf("re-add removed secret with expectedVersion:0 failed: %v", err)
	}
}

func TestEndSessionsAtBootOnlyOnFirstStart(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("identity store requires root")
	}
	ctx := t.Context()
	stateDir := t.TempDir()
	if err := os.Chmod(stateDir, 0o700); err != nil {
		t.Fatal(err)
	}
	identities, err := identity.Open(ctx, stateDir)
	if err != nil {
		t.Fatal(err)
	}
	defer identities.Close()
	const password = "CorrectHorseBatteryStaple1!"
	admin, _, err := identities.BootstrapAdmin(ctx, "admin", "Admin", []byte(password))
	if err != nil {
		t.Fatal(err)
	}
	signIn := func() (string, string) {
		t.Helper()
		login, err := identities.AuthenticatePassword(ctx, "admin", password, "127.0.0.1", 0)
		if err != nil {
			t.Fatal(err)
		}
		sel, sec, ok := splitCredential(login.SessionCookie)
		if !ok {
			t.Fatal("invalid session cookie format")
		}
		return sel, sec
	}
	read := []authz.Capability{authz.ConfigurationRead}
	token, err := identities.IssueToken(ctx, authz.Actor{Kind: authz.ActorAccount, ID: admin.ID}, append(read, authz.TokensManageSelf), read,
		identity.TokenIssue{AccountID: admin.ID, Name: "automation", Scope: read})
	if err != nil {
		t.Fatal(err)
	}
	bootID := filepath.Join(t.TempDir(), "boot_id")
	boot := func(id string) {
		t.Helper()
		if err := os.WriteFile(bootID, []byte(id+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	// The first start on a box that never recorded a boot, as after an upgrade to this build.
	beforeSel, beforeSec := signIn()
	boot("7a2c5f1e-0000-4000-8000-000000000001")
	if err := endSessionsAtBoot(ctx, bootID, stateDir, identities); err != nil {
		t.Fatal(err)
	}
	if _, err := identities.AuthenticateSession(ctx, beforeSel, beforeSec, 0, false); err == nil {
		t.Fatal("a session from before the boot survived the first engine start")
	}
	roles := authz.Snapshot{Capabilities: map[string][]authz.Capability{authz.AdministratorRoleID: read}}
	if _, err := identities.AuthenticateToken(ctx, token.Selector, token.Secret, roles); err != nil {
		t.Fatalf("an API token stopped working at boot: %v", err)
	}

	// An engine restart in the same boot keeps the sessions.
	afterSel, afterSec := signIn()
	if err := endSessionsAtBoot(ctx, bootID, stateDir, identities); err != nil {
		t.Fatal(err)
	}
	if _, err := identities.AuthenticateSession(ctx, afterSel, afterSec, 0, false); err != nil {
		t.Fatalf("an engine restart ended a session: %v", err)
	}

	// A damaged record counts as a new boot rather than stopping the engine.
	record := filepath.Join(stateDir, sessionsBootFile)
	if err := os.Remove(record); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(bootID, record); err != nil {
		t.Fatal(err)
	}
	if err := endSessionsAtBoot(ctx, bootID, stateDir, identities); err != nil {
		t.Fatalf("a symlinked record stopped the engine: %v", err)
	}
	if _, err := identities.AuthenticateSession(ctx, afterSel, afterSec, 0, false); err == nil {
		t.Fatal("a session survived a damaged boot record")
	}
	if info, err := os.Lstat(record); err != nil || !info.Mode().IsRegular() {
		t.Fatalf("the record was not rewritten as a file: %v %v", info, err)
	}
	afterSel, afterSec = signIn()

	// The next boot ends them.
	boot("7a2c5f1e-0000-4000-8000-000000000002")
	if err := endSessionsAtBoot(ctx, bootID, stateDir, identities); err != nil {
		t.Fatal(err)
	}
	if _, err := identities.AuthenticateSession(ctx, afterSel, afterSec, 0, false); err == nil {
		t.Fatal("a session survived a reboot")
	}
}

// An install and an update over HTTP carry the grants that were confirmed to the store (#1136): without them the save
// is refused with 428, whose own sentence says nothing of a version, and with them it is saved.
func TestConfigAPIAddonGrants(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("config store requires root")
	}
	stateDir := t.TempDir()
	if err := os.Chmod(stateDir, 0o700); err != nil {
		t.Fatal(err)
	}
	store, err := config.Open(t.Context(), stateDir)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	const id = "org.andaru.logs"
	entry := func(grants string) (*addon.Catalog, string) {
		dir := t.TempDir()
		if err := os.MkdirAll(filepath.Join(dir, "logs"), 0o755); err != nil {
			t.Fatal(err)
		}
		manifest := `{"manifestVersion": 1, "requires": [{"name": "andaru.extension-api", "version": ">=1.1.0 <2.0.0"}],
  "id": "` + id + `", "slug": "logs", "name": "Logs", "description": "Logs.", "version": "1.0.0", ` + grants + `
  "application": {"name": "Logs", "version": "1"}, "permissions": [{"name": "view", "title": "View"}],
  "runtime": {"image": "` + testAPIAddonDigest + `", "imageTag": "v1", "network": "host"}}`
		if err := os.WriteFile(filepath.Join(dir, "logs", "manifest.json"), []byte(manifest), 0o644); err != nil {
			t.Fatal(err)
		}
		cat, err := addon.LoadCatalog(dir)
		if err != nil {
			t.Fatal(err)
		}
		m, _ := cat.ByID(id)
		return cat, m.Digest()
	}
	const journal = `"journalAccess": {"reasons": ["Ships the box's logs."]},`
	withJournal, journalDigest := entry(journal)
	withBoth, bothDigest := entry(journal + `"pfblockerngAccess": {"reasons": ["Refuses listed clients."]},`)
	source := addon.NewCatalogSource(withJournal)
	store.SetCatalog(source)
	h := newConfigurationHandlerWithPKI(store, nil)

	var saved struct {
		Version string `json:"version"`
	}
	pad := "" // after the id in the body: input is stripped before it is looked up
	save := func(method, target string) *httptest.ResponseRecorder {
		t.Helper()
		body := `{"id":"` + id + pad + `","enabled":false}`
		if method == http.MethodDelete {
			body = ""
		}
		req := withActor(httptest.NewRequest(method, "/api/v1/config/addons"+target, strings.NewReader(body)), authz.ConfigurationWrite)
		if method != http.MethodPost {
			req.Header.Set("If-Match", `"`+id+`.`+saved.Version+`"`)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code < 300 {
			if err := json.Unmarshal(rec.Body.Bytes(), &saved); err != nil || saved.Version == "" {
				t.Fatalf("%s %s: no version in %s (%v)", method, target, rec.Body, err)
			}
		}
		return rec
	}
	for _, step := range []struct {
		method, target, grant string
		saved                 int
	}{
		{http.MethodPost, "?manifest=" + journalDigest, "journalAccess", http.StatusCreated},
		{http.MethodPut, "/" + id + "?manifest=" + bothDigest, "pfblockerngAccess", http.StatusOK},
	} {
		if step.method == http.MethodPut {
			source.Store(withBoth)
		}
		refused := save(step.method, step.target)
		var body struct {
			Error struct {
				Key     string
				Details []struct{ Key string }
			}
		}
		if err := json.Unmarshal(refused.Body.Bytes(), &body); err != nil || refused.Code != http.StatusPreconditionRequired ||
			body.Error.Key != "common.requestInvalid" || len(body.Error.Details) != 1 || body.Error.Details[0].Key != "config.addons.grantsNotConfirmed" {
			t.Fatalf("%s %s without the grant = %d %s (%v), not 428 common.requestInvalid with config.addons.grantsNotConfirmed", step.method, step.target, refused.Code, refused.Body, err)
		}
		if step.method == http.MethodPost {
			pad = " "
		}
		rec := save(step.method, step.target+"&grants="+step.grant)
		pad = ""
		if rec.Code != step.saved {
			t.Fatalf("%s %s with %s = %d, not %d: %s", step.method, step.target, step.grant, rec.Code, step.saved, rec.Body)
		}
	}
	// A confirmation belongs to an install or an update: an uninstall that carries one is refused, not carried out.
	for _, stray := range []string{"&manifest=" + bothDigest, "&grants=journalAccess"} {
		if rec := save(http.MethodDelete, "/"+id+"?settings=delete"+stray); rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "config.changes.manifestOnlyForAddonReplace") {
			t.Fatalf("DELETE with %s = %d, not 400 config.changes.manifestOnlyForAddonReplace: %s", stray, rec.Code, rec.Body)
		}
	}
}
