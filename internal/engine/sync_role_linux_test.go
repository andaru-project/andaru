package engine

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/andaru-project/andaru/internal/audit"
	"github.com/andaru-project/andaru/internal/authz"
)

// The role is set with sync disabled, with the account's password, needs backups.create, is audited with the new role,
// shows in the status and nudges the coordinators it gates.
func TestSyncRole(t *testing.T) {
	f := newSyncFixture(t)
	audits, err := audit.Open(t.Context(), f.stateDir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { audits.Close() })
	api := f.api(audits)
	nudged := 0
	f.sync.roleChanged = func() { nudged++ }
	expect := func(w *httptest.ResponseRecorder, code int, want string) {
		t.Helper()
		if w.Code != code || !strings.Contains(w.Body.String(), want) {
			t.Fatalf("answer %d %s, want %d %s", w.Code, w.Body.String(), code, want)
		}
	}
	if route, ok := routeForRequest(http.MethodPut, "/api/v1/sync/role"); !ok || route.Capability != authz.BackupsCreate {
		t.Fatalf("PUT /api/v1/sync/role capability = %q, found %v", route.Capability, ok)
	}
	expect(f.call(api, http.MethodGet, "/api/v1/sync", "", authz.BackupsCreate), http.StatusOK, `"role":"active"`)
	expect(f.call(api, http.MethodPut, "/api/v1/sync/role", `{"role":"standby"}`, authz.BackupsCreate), http.StatusForbidden, string(identityPasswordAuthFailed))
	expect(f.call(api, http.MethodPut, "/api/v1/sync/role", `{"role":"standby","password":"wrong-password"}`, authz.BackupsCreate), http.StatusForbidden, string(identityPasswordAuthFailed))
	expect(f.call(api, http.MethodPut, "/api/v1/sync/role", `{"role":"leader","password":"unique-admin-password-41"}`, authz.BackupsCreate), http.StatusBadRequest, string(syncRoleInvalid))
	if f.sync.standby() || nudged != 0 {
		t.Fatalf("a refused change took: standby %v, nudged %d", f.sync.standby(), nudged)
	}
	// While an apply awaits confirmation, the node is not switched to standby: no apply is confirmed on a standby.
	pending := t.TempDir()
	if err := os.WriteFile(filepath.Join(pending, "pointers.json"), []byte(`{"confirmed":null,"lastKnownGood":null,"pending":3,"live":null}`), 0o600); err != nil {
		t.Fatal(err)
	}
	f.sync.unlessAwaiting = (&appliesHandler{dir: pending}).unlessAwaiting
	expect(f.call(api, http.MethodPut, "/api/v1/sync/role", `{"role":"standby","password":"unique-admin-password-41"}`, authz.BackupsCreate), http.StatusConflict, string(syncRoleApplyPending))
	if f.sync.standby() || nudged != 0 {
		t.Fatalf("switched with an apply awaiting confirmation: standby %v, nudged %d", f.sync.standby(), nudged)
	}
	f.sync.unlessAwaiting = (&appliesHandler{dir: t.TempDir()}).unlessAwaiting
	expect(f.call(api, http.MethodPut, "/api/v1/sync/role", `{"role":"standby","password":"unique-admin-password-41"}`, authz.BackupsCreate), http.StatusOK, `"role":"standby"`)
	if !f.sync.standby() || nudged != 1 {
		t.Fatalf("standby %v, nudged %d", f.sync.standby(), nudged)
	}
	// Root over the socket needs no password.
	expect(f.call(api, http.MethodPut, "/api/v1/sync/role", `{"role":"active"}`), http.StatusOK, `"role":"active"`)
	if f.sync.standby() || nudged != 2 {
		t.Fatalf("standby %v, nudged %d", f.sync.standby(), nudged)
	}
	events, err := audits.ListEvents(t.Context(), 0, 100)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, e := range events {
		if e.Result != audit.ResultPending {
			got = append(got, string(e.Action)+" "+e.Target+" "+string(e.Result))
		}
	}
	want := []string{"sync.settings_changed standby failure", "sync.settings_changed standby failure", "sync.settings_changed standby failure",
		"sync.settings_changed standby success", "sync.settings_changed active success"}
	if strings.Join(got, "|") != strings.Join(want, "|") {
		t.Fatalf("audit events = %q, want %q", got, want)
	}
}
