package engine

import (
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/andaru-project/andaru/internal/audit"
	"github.com/andaru-project/andaru/internal/authz"
	"github.com/andaru-project/andaru/internal/config"
	"github.com/andaru-project/andaru/internal/generation"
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
	// The switch to standby is the applies handler's (applyStandby): stood in for here, as it refuses or applies.
	var refusal error
	timeouts := []int{}
	api.toStandby = func(_ http.ResponseWriter, _ *http.Request, timeout int, set func() error) (*generation.Generation, error) {
		if refusal != nil {
			return nil, refusal
		}
		timeouts = append(timeouts, timeout)
		if err := set(); err != nil {
			return nil, err
		}
		return &generation.Generation{Manifest: generation.Manifest{ID: 4, SavedVersion: "7", Standby: true, ConfirmTimeoutSeconds: timeout}}, nil
	}
	// While an apply awaits confirmation, the node is not switched to standby: no apply is confirmed on a standby.
	refusal = errApplyAwaiting
	expect(f.call(api, http.MethodPut, "/api/v1/sync/role", `{"role":"standby","password":"unique-admin-password-41"}`, authz.BackupsCreate), http.StatusConflict, string(syncRoleApplyPending))
	// Without management.standby, there is nothing to run as a standby.
	refusal = config.ErrNoStandby
	expect(f.call(api, http.MethodPut, "/api/v1/sync/role", `{"role":"standby","password":"unique-admin-password-41"}`, authz.BackupsCreate), http.StatusConflict, string(syncStandbyMissing))
	if f.sync.standby() || nudged != 0 {
		t.Fatalf("switched on a refusal: standby %v, nudged %d", f.sync.standby(), nudged)
	}
	refusal = nil
	for _, body := range []string{`{"role":"standby","confirmTimeoutSeconds":29}`, `{"role":"standby","confirmTimeoutSeconds":601}`, `{"role":"active","confirmTimeoutSeconds":60}`} {
		expect(f.call(api, http.MethodPut, "/api/v1/sync/role", body), http.StatusBadRequest, string(syncRoleTimeoutInvalid))
	}
	expect(f.call(api, http.MethodPut, "/api/v1/sync/role", `{"role":"standby","password":"unique-admin-password-41","confirmTimeoutSeconds":45}`, authz.BackupsCreate), http.StatusOK, `"apply":{"id":"4","savedVersion":"7"`)
	if !f.sync.standby() || nudged != 1 || !slices.Equal(timeouts, []int{45}) {
		t.Fatalf("standby %v, nudged %d, timeouts %v", f.sync.standby(), nudged, timeouts)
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
	want := []string{"sync.settings_changed standby failure", "sync.settings_changed standby failure", "sync.settings_changed standby failure", "sync.settings_changed standby failure",
		"sync.settings_changed standby success", "sync.settings_changed active success"}
	if strings.Join(got, "|") != strings.Join(want, "|") {
		t.Fatalf("audit events = %q, want %q", got, want)
	}
}
