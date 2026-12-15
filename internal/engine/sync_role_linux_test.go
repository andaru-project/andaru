package engine

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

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
	// A switch to standby applies a generation: it needs configuration.apply too.
	called := 0
	api.toStandby = func(_ http.ResponseWriter, _ *http.Request, set func() error) (*generation.Generation, error) {
		called++
		return nil, set()
	}
	expect(f.call(api, http.MethodPut, "/api/v1/sync/role", `{"role":"standby","password":"unique-admin-password-41"}`, authz.BackupsCreate), http.StatusForbidden, string(syncRoleApplyForbidden))
	if called != 0 {
		t.Fatal("a switch without configuration.apply reached the apply")
	}
	both := []authz.Capability{authz.BackupsCreate, authz.ConfigurationApply}
	expect(f.call(api, http.MethodPut, "/api/v1/sync/role", `{"role":"standby"}`, both...), http.StatusForbidden, string(backupPasswordIncorrect))
	expect(f.call(api, http.MethodPut, "/api/v1/sync/role", `{"role":"standby","password":"wrong-password"}`, both...), http.StatusForbidden, string(backupPasswordIncorrect))
	expect(f.call(api, http.MethodPut, "/api/v1/sync/role", `{"role":"leader","password":"unique-admin-password-41"}`, both...), http.StatusBadRequest, string(syncRoleInvalid))
	if f.sync.standby() || nudged != 0 {
		t.Fatalf("a refused change took: standby %v, nudged %d", f.sync.standby(), nudged)
	}
	// The switch to standby is the applies handler's (applyStandby): stood in for here, as it refuses or applies.
	var refusal error
	state := generation.Awaiting
	now := generation.Instant{Boot: "boot-1", Since: time.Minute}
	end := generation.Instant{Boot: "boot-1", Since: now.Since + 119*time.Second}
	applies := &appliesHandler{realizer: generation.Realizer{Uptime: func() (generation.Instant, error) { return now, nil }}}
	api.applyView = applies.view
	api.toStandby = func(_ http.ResponseWriter, _ *http.Request, set func() error) (*generation.Generation, error) {
		if refusal != nil {
			return nil, refusal
		}
		if err := set(); err != nil {
			return nil, err
		}
		if state == "" {
			return nil, nil // it wrote why the apply was not made
		}
		return &generation.Generation{Manifest: generation.Manifest{ID: 4, SavedVersion: "7", Standby: true, ConfirmTimeoutSeconds: standbyTimeout}, State: generation.State{State: state, WindowEnd: &end}}, nil
	}
	// While an apply awaits confirmation, the node is not switched: no apply is confirmed on a standby, and a node
	// switched to active would be left on a standby configuration.
	refusal = errApplyAwaiting
	expect(f.call(api, http.MethodPut, "/api/v1/sync/role", `{"role":"standby","password":"unique-admin-password-41"}`, both...), http.StatusConflict, string(syncRoleApplyPending))
	api.unlessAwaiting = func(func() error) error { return errApplyAwaiting }
	expect(f.call(api, http.MethodPut, "/api/v1/sync/role", `{"role":"active"}`), http.StatusConflict, string(syncRoleApplyPending))
	api.unlessAwaiting = func(set func() error) error { return set() }
	// Without management.standby, there is nothing to run as a standby.
	refusal = config.ErrNoStandby
	expect(f.call(api, http.MethodPut, "/api/v1/sync/role", `{"role":"standby","password":"unique-admin-password-41"}`, both...), http.StatusConflict, string(syncStandbyMissing))
	if f.sync.standby() || nudged != 0 {
		t.Fatalf("switched on a refusal: standby %v, nudged %d", f.sync.standby(), nudged)
	}
	refusal = nil
	expect(f.call(api, http.MethodPut, "/api/v1/sync/role", `{"role":"standby","password":"unique-admin-password-41","confirmTimeoutSeconds":45}`, both...), http.StatusBadRequest, "")
	expect(f.call(api, http.MethodPut, "/api/v1/sync/role", `{"role":"standby","password":"unique-admin-password-41"}`, both...), http.StatusOK, `"apply":{"id":"4","savedVersion":"7","standby":true,"state":"awaiting_confirmation","previous":null,"remainingSeconds":119,`)
	if !f.sync.standby() || nudged != 1 {
		t.Fatalf("standby %v, nudged %d", f.sync.standby(), nudged)
	}
	// An apply made that failed, or not made, is a failed switch: the answer says why.
	for _, state = range []string{generation.Failed, ""} {
		f.call(api, http.MethodPut, "/api/v1/sync/role", `{"role":"standby"}`)
	}
	// Root over the socket needs no password.
	expect(f.call(api, http.MethodPut, "/api/v1/sync/role", `{"role":"active"}`), http.StatusOK, `"role":"active"`)
	if f.sync.standby() {
		t.Fatalf("standby %v", f.sync.standby())
	}
	events, err := audits.ListEvents(t.Context(), 0, 100)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, e := range events {
		if e.Action == audit.ActionSyncSettingsChanged && e.Result != audit.ResultPending {
			got = append(got, string(e.Action)+" "+e.Target+" "+string(e.Result))
		}
	}
	want := []string{"sync.settings_changed standby failure",
		"sync.settings_changed active failure", "sync.settings_changed standby failure", "sync.settings_changed standby success",
		"sync.settings_changed standby failure", "sync.settings_changed standby failure", "sync.settings_changed active success"}
	if strings.Join(got, "|") != strings.Join(want, "|") {
		t.Fatalf("audit events = %q, want %q", got, want)
	}
}
