package engine

import (
	"context"
	"encoding/json"
	"errors"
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
	"github.com/andaru-project/andaru/internal/reset"
)

const factoryResetNewPassword = "fresh-box-passphrase-77"

// factoryResetFixture is the backup handler with a reset helper that takes the engine's request, as the real one does.
func factoryResetFixture(t *testing.T) (f *syncFixture, handler *backupHandler, audits *audit.Store, taken *[]reset.Request, planErr *error) {
	t.Helper()
	f = newSyncFixture(t)
	api, audits := f.restoreAPI(t)
	handler = api.backups
	taken, planErr = &[]reset.Request{}, new(error)
	handler.planReset = func(_ context.Context, stateDir string) error {
		request, err := reset.TakeRequest(stateDir)
		if err != nil {
			return err
		}
		*taken = append(*taken, request)
		return *planErr
	}
	// Never the host's kept copy: a box with none unless a test gives one.
	handler.lastLAN = func() ([]byte, error) { return nil, os.ErrNotExist }
	return f, handler, audits, taken, planErr
}

func factoryResetCall(handler http.Handler, actor *requestActor, body string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(http.MethodPost, factoryResetPath, strings.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, asActor(r, actor))
	return w
}

func factoryResetBody(password, newPassword string) string {
	raw, _ := json.Marshal(map[string]string{"password": password, "newPassword": newPassword})
	return string(raw)
}

// TestFactoryResetAuthorization: a factory reset follows the restore's rule. An account session needs
// backups.exportSecrets and its password; an API token only an Administrator's token scoped to every capability; root
// over the socket needs neither. A refused caller starts nothing.
func TestFactoryResetAuthorization(t *testing.T) {
	f, handler, _, taken, _ := factoryResetFixture(t)
	session, token := restoreActors(f.admin.ID)
	providerSession, _ := restoreActors(f.providerAdministrator(t).ID)
	administrator := []string{authz.AdministratorRoleID}
	const password = "unique-admin-password-41"
	for _, tc := range []struct {
		name     string
		actor    *requestActor
		password string
		want     int
	}{
		{"root over the socket", nil, "", http.StatusAccepted},
		{"administrator token with every capability", token(administrator, authz.Catalog()), "", http.StatusAccepted},
		{"administrator token with a narrow scope", token(administrator, restoreCaps), password, http.StatusForbidden},
		{"token of a non-administrator with every capability", token([]string{authz.ReadOnlyRoleID}, authz.Catalog()), "", http.StatusForbidden},
		{"session without backups.exportSecrets", session(authz.BackupsCreate, authz.BackupsRestore), password, http.StatusForbidden},
		{"session without its password", session(restoreCaps...), "", http.StatusForbidden},
		{"session with a wrong password", session(restoreCaps...), "not the password", http.StatusForbidden},
		{"session with a wrong password, having none", providerSession(authz.Catalog()...), password, http.StatusForbidden},
		{"session with its password", session(restoreCaps...), password, http.StatusAccepted},
	} {
		t.Run(tc.name, func(t *testing.T) {
			before := len(*taken)
			w := factoryResetCall(handler, tc.actor, factoryResetBody(tc.password, factoryResetNewPassword))
			if w.Code != tc.want {
				t.Fatalf("%d %s, want %d", w.Code, w.Body, tc.want)
			}
			started := len(*taken) > before
			if started != (tc.want == http.StatusAccepted) {
				t.Fatalf("started = %v", started)
			}
			refusal := factoryResetForbidden
			if strings.HasPrefix(tc.name, "session with a wrong password") {
				refusal = backupPasswordIncorrect // allowed, but the password given again is wrong
			}
			if tc.want == http.StatusForbidden && !strings.Contains(w.Body.String(), string(refusal)) {
				t.Fatalf("refused with %s", w.Body)
			}
		})
	}
	// A caller the rule refuses is refused before the body is read: root gets the body's error instead.
	if w := factoryResetCall(handler, token(administrator, restoreCaps), "not JSON"); w.Code != http.StatusForbidden {
		t.Fatalf("refused token with a bad body: %d %s", w.Code, w.Body)
	}
	if w := factoryResetCall(handler, nil, "not JSON"); w.Code != http.StatusBadRequest {
		t.Fatalf("root with a bad body: %d %s", w.Code, w.Body)
	}
}

// TestFactoryResetPassesOnlyTheHashes: the helper gets admin's new password as its hashes, never the password,
// and who asked; the audit store records the start; nothing is left in the state tree.
func TestFactoryResetPassesOnlyTheHashes(t *testing.T) {
	f, handler, audits, taken, _ := factoryResetFixture(t)
	session, _ := restoreActors(f.admin.ID)
	actor := session(restoreCaps...)
	w := factoryResetCall(handler, actor, factoryResetBody("unique-admin-password-41", factoryResetNewPassword))
	if w.Code != http.StatusAccepted || strings.Contains(w.Body.String(), factoryResetNewPassword) {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	if len(*taken) != 1 {
		t.Fatalf("requests %v", *taken)
	}
	request := (*taken)[0]
	if !strings.HasPrefix(string(request.Admin.Verifier), "$argon2id$") || !identity.MatchConsoleHash(request.Admin.Console, []byte(factoryResetNewPassword)) {
		t.Fatalf("hashes %q", request.Admin)
	}
	if request.StartedBy != (reset.Starter{Actor: actor.Actor, Source: actor.Source}) {
		t.Fatalf("started by %+v", request.StartedBy)
	}
	if _, err := os.Stat(filepath.Join(f.stateDir, reset.RequestName)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("request left: %v", err)
	}
	wantAudit(t, audits, actor.Actor, audit.ResultSuccess)
}

// TestFactoryResetRefusals: a new password the policy refuses starts nothing; a reset the helper refuses is reported,
// audited as failed, and leaves no request behind.
func TestFactoryResetRefusals(t *testing.T) {
	f, handler, audits, taken, planErr := factoryResetFixture(t)
	if w := factoryResetCall(handler, nil, factoryResetBody("", "short")); w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "PASSWORD_POLICY") || len(*taken) != 0 {
		t.Fatalf("a password the policy refuses: %d %s, %d started", w.Code, w.Body, len(*taken))
	}
	for _, tc := range []struct {
		err        error
		status     int
		code, text string
	}{
		{errors.Join(reset.ErrBusy, errors.New("an apply is pending")), http.StatusConflict, "FACTORY_RESET_BUSY", string(factoryResetBusy)},
		{errors.New("systemd-run failed"), http.StatusInternalServerError, "FACTORY_RESET_FAILED", string(factoryResetFailed)},
	} {
		*planErr = tc.err
		w := factoryResetCall(handler, nil, factoryResetBody("", factoryResetNewPassword))
		if w.Code != tc.status || !strings.Contains(w.Body.String(), tc.code) || !strings.Contains(w.Body.String(), tc.text) {
			t.Fatalf("%v: %d %s", tc.err, w.Code, w.Body)
		}
		if _, err := os.Stat(filepath.Join(f.stateDir, reset.RequestName)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("request left: %v", err)
		}
		wantAudit(t, audits, authz.Actor{Kind: authz.ActorSystem, ID: "root"}, audit.ResultFailure)
	}
	// A helper that never ran leaves the request behind; the engine removes it.
	handler.planReset = func(context.Context, string) error { return errors.New("systemd-run failed") }
	if w := factoryResetCall(handler, nil, factoryResetBody("", factoryResetNewPassword)); w.Code != http.StatusInternalServerError {
		t.Fatalf("a helper that never ran: %d %s", w.Code, w.Body)
	}
	if _, err := os.Stat(filepath.Join(f.stateDir, reset.RequestName)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("request left: %v", err)
	}
}

// wantAudit checks that the newest audit event is a factory reset's start by actor, with result.
func wantAudit(t *testing.T, audits *audit.Store, actor authz.Actor, result audit.Result) {
	t.Helper()
	events, err := audits.ListEventsBefore(t.Context(), 0, 1)
	if err != nil || len(events) != 1 {
		t.Fatalf("events %v: %v", events, err)
	}
	if got := events[0]; got.Action != audit.ActionFactoryResetStarted || got.Actor != actor || got.Result != result {
		t.Fatalf("newest audit event %+v, want the reset's start by %+v, %s", got, actor, result)
	}
}

// The helper's exit status reset.ExitBusy is a refusal that passes; any other failure is not.
func TestFactoryResetPlanErrorMapsBusy(t *testing.T) {
	for code, busy := range map[string]bool{"75": true, "1": false} {
		err := factoryResetPlanError(runHelper(t.Context(), "/bin/sh", "-c", "exit "+code))
		if err == nil || errors.Is(err, reset.ErrBusy) != busy {
			t.Fatalf("exit %s: %v", code, err)
		}
	}
}

// TestFactoryResetDHCP: the dialog is offered the kept LAN's DHCP range, or none with no kept LAN; the range chosen
// reaches the helper once it fits the kept LAN, and one that does not is refused before anything starts (#541).
func TestFactoryResetDHCP(t *testing.T) {
	f, handler, _, taken, _ := factoryResetFixture(t)
	offer := func() *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, asActor(httptest.NewRequest(http.MethodGet, factoryResetPath, nil), nil))
		return w
	}
	if w := offer(); w.Code != http.StatusOK || strings.TrimSpace(w.Body.String()) != `{"dhcp":null}` {
		t.Fatalf("no kept LAN: %d %s", w.Code, w.Body)
	}
	// The offer is read as the reset is authorized, without the password: a token scoped narrower is refused.
	session, token := restoreActors(f.admin.ID)
	for actor, want := range map[*requestActor]int{token([]string{authz.AdministratorRoleID}, restoreCaps): http.StatusForbidden, session(authz.BackupsRestore): http.StatusForbidden, session(restoreCaps...): http.StatusOK} {
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, asActor(httptest.NewRequest(http.MethodGet, factoryResetPath, nil), actor))
		if w.Code != want {
			t.Fatalf("offer to %+v: %d %s", actor, w.Code, w.Body)
		}
	}
	const lnk, seg, zon = "lnk_00000001-0000-4000-8000-000000000001", "seg_00000001-0000-4000-8000-000000000001", "zon_00000001-0000-4000-8000-000000000001"
	closure, err := config.LANClosure([]byte(`{"schemaVersion":4,"management":{"segment":"` + seg + `"},
		"links":[{"id":"` + lnk + `","name":"lan0","kind":"ethernet","permanentMac":"52:54:00:aa:bb:01","mtu":1500,"enabled":true}],
		"segments":[{"id":"` + seg + `","name":"Management LAN","link":"` + lnk + `","zone":"` + zon + `","addressing":{"ipv4":{"mode":"static","addresses":["192.168.1.1/24"]},"ipv6":{"mode":"none"}}}],
		"zones":[{"id":"` + zon + `","name":"LAN"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	handler.lastLAN = func() ([]byte, error) { return closure, nil }
	if w := offer(); w.Code != http.StatusOK || strings.TrimSpace(w.Body.String()) != `{"dhcp":{"enabled":true,"first":"192.168.1.100","last":"192.168.1.199"}}` {
		t.Fatalf("a kept LAN: %d %s", w.Code, w.Body)
	}
	call := func(dhcp string) *httptest.ResponseRecorder {
		return factoryResetCall(handler, nil, `{"newPassword":"`+factoryResetNewPassword+`","dhcp":`+dhcp+`}`)
	}
	if w := call(`{"enabled":true,"first":"10.0.0.100","last":"10.0.0.199"}`); w.Code != http.StatusUnprocessableEntity ||
		!strings.Contains(w.Body.String(), `"path":"/dhcp/0/ranges/0"`) || len(*taken) != 0 {
		t.Fatalf("a range outside the LAN: %d %s, %d started", w.Code, w.Body, len(*taken))
	}
	want := config.ManagementDHCP{Enabled: true, First: "192.168.1.20", Last: "192.168.1.30"}
	if w := call(`{"enabled":true,"first":"192.168.1.20","last":"192.168.1.30"}`); w.Code != http.StatusAccepted || len(*taken) != 1 || (*taken)[0].DHCP != want {
		t.Fatalf("a range in the LAN: %d %s, %+v", w.Code, w.Body, *taken)
	}
	if w := call(`{"enabled":false}`); w.Code != http.StatusAccepted || len(*taken) != 2 || (*taken)[1].DHCP != (config.ManagementDHCP{}) {
		t.Fatalf("off: %d %s, %+v", w.Code, w.Body, *taken)
	}
	if w := call(`{"enabled":false,"first":"192.168.1.20","last":"192.168.1.30"}`); w.Code != http.StatusBadRequest || len(*taken) != 2 {
		t.Fatalf("off with a range: %d %s", w.Code, w.Body)
	}
	// A typo in a range on is refused beside the range, as any range the LAN does not take.
	for _, typo := range []string{`{"enabled":true,"first":"192.168.1.20","last":"192.168.1.300"}`, `{"enabled":true}`} {
		if w := call(typo); w.Code != http.StatusUnprocessableEntity || !strings.Contains(w.Body.String(), `"path":"/dhcp/0/ranges/0"`) || len(*taken) != 2 {
			t.Fatalf("%s: %d %s", typo, w.Code, w.Body)
		}
	}
	// A copy that cannot be read brings no LAN back: nothing to offer, and a range chosen goes nowhere.
	handler.lastLAN = func() ([]byte, error) { return nil, errors.New("injected: unreadable") }
	if w := offer(); w.Code != http.StatusOK || strings.TrimSpace(w.Body.String()) != `{"dhcp":null}` {
		t.Fatalf("an unreadable kept LAN: %d %s", w.Code, w.Body)
	}
	if w := call(`{"enabled":true,"first":"10.0.0.100","last":"10.0.0.199"}`); w.Code != http.StatusAccepted || (*taken)[2].DHCP != (config.ManagementDHCP{}) {
		t.Fatalf("a range with an unreadable kept LAN: %d %s, %+v", w.Code, w.Body, *taken)
	}
}
