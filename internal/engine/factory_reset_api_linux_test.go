package engine

import (
	"bytes"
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
	"github.com/andaru-project/andaru/internal/kept"
	"github.com/andaru-project/andaru/internal/msg"
	"github.com/andaru-project/andaru/internal/reset"
)

const factoryResetNewPassword = "fresh-box-passphrase-77"

// factoryResetBox is a box booted with the kernel argument quiet, whose unit takes the seed, or fails with refuse.
type factoryResetBox struct {
	reset.Box
	t      *testing.T
	taken  []config.InstallSeed
	refuse *msg.Error
}

func (b *factoryResetBox) run(_ context.Context, name string, args ...string) ([]byte, error) {
	if filepath.Base(name) == "ostree" {
		return []byte(`{"deployments":[{"checksum":"c","stateroot":"default","serial":0,"booted":true}]}`), nil
	}
	raw, err := os.ReadFile(filepath.Join(b.StateDir, ".andaru-reset-seed.json"))
	if err != nil {
		return nil, err
	}
	seed, refused := config.ReadInstallSeed(raw)
	if refused != nil || strings.Contains(string(raw)+strings.Join(args, " "), factoryResetNewPassword) {
		b.t.Errorf("the seed: %v, or it holds the password", refused)
	}
	if b.refuse != nil {
		why, _ := json.Marshal(b.refuse)
		return nil, errors.Join(errors.New("exit status 1"), os.WriteFile(filepath.Join(b.StateDir, ".andaru-reset-refusal.json"), why, 0o600))
	}
	b.taken = append(b.taken, seed)
	return nil, nil
}

// keep makes lan the management LAN the box comes back on.
func (b *factoryResetBox) keep(lan []byte) {
	b.t.Helper()
	store, err := kept.OpenIn(b.KeptRoot, b.StateDir)
	if err == nil {
		err = store.Put(b.t.Context(), "last-lan", lan, true)
	}
	if err != nil {
		b.t.Fatal(err)
	}
}

// factoryResetLAN is a kept management LAN, 192.168.1.1/24.
func factoryResetLAN(t *testing.T) []byte {
	t.Helper()
	const lnk, seg, zon = "lnk_00000001-0000-4000-8000-000000000001", "seg_00000001-0000-4000-8000-000000000001", "zon_00000001-0000-4000-8000-000000000001"
	closure, err := config.LANClosure([]byte(`{"schemaVersion":5,"management":{"segment":"` + seg + `"},
		"links":[{"id":"` + lnk + `","name":"lan0","kind":"ethernet","permanentMac":"52:54:00:aa:bb:01","mtu":1500,"enabled":true}],
		"segments":[{"id":"` + seg + `","name":"Management LAN","link":"` + lnk + `","zone":"` + zon + `","addressing":{"ipv4":{"mode":"static","addresses":["192.168.1.1/24"]},"ipv6":{"mode":"none"}}}],
		"zones":[{"id":"` + zon + `","name":"LAN"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	return closure
}

// factoryResetFixture is the backup handler on a factoryResetBox with a kept LAN.
func factoryResetFixture(t *testing.T) (*syncFixture, *backupHandler, *audit.Store, *factoryResetBox) {
	t.Helper()
	f := newSyncFixture(t)
	api, audits := f.restoreAPI(t)
	root := t.TempDir()
	b := &factoryResetBox{t: t, Box: reset.Box{StateDir: f.stateDir, KeptRoot: filepath.Join(root, "kept"), UpdateDir: filepath.Join(root, "update"), Root: root}}
	b.Run = b.run
	const link = "/ostree/boot.0/default/k/0"
	for path, body := range map[string]string{
		"proc/cmdline": "quiet ostree=" + link, "boot/loader/entries/ostree-1.conf": "options quiet rw ostree=" + link + "\n",
		"sysroot/ostree/deploy/default/deploy/c.0/x": "", "sysroot/ostree/boot.0/default/k/x": "", "kept/x": "",
	} {
		path = filepath.Join(root, path)
		if err := errors.Join(os.MkdirAll(filepath.Dir(path), 0o700), os.WriteFile(path, []byte(body), 0o600)); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink("../../../deploy/default/deploy/c.0", filepath.Join(root, "sysroot", link)); err != nil {
		t.Fatal(err)
	}
	b.keep(factoryResetLAN(t))
	api.backups.box = b.Box
	return f, api.backups, audits, b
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
	f, handler, _, box := factoryResetFixture(t)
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
			before := len(box.taken)
			w := factoryResetCall(handler, tc.actor, factoryResetBody(tc.password, factoryResetNewPassword))
			if w.Code != tc.want {
				t.Fatalf("%d %s, want %d", w.Code, w.Body, tc.want)
			}
			started := len(box.taken) > before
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
	f, handler, audits, box := factoryResetFixture(t)
	session, _ := restoreActors(f.admin.ID)
	actor := session(restoreCaps...)
	w := factoryResetCall(handler, actor, factoryResetBody("unique-admin-password-41", factoryResetNewPassword))
	if w.Code != http.StatusAccepted || strings.Contains(w.Body.String(), factoryResetNewPassword) {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	if len(box.taken) != 1 {
		t.Fatalf("seeds %v", box.taken)
	}
	seed := box.taken[0]
	if !strings.HasPrefix(seed.AdminPasswordHash, "$argon2id$") || !identity.MatchConsoleHash([]byte(seed.AdminConsoleHash), []byte(factoryResetNewPassword)) {
		t.Fatalf("hashes %q %q", seed.AdminPasswordHash, seed.AdminConsoleHash)
	}
	if r := seed.Reset; r == nil || authz.Actor(r.Actor) != actor.Actor || r.Source != actor.Source || *r.Backup || seed.LAN == nil {
		t.Fatalf("record %+v, LAN %s", r, seed.LAN)
	}
	wantAudit(t, audits, actor.Actor, audit.ResultSuccess)
}

// TestFactoryResetRefusals: a new password the policy refuses starts nothing; a reset the unit refuses is answered with
// why, and audited as failed; a box with no kept LAN is sent to its console.
func TestFactoryResetRefusals(t *testing.T) {
	_, handler, audits, box := factoryResetFixture(t)
	if w := factoryResetCall(handler, nil, factoryResetBody("", "short")); w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "PASSWORD_POLICY") {
		t.Fatalf("a password the policy refuses: %d %s", w.Code, w.Body)
	}
	for _, tc := range []struct {
		why    *msg.Error
		status int
		code   string
	}{
		{msg.New(reset.Busy), http.StatusConflict, "FACTORY_RESET_BUSY"},
		{msg.New("reset.space").With(map[string]any{"dir": "/boot", "need": 138, "free": 12}), http.StatusConflict, "FACTORY_RESET_REFUSED"},
		{msg.Wrap(reset.Failed, errors.New("ostree failed")), http.StatusInternalServerError, "FACTORY_RESET_FAILED"},
	} {
		box.refuse = tc.why
		w := factoryResetCall(handler, nil, factoryResetBody("", factoryResetNewPassword))
		if w.Code != tc.status || !strings.Contains(w.Body.String(), tc.code) || !strings.Contains(w.Body.String(), tc.why.Error()) {
			t.Fatalf("%v: %d %s", tc.why, w.Code, w.Body)
		}
		wantAudit(t, audits, authz.Actor{Kind: authz.ActorSystem, ID: "root"}, audit.ResultFailure)
	}
	if err := os.RemoveAll(box.KeptRoot); err != nil {
		t.Fatal(err)
	}
	if w := factoryResetCall(handler, nil, factoryResetBody("", factoryResetNewPassword)); w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), string(factoryResetNoLAN)) {
		t.Fatalf("no kept LAN: %d %s", w.Code, w.Body)
	}
	if len(box.taken) != 0 {
		t.Fatalf("%d started", len(box.taken))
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

// TestFactoryResetOffer: the dialog is offered the kept LAN's DHCP range, or none with no kept LAN, and the kernel
// arguments that go.
func TestFactoryResetOffer(t *testing.T) {
	f, handler, _, box := factoryResetFixture(t)
	offer := func(actor *requestActor) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, asActor(httptest.NewRequest(http.MethodGet, factoryResetPath, nil), actor))
		return w
	}
	if w := offer(nil); w.Code != http.StatusOK || strings.TrimSpace(w.Body.String()) != `{"dhcp":{"enabled":true,"first":"192.168.1.100","last":"192.168.1.199"},"droppedKernelArguments":["quiet"],"url":"https://192.168.1.1:8443","lan":"`+lanVersion(factoryResetLAN(t))+`"}` {
		t.Fatalf("a kept LAN: %d %s", w.Code, w.Body)
	}
	// The offer is read as the reset is authorized, without the password: a token scoped narrower is refused.
	session, token := restoreActors(f.admin.ID)
	for actor, want := range map[*requestActor]int{token([]string{authz.AdministratorRoleID}, restoreCaps): http.StatusForbidden, session(authz.BackupsRestore): http.StatusForbidden, session(restoreCaps...): http.StatusOK} {
		if w := offer(actor); w.Code != want {
			t.Fatalf("offer to %+v: %d %s", actor, w.Code, w.Body)
		}
	}
	if err := errors.Join(os.RemoveAll(box.KeptRoot), os.RemoveAll(filepath.Join(box.Root, "boot"))); err != nil {
		t.Fatal(err)
	}
	if w := offer(nil); w.Code != http.StatusOK || strings.TrimSpace(w.Body.String()) != `{"dhcp":null,"droppedKernelArguments":null}` {
		t.Fatalf("neither can be read: %d %s", w.Code, w.Body)
	}
}

// TestFactoryResetAnswersWhereTheBoxComesBack: the reset answers with the address of the LAN it seeded, which is not
// the offer's once the kept LAN has changed in between.
func TestFactoryResetAnswersWhereTheBoxComesBack(t *testing.T) {
	f, handler, _, box := factoryResetFixture(t)
	offer := httptest.NewRecorder()
	handler.ServeHTTP(offer, asActor(httptest.NewRequest(http.MethodGet, factoryResetPath, nil), nil))
	if !strings.Contains(offer.Body.String(), `"url":"https://192.168.1.1:8443"`) {
		t.Fatalf("offer: %d %s", offer.Code, offer.Body)
	}
	box.keep(bytes.ReplaceAll(factoryResetLAN(t), []byte("192.168.1.1/24"), []byte("10.9.8.1/24")))
	session, _ := restoreActors(f.admin.ID)
	w := factoryResetCall(handler, session(restoreCaps...), factoryResetBody("unique-admin-password-41", factoryResetNewPassword))
	if w.Code != http.StatusAccepted || strings.TrimSpace(w.Body.String()) != `{"state":"resetting","url":"https://10.9.8.1:8443"}` {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	if len(box.taken) != 1 || config.KeptAddress(box.taken[0].LAN) != "10.9.8.1" {
		t.Fatalf("seeds %+v", box.taken)
	}
}

// TestFactoryResetRefusesAnOutdatedOffer: with the LAN of an offer, the reset starts only while that LAN is the kept one.
func TestFactoryResetRefusesAnOutdatedOffer(t *testing.T) {
	f, handler, _, box := factoryResetFixture(t)
	body := `{"newPassword":"` + factoryResetNewPassword + `","dhcp":{"enabled":false},"lan":"` + lanVersion(factoryResetLAN(t)) + `"}`
	box.keep(bytes.ReplaceAll(factoryResetLAN(t), []byte("192.168.1.1/24"), []byte("10.9.8.1/24")))
	if w := factoryResetCall(handler, nil, body); w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), "FACTORY_RESET_OUTDATED") || len(box.taken) != 0 {
		t.Fatalf("another LAN: %d %s, %d started", w.Code, w.Body, len(box.taken))
	}
	// It is said before a range that fits the offer's LAN only, and an empty lan is no LAN's.
	for _, other := range []string{
		strings.Replace(body, `{"enabled":false}`, `{"enabled":true,"first":"192.168.1.100","last":"192.168.1.199"}`, 1),
		strings.Replace(body, lanVersion(factoryResetLAN(t)), "", 1),
	} {
		if w := factoryResetCall(handler, nil, other); w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), "FACTORY_RESET_OUTDATED") || len(box.taken) != 0 {
			t.Fatalf("%s: %d %s, %d started", other, w.Code, w.Body, len(box.taken))
		}
	}
	// Who does not know the password learns nothing of the LAN.
	session, _ := restoreActors(f.admin.ID)
	wrong := strings.Replace(body, `{`, `{"password":"not-the-admin-password",`, 1)
	if w := factoryResetCall(handler, session(restoreCaps...), wrong); !strings.Contains(w.Body.String(), "PASSWORD_INCORRECT") {
		t.Fatalf("a wrong password: %d %s", w.Code, w.Body)
	}
	box.keep(factoryResetLAN(t))
	if w := factoryResetCall(handler, nil, body); w.Code != http.StatusAccepted || len(box.taken) != 1 {
		t.Fatalf("the offer's LAN: %d %s, %d started", w.Code, w.Body, len(box.taken))
	}
}

// TestFactoryResetDHCP: the range chosen reaches the seed once it fits the kept LAN, and one that does not is refused
// before anything starts (#541).
func TestFactoryResetDHCP(t *testing.T) {
	_, handler, _, box := factoryResetFixture(t)
	call := func(dhcp string) *httptest.ResponseRecorder {
		return factoryResetCall(handler, nil, `{"newPassword":"`+factoryResetNewPassword+`","dhcp":`+dhcp+`}`)
	}
	if w := call(`{"enabled":true,"first":"10.0.0.100","last":"10.0.0.199"}`); w.Code != http.StatusUnprocessableEntity ||
		!strings.Contains(w.Body.String(), `"path":"/dhcp/0/ranges/0"`) || len(box.taken) != 0 {
		t.Fatalf("a range outside the LAN: %d %s, %d started", w.Code, w.Body, len(box.taken))
	}
	want := config.ManagementDHCP{Enabled: true, First: "192.168.1.20", Last: "192.168.1.30"}
	if w := call(`{"enabled":true,"first":"192.168.1.20","last":"192.168.1.30"}`); w.Code != http.StatusAccepted || len(box.taken) != 1 || *box.taken[0].DHCP != want {
		t.Fatalf("a range in the LAN: %d %s, %+v", w.Code, w.Body, box.taken)
	}
	if w := call(`{"enabled":false}`); w.Code != http.StatusAccepted || len(box.taken) != 2 || *box.taken[1].DHCP != (config.ManagementDHCP{}) {
		t.Fatalf("off: %d %s, %+v", w.Code, w.Body, box.taken)
	}
	if w := call(`{"enabled":false,"first":"192.168.1.20","last":"192.168.1.30"}`); w.Code != http.StatusBadRequest || len(box.taken) != 2 {
		t.Fatalf("off with a range: %d %s", w.Code, w.Body)
	}
	// A typo in a range on is refused beside the range, as any range the LAN does not take.
	for _, typo := range []string{`{"enabled":true,"first":"192.168.1.20","last":"192.168.1.300"}`, `{"enabled":true}`} {
		if w := call(typo); w.Code != http.StatusUnprocessableEntity || !strings.Contains(w.Body.String(), `"path":"/dhcp/0/ranges/0"`) || len(box.taken) != 2 {
			t.Fatalf("%s: %d %s", typo, w.Code, w.Body)
		}
	}
}
