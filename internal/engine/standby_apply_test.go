package engine

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/andaru-project/andaru/internal/authz"
	"github.com/andaru-project/andaru/internal/config"
	"github.com/andaru-project/andaru/internal/generation"
	"github.com/andaru-project/andaru/internal/host"
)

// standbyDeclaration manages the bench's NIC at two addresses, and names the second as the standby address, reaching
// out through the first. What the standby configuration leaves out is config.TestStandbyDeclaration's.
const standbyDeclaration = `{"schemaVersion":4,"links":[{"id":"lnk_00000001-0000-4000-8000-000000000001","name":"lan0","kind":"ethernet","mtu":1500,"enabled":true,"permanentMac":"52:54:00:aa:bb:01"}],
"segments":[{"id":"seg_00000001-0000-4000-8000-000000000001","name":"lan","link":"lnk_00000001-0000-4000-8000-000000000001","zone":"zon_00000001-0000-4000-8000-000000000001","addressing":{"ipv4":{"mode":"static","addresses":["10.0.1.19/20","10.0.1.20/20"]},"ipv6":{"mode":"none"}}}],
"zones":[{"id":"zon_00000001-0000-4000-8000-000000000001","name":"lan"}],
"management":{"segment":"seg_00000001-0000-4000-8000-000000000001","standby":{"address":"10.0.1.20/20","gateway":"10.0.1.19"}}}`

// standbyFacts are the tools the box defaults need: the filter and the resolver.
var standbyFacts = host.RealizerFacts{NftTool: true, UnboundTool: true}

// standbyBench is an apply bench on standbyDeclaration with a node role, wired as followRole wires the engine's.
func standbyBench(t *testing.T) (*applyBench, *syncCoordinator) {
	t.Helper()
	b := newApplyBench(t)
	b.declaration = standbyDeclaration
	b.facts, b.addresses = standbyFacts, []string{"10.0.1.20"}
	anchor := filepath.Join(b.root, "var/lib/unbound/root.key")
	if err := os.MkdirAll(filepath.Dir(anchor), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(anchor, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	webCertificate(t, b.root, "10.0.1.19", "10.0.1.20")
	role := newSyncCoordinator(t.TempDir(), nil, nil, nil)
	followRole(role, newDDNSCoordinator(t.TempDir(), nil, nil), newACMECoordinator(nil, t.TempDir(), t.TempDir(), nil, nil, nil, nil), &aliasFeeds{poke: make(chan struct{}, 1)}, b.applies, func() {})
	role.roleChanged = nil
	return b, role
}

// webCertificate places the web interface's certificate, for addrs, where realize keeps it under root: realize renews
// none that names them all, so it never looks up andaru-web, which the test host lacks.
func webCertificate(t *testing.T, root string, addrs ...string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Date(2000, 1, 1, 0, 0, 0, 0, time.UTC), NotAfter: time.Date(9999, 12, 31, 0, 0, 0, 0, time.UTC)}
	for _, a := range addrs {
		template.IPAddresses = append(template.IPAddresses, net.ParseIP(a))
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	pkcs8, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(root, "etc/andaru/tls")
	if err = os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	for name, block := range map[string]*pem.Block{"web.crt": {Type: "CERTIFICATE", Bytes: der}, "web.key": {Type: "PRIVATE KEY", Bytes: pkcs8}} {
		if err = os.WriteFile(filepath.Join(dir, name), pem.EncodeToMemory(block), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

// toStandby switches the bench to standby as the role endpoint does.
func (b *applyBench) toStandby(role *syncCoordinator) (*generation.Generation, *httptest.ResponseRecorder, error) {
	w := httptest.NewRecorder()
	g, err := b.applies.applyStandby(w, rootRequest(http.MethodPut, "/api/v1/sync/role"), func() error { return role.setRole(syncRoleStandby) })
	return g, w, err
}

func (b *applyBench) unapplied() bool {
	b.t.Helper()
	w := b.call(http.MethodGet, appliesPath, "")
	if w.Code != http.StatusOK {
		b.t.Fatalf("list: %d %s", w.Code, w.Body)
	}
	return strings.Contains(w.Body.String(), `"unapplied":true`)
}

// A switch to standby activates the standby configuration of the saved head, marked as such and with its deadline; the
// saved version stays unapplied while it runs; asked again it applies again; that one rolled back leaves the first
// live and the node a standby.
func TestStandbyApply(t *testing.T) {
	b, role := standbyBench(t)
	g, w, err := b.toStandby(role)
	if err != nil || g == nil || w.Body.Len() != 0 {
		t.Fatalf("switch: %v %v %s", g, err, w.Body)
	}
	if g.ID != 1 || !g.Standby || g.SavedVersion != "7" || g.ConfirmTimeoutSeconds != standbyTimeout || g.State.State != generation.Awaiting || !role.standby() {
		t.Fatalf("apply %+v, standby %v", g, role.standby())
	}
	if !slices.Equal(b.calls, []string{"arm 1 180", "activate 1"}) {
		t.Fatalf("calls = %q", b.calls)
	}
	stored, err := generation.Read(generation.Dir(b.state), 1)
	if err != nil || !stored.Standby {
		t.Fatalf("manifest: %+v %v", stored, err)
	}
	contents, err := generation.Contents(generation.Dir(b.state), stored)
	if err != nil {
		t.Fatal(err)
	}
	var network string
	for path, body := range contents {
		if strings.HasSuffix(path, ".network") {
			network += string(body)
		}
	}
	if !strings.Contains(network, "Address=10.0.1.20/20") || strings.Contains(network, "10.0.1.19/20") || !strings.Contains(network, "Gateway=10.0.1.19") {
		t.Fatalf("network files:\n%s", network)
	}
	// The LAN kept beside it, which a factory reset keeps (recordLiveLAN), is at the standby address.
	closure, err := os.ReadFile(filepath.Join(generation.Dir(b.state), "1", "lan-closure.json"))
	if err != nil || !strings.Contains(string(closure), `"10.0.1.20/20"`) || strings.Contains(string(closure), "10.0.1.19/20") {
		t.Fatalf("lan-closure.json: %s %v", closure, err)
	}
	if !b.unapplied() {
		t.Fatal("the saved version shows as applied while the standby configuration runs")
	}
	if w := b.call(http.MethodGet, appliesPath, ""); !strings.Contains(w.Body.String(), `"savedVersion":"7","standby":true`) {
		t.Fatalf("the list does not mark the standby configuration: %s", w.Body)
	}
	b.decode(b.call(http.MethodPost, appliesPath+"/1/confirmation", ""), http.StatusOK)
	if !b.unapplied() || !role.standby() {
		t.Fatalf("confirmed: unapplied %v, standby %v", b.unapplied(), role.standby())
	}
	// Asked again on a standby, it applies again.
	if g, _, err = b.toStandby(role); err != nil || g == nil || g.ID != 2 || !g.Standby {
		t.Fatalf("again: %+v %v", g, err)
	}
	// While it awaits confirmation, neither switch is made.
	if _, _, err = b.toStandby(role); !errors.Is(err, errApplyAwaiting) {
		t.Fatalf("to standby with an apply awaiting confirmation: %v", err)
	}
	if err = b.applies.unlessAwaiting(func() error { return role.setRole(syncRoleActive) }); !errors.Is(err, errApplyAwaiting) || !role.standby() {
		t.Fatalf("to active with an apply awaiting confirmation: %v, standby %v", err, role.standby())
	}
	// Rolled back, the first standby configuration is live again: the node stays a standby.
	b.decode(b.call(http.MethodPost, appliesPath+"/2/rollback", ""), http.StatusOK)
	if !role.standby() {
		t.Fatal("a rollback to a standby configuration made the node active")
	}
	// Switched to active, the saved version is applied as ever and shows as applied.
	if err = b.applies.unlessAwaiting(func() error { return role.setRole(syncRoleActive) }); err != nil || role.standby() {
		t.Fatalf("to active: %v, standby %v", err, role.standby())
	}
	b.decode(b.call(http.MethodPost, appliesPath, applyBody), http.StatusOK)
	b.decode(b.call(http.MethodPost, appliesPath+"/3/confirmation", ""), http.StatusOK)
	if b.unapplied() {
		t.Fatal("the applied saved version shows as unapplied")
	}
}

// A standby configuration that realize rolls back at its deadline, outside the engine, makes the node active again once
// the engine hears of it, by an apply event or at its start; a rollback of another generation does not, nor one that
// leaves an earlier standby configuration live.
func TestStandbyDeadlineRollback(t *testing.T) {
	b, role := standbyBench(t)
	g, _, err := b.toStandby(role)
	if err != nil || g == nil || g.State.Deadline == nil {
		t.Fatalf("switch: %+v %v", g, err)
	}
	// The apply events' handler, as the engine subscribes it; roleChanged says when it switched.
	changed := make(chan struct{}, 1)
	role.roleChanged = func() { changed <- struct{}{} }
	nudged := 0
	event := b.applies.followApplies(t.Context(), func() { nudged++ })
	if !role.standby() {
		t.Fatal("an awaiting standby configuration made the node active")
	}
	// The timer's realize, once the deadline has passed.
	deadline := func(id int) {
		t.Helper()
		b.uptime.Since += time.Hour
		if err := b.realizer().Rollback(t.Context(), id, "deadline"); err != nil {
			t.Fatal(err)
		}
	}
	deadline(1)
	event("apply/1", nil)
	select {
	case <-changed:
	case <-time.After(30 * time.Second):
		t.Fatal("the apply event did not switch the role")
	}
	if role.standby() || nudged != 1 {
		t.Fatalf("after the event: standby %v, nudged %d", role.standby(), nudged)
	}
	// Rolled back while the engine was down, it is followed at the start.
	if err = role.setRole(syncRoleStandby); err != nil {
		t.Fatal(err)
	}
	<-changed
	b.applies.followRollbacks(t.Context())
	if role.standby() {
		t.Fatal("still a standby at the start after its standby configuration was rolled back")
	}
	<-changed
	role.roleChanged = nil
	// Switched to standby again and confirmed, a later rollback of a root apply on the standby leaves the role alone.
	if g, _, err := b.toStandby(role); err != nil || g == nil {
		t.Fatalf("switch: %v", err)
	}
	b.decode(b.call(http.MethodPost, appliesPath+"/2/confirmation", ""), http.StatusOK)
	b.apply(applyBody)
	b.decode(b.call(http.MethodPost, appliesPath+"/3/rollback", ""), http.StatusOK)
	b.applies.followRollbacks(t.Context())
	if !role.standby() {
		t.Fatal("a rollback of another apply made the node active")
	}
	// Applied again and rolled back at its deadline (as at boot, which rolls a pending one back), the standby
	// configuration of 2 is live again: the node stays a standby.
	g, _, err = b.toStandby(role)
	if err != nil || g == nil || g.ID != 4 {
		t.Fatalf("again: %+v %v", g, err)
	}
	deadline(4)
	b.applies.followRollbacks(t.Context())
	if !role.standby() {
		t.Fatal("a rollback to a standby configuration made the node active")
	}
}

// Without management.standby the switch is refused before anything changes; a saved head that cannot be read is
// answered as an apply answers it; a standby configuration that did not start, failed for any reason, puts the role
// back as it was, active or standby; only one whose outcome cannot be read keeps the standby role.
func TestStandbyApplyRefusals(t *testing.T) {
	b, role := standbyBench(t)
	b.declaration = uplinkDeclaration
	if g, w, err := b.toStandby(role); !errors.Is(err, config.ErrNoStandby) || g != nil || w.Body.Len() != 0 || role.standby() || len(b.calls) != 0 {
		t.Fatalf("without the block: %v %v %s, standby %v, calls %q", g, err, w.Body, role.standby(), b.calls)
	}
	b.declaration = standbyDeclaration
	// A head awaiting its upgrade, as POST /api/v1/applies answers it.
	input := b.applies.input
	b.applies.input = func(context.Context, *config.Version) (config.RealizationInput, error) {
		return config.RealizationInput{}, &config.Fault{Code: "SETTINGS_UPGRADE_PENDING"}
	}
	if g, w, err := b.toStandby(role); err != nil || g != nil || w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), `"code":"SETTINGS_UPGRADE_PENDING"`) || role.standby() || len(b.calls) != 0 {
		t.Fatalf("upgrade pending: %v %v %d %s, standby %v, calls %q", g, err, w.Code, w.Body, role.standby(), b.calls)
	}
	b.applies.input = input
	b.armErr = errors.New("no timer")
	if g, w, err := b.toStandby(role); err != nil || g != nil || w.Code != http.StatusServiceUnavailable || role.standby() {
		t.Fatalf("failed apply: %v %v %d, standby %v", g, err, w.Code, role.standby())
	}
	// One realize could not verify, as the standby address never comes up, fails and puts the role back too.
	b.armErr, b.addresses = nil, nil
	if g, _, err := b.toStandby(role); err != nil || g == nil || g.State.State != generation.Failed || role.standby() {
		t.Fatalf("failed activation: %+v %v, standby %v", g, err, role.standby())
	}
	// On a standby, a failed apply again leaves it a standby, then and once the engine looks again.
	b.addresses = []string{"10.0.1.20"}
	if g, _, err := b.toStandby(role); err != nil || g == nil || g.State.State != generation.Awaiting {
		t.Fatalf("switch: %+v %v", g, err)
	}
	b.decode(b.call(http.MethodPost, appliesPath+"/3/confirmation", ""), http.StatusOK)
	b.addresses = nil
	if g, _, err := b.toStandby(role); err != nil || g == nil || g.State.State != generation.Failed || !role.standby() {
		t.Fatalf("failed again: %+v %v, standby %v", g, err, role.standby())
	}
	b.applies.followRollbacks(t.Context())
	if !role.standby() {
		t.Fatal("a failed standby configuration over a live one made the node active")
	}
	// Realize asked and never started it (no state written): it did not start, the role comes back.
	b, role = standbyBench(t)
	b.skip = true
	if g, w, err := b.toStandby(role); err != nil || g != nil || w.Code != http.StatusServiceUnavailable || role.standby() {
		t.Fatalf("never started: %+v %v %d, standby %v", g, err, w.Code, role.standby())
	}
	// Realize wrote its state but never moved the pointer: the generation reads rolled back, and nothing changed.
	b, role = standbyBench(t)
	b.skip = true
	b.beforeVerb = func() {
		b.beforeVerb = nil
		_, items, _ := generation.List(generation.Dir(b.state))
		_ = os.WriteFile(filepath.Join(generation.Dir(b.state), strconv.Itoa(items[0].ID), "state.json"), []byte(`{"state":"activating"}`), 0o600)
	}
	if g, w, err := b.toStandby(role); err != nil || g == nil || g.State.State != generation.RolledBack || role.standby() {
		t.Fatalf("interrupted activation: %+v %v %s, standby %v", g, err, w.Body, role.standby())
	}
	// Its LAN closure unwritable, a standby configuration is not activated: a save could not record its LAN.
	b, role = standbyBench(t)
	stored := b.applies.stored
	b.applies.stored = func(id int) {
		stored(id)
		_ = os.Mkdir(generation.LANClosurePath(generation.Dir(b.state), id), 0o700)
	}
	if g, w, err := b.toStandby(role); err != nil || g != nil || w.Code != http.StatusServiceUnavailable || role.standby() || slices.ContainsFunc(b.calls, func(c string) bool { return strings.HasPrefix(c, "arm ") }) {
		t.Fatalf("closure unwritable: %+v %v %d %s, standby %v, calls %q", g, err, w.Code, w.Body, role.standby(), b.calls)
	}
	// Its outcome unreadable, the standby configuration may run: the node stays a standby.
	b, role = standbyBench(t)
	b.skip = true
	b.beforeVerb = func() {
		b.beforeVerb = nil
		_, items, _ := generation.List(generation.Dir(b.state))
		_ = os.WriteFile(filepath.Join(generation.Dir(b.state), strconv.Itoa(items[0].ID), "state.json"), []byte("{"), 0o600)
	}
	if g, w, err := b.toStandby(role); err != nil || g != nil || w.Code != http.StatusServiceUnavailable || !role.standby() {
		t.Fatalf("unknown activation: %+v %v %d %s, standby %v", g, err, w.Code, w.Body, role.standby())
	}
}

// A standby configuration that failed while the full one stays live, with the engine stopped before it put the role
// back, makes the node active at its start or on an apply event.
func TestStandbyFailedReverts(t *testing.T) {
	b, role := standbyBench(t)
	b.addresses = nil
	setActive := b.applies.setActive
	b.applies.setActive = nil // the engine stops before it puts the role back
	if g, _, err := b.toStandby(role); err != nil || g == nil || g.State.State != generation.Failed || !role.standby() {
		t.Fatalf("failed activation: %+v %v, standby %v", g, err, role.standby())
	}
	b.applies.setActive = setActive
	b.applies.followRollbacks(t.Context())
	if role.standby() {
		t.Fatal("still a standby on the full configuration after its standby configuration failed")
	}
}

// A switch to standby that would put changed roles to work is refused to whoever may not manage users, before it changes
// the node's role: a live standby configuration would keep it.
func TestStandbyRolesForbidden(t *testing.T) {
	for name, standbyLive := range map[string]bool{"over a full configuration": false, "over a standby configuration": true} {
		t.Run(name, func(t *testing.T) {
			b, role := standbyBench(t)
			if standbyLive {
				if g, w, err := b.toStandby(role); err != nil || g == nil {
					t.Fatalf("switch: %+v %v %s", g, err, w.Body)
				}
			} else {
				b.apply(applyBody)
			}
			b.decode(b.call(http.MethodPost, appliesPath+"/1/confirmation", ""), http.StatusOK)
			if err := role.setRole(syncRoleActive); err != nil {
				t.Fatal(err)
			}
			b.roles = operatorRole(authz.UsersManage)
			calls := len(b.calls)
			r := httptest.NewRequest(http.MethodPut, "/api/v1/sync/role", nil)
			r = r.WithContext(withVerifiedPrincipal(r.Context(), roleTestSession(authz.BackupsCreate, authz.ConfigurationApply), "192.0.2.2"))
			switched := false
			set := func() error { switched = true; return role.setRole(syncRoleStandby) }
			w := httptest.NewRecorder()
			g, err := b.applies.applyStandby(w, r, set)
			if err != nil || g != nil || w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), "api.apply.rolesForbidden") {
				t.Fatalf("switch: %+v %v %d %s", g, err, w.Code, w.Body)
			}
			if switched || role.standby() || len(b.calls) != calls {
				t.Fatalf("a refused switch: switched %v, standby %v, calls %q", switched, role.standby(), b.calls[calls:])
			}
			// The same roles, already live, refuse nobody.
			b.liveRoles = func() ([]authz.Role, error) { return b.roles, nil }
			if g, err = b.applies.applyStandby(httptest.NewRecorder(), r, set); err != nil || g == nil || !role.standby() {
				t.Fatalf("switch with unchanged roles: %+v %v, standby %v", g, err, role.standby())
			}
		})
	}
}

// A node already a standby on a configuration not marked as one, whose switch to standby is rolled back at its
// deadline or fails, stays a standby: the role put back is the one the switch replaced, which the manifest records.
func TestStandbyRevertsToStandby(t *testing.T) {
	b, role := standbyBench(t)
	b.apply(applyBody)
	b.decode(b.call(http.MethodPost, appliesPath+"/1/confirmation", ""), http.StatusOK)
	if err := role.setRole(syncRoleStandby); err != nil {
		t.Fatal(err)
	}
	g, _, err := b.toStandby(role)
	if err != nil || g == nil || g.State.Deadline == nil || g.StandbyFrom != "standby" {
		t.Fatalf("switch: %+v %v", g, err)
	}
	b.uptime.Since += time.Hour
	if err = b.realizer().Rollback(t.Context(), g.ID, "deadline"); err != nil {
		t.Fatal(err)
	}
	b.applies.followRollbacks(t.Context())
	if !role.standby() {
		t.Fatal("a rolled back switch made a node that was a standby active")
	}
	// Failed, and found so at the start.
	b.addresses = nil
	if g, _, err = b.toStandby(role); err != nil || g == nil || g.State.State != generation.Failed || !role.standby() {
		t.Fatalf("failed activation: %+v %v, standby %v", g, err, role.standby())
	}
	b.applies.followRollbacks(t.Context())
	if !role.standby() {
		t.Fatal("a failed switch made a node that was a standby active")
	}
}

// A node on a confirmed standby configuration, switched to active by its role alone, whose next switch to standby is
// rolled back or fails at once, stays a standby: the standby configuration still live is what it runs.
func TestStandbyKeptOnLiveStandby(t *testing.T) {
	b, role := standbyBench(t)
	if g, _, err := b.toStandby(role); err != nil || g == nil {
		t.Fatalf("switch: %+v %v", g, err)
	}
	b.decode(b.call(http.MethodPost, appliesPath+"/1/confirmation", ""), http.StatusOK)
	toActive := func() {
		t.Helper()
		if err := role.setRole(syncRoleActive); err != nil {
			t.Fatal(err)
		}
	}
	toActive()
	g, _, err := b.toStandby(role)
	if err != nil || g == nil || g.State.Deadline == nil || g.StandbyFrom != "active" {
		t.Fatalf("again: %+v %v", g, err)
	}
	b.decode(b.call(http.MethodPost, appliesPath+"/2/rollback", ""), http.StatusOK)
	b.applies.followRollbacks(t.Context())
	if !role.standby() {
		t.Fatal("a rollback to a live standby configuration made the node active")
	}
	// Failed at once, before anything ran: the live standby configuration is still the one that runs.
	toActive()
	b.armErr = errors.New("no timer")
	if g, w, err := b.toStandby(role); err != nil || g != nil || w.Code != http.StatusServiceUnavailable || !role.standby() {
		t.Fatalf("failed at once: %+v %v %d, standby %v", g, err, w.Code, role.standby())
	}
}

// A switch to standby that fails at once keeps the standby role when the live generation cannot be read: the node
// never claims to be active on a configuration it cannot name.
func TestStandbyKeptOnUnreadableLive(t *testing.T) {
	b, role := standbyBench(t)
	if g, _, err := b.toStandby(role); err != nil || g == nil {
		t.Fatalf("switch: %+v %v", g, err)
	}
	b.decode(b.call(http.MethodPost, appliesPath+"/1/confirmation", ""), http.StatusOK)
	if err := role.setRole(syncRoleActive); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(b.applies.dir, "1", "manifest.json"), []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	b.armErr = errors.New("no timer")
	if g, w, err := b.toStandby(role); err != nil || g != nil || w.Code != http.StatusServiceUnavailable || !role.standby() {
		t.Fatalf("failed at once: %+v %v %d, standby %v", g, err, w.Code, role.standby())
	}
}

// The standby configuration leaves the node's other ports out on purpose, connected or not: neither the gate nor
// realize's verification holds it to keep their addresses. eth1, a second port, holds its address while a file of its
// own configures it.
func TestStandbyLeavesOtherPortsOut(t *testing.T) {
	b, role := standbyBench(t)
	b.wan = true
	b.declaration = strings.NewReplacer(
		`"permanentMac":"52:54:00:aa:bb:01"}]`, `"permanentMac":"52:54:00:aa:bb:01"},{"id":"lnk_00000001-0000-4000-8000-000000000002","name":"wan0","kind":"ethernet","mtu":1500,"enabled":true,"permanentMac":"52:54:00:aa:bb:02"}]`,
		`"ipv6":{"mode":"none"}}}]`, `"ipv6":{"mode":"none"}}},{"id":"seg_00000001-0000-4000-8000-000000000002","name":"wan","link":"lnk_00000001-0000-4000-8000-000000000002","zone":"zon_00000001-0000-4000-8000-000000000002","addressing":{"ipv4":{"mode":"static","addresses":["198.51.100.2/24"]},"ipv6":{"mode":"none"}}}]`,
		`"name":"lan"}]`, `"name":"lan"},{"id":"zon_00000001-0000-4000-8000-000000000002","name":"wan"}]`,
	).Replace(standbyDeclaration)
	b.addresses = []string{"10.0.1.20"}
	b.decode(b.call(http.MethodPost, appliesPath, applyBody), http.StatusOK)
	b.decode(b.call(http.MethodPost, appliesPath+"/1/confirmation", ""), http.StatusOK)
	if len(b.netFiles("50-andaru-eth1.network")) != 1 {
		t.Fatal("the full configuration did not configure eth1")
	}
	g, w, err := b.toStandby(role)
	if err != nil || g == nil || g.State.State != generation.Awaiting || !role.standby() {
		t.Fatalf("switch: %+v %v %s, standby %v", g, err, w.Body, role.standby())
	}
	if len(b.netFiles("50-andaru-eth1.network")) != 0 {
		t.Fatal("eth1's file stayed")
	}
	// The full configuration again is held to every connected port, as ever: rolled back, eth1 is connected again.
	b.decode(b.call(http.MethodPost, appliesPath+"/2/rollback", ""), http.StatusOK)
	if len(b.netFiles("50-andaru-eth1.network")) != 1 || role.standby() {
		t.Fatalf("rolled back: eth1's file %q, standby %v", b.netFiles("50-andaru-eth1.network"), role.standby())
	}
}
