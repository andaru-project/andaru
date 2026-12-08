package engine

import (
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
	"strings"
	"testing"
	"time"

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
	b.applies.standby = role.standby
	b.applies.setActive = func() error { return role.setRole(syncRoleActive) }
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
func (b *applyBench) toStandby(role *syncCoordinator, timeout int) (*generation.Generation, *httptest.ResponseRecorder, error) {
	w := httptest.NewRecorder()
	g, err := b.applies.applyStandby(w, rootRequest(http.MethodPut, "/api/v1/sync/role"), timeout, func() error { return role.setRole(syncRoleStandby) })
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
// saved version stays unapplied while it runs; asked again it applies again; rolled back, the node is active again.
func TestStandbyApply(t *testing.T) {
	b, role := standbyBench(t)
	g, w, err := b.toStandby(role, 60)
	if err != nil || g == nil || w.Body.Len() != 0 {
		t.Fatalf("switch: %v %v %s", g, err, w.Body)
	}
	if g.ID != 1 || !g.Standby || g.SavedVersion != "7" || g.ConfirmTimeoutSeconds != 60 || g.State.State != generation.Awaiting || !role.standby() {
		t.Fatalf("apply %+v, standby %v", g, role.standby())
	}
	if !slices.Equal(b.calls, []string{"arm 1 120", "activate 1"}) {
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
	b.decode(b.call(http.MethodPost, appliesPath+"/1/confirmation", ""), http.StatusOK)
	if !b.unapplied() || !role.standby() {
		t.Fatalf("confirmed: unapplied %v, standby %v", b.unapplied(), role.standby())
	}
	// Asked again on a standby, it applies again.
	if g, _, err = b.toStandby(role, 120); err != nil || g == nil || g.ID != 2 || !g.Standby {
		t.Fatalf("again: %+v %v", g, err)
	}
	// While it awaits confirmation, a switch is refused.
	if _, _, err = b.toStandby(role, 120); !errors.Is(err, errApplyAwaiting) {
		t.Fatalf("with an apply awaiting confirmation: %v", err)
	}
	b.decode(b.call(http.MethodPost, appliesPath+"/2/rollback", ""), http.StatusOK)
	if role.standby() {
		t.Fatal("a rolled back standby configuration left the node a standby")
	}
	// Active again, the saved version is applied as ever and shows as applied.
	b.decode(b.call(http.MethodPost, appliesPath, applyBody), http.StatusOK)
	b.decode(b.call(http.MethodPost, appliesPath+"/3/confirmation", ""), http.StatusOK)
	if b.unapplied() {
		t.Fatal("the applied saved version shows as unapplied")
	}
}

// A standby configuration that realize rolls back at its deadline, outside the engine, makes the node active again once
// the engine hears of it; a rollback of another generation does not.
func TestStandbyDeadlineRollback(t *testing.T) {
	b, role := standbyBench(t)
	g, _, err := b.toStandby(role, 30)
	if err != nil || g == nil || g.State.Deadline == nil {
		t.Fatalf("switch: %+v %v", g, err)
	}
	b.applies.followRollbacks(t.Context())
	if !role.standby() {
		t.Fatal("an awaiting standby configuration made the node active")
	}
	// The timer's realize, once the deadline has passed.
	timer := b.realizer()
	timer.Now = func() time.Time { return g.State.Deadline.Add(time.Second) }
	if err := timer.Rollback(t.Context(), 1, "deadline"); err != nil {
		t.Fatal(err)
	}
	b.applies.followRollbacks(t.Context())
	if role.standby() {
		t.Fatal("still a standby after its standby configuration was rolled back")
	}
	// Switched to standby again and confirmed, a later rollback of a root apply on the standby leaves the role alone.
	if g, _, err := b.toStandby(role, 30); err != nil || g == nil {
		t.Fatalf("switch: %v", err)
	}
	b.decode(b.call(http.MethodPost, appliesPath+"/2/confirmation", ""), http.StatusOK)
	b.apply(applyBody)
	b.decode(b.call(http.MethodPost, appliesPath+"/3/rollback", ""), http.StatusOK)
	b.applies.followRollbacks(t.Context())
	if !role.standby() {
		t.Fatal("a rollback of another apply made the node active")
	}
}

// Without management.standby the switch is refused before anything changes; a standby configuration that does not
// activate puts the role back.
func TestStandbyApplyRefusals(t *testing.T) {
	b, role := standbyBench(t)
	b.declaration = uplinkDeclaration
	if g, w, err := b.toStandby(role, 120); !errors.Is(err, config.ErrNoStandby) || g != nil || w.Body.Len() != 0 || role.standby() || len(b.calls) != 0 {
		t.Fatalf("without the block: %v %v %s, standby %v, calls %q", g, err, w.Body, role.standby(), b.calls)
	}
	b.declaration = standbyDeclaration
	b.armErr = errors.New("no timer")
	if g, w, err := b.toStandby(role, 120); err != nil || g != nil || w.Code != http.StatusServiceUnavailable || role.standby() {
		t.Fatalf("failed apply: %v %v %d, standby %v", g, err, w.Code, role.standby())
	}
	// One realize could not verify, as the standby address never comes up, fails and puts the role back too.
	b.armErr, b.addresses = nil, nil
	if g, _, err := b.toStandby(role, 120); err != nil || g == nil || g.State.State != generation.Failed || role.standby() {
		t.Fatalf("failed activation: %+v %v, standby %v", g, err, role.standby())
	}
}
