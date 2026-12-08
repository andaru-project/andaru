package engine

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/andaru-project/andaru/internal/addon"
	"github.com/andaru-project/andaru/internal/authz"
	"github.com/andaru-project/andaru/internal/config"
	"github.com/andaru-project/andaru/internal/generation"
	"github.com/andaru-project/andaru/internal/notify"
	"github.com/andaru-project/andaru/internal/pki"
)

// The head's CRLs reach an OpenVPN instance and strongSwan that already check one, so a renewal or a revocation is in
// force without an apply. A CA newly given a CRL waits for an apply.
func TestCertSyncStagesCRLs(t *testing.T) {
	stateDir, runtimeDir := t.TempDir(), t.TempDir()
	dir := generation.Dir(stateDir)
	const ca = "ca_00000001-0000-4000-8000-000000000001"
	const root = "ca_00000002-0000-4000-8000-000000000002"
	caPEM := selfSignedPEM(t, "ca", true)
	paths := []string{"/run/andaru-openvpn/ovpn0/ca.crt", "/run/andaru-openvpn/ovpn0/crl.pem", "/run/andaru-openvpn/ovpn1/ca.crt",
		"/run/andaru-ipsec/x509ca/" + ca + ".pem", "/run/andaru-ipsec/x509crl/" + ca + ".crl"}
	files := map[string][]byte{}
	var entries []generation.FileEntry
	for _, p := range paths {
		files[p] = []byte("OLD\n")
		entries = append(entries, generation.FileEntry{Path: p, Mode: "0644"})
	}
	id, err := generation.Create(dir, generation.Manifest{SavedVersion: "5", Files: entries}, files)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(map[string]any{"confirmed": id, "lastKnownGood": nil, "pending": nil, "live": id})
	if err := os.WriteFile(filepath.Join(dir, "pointers.json"), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	crls := []config.CRL{{CAID: ca, PEM: "CA CRL"}, {CAID: root, PEM: "ROOT CRL\n"}}
	bindings := func(context.Context, config.Version) ([]config.CertificateConsumer, map[string]config.CertificateMaterial, error) {
		return []config.CertificateConsumer{
			{Kind: "openvpn-ca", CertificateID: ca, Ifname: "ovpn0", Applied: caPEM},
			{Kind: "openvpn-ca", CertificateID: ca, Ifname: "ovpn1", Applied: caPEM},
			{Kind: "ipsec-ca", CertificateID: ca},
		}, map[string]config.CertificateMaterial{
			ca: {CertPEM: caPEM, CRLs: crls},
		}, nil
	}
	var got generation.CertSync
	c := newCertSync(stateDir, runtimeDir, staticCatalog(addon.EmptyCatalog()), bindings, func(_ context.Context, file string) error {
		b, _ := os.ReadFile(file)
		got = generation.CertSync{}
		return json.Unmarshal(b, &got)
	})
	if err := c.sync(t.Context()); err != nil {
		t.Fatal(err)
	}
	if got.OpenVPN["ovpn0"]["crl.pem"] != "CA CRL\nROOT CRL\n" || got.OpenVPN["ovpn1"]["crl.pem"] != "" ||
		got.IPsec["x509crl/"+ca+".crl"] != "CA CRL\n" || got.IPsec["x509crl/"+root+".crl"] != "" || got.Validate() != nil {
		t.Fatalf("staged %+v %+v", got.OpenVPN, got.IPsec)
	}
	crls = crls[:1] // a root without a CRL: the CA's alone
	if err := c.sync(t.Context()); err != nil || got.OpenVPN["ovpn0"]["crl.pem"] != "CA CRL\n" {
		t.Fatalf("staged %+v %v", got.OpenVPN, err)
	}
	// A pinned intermediate replaced in the head with the same key: its CRL still verifies against the applied one, so
	// it is staged while ca.crt waits for an apply. With another key, neither is.
	key, err := pki.GenerateKey("ecdsa-p256")
	if err != nil {
		t.Fatal(err)
	}
	applied, renewed := caWithKey(t, key, 1), caWithKey(t, key, 2)
	consumers := []config.CertificateConsumer{{Kind: "openvpn-ca", CertificateID: ca, Ifname: "ovpn0", Applied: applied, Pinned: true}}
	c = newCertSync(stateDir, runtimeDir, staticCatalog(addon.EmptyCatalog()), func(context.Context, config.Version) ([]config.CertificateConsumer, map[string]config.CertificateMaterial, error) {
		return consumers, map[string]config.CertificateMaterial{ca: {CertPEM: renewed, ChainPEM: "ROOT\n", CRLs: crls}}, nil
	}, c.realize)
	if err := c.sync(t.Context()); err != nil || got.OpenVPN["ovpn0"]["crl.pem"] != "CA CRL\n" || got.OpenVPN["ovpn0"]["ca.crt"] != "" {
		t.Fatalf("same key: %+v %v", got.OpenVPN, err)
	}
	consumers[0].Applied = caPEM
	if err := c.sync(t.Context()); err != nil || got.OpenVPN["ovpn0"]["crl.pem"] != "" {
		t.Fatalf("another key: %+v %v", got.OpenVPN, err)
	}
}

type fakeCRLStore struct {
	due     []config.CRLDue
	asked   chan time.Time
	mu      sync.Mutex
	renewed []string
	fail    map[string]bool // CAs whose renewal fails
}

func (f *fakeCRLStore) renewedIDs() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.renewed)
}

func (f *fakeCRLStore) CRLsDue(_ context.Context, due time.Time) ([]config.CRLDue, error) {
	f.asked <- due
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.due), nil
}

func (f *fakeCRLStore) RenewCRL(_ context.Context, id string, _ time.Time) (config.SaveResult, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.fail[id] {
		return config.SaveResult{}, errors.New("key unavailable")
	}
	f.renewed = append(f.renewed, id)
	return config.SaveResult{}, nil
}

// The renewer issues the due CRLs at startup and on a nudge, two months before they lapse, and never on a standby.
func TestCRLRenewer(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		at := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
		store := &fakeCRLStore{due: []config.CRLDue{{ID: "ca_1"}}, asked: make(chan time.Time, 4)}
		c := newCRLRenewer(store, nil)
		c.now = func() time.Time { return at }
		var standby atomic.Bool
		c.standby = standby.Load
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		go c.run(ctx)
		if due := <-store.asked; !due.Equal(at.Add(60 * 24 * time.Hour)) {
			t.Fatalf("due %v", due)
		}
		synctest.Wait()
		if got := store.renewedIDs(); !slices.Equal(got, []string{"ca_1"}) {
			t.Fatalf("renewed %v", got)
		}
		standby.Store(true)
		c.nudge()
		synctest.Wait()
		if got := store.renewedIDs(); len(store.asked) != 0 || len(got) != 1 {
			t.Fatalf("a standby renewed: %v", got)
		}
		// Active again, it checks once a day with no save to nudge it.
		standby.Store(false)
		time.Sleep(crlCheckEvery)
		synctest.Wait()
		if got := store.renewedIDs(); len(got) < 2 {
			t.Fatalf("no daily check: %v", got)
		}
	})
}

// A CRL that cannot be renewed raises a notification naming its CA and when it lapses, critical once it has; a renewal,
// a CA no longer due and a standby clear it, one raised before a restart too.
func TestCRLRenewerNotifies(t *testing.T) {
	at := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	lapses := at.Add(59 * 24 * time.Hour)
	store := &fakeCRLStore{asked: make(chan time.Time, 1), fail: map[string]bool{"ca_1": true, "ca_2": true, "ca_3": true},
		due: []config.CRLDue{{ID: "ca_1", Name: "Root", NextUpdate: lapses}, {ID: "ca_2", Name: "Staff", NextUpdate: lapses}, {ID: "ca_3", Name: "New"}}}
	c := newCRLRenewer(store, nil)
	c.now = func() time.Time { return at }
	var standby bool
	c.standby = func() bool { return standby }
	var got []notify.Raise
	c.notice = func(r notify.Raise) error { got = append(got, r); return nil }
	// Raised before this start: ca_4's, no longer due, clears with the first check.
	c.begin([]notify.Notification{{Source: crlNoticeSource, Raise: notify.Raise{Key: "crl/ca_4"}}, {Source: "acme", Raise: notify.Raise{Key: "crl/ca_5"}}})
	check := func() []notify.Raise {
		t.Helper()
		got = nil
		c.check(t.Context())
		select {
		case <-store.asked:
		default:
		}
		slices.SortFunc(got, func(a, b notify.Raise) int { return strings.Compare(a.Key, b.Key) })
		return got
	}

	// A CA with no CRL has none to lapse.
	raised := check()
	if len(raised) != 3 || raised[0].Key != "crl/ca_1" || raised[1].Key != "crl/ca_2" || !isClear(raised[2], "crl/ca_4") {
		t.Fatalf("raised %+v", raised)
	}
	r := raised[0]
	if r.Severity != notify.Warning || r.Link != "/system/certificates" || r.Requires != string(authz.CertificatesRead) ||
		r.Subject.Key != noticeCRLSubject || r.Subject.Params["name"] != "Root" ||
		r.Detail.Key != noticeCRLDetail || r.Detail.Params["date"] != "2026-07-30" {
		t.Fatalf("raise %+v subject %+v detail %+v", r, r.Subject, r.Detail)
	}

	// Renewed, ca_1's clears; ca_2, gone from the due list, clears too.
	store.mu.Lock()
	store.fail["ca_1"], store.due = false, store.due[:1]
	store.mu.Unlock()
	if cleared := check(); len(cleared) != 2 || !isClear(cleared[0], "crl/ca_1") || !isClear(cleared[1], "crl/ca_2") {
		t.Fatalf("cleared %+v", cleared)
	}
	if again := check(); len(again) != 0 {
		t.Fatalf("cleared again: %+v", again)
	}

	// Lapsed, it is critical; a standby clears it.
	store.mu.Lock()
	store.fail["ca_1"] = true
	store.mu.Unlock()
	at = lapses
	if raised := check(); len(raised) != 1 || raised[0].Severity != notify.Critical {
		t.Fatalf("lapsed %+v", raised)
	}
	standby = true
	if cleared := check(); len(cleared) != 1 || !isClear(cleared[0], "crl/ca_1") {
		t.Fatalf("standby %+v", cleared)
	}
}

func isClear(r notify.Raise, key string) bool { return r.Key == key && r.Severity == "" }

// caWithKey is a CA certificate for key with serial serial.
func caWithKey(t *testing.T, key crypto.Signer, serial int64) string {
	t.Helper()
	at := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: "staff"}, NotBefore: at, NotAfter: at.AddDate(1, 0, 0),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}
