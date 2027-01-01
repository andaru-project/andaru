package engine

import (
	"context"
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
	"testing"
	"testing/synctest"
	"time"

	"github.com/andaru-project/andaru/internal/addon"
	"github.com/andaru-project/andaru/internal/config"
	"github.com/andaru-project/andaru/internal/generation"
	"github.com/andaru-project/andaru/internal/pfblockerng"
	"github.com/andaru-project/andaru/internal/pki"
)

const certSyncManifest = `{
  "manifestVersion": 1, "description": "Test add-on.", "id": "org.andaru.proxy", "slug": "proxy", "name": "Proxy", "version": "1.0.0",
  "application": { "name": "Proxy", "version": "1.0.0" },
  "requires": [{ "name": "andaru.extension-api", "version": ">=1.0.0 <2.0.0" }],
  "permissions": [{ "name": "view", "title": "View" }],
  "runtime": { "image": "ghcr.io/example/proxy@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef", "imageTag": "v1.0.0", "network": "host", "profile": "unprivileged" },
  "properties": [{ "name": "tls", "type": "certificate-reference", "title": "TLS", "binding": { "type": "certificate", "name": "web", "format": "bundle" } },
    { "name": "upstream", "type": "certificate-reference", "format": "trust", "title": "Upstream CA", "binding": { "type": "certificate", "name": "upstream" } },
    { "name": "frontends", "type": "object-list", "title": "Frontends", "key": "name", "binding": { "type": "file", "name": "frontends", "format": "json" },
      "items": [{ "name": "name", "type": "string", "required": true, "title": "Name" },
        { "name": "ca", "type": "certificate-reference", "format": "trust", "title": "CA" },
        { "name": "client", "type": "certificate-reference", "title": "Client certificate" }] }]
}`

const (
	listB = "crt_6c1f5d0e-2b3a-4c5d-8e9f-0a1b2c3d4e5b"
	listC = "crt_6c1f5d0e-2b3a-4c5d-8e9f-0a1b2c3d4e5c"
	// listCA is a CA a settings list trusts: render placed its certificate alone.
	listCA = "ca_6c1f5d0e-2b3a-4c5d-8e9f-0a1b2c3d4e5d"
	// listT is a certificate a settings list only trusts: render placed its certificate alone, though it has a key.
	listT = "crt_6c1f5d0e-2b3a-4c5d-8e9f-0a1b2c3d4e5e"
	// listN is a certificate a settings list only trusts that is no longer its own root in the head.
	listN = "crt_6c1f5d0e-2b3a-4c5d-8e9f-0a1b2c3d4e5f"
	// listM is a certificate one row trusts and another names with its key, which is no longer its own root in the
	// head: its files, which the trusting row reads too, are kept as they are.
	listM = "crt_6c1f5d0e-2b3a-4c5d-8e9f-0a1b2c3d4e60"
)

// issuedPEM is a certificate named cn that a CA issued, dated 2026: not its own root.
func issuedPEM(t *testing.T, cn string) string {
	t.Helper()
	caKey, err := pki.GenerateKey("ecdsa-p256")
	if err != nil {
		t.Fatal(err)
	}
	at := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "issuer"}, NotBefore: at, NotAfter: at.AddDate(1, 0, 0),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	leaf := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: cn}, NotBefore: at, NotAfter: at.AddDate(1, 0, 0)}
	der, err := x509.CreateCertificate(rand.Reader, leaf, ca, caKey.Public(), caKey)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

// selfSignedPEM is a self-signed certificate named cn, dated 2026, as a trust reference may name.
func selfSignedPEM(t *testing.T, cn string, ca bool) string {
	t.Helper()
	key, err := pki.GenerateKey("ecdsa-p256")
	if err != nil {
		t.Fatal(err)
	}
	at := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: cn}, NotBefore: at, NotAfter: at.AddDate(1, 0, 0),
		IsCA: ca, BasicConstraintsValid: true}
	if ca {
		tmpl.KeyUsage = x509.KeyUsageCertSign
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

// cert-sync stages what the live generation's version binds, with the head's current certificates, and spawns
// realize again only when that or the live generation changes.
func TestCertSyncStagesLiveBindings(t *testing.T) {
	stateDir, runtimeDir := t.TempDir(), t.TempDir()
	catalogDir := filepath.Join(t.TempDir(), "proxy")
	if err := os.MkdirAll(catalogDir, 0o755); err != nil || os.WriteFile(filepath.Join(catalogDir, "manifest.json"), []byte(certSyncManifest), 0o644) != nil {
		t.Fatal("write catalog")
	}
	catalog, err := addon.LoadCatalog(filepath.Dir(catalogDir))
	if err != nil {
		t.Fatal(err)
	}
	dir := generation.Dir(stateDir)
	container := "/run/containers/systemd/andaru-addon-proxy.container"
	live := func(version string) {
		// A certificate a settings list names, which render placed: cert-sync rewrites it, and not listC, which it did not.
		certs := "/run/andaru-addons/proxy/certs/"
		files := []generation.FileEntry{{Path: container, Mode: "0600"}}
		content := map[string][]byte{container: []byte("[Container]\n")}
		for _, name := range []string{"cert-" + listB + ".crt", "cert-" + listB + ".key", "cert-" + listB + ".pem", "cert-" + listCA + ".crt", "cert-" + listT + ".crt", "cert-" + listN + ".crt",
			"cert-" + listM + ".crt", "cert-" + listM + ".key", "cert-" + listM + ".pem"} {
			files = append(files, generation.FileEntry{Path: certs + name, Mode: "0400"})
			content[certs+name] = []byte("OLD\n")
		}
		id, err := generation.Create(dir, generation.Manifest{SavedVersion: version, Files: files}, content)
		if err != nil {
			t.Fatal(err)
		}
		raw, _ := json.Marshal(map[string]any{"confirmed": id, "lastKnownGood": nil, "pending": nil, "live": id})
		if err := os.WriteFile(filepath.Join(dir, "pointers.json"), raw, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	live("5")
	var asked []config.Version
	key := "KEY_ONE"
	caPEM, tPEM, trustedPEM := selfSignedPEM(t, "ca", true), selfSignedPEM(t, "t", false), selfSignedPEM(t, "trusted", false)
	leafPEM := issuedPEM(t, "leaf")
	upstreamPEM := trustedPEM
	bindings := func(_ context.Context, v config.Version) ([]config.CertificateConsumer, map[string]config.CertificateMaterial, error) {
		asked = append(asked, v)
		return []config.CertificateConsumer{
			{Kind: "management", CertificateID: "crt_a"},
			{Kind: "addon", AddonID: "org.andaru.proxy", Setting: "tls", CertificateID: "crt_a"},
			{Kind: "addon", AddonID: "org.andaru.proxy", Setting: "tls", CertificateID: "crt_unresolved"},
			{Kind: "addon", AddonID: "org.andaru.proxy", Setting: "frontends", CertificateID: listB},
			{Kind: "addon", AddonID: "org.andaru.proxy", Setting: "frontends", CertificateID: listC},
			{Kind: "addon", AddonID: "org.andaru.proxy", Setting: "frontends", Path: "/3/ca", CertificateID: listCA},
			{Kind: "addon", AddonID: "org.andaru.proxy", Setting: "frontends", Path: "/4/ca", CertificateID: listT},
			{Kind: "addon", AddonID: "org.andaru.proxy", Setting: "frontends", Path: "/0/ca", CertificateID: listN},
			{Kind: "addon", AddonID: "org.andaru.proxy", Setting: "frontends", Path: "/1/client", CertificateID: listM},
			{Kind: "addon", AddonID: "org.andaru.proxy", Setting: "frontends", Path: "/2/ca", CertificateID: listM},
			{Kind: "addon", AddonID: "org.andaru.proxy", Setting: "upstream", CertificateID: "crt_trusted"},
		}, map[string]config.CertificateMaterial{
			listCA:           {CertPEM: caPEM},
			listT:            {CertPEM: tPEM, Key: "TKEY\n"},
			listN:            {CertPEM: leafPEM, Key: "NKEY\n"},
			listM:            {CertPEM: leafPEM, ChainPEM: caPEM, Key: "MKEY\n"},
			"crt_trusted":    {CertPEM: upstreamPEM, ChainPEM: "CHAIN\n", Unresolved: true}, // only trusted: its key does not matter
			"crt_a":          {CertPEM: "CERT\n", ChainPEM: "CHAIN\n", Key: key},
			listB:            {CertPEM: "B\n", Key: "BKEY\n"},
			listC:            {CertPEM: "C\n", Key: "CKEY\n"},
			"crt_unresolved": {Unresolved: true},
		}, nil
	}
	var placed []generation.CertSync
	c := newCertSync(stateDir, runtimeDir, staticCatalog(catalog), bindings, func(_ context.Context, file string) error {
		info, err := os.Stat(file)
		if err != nil || info.Mode().Perm() != 0o600 {
			t.Fatalf("staged file %v %v", info, err)
		}
		raw, _ := os.ReadFile(file)
		var p generation.CertSync
		if err := json.Unmarshal(raw, &p); err != nil {
			t.Fatal(err)
		}
		placed = append(placed, p)
		return nil
	})
	if err := c.sync(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(asked) != 1 || asked[0] != "5" {
		t.Fatalf("bindings read at %v, want the live generation's version 5", asked)
	}
	if len(placed) != 1 || placed[0].Web == nil || placed[0].Web.Cert != "CERT\nCHAIN\n" || placed[0].Web.Key != key ||
		placed[0].Addons["proxy"]["web.pem"] != "CERT\nCHAIN\nKEY_ONE\n" {
		t.Fatalf("placed %+v", placed)
	}
	if got := placed[0].Addons["proxy"]; got["cert-"+listB+".crt"] != "B\n" || got["cert-"+listB+".key"] != "BKEY\n" || got["cert-"+listB+".pem"] != "B\nBKEY\n" ||
		got["cert-"+listCA+".crt"] != caPEM || got["upstream.crt"] != trustedPEM ||
		got["cert-"+listT+".crt"] != tPEM || len(got) != 7 {
		t.Fatalf("list certificate files %+v", got)
	}
	if matches, _ := filepath.Glob(filepath.Join(runtimeDir, "cert-sync-*.json")); len(matches) != 0 {
		t.Fatalf("staged payload left behind: %v", matches)
	}
	if err := c.sync(context.Background()); err != nil || len(placed) != 1 {
		t.Fatalf("unchanged sync spawned realize: %v %d", err, len(placed))
	}
	key = "KEY_TWO" // renewed in the head
	if err := c.sync(context.Background()); err != nil || len(placed) != 2 || !strings.Contains(placed[1].Web.Key, "KEY_TWO") {
		t.Fatalf("renewal not placed: %v %+v", err, placed)
	}
	live("6") // an activation places its own copies, which are replaced even when nothing else changed
	if err := c.sync(context.Background()); err != nil || len(placed) != 3 || asked[len(asked)-1] != "6" {
		t.Fatalf("activation not followed: %v %d %v", err, len(placed), asked)
	}
	if placed[2].ExpectedLive == nil || *placed[2].ExpectedLive == 0 {
		t.Fatalf("expected ExpectedLive set on payload, got %+v", placed[2])
	}
	// A top-level trust setting whose certificate is replaced by one that is not its own root keeps the old file.
	upstreamPEM, key = leafPEM, "KEY_THREE"
	if err := c.sync(context.Background()); err != nil || len(placed) != 4 {
		t.Fatalf("renewal not placed: %v %d", err, len(placed))
	}
	if got, ok := placed[3].Addons["proxy"]["upstream.crt"]; ok {
		t.Fatalf("upstream.crt rewritten with a certificate that is not its own root: %q", got)
	}
}

func TestCertSyncKeepsWebWhenDeletedInHead(t *testing.T) {
	stateDir, runtimeDir := t.TempDir(), t.TempDir()
	dir := generation.Dir(stateDir)
	id, err := generation.Create(dir, generation.Manifest{SavedVersion: "5"}, map[string][]byte{})
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(map[string]any{"confirmed": id, "lastKnownGood": nil, "pending": nil, "live": id})
	if err := os.WriteFile(filepath.Join(dir, "pointers.json"), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	bindings := func(_ context.Context, _ config.Version) ([]config.CertificateConsumer, map[string]config.CertificateMaterial, error) {
		return []config.CertificateConsumer{{Kind: "management", CertificateID: "crt_deleted"}}, map[string]config.CertificateMaterial{}, nil
	}
	var got generation.CertSync
	c := newCertSync(stateDir, runtimeDir, staticCatalog(addon.EmptyCatalog()), bindings, func(_ context.Context, file string) error {
		b, _ := os.ReadFile(file)
		return json.Unmarshal(b, &got)
	})
	if err := c.sync(context.Background()); err != nil {
		t.Fatal(err)
	}
	if !got.KeepWeb || got.Web != nil {
		t.Fatalf("expected KeepWeb=true, Web=nil when cert deleted in head; got %+v", got)
	}
	// invalidate clears c.last so the next sync re-places files even with an unchanged live generation.
	calls := 0
	c.realize = func(context.Context, string) error { calls++; return nil }
	c.invalidate()
	if err := c.sync(context.Background()); err != nil || calls != 1 {
		t.Fatalf("invalidate did not force re-sync: err=%v calls=%d", err, calls)
	}
}

// An enabled IPsec connection's certificate, and a TLS log forwarding's CA, are staged only while the live generation
// placed them.
func TestCertSyncStagesIPsecCertificates(t *testing.T) {
	stateDir, runtimeDir := t.TempDir(), t.TempDir()
	dir := generation.Dir(stateDir)
	const crt = "crt_00000001-0000-4000-8000-000000000001"
	const ca = "ca_00000001-0000-4000-8000-000000000001"
	const leafPEM = "-----BEGIN CERTIFICATE-----\nTEVBRg==\n-----END CERTIFICATE-----\n"
	const chainPEM = "-----BEGIN CERTIFICATE-----\nQ0hBSU4=\n-----END CERTIFICATE-----\n"
	caPEM := selfSignedPEM(t, "ca", true)
	// The CA is an intermediate: its root is a file of its own (#485).
	const rootPEM = "-----BEGIN CERTIFICATE-----\nUk9PVA==\n-----END CERTIFICATE-----\n"
	pem := "/run/andaru-ipsec/x509/" + crt + ".pem"
	caPath := "/run/andaru-ipsec/x509ca/" + ca + ".pem"
	live := func(files map[string][]byte) {
		var entries []generation.FileEntry
		for path := range files {
			entries = append(entries, generation.FileEntry{Path: path, Mode: "0644"})
		}
		id, err := generation.Create(dir, generation.Manifest{SavedVersion: "5", Files: entries}, files)
		if err != nil {
			t.Fatal(err)
		}
		raw, _ := json.Marshal(map[string]any{"confirmed": id, "lastKnownGood": nil, "pending": nil, "live": id})
		if err := os.WriteFile(filepath.Join(dir, "pointers.json"), raw, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	caMaterial := caPEM
	bindings := func(context.Context, config.Version) ([]config.CertificateConsumer, map[string]config.CertificateMaterial, error) {
		return []config.CertificateConsumer{
			{Kind: "ipsec", CertificateID: crt},
			{Kind: "ipsec-ca", CertificateID: ca},
			{Kind: "syslog-ca", CertificateID: ca},
		}, map[string]config.CertificateMaterial{
			crt: {CertPEM: leafPEM, ChainPEM: chainPEM, Key: "KEY"},
			ca:  {CertPEM: caMaterial, ChainPEM: rootPEM},
		}, nil
	}
	var got generation.CertSync
	c := newCertSync(stateDir, runtimeDir, staticCatalog(addon.EmptyCatalog()), bindings, func(_ context.Context, file string) error {
		b, _ := os.ReadFile(file)
		got = generation.CertSync{}
		return json.Unmarshal(b, &got)
	})
	live(map[string][]byte{})
	if err := c.sync(context.Background()); err != nil || got.IPsec != nil || got.SyslogCA != "" {
		t.Fatalf("staged for a generation without it: %+v %v", got, err)
	}
	live(map[string][]byte{pem: []byte("OLD\n"), caPath: []byte("OLDCA\n"), "/run/andaru-ipsec/x509ca/" + ca + "-chain-0.pem": []byte("OLDROOT\n"),
		"/run/andaru-syslog/ca.crt": []byte("OLDCA\n")})
	if err := c.sync(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got.IPsec["x509/"+crt+".pem"] != leafPEM ||
		got.IPsec["x509ca/"+crt+"-chain-0.pem"] != chainPEM ||
		got.IPsec["x509ca/"+ca+".pem"] != caPEM ||
		got.IPsec["x509ca/"+ca+"-chain-0.pem"] != rootPEM ||
		got.IPsec["private/"+crt+".key"] != "KEY\n" ||
		got.SyslogCA != caPEM ||
		got.Validate() != nil {
		t.Fatalf("staged %+v", got.IPsec)
	}
	// A saved CA replaced by a self-signed certificate that is no CA (#490) never reaches the live VPN's CAs before an
	// apply, which validation would refuse while the VPN names it; log forwarding may still trust it.
	caMaterial = selfSignedPEM(t, "nas", false)
	if err := c.sync(context.Background()); err != nil || got.IPsec["x509ca/"+ca+".pem"] != "" || got.SyslogCA != caMaterial {
		t.Fatalf("staged a trust anchor as an IPsec CA: %+v %v", got, err)
	}
	caMaterial = caPEM
	// A leaf's or a CA's chain of another length than the live generation's is staged whole, and the realizer removes
	// the chain files beyond it (#507): it grows from none, and shrinks from two.
	const midPEM = "-----BEGIN CERTIFICATE-----\nTUlE\n-----END CERTIFICATE-----\n"
	for _, applied := range []map[string][]byte{
		{pem: []byte("OLD\n"), caPath: []byte("OLDCA\n")},
		{pem: []byte("OLD\n"), "/run/andaru-ipsec/x509ca/" + crt + "-chain-0.pem": []byte("OLD0\n"), "/run/andaru-ipsec/x509ca/" + crt + "-chain-1.pem": []byte("OLD1\n"),
			caPath: []byte("OLDCA\n"), "/run/andaru-ipsec/x509ca/" + ca + "-chain-0.pem": []byte("OLDMID\n"), "/run/andaru-ipsec/x509ca/" + ca + "-chain-1.pem": []byte("OLDROOT\n")},
	} {
		live(applied)
		if err := c.sync(context.Background()); err != nil {
			t.Fatal(err)
		}
		if len(got.IPsec) != 5 || got.IPsec["x509ca/"+crt+"-chain-0.pem"] != chainPEM || got.IPsec["x509ca/"+ca+"-chain-0.pem"] != rootPEM {
			t.Fatalf("staged %+v for a generation of %d files", got.IPsec, len(applied))
		}
	}
	chain := chainPEM + midPEM
	c.bindings = func(context.Context, config.Version) ([]config.CertificateConsumer, map[string]config.CertificateMaterial, error) {
		return []config.CertificateConsumer{{Kind: "ipsec", CertificateID: crt}, {Kind: "ipsec-ca", CertificateID: ca}},
			map[string]config.CertificateMaterial{crt: {CertPEM: leafPEM, ChainPEM: chain, Key: "KEY"}, ca: {CertPEM: caPEM, ChainPEM: midPEM + rootPEM}}, nil
	}
	live(map[string][]byte{pem: []byte("OLD\n"), caPath: []byte("OLDCA\n")})
	if err := c.sync(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(got.IPsec) != 7 || got.IPsec["x509ca/"+crt+"-chain-1.pem"] != midPEM || got.IPsec["x509ca/"+ca+"-chain-0.pem"] != midPEM ||
		got.IPsec["x509ca/"+ca+"-chain-1.pem"] != rootPEM || got.Validate() != nil {
		t.Fatalf("staged %+v for a chain that grew to two", got.IPsec)
	}
}

// An enabled OpenVPN instance's CA, certificate and key are staged for its interface only while the live generation
// placed them, in the form render gives them.
func TestCertSyncStagesOpenVPNCertificates(t *testing.T) {
	stateDir, runtimeDir := t.TempDir(), t.TempDir()
	dir := generation.Dir(stateDir)
	const crt = "crt_00000001-0000-4000-8000-000000000001"
	const ca = "ca_00000001-0000-4000-8000-000000000001"
	const inter = "ca_00000002-0000-4000-8000-000000000002"
	interPEM := selfSignedPEM(t, "inter", true)
	const leafPEM = "-----BEGIN CERTIFICATE-----\nTEVBRg==\n-----END CERTIFICATE-----\n"
	const chainPEM = "-----BEGIN CERTIFICATE-----\nQ0hBSU4=\n-----END CERTIFICATE-----\n"
	caPEM := selfSignedPEM(t, "ca", true)
	live := func(paths ...string) {
		files := map[string][]byte{}
		var entries []generation.FileEntry
		for _, path := range paths {
			files[path] = []byte("OLD\n")
			mode := "0644"
			if strings.HasSuffix(path, ".key") {
				mode = "0400"
			}
			entries = append(entries, generation.FileEntry{Path: path, Mode: mode})
		}
		id, err := generation.Create(dir, generation.Manifest{SavedVersion: "5", Files: entries}, files)
		if err != nil {
			t.Fatal(err)
		}
		raw, _ := json.Marshal(map[string]any{"confirmed": id, "lastKnownGood": nil, "pending": nil, "live": id})
		if err := os.WriteFile(filepath.Join(dir, "pointers.json"), raw, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	caMaterial := caPEM
	bindings := func(context.Context, config.Version) ([]config.CertificateConsumer, map[string]config.CertificateMaterial, error) {
		return []config.CertificateConsumer{
			{Kind: "openvpn", CertificateID: crt, Ifname: "ovpn0"},
			{Kind: "openvpn-ca", CertificateID: ca, Ifname: "ovpn0"},
			{Kind: "openvpn-ca", CertificateID: inter, Ifname: "ovpn1", Applied: interPEM, Pinned: true},
			{Kind: "openvpn-ca", CertificateID: inter, Ifname: "ovpn2", Applied: "OLD", Pinned: true},
			// A root that replaced a pinned intermediate under its ID waits for the apply that drops the pin.
			{Kind: "openvpn-ca", CertificateID: ca, Ifname: "ovpn3", Applied: interPEM, Pinned: true},
		}, map[string]config.CertificateMaterial{
			crt:   {CertPEM: leafPEM, ChainPEM: chainPEM, Key: "KEY"},
			ca:    {CertPEM: caMaterial},
			inter: {CertPEM: interPEM, ChainPEM: caPEM},
		}, nil
	}
	var got generation.CertSync
	c := newCertSync(stateDir, runtimeDir, staticCatalog(addon.EmptyCatalog()), bindings, func(_ context.Context, file string) error {
		b, _ := os.ReadFile(file)
		got = generation.CertSync{}
		return json.Unmarshal(b, &got)
	})
	live()
	if err := c.sync(context.Background()); err != nil || got.OpenVPN != nil {
		t.Fatalf("staged for a generation without it: %+v %v", got, err)
	}
	live("/run/andaru-openvpn/ovpn0/ca.crt", "/run/andaru-openvpn/ovpn0/cert.crt", "/run/andaru-openvpn/ovpn0/cert.key", "/run/andaru-openvpn/ovpn1/ca.crt", "/run/andaru-openvpn/ovpn2/ca.crt", "/run/andaru-openvpn/ovpn3/ca.crt")
	if err := c.sync(context.Background()); err != nil {
		t.Fatal(err)
	}
	files := got.OpenVPN["ovpn0"]
	// openvpn.conf pins an intermediate's fingerprint, which only an apply rewrites: its chain is staged while the
	// intermediate is the one applied, as when its root is renewed, and otherwise waits for an apply.
	if files["cert.crt"] != leafPEM+chainPEM || files["cert.key"] != "KEY\n" || files["ca.crt"] != caPEM || got.OpenVPN["ovpn1"]["ca.crt"] != interPEM+caPEM ||
		got.OpenVPN["ovpn2"] != nil || got.OpenVPN["ovpn3"] != nil || got.Validate() != nil {
		t.Fatalf("staged %+v", got.OpenVPN)
	}
	caMaterial = selfSignedPEM(t, "nas", false)
	if err := c.sync(context.Background()); err != nil || got.OpenVPN["ovpn0"]["ca.crt"] != "" {
		t.Fatalf("staged a trust anchor as an OpenVPN CA: %+v %v", got.OpenVPN, err)
	}
}

// The metrics listener's certificate and key are staged only while the live generation serves it over HTTPS.
func TestCertSyncStagesMetricsCertificate(t *testing.T) {
	stateDir, runtimeDir := t.TempDir(), t.TempDir()
	dir := generation.Dir(stateDir)
	const crt = "crt_00000001-0000-4000-8000-000000000001"
	const leafPEM = "-----BEGIN CERTIFICATE-----\nTEVBRg==\n-----END CERTIFICATE-----\n"
	live := func(paths ...string) {
		var entries []generation.FileEntry
		files := map[string][]byte{}
		for _, path := range paths {
			files[path] = []byte("OLD\n")
			entries = append(entries, generation.FileEntry{Path: path, Mode: "0644"})
		}
		id, err := generation.Create(dir, generation.Manifest{SavedVersion: "5", Files: entries}, files)
		if err != nil {
			t.Fatal(err)
		}
		raw, _ := json.Marshal(map[string]any{"confirmed": id, "lastKnownGood": nil, "pending": nil, "live": id})
		if err := os.WriteFile(filepath.Join(dir, "pointers.json"), raw, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	bindings := func(context.Context, config.Version) ([]config.CertificateConsumer, map[string]config.CertificateMaterial, error) {
		return []config.CertificateConsumer{{Kind: "metrics", CertificateID: crt}},
			map[string]config.CertificateMaterial{crt: {CertPEM: leafPEM, Key: "KEY"}}, nil
	}
	var got generation.CertSync
	c := newCertSync(stateDir, runtimeDir, staticCatalog(addon.EmptyCatalog()), bindings, func(_ context.Context, file string) error {
		b, _ := os.ReadFile(file)
		got = generation.CertSync{}
		return json.Unmarshal(b, &got)
	})
	live()
	if err := c.sync(context.Background()); err != nil || got.Metrics != nil {
		t.Fatalf("staged for a generation without it: %+v %v", got, err)
	}
	live("/run/andaru-metrics/listener/metrics.crt")
	if err := c.sync(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got.Metrics == nil || got.Metrics.Cert != leafPEM || got.Metrics.Key != "KEY\n" || got.Validate() != nil {
		t.Fatalf("staged %+v", got.Metrics)
	}
}

// A cert-sync the engine gave up on keeps running in its unit, and must not place its older payload after a newer
// one: the next run is refused while it runs, and retried once it has ended, with the payload as it is then.
func TestCertSyncNeverPlacesAnOlderPayloadLast(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		stateDir := t.TempDir()
		seedLiveFiles(t, stateDir, 1, "5", nil)
		var keyMu sync.Mutex
		key := "OLD"
		setKey := func(k string) { keyMu.Lock(); key = k; keyMu.Unlock() }
		bindings := func(context.Context, config.Version) ([]config.CertificateConsumer, map[string]config.CertificateMaterial, error) {
			keyMu.Lock()
			defer keyMu.Unlock()
			return []config.CertificateConsumer{{Kind: "management", CertificateID: "crt_a"}}, map[string]config.CertificateMaterial{"crt_a": {CertPEM: "CERT\n", Key: key}}, nil
		}
		// systemd, as systemd-run --wait sees it: a unit outlives the client the engine kills, and a second start of a
		// unit still loaded fails. The first run reads its payload, then waits (for the generations lock) until released.
		var mu sync.Mutex
		active := map[string]bool{}
		var placed []string
		refused, runs := 0, 0
		release := make(chan struct{})
		runner := systemdRunner{exec: func(ctx context.Context, _ string, args ...string) error {
			i := slices.IndexFunc(args, func(a string) bool { return strings.HasPrefix(a, "--unit=") })
			if i < 0 {
				t.Errorf("no --unit= in %q", args)
				return errors.New("no unit")
			}
			unit := args[i]
			mu.Lock()
			if active[unit] {
				refused++
				mu.Unlock()
				return errors.New("unit already loaded")
			}
			active[unit] = true
			runs++
			first := runs == 1
			mu.Unlock()
			var p generation.CertSync
			if b, err := os.ReadFile(args[len(args)-1]); err != nil || json.Unmarshal(b, &p) != nil || p.Web == nil {
				t.Errorf("staged payload unreadable: %v %+v", err, p)
				p.Web = &generation.CertPair{}
			}
			done := make(chan struct{})
			go func() {
				defer close(done)
				if first {
					<-release
				}
				mu.Lock()
				placed = append(placed, p.Web.Key)
				delete(active, unit)
				mu.Unlock()
			}()
			select {
			case <-done:
				return nil
			case <-ctx.Done():
				return ctx.Err()
			}
		}}
		c := newCertSync(stateDir, t.TempDir(), staticCatalog(addon.EmptyCatalog()), bindings, func(ctx context.Context, file string) error {
			return runner.Realize(ctx, "cert-sync", 0, file)
		})
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		go c.run(ctx, false)
		c.nudge()
		synctest.Wait()
		time.Sleep(certSyncTimeout) // the engine gives up on the first run, which goes on
		synctest.Wait()
		setKey("NEW") // renewed, as a save nudges
		c.nudge()
		synctest.Wait()
		mu.Lock()
		if refused == 0 || runs != 1 {
			t.Errorf("a second cert-sync ran beside the first: runs=%d refused=%d", runs, refused)
		}
		mu.Unlock()
		// Renewed again while refused: the retry stages the payload as it is then, not the one it was refused.
		setKey("NEWER")
		close(release)
		synctest.Wait()
		time.Sleep(certSyncRetryDelay) // the engine retries the refused run
		synctest.Wait()
		mu.Lock()
		defer mu.Unlock()
		if !slices.Equal(placed, []string{"OLD", "NEWER"}) {
			t.Fatalf("placed %q, want the newest payload last", placed)
		}
	})
}

func TestCertSyncStagesDNSCertificate(t *testing.T) {
	const crt = "crt_00000001-0000-4000-8000-000000000001"
	stateDir, runtimeDir := t.TempDir(), t.TempDir()
	dir := generation.Dir(stateDir)
	live := func(files map[string][]byte) {
		var entries []generation.FileEntry
		for path := range files {
			entries = append(entries, generation.FileEntry{Path: path, Mode: "0640"})
		}
		id, err := generation.Create(dir, generation.Manifest{SavedVersion: "5", Files: entries}, files)
		if err != nil {
			t.Fatal(err)
		}
		raw, _ := json.Marshal(map[string]any{"confirmed": id, "lastKnownGood": nil, "pending": nil, "live": id})
		if err := os.WriteFile(filepath.Join(dir, "pointers.json"), raw, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	leaf := func(name string, until int) string {
		key, err := pki.GenerateKey("ecdsa-p256")
		if err != nil {
			t.Fatal(err)
		}
		tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: []string{name}, NotBefore: time.Date(2000, 1, 1, 0, 0, 0, 0, time.UTC), NotAfter: time.Date(until, 1, 1, 0, 0, 0, 0, time.UTC)}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
		if err != nil {
			t.Fatal(err)
		}
		return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	}
	var head string
	bindings := func(context.Context, config.Version) ([]config.CertificateConsumer, map[string]config.CertificateMaterial, error) {
		return []config.CertificateConsumer{{Kind: "dns", CertificateID: crt, Name: "dns.example.com"}},
			map[string]config.CertificateMaterial{crt: {CertPEM: head, ChainPEM: "CHAIN", Key: "KEY"}}, nil
	}
	var got generation.CertSync
	c := newCertSync(stateDir, runtimeDir, staticCatalog(addon.EmptyCatalog()), bindings, func(_ context.Context, file string) error {
		b, _ := os.ReadFile(file)
		got = generation.CertSync{}
		return json.Unmarshal(b, &got)
	})
	good := leaf("dns.example.com", 9999)
	with := map[string][]byte{pfblockerng.DNSCertificateFile: []byte("OLD\n")}
	for _, step := range []struct {
		what  string
		files map[string][]byte
		head  string
		want  string
	}{
		{"a generation without encrypted DNS", nil, good, ""},
		{"a renewal", with, good, good + "CHAIN\nKEY\n"},
		{"an ended certificate", with, leaf("dns.example.com", 2001), ""},
		{"a certificate for another name", with, leaf("other.example.com", 9999), ""},
	} {
		live(step.files)
		head = step.head
		if err := c.sync(context.Background()); err != nil || got.DNS != step.want {
			t.Errorf("%s: staged %q %v", step.what, got.DNS, err)
		}
	}
}
