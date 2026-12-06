package render

import (
	"crypto"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/andaru-project/andaru/internal/addon"
	"github.com/andaru-project/andaru/internal/host"
	"github.com/andaru-project/andaru/internal/pki"
	"github.com/andaru-project/andaru/internal/secret"
)

const renderTrustManifest = `{
  "manifestVersion": 1, "description": "Test add-on.", "id": "org.andaru.tailscale", "slug": "tailscale", "name": "Shipper", "version": "1.0.0",
  "application": { "name": "Shipper", "version": "1.0.0" },
  "requires": [{ "name": "andaru.extension-api", "version": ">=1.0.0 <2.0.0" }],
  "permissions": [{ "name": "view", "title": "View" }],
  "runtime": { "image": "` + renderTestTailscaleDigest + `", "imageTag": "v1", "network": "host" },
  "properties": [
    { "name": "upstream", "type": "certificate-reference", "format": "trust", "title": "Upstream CA",
      "binding": { "type": "certificate", "name": "upstream", "certEnv": "UPSTREAM_CA" } },
    { "name": "destinations", "type": "object-list", "title": "Destinations", "key": "name",
      "binding": { "type": "file", "name": "destinations", "format": "json" },
      "items": [
        { "name": "name", "type": "string", "required": true, "title": "Name" },
        { "name": "ca", "type": "certificate-reference", "format": "trust", "title": "CA" },
        { "name": "client", "type": "certificate-reference", "title": "Client certificate" },
        { "name": "password", "type": "secret-reference", "title": "Password" }
      ] }
  ]
}`

const (
	trustCAID   = "ca_6c1f5d0e-2b3a-4c5d-8e9f-0a1b2c3d4e5f"
	trustCertID = "crt_6c1f5d0e-2b3a-4c5d-8e9f-0a1b2c3d4e5f"
	// subCAID is an intermediate CA: no OpenSSL client trusts a chain through it alone.
	subCAID = "ca_6c1f5d0e-2b3a-4c5d-8e9f-0a1b2c3d4e50"
)

// rootCA and subCA are a root CA's PEM and an intermediate's that it issued, dated 2026.
var rootCA, subCA = func() (string, string) {
	at := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	ca := func(cn string, parent *x509.Certificate, parentKey crypto.Signer) (*x509.Certificate, crypto.Signer, string) {
		key, err := pki.GenerateKey("ecdsa-p256")
		if err != nil {
			panic(err)
		}
		tmpl := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: cn}, NotBefore: at, NotAfter: at.AddDate(2, 0, 0),
			IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
		if parent == nil {
			parent, parentKey = tmpl, key
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, key.Public(), parentKey)
		if err != nil {
			panic(err)
		}
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			panic(err)
		}
		return cert, key, string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	}
	root, key, rootPEM := ca("root", nil, nil)
	_, _, subPEM := ca("sub", root, key)
	return rootPEM, subPEM
}()

// selfSigned is a self-signed leaf certificate's PEM, which a trust reference may name.
var selfSigned = func() string {
	key, err := pki.GenerateKey("ecdsa-p256")
	if err != nil {
		panic(err)
	}
	at := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "self"}, NotBefore: at, NotAfter: at.AddDate(1, 0, 0)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		panic(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}()

// notRootID is a certificate whose chain does not end at its root, which only a keyed reference may name.
const notRootID = "crt_6c1f5d0e-2b3a-4c5d-8e9f-0a1b2c3d4e50"

// leafKey is the certificate's key, as an apply reads it.
var leafKey = map[string]secret.SecretValue{trustCertID: "LEAF_KEY\n"}

// renderTrust renders the shipper with settings, its secrets' values by stored name and the certificates' keys.
func renderTrust(t *testing.T, settings string, secrets map[string]string, keys map[string]secret.SecretValue) (Result, map[string]File) {
	t.Helper()
	cat := testAddonCatalog(t, renderTrustManifest)
	selfSignedJSON, _ := json.Marshal(selfSigned)
	rootJSON, _ := json.Marshal(rootCA)
	subJSON, _ := json.Marshal(subCA)
	facts := allFacts
	facts.PodmanTool = true
	facts.StagedImages = []string{addon.StagedKey("tailscale", "user", renderTestTailscaleDigest)}
	facts.AddonUsers = map[string]addon.User{"tailscale": {UID: 901, GID: 901, SubUID: 1000000, SubGID: 1000000}}
	res, err := Network(Input{
		Declaration: json.RawMessage(`{
			"links": [{"id":"lnk_lan","kind":"ethernet","mtu":1500,"enabled":true,"permanentMac":"02:00:00:00:00:01"}],
			"segments": [{"id":"seg_lan","link":"lnk_lan","zone":"zon_lan","addressing":{"ipv4":{"mode":"static","addresses":["10.0.0.1/24"]},"ipv6":{"mode":"none"}}}],
			"zones": [{"id":"zon_lan"}],
			"management": {"segment":"seg_lan"},
			"pki": {"cas": [{"id":"` + trustCAID + `","certPem":` + string(rootJSON) + `}, {"id":"` + subCAID + `","certPem":` + string(subJSON) + `}],
				"certificates": [{"id":"` + trustCertID + `","certPem":` + string(selfSignedJSON) + `,"chainPem":"ROOT\n"},
					{"id":"` + notRootID + `","certPem":"LEAF\n","chainPem":"ROOT\n"}]},
			"addons": [{"id": "org.andaru.tailscale", "enabled": true, "settings": ` + settings + `}]
		}`),
		AddonSecrets:    map[string]map[string]string{"org.andaru.tailscale": secrets},
		CertificateKeys: keys,
		Catalog:         cat,
		Links:           []host.LinkStatus{{IfIndex: 2, Name: "enp1s0", LinkType: "ether", LinkAddress: "02:00:00:00:00:01", PermanentAddress: "02:00:00:00:00:01"}},
		Facts:           facts,
	})
	if err != nil {
		t.Fatal(err)
	}
	byPath := map[string]File{}
	for _, f := range res.Files {
		byPath[f.Path] = f
	}
	return res, byPath
}

const (
	shipperCerts   = "/run/andaru-addons/tailscale/certs/"
	shipperSecrets = "/run/andaru-addons/tailscale/secrets/"
	shipperList    = "/run/andaru-addons/tailscale/settings/destinations.json"
)

// A trust reference places the certificate, never its chain or a key: a CA at the top level, and a CA or a
// certificate in a list's rows, unless another reference to it needs its key. A root's files never carry its chain.
func TestRenderAddonTrustCertificates(t *testing.T) {
	res, files := renderTrust(t, `{"upstream": "`+trustCAID+`", "destinations": [
		{"name": "a", "ca": "`+trustCAID+`"},
		{"name": "b", "ca": "`+trustCertID+`", "client": "`+trustCertID+`"}]}`, nil, leafKey)
	if !res.Realizable {
		t.Fatalf("findings %+v", res.Findings)
	}
	for path, want := range map[string]string{
		shipperCerts + "upstream.crt":                 rootCA,
		shipperCerts + "cert-" + trustCAID + ".crt":   rootCA,
		shipperCerts + "cert-" + trustCertID + ".crt": selfSigned,
		shipperCerts + "cert-" + trustCertID + ".pem": selfSigned + "LEAF_KEY\n",
		shipperCerts + "cert-" + trustCertID + ".key": "LEAF_KEY\n",
	} {
		if f, ok := files[path]; !ok || !f.Secret || f.Mode != "0400" || f.Real() != want {
			t.Fatalf("%s = %+v (real %q)", path, f, f.Real())
		}
	}
	for _, path := range []string{shipperCerts + "upstream.key", shipperCerts + "upstream.pem", shipperCerts + "cert-" + trustCAID + ".key", shipperCerts + "cert-" + trustCAID + ".pem"} {
		if _, ok := files[path]; ok {
			t.Fatalf("%s placed for a trusted certificate", path)
		}
	}
	env := files["/run/andaru-addons/tailscale/andaru-addon-tailscale.env"].Content
	if !strings.Contains(env, "ANDARU_CERT_UPSTREAM_CERT=/run/andaru/certs/upstream.crt\n") || !strings.Contains(env, "UPSTREAM_CA=/run/andaru/certs/upstream.crt\n") || strings.Contains(env, "UPSTREAM_KEY") {
		t.Fatalf("env:\n%s", env)
	}
	leaf := "/run/andaru/certs/cert-" + trustCertID
	want := `[{"ca":{"cert":"/run/andaru/certs/cert-` + trustCAID + `.crt","id":"` + trustCAID + `"},"name":"a"},` +
		`{"ca":{"cert":"` + leaf + `.crt","id":"` + trustCertID + `"},"client":{"bundle":"` + leaf + `.pem","cert":"` + leaf + `.crt","id":"` + trustCertID + `","key":"` + leaf + `.key"},"name":"b"}]` + "\n"
	if got := files[shipperList].Real(); got != want {
		t.Fatalf("list\n%s\nwant\n%s", got, want)
	}
	// A trust binding places the certificate alone, though its saved chain holds another certificate.
	res, files = renderTrust(t, `{"upstream": "`+trustCertID+`"}`, nil, nil)
	if got := files[shipperCerts+"upstream.crt"].Real(); !res.Realizable || got != selfSigned {
		t.Fatalf("upstream.crt = %q, findings %+v", got, res.Findings)
	}
	// A trusted certificate whose key is not restored is placed all the same.
	res, files = renderTrust(t, `{"destinations": [{"name": "a", "ca": "`+trustCertID+`"}]}`, nil, nil)
	_, crt := files[shipperCerts+"cert-"+trustCertID+".crt"]
	_, key := files[shipperCerts+"cert-"+trustCertID+".key"]
	if !res.Realizable || !crt || key {
		t.Fatalf("crt %v, key %v, findings %+v", crt, key, res.Findings)
	}
	// A certificate that is not its own root is not trusted, though a keyed reference may name it.
	res, _ = renderTrust(t, `{"destinations": [{"name": "a", "ca": "`+notRootID+`"}]}`, nil, nil)
	if res.Realizable || len(res.Findings) != 1 || res.Findings[0].Path != "/addons/0/settings/destinations/0/ca" || res.Findings[0].Key != "addon.settings.trustCertificateNotRoot" {
		t.Fatalf("findings %+v, want the certificate refused", res.Findings)
	}
	// Nor is an intermediate CA.
	res, _ = renderTrust(t, `{"upstream": "`+subCAID+`"}`, nil, nil)
	if res.Realizable || len(res.Findings) != 1 || res.Findings[0].Path != "/addons/0/settings/upstream" || res.Findings[0].Key != "addon.settings.trustCertificateNotRoot" {
		t.Fatalf("findings %+v, want the intermediate CA refused", res.Findings)
	}
	// Named with its key too, it needs the key.
	if res, _ := renderTrust(t, `{"destinations": [{"name": "a", "ca": "`+trustCertID+`", "client": "`+trustCertID+`"}]}`, nil, nil); res.Realizable {
		t.Fatal("a keyed reference rendered without its key")
	}
}

// Each row's secret is placed in a file named after its stored name, which the row holds: reordering or removing other
// rows never moves a secret to another row. An unresolved one is refused at its row.
func TestRenderAddonListSecrets(t *testing.T) {
	secrets := map[string]string{"password_aaaaaaaaaaaa": "alpha-pass", "password_bbbbbbbbbbbb": "bravo-pass"}
	fileOf := func(name string) string { return "/run/andaru/secrets/andaru-addon-tailscale-item-" + name + ".secret" }
	row := func(name, secret string) string {
		// As an apply reads it: the read view's fields, which render drops.
		return `{"name": "` + name + `", "password": {"secret": "` + secret + `", "isSet": true, "updatedAt": "2026-12-01T00:00:00Z", "version": "3"}}`
	}
	for _, tc := range []struct {
		name, rows, want string
		files            map[string]string
	}{
		{"both", row("a", "password_aaaaaaaaaaaa") + "," + row("b", "password_bbbbbbbbbbbb"),
			`[{"name":"a","password":{"file":"` + fileOf("password_aaaaaaaaaaaa") + `"}},{"name":"b","password":{"file":"` + fileOf("password_bbbbbbbbbbbb") + `"}}]`,
			map[string]string{"password_aaaaaaaaaaaa": "alpha-pass", "password_bbbbbbbbbbbb": "bravo-pass"}},
		{"reordered", row("b", "password_bbbbbbbbbbbb") + "," + row("a", "password_aaaaaaaaaaaa"),
			`[{"name":"b","password":{"file":"` + fileOf("password_bbbbbbbbbbbb") + `"}},{"name":"a","password":{"file":"` + fileOf("password_aaaaaaaaaaaa") + `"}}]`,
			map[string]string{"password_aaaaaaaaaaaa": "alpha-pass", "password_bbbbbbbbbbbb": "bravo-pass"}},
		{"first removed", row("b", "password_bbbbbbbbbbbb"),
			`[{"name":"b","password":{"file":"` + fileOf("password_bbbbbbbbbbbb") + `"}}]`,
			map[string]string{"password_bbbbbbbbbbbb": "bravo-pass"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			res, files := renderTrust(t, `{"destinations": [`+tc.rows+`]}`, secrets, nil)
			if !res.Realizable {
				t.Fatalf("findings %+v", res.Findings)
			}
			if got := files[shipperList].Real(); got != tc.want+"\n" {
				t.Fatalf("list\n%s\nwant\n%s", got, tc.want)
			}
			placed := 0
			for path, f := range files {
				if !strings.HasPrefix(path, shipperSecrets) {
					continue
				}
				placed++
				name := strings.TrimSuffix(strings.TrimPrefix(path, shipperSecrets+"andaru-addon-tailscale-item-"), ".secret")
				if f.Real() != tc.files[name] || f.Mode != "0400" || !f.Secret || strings.Contains(f.Content, "pass") {
					t.Fatalf("%s = %+v (real %q)", path, f, f.Real())
				}
			}
			if placed != len(tc.files) {
				t.Fatalf("%d secrets placed, want %d", placed, len(tc.files))
			}
			if !strings.Contains(files["/run/systemd/system/andaru-addon-tailscale.service"].Content, "/run/andaru-addons/tailscale/secrets:/run/andaru/secrets:ro,Z,U") {
				t.Fatal("secrets directory not mounted")
			}
		})
	}
	for name, rows := range map[string]string{
		"unresolved": `{"name": "a"}, {"name": "b", "password": {"secret": "password_bbbbbbbbbbbb", "unresolved": true}}`,
		"missing":    `{"name": "a"}, {"name": "b", "password": {"secret": "password_cccccccccccc"}}`,
	} {
		t.Run(name, func(t *testing.T) {
			res, _ := renderTrust(t, `{"destinations": [`+rows+`]}`, secrets, nil)
			if res.Realizable || len(res.Findings) != 1 || res.Findings[0].Code != "SECRET_UNRESOLVED" || res.Findings[0].Path != "/addons/0/settings/destinations/1/password" {
				t.Fatalf("findings %+v", res.Findings)
			}
		})
	}
}
