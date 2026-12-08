package render

import (
	"crypto"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"maps"
	"math/big"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/andaru-project/andaru/internal/pki"
	"github.com/andaru-project/andaru/internal/secret"
)

// Secrets are only in Real: keys, tls-crypt keys and passwords are redacted in the preview and reach no other file.
func TestOpenVPNSecretsRedacted(t *testing.T) {
	in := fixture(t, "openvpn")
	result := render(t, in)
	for _, f := range result.Files {
		if strings.Contains(f.Content, string(in.Secrets["OVPN_HQ"])) || strings.Contains(f.Content, "PRIVATE KEY") || strings.Contains(f.Content, "Static key") {
			t.Fatalf("%s shows a secret:\n%s", f.Path, f.Content)
		}
	}
	for _, path := range []string{"/run/andaru-openvpn/ovpn0/cert.key", "/run/andaru-openvpn/ovpn0/tls-crypt.key", "/run/andaru-openvpn/ovpn1/auth.txt"} {
		if f := fileEnding(t, result, path); !f.Secret || f.Mode != "0400" || strings.Contains(f.Real(), redacted) {
			t.Fatalf("%s: %+v", path, f)
		}
	}
	if auth := fileEnding(t, result, "/run/andaru-openvpn/ovpn1/auth.txt"); auth.Real() != "branch\nhq-pw\n" {
		t.Fatalf("auth.txt: %q", auth.Real())
	}
	if hasFile(result, "andaru-openvpn-ovpn2.service") || hasFile(result, "/run/andaru-openvpn/ovpn2/openvpn.conf") || strings.Contains(golden(result), "1195") {
		t.Fatal("a disabled instance rendered")
	}
}

// A client accepts only the server whose certificate has the common name it expects (#505), quoted as OpenVPN reads it.
func TestOpenVPNClientPinsServerName(t *testing.T) {
	in := change(t, fixture(t, "openvpn"), func(d map[string]any) {
		item(d["vpn"].(map[string]any), "openvpn", 1)["serverName"] = `hq "main" \ vpn`
	})
	r := render(t, in)
	if conf := fileEnding(t, r, "/run/andaru-openvpn/ovpn1/openvpn.conf").Content; !strings.Contains(conf, "\nverify-x509-name \"hq \\\"main\\\" \\\\ vpn\" name\n") {
		t.Fatalf("no name pin:\n%s", conf)
	}
	if conf := fileEnding(t, r, "/run/andaru-openvpn/ovpn0/openvpn.conf").Content; strings.Contains(conf, "verify-x509-name") {
		t.Fatalf("a server pins a name:\n%s", conf)
	}
}

func TestOpenVPNFindings(t *testing.T) {
	missing := fixture(t, "openvpn")
	delete(missing.Secrets, "OVPN_HQ")
	delete(missing.Secrets, "pki_tck_1")
	missing.CertificateKeys = nil
	r := render(t, missing)
	for _, path := range []string{"/vpn/openvpn/0/certId", "/vpn/openvpn/0/tlsCryptKeyId", "/vpn/openvpn/1/passwordRef"} {
		if r.Realizable || !hasFinding(r, "error", "SECRET_UNAVAILABLE", path) {
			t.Fatalf("missing %s: %+v", path, r.Findings)
		}
	}
	taken := fixture(t, "openvpn")
	taken.Links = append(taken.Links, links(observed{Name: "ovpn0", Kind: "dummy"})...)
	r = render(t, taken)
	if r.Realizable || !hasFinding(r, "error", "NAME_COLLISION", "/vpn/openvpn/0/ifname") || hasFile(r, "andaru-openvpn-ovpn0.service") {
		t.Fatalf("name taken: %+v", r.Findings)
	}
	if nft := fileEnding(t, r, nftPath).Content; strings.Contains(nft, `"ovpn0"`) || strings.Contains(nft, "dport 1194") {
		t.Fatal("an instance whose interface is taken is in the filter")
	}
	// OpenVPN's own interface, a tun device or with DCO an ovpn one, is not a collision.
	for _, kind := range []string{"tun", "ovpn"} {
		own := fixture(t, "openvpn")
		own.Links = append(own.Links, links(observed{Name: "ovpn0", Kind: kind})...)
		if r := render(t, own); !r.Realizable {
			t.Fatalf("own %s interface: %+v", kind, r.Findings)
		}
	}
	unfiltered := change(t, fixture(t, "openvpn"), func(d map[string]any) { delete(d, "management"); d["nat"] = map[string]any{}; d["rules"] = []any{} })
	if r := render(t, unfiltered); r.Realizable || !hasFinding(r, "error", "MANAGEMENT_REQUIRED", "/management") {
		t.Fatalf("without the filter: %+v", r.Findings)
	}
}

func TestOpenVPNListeners(t *testing.T) {
	r := render(t, change(t, fixture(t, "openvpn"), func(d map[string]any) {
		server := d["vpn"].(map[string]any)["openvpn"].([]any)[0].(map[string]any)
		server["allowListenSegments"] = []any{"seg_00000002-0000-4000-8000-000000000002"}
		client := d["vpn"].(map[string]any)["openvpn"].([]any)[1].(map[string]any)
		client["uplinkNat"] = false
	}))
	nft := fileEnding(t, r, nftPath).Content
	if !strings.Contains(nft, `iifname { "ens19" } udp dport 1194 accept`) || strings.Contains(nft, "@uplinks udp dport 1194") {
		t.Fatalf("listen segments:\n%s", nft)
	}
	if strings.Contains(nft, `elements = { "ens18", "ovpn1" }`) {
		t.Fatal("a client without uplinkNat is an uplink")
	}
	closed := render(t, change(t, fixture(t, "openvpn"), func(d map[string]any) {
		d["vpn"].(map[string]any)["openvpn"].([]any)[0].(map[string]any)["allowListenPort"] = false
	}))
	if strings.Contains(fileEnding(t, closed, nftPath).Content, "dport 1194") {
		t.Fatal("allowListenPort false opens the port")
	}
}

// testSerial numbers the certificates testCertificate makes, so a CRL can tell them apart.
var testSerial atomic.Int64

// testCertificate is a CA certificate, or with usage a leaf, that parent issued or that is self-signed. Its dates are
// fixed, and wide enough for a real OpenVPN to accept it whenever a test runs.
func testCertificate(t *testing.T, cn string, parent *pki.Issued, usage x509.ExtKeyUsage) pki.Issued {
	t.Helper()
	key, err := pki.GenerateKey("ecdsa-p256")
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(testSerial.Add(1)), Subject: pkix.Name{CommonName: cn}, BasicConstraintsValid: true,
		NotBefore: time.Date(2000, 1, 1, 0, 0, 0, 0, time.UTC), NotAfter: time.Date(9999, 12, 31, 0, 0, 0, 0, time.UTC)}
	if usage == 0 {
		tmpl.IsCA, tmpl.KeyUsage = true, x509.KeyUsageCertSign|x509.KeyUsageCRLSign
	} else {
		tmpl.KeyUsage, tmpl.ExtKeyUsage = x509.KeyUsageDigitalSignature, []x509.ExtKeyUsage{usage}
	}
	issuer, signer := tmpl, crypto.Signer(key)
	if parent != nil {
		p, err := pki.ParseIssuer(parent.CertPEM, parent.KeyPEM)
		if err != nil {
			t.Fatal(err)
		}
		issuer, signer = p.Cert, p.Key
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, issuer, key.Public(), signer)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return pki.Issued{CertPEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), KeyPEM: secret.SecretValue(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}))}
}

const (
	rootCAID  = "ca_00000001-0000-4000-8000-000000000001"
	interCAID = "ca_00000002-0000-4000-8000-000000000002"
)

// twoLevelPKI makes the fixture's CAs a root and an intermediate under it, whose parentCaId is parent.
func twoLevelPKI(t *testing.T, in Input, parent string) (Input, pki.Issued, pki.Issued) {
	root := testCertificate(t, "root", nil, 0)
	inter := testCertificate(t, "intermediate", &root, 0)
	return change(t, in, func(d map[string]any) {
		d["pki"].(map[string]any)["cas"] = []any{
			map[string]any{"id": rootCAID, "name": "root", "certPem": string(root.CertPEM)},
			map[string]any{"id": interCAID, "name": "intermediate", "parentCaId": parent, "certPem": string(inter.CertPEM)},
		}
	}), root, inter
}

// An instance whose CA is an intermediate gives OpenVPN the chain up to the root, which OpenSSL needs to verify a peer,
// and pins the intermediate: the root alone would accept a peer of any CA under it (#485). One whose CA is the root
// is as before.
func TestOpenVPNIntermediateCA(t *testing.T) {
	in, root, inter := twoLevelPKI(t, fixture(t, "openvpn"), rootCAID)
	pinned := change(t, in, func(d map[string]any) {
		item(d["vpn"].(map[string]any), "openvpn", 0)["caId"] = interCAID
		item(d["vpn"].(map[string]any), "openvpn", 1)["caId"] = interCAID
	})
	r := render(t, pinned)
	if !r.Realizable {
		t.Fatalf("findings %+v", r.Findings)
	}
	block, _ := pem.Decode(inter.CertPEM)
	var hexes []string
	for _, b := range sha256.Sum256(block.Bytes) {
		hexes = append(hexes, fmt.Sprintf("%02X", b))
	}
	pin := "verify-hash " + strings.Join(hexes, ":") + " SHA256"
	for _, ifname := range []string{"ovpn0", "ovpn1"} {
		if got := fileEnding(t, r, "/run/andaru-openvpn/"+ifname+"/ca.crt").Content; got != string(inter.CertPEM)+string(root.CertPEM) {
			t.Fatalf("%s ca.crt:\n%s", ifname, got)
		}
		dir := "/run/andaru-openvpn/" + ifname + "/"
		if conf := fileEnding(t, r, dir+"openvpn.conf").Content; !strings.Contains(conf, "\nca "+dir+"ca.crt\n"+pin+"\n") {
			t.Fatalf("%s is not pinned to its CA (%s):\n%s", ifname, pin, conf)
		}
	}
	// An exported profile cannot carry the pin (OpenVPN 3 refuses verify-hash), so it trusts the root; a server without
	// a tls-crypt key is warned that another CA under the root could stand in for it (#505). A client is pinned.
	if hasFinding(r, "warning", "PROFILE_ISSUER_UNPINNED", "/vpn/openvpn/0/tlsCryptKeyId") || hasFinding(r, "warning", "PROFILE_ISSUER_UNPINNED", "/vpn/openvpn/1/tlsCryptKeyId") {
		t.Fatalf("warned with a tls-crypt key or on a client: %+v", r.Findings)
	}
	noKey := change(t, pinned, func(d map[string]any) { delete(item(d["vpn"].(map[string]any), "openvpn", 0), "tlsCryptKeyId") })
	if r := render(t, noKey); !r.Realizable || !hasFinding(r, "warning", "PROFILE_ISSUER_UNPINNED", "/vpn/openvpn/0/tlsCryptKeyId") {
		t.Fatalf("no tls-crypt key: %+v", r.Findings)
	}
	// Every profile carries a static key, so a profile holder has it: the warning stays.
	shared := pinned
	shared.Secrets = maps.Clone(pinned.Secrets)
	shared.Secrets["pki_tck_1"] = staticTLSCryptKey
	if r := render(t, shared); !r.Realizable || !hasFinding(r, "warning", "PROFILE_ISSUER_UNPINNED", "/vpn/openvpn/0/tlsCryptKeyId") {
		t.Fatalf("static tls-crypt key: %+v", r.Findings)
	}
	noKey = change(t, in, func(d map[string]any) { delete(item(d["vpn"].(map[string]any), "openvpn", 0), "tlsCryptKeyId") })
	if r := render(t, noKey); hasFinding(r, "warning", "PROFILE_ISSUER_UNPINNED", "/vpn/openvpn/0/tlsCryptKeyId") {
		t.Fatalf("warned for a root CA: %+v", r.Findings)
	}
	r = render(t, in)
	if got := fileEnding(t, r, "/run/andaru-openvpn/ovpn0/ca.crt").Content; got != string(root.CertPEM) || strings.Contains(fileEnding(t, r, "/run/andaru-openvpn/ovpn0/openvpn.conf").Content, "verify-hash") {
		t.Fatalf("a root CA changed: %s", got)
	}
	// A CA that reaches no root is refused, not written alone.
	for _, parent := range []string{"", "ca_00000009-0000-4000-8000-000000000009"} {
		broken, _, _ := twoLevelPKI(t, fixture(t, "openvpn"), parent)
		broken = change(t, broken, func(d map[string]any) { item(d["vpn"].(map[string]any), "openvpn", 0)["caId"] = interCAID })
		if r := render(t, broken); r.Realizable || !hasFinding(r, "error", "CERTIFICATE_UNAVAILABLE", "/vpn/openvpn/0/caId") {
			t.Fatalf("parent %q: %+v", parent, r.Findings)
		}
	}
}

var staticTLSCryptKey = secret.SecretValue("-----BEGIN OpenVPN Static key V1-----\n" + strings.Repeat("0123456789abcdef0123456789abcdef\n", 16) + "-----END OpenVPN Static key V1-----\n")

// A tls-crypt-v2 server key renders tls-crypt-v2 on a server, its client key on a client, and either on the other side
// is refused; a static key is tls-crypt on both.
func TestOpenVPNTLSCryptKinds(t *testing.T) {
	base := fixture(t, "openvpn")
	server := base.Secrets["pki_tck_1"]
	client, err := pki.TLSCryptV2ClientKey(server)
	if err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct {
		key       secret.SecretValue
		instance  int
		directive string
	}{
		"server key on a server": {server, 0, "tls-crypt-v2 "},
		"client key on a client": {client, 1, "tls-crypt-v2 "},
		"static key on a server": {staticTLSCryptKey, 0, "tls-crypt "},
		"static key on a client": {staticTLSCryptKey, 1, "tls-crypt "},
		"server key on a client": {server, 1, ""},
		"client key on a server": {client, 0, ""},
	} {
		in := change(t, base, func(d map[string]any) {
			item(d["vpn"].(map[string]any), "openvpn", 1)["tlsCryptKeyId"] = "tck_00000001-0000-4000-8000-000000000001"
			delete(item(d["vpn"].(map[string]any), "openvpn", 1-c.instance), "tlsCryptKeyId")
		})
		in.Secrets = maps.Clone(in.Secrets)
		in.Secrets["pki_tck_1"] = c.key
		r := render(t, in)
		path := fmt.Sprintf("/vpn/openvpn/%d/tlsCryptKeyId", c.instance)
		if c.directive == "" {
			if r.Realizable || !hasFinding(r, "error", "TLS_CRYPT_KEY_WRONG_ROLE", path) {
				t.Errorf("%s: %+v", name, r.Findings)
			}
			continue
		}
		ifname := fmt.Sprintf("ovpn%d", c.instance)
		if conf := fileEnding(t, r, "/run/andaru-openvpn/"+ifname+"/openvpn.conf").Content; !r.Realizable || !strings.Contains(conf, "\n"+c.directive+"/run/andaru-openvpn/"+ifname+"/tls-crypt.key\n") {
			t.Errorf("%s: %+v\n%s", name, r.Findings, conf)
		}
	}
}

// withCRLs gives the CAs of twoLevelPKI the CRLs crls names by CA ID.
func withCRLs(t *testing.T, in Input, crls map[string]string) Input {
	return change(t, in, func(d map[string]any) {
		for _, ca := range d["pki"].(map[string]any)["cas"].([]any) {
			ca := ca.(map[string]any)
			if crl, ok := crls[ca["id"].(string)]; ok {
				ca["crl"] = map[string]any{"pem": crl}
			}
		}
	})
}

// An instance checks peers against the CRLs of the CAs above and below its CA, and checks none without one.
func TestOpenVPNCRL(t *testing.T) {
	in, _, _ := twoLevelPKI(t, fixture(t, "openvpn"), rootCAID)
	in = change(t, in, func(d map[string]any) { item(d["vpn"].(map[string]any), "openvpn", 0)["caId"] = interCAID })
	dir := "/run/andaru-openvpn/ovpn0/"
	r := render(t, withCRLs(t, in, map[string]string{interCAID: "INTER CRL\n", rootCAID: "ROOT CRL"}))
	if got := fileEnding(t, r, dir+"crl.pem").Content; got != "ROOT CRL\nINTER CRL\n" {
		t.Fatalf("crl.pem %q", got)
	}
	if conf := fileEnding(t, r, dir+"openvpn.conf").Content; !strings.Contains(conf, "\ncrl-verify "+dir+"crl.pem\n") {
		t.Fatalf("no crl-verify:\n%s", conf)
	}
	if r = render(t, withCRLs(t, in, map[string]string{interCAID: "INTER CRL"})); fileEnding(t, r, dir+"crl.pem").Content != "INTER CRL\n" {
		t.Fatal("the intermediate's CRL alone is not checked")
	}
	if r = render(t, in); hasFile(r, dir+"crl.pem") || strings.Contains(fileEnding(t, r, dir+"openvpn.conf").Content, "crl-verify") {
		t.Fatal("a CRL checked with none")
	}
	// An instance that trusts the root accepts a chain through the intermediate: it checks the intermediate's CRL.
	root := change(t, in, func(d map[string]any) { item(d["vpn"].(map[string]any), "openvpn", 0)["caId"] = rootCAID })
	if r = render(t, withCRLs(t, root, map[string]string{interCAID: "INTER CRL"})); fileEnding(t, r, dir+"crl.pem").Content != "INTER CRL\n" {
		t.Fatal("the root's instance does not check the intermediate's CRL")
	}
}
