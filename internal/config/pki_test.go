package config

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/andaru-project/andaru/internal/pki"
	"github.com/andaru-project/andaru/internal/secret"
)

func pkiBody(t *testing.T, name string, issued pki.Issued, extra map[string]any) []byte {
	t.Helper()
	v := map[string]any{"name": name, "subject": issued.Info.Subject, "serial": issued.Info.Serial,
		"fingerprintSha256": issued.Info.FingerprintSHA256, "notBefore": issued.Info.NotBefore, "notAfter": issued.Info.NotAfter,
		"certPem": string(issued.CertPEM)}
	for k, x := range extra {
		v[k] = x
	}
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// selfSignedLeaf is a self-signed leaf certificate and its key, which a trust reference may name.
func selfSignedLeaf(t *testing.T, usage ...x509.ExtKeyUsage) pki.Issued {
	t.Helper()
	key, err := pki.GenerateKey("ecdsa-p256")
	if err != nil {
		t.Fatal(err)
	}
	at := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "client.example.com"}, DNSNames: []string{"client.example.com"}, NotBefore: at, NotAfter: at.AddDate(1, 0, 0), ExtKeyUsage: usage}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	out := pki.Issued{CertPEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), KeyPEM: secret.SecretValue(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}))}
	if out.Info, _, err = pki.Inspect(out.CertPEM); err != nil {
		t.Fatal(err)
	}
	return out
}

// fixedCA is a CA dated 2026, issued by parent, or self-signed (a root) when parent is nil.
func fixedCA(t *testing.T, cn string, parent *pki.Issuer) pki.Issued {
	t.Helper()
	return fixedCAUsage(t, cn, parent, x509.KeyUsageCertSign|x509.KeyUsageCRLSign)
}

// fixedCAUsage is fixedCA with key usage usage. It is valid for a century, as issuing a leaf reads the real clock.
func fixedCAUsage(t *testing.T, cn string, parent *pki.Issuer, usage x509.KeyUsage) pki.Issued {
	t.Helper()
	key, err := pki.GenerateKey("ecdsa-p256")
	if err != nil {
		t.Fatal(err)
	}
	at := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: cn}, NotBefore: at, NotAfter: at.AddDate(100, 0, 0),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: usage}
	issuer, signer := tmpl, key
	if parent != nil {
		issuer, signer = parent.Cert, parent.Key
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, issuer, key.Public(), signer)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	out := pki.Issued{CertPEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), KeyPEM: secret.SecretValue(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}))}
	if out.Info, _, err = pki.Inspect(out.CertPEM); err != nil {
		t.Fatal(err)
	}
	return out
}

func keyWrite(name string, key secret.SecretValue) map[string]any {
	return map[string]any{"secret": name, "set": string(key), "expectedVersion": "0"}
}

func pkiCreate(t *testing.T, s *savedState, collection Collection, body []byte, next Version) (string, preparedChange, error) {
	t.Helper()
	id, err := NewID(collection)
	if err != nil {
		t.Fatal(err)
	}
	c, err := ObjectCreateWithID(collection, id, body)
	if err != nil {
		t.Fatal(err)
	}
	p, err := prepareChanges(s, c, next, fixedTime)
	return id, p, err
}

func mustSave(t *testing.T, s savedState, c Changes, next Version) savedState {
	t.Helper()
	p, err := prepareChanges(&s, c, next, fixedTime)
	if err != nil {
		t.Fatalf("save %s: %+v", next, err)
	}
	return p.State
}

func faultText(err error) string {
	if f, ok := err.(*Fault); ok {
		raw, _ := json.Marshal(f.Details)
		return f.Code + " " + string(raw)
	}
	if err == nil {
		return ""
	}
	return err.Error()
}

// A CA and a certificate it signed save with their keys as pki secrets, show neither key, and are protected from
// deletion while referenced.
func TestPKILifecycle(t *testing.T) {
	s := seededState(t)
	ca, err := pki.NewCA(pki.CARequest{CommonName: "Andaru CA", KeyAlgorithm: "ecdsa-p256", ValidDays: 365}, nil)
	if err != nil {
		t.Fatal(err)
	}
	caID, p, err := pkiCreate(t, &s, "pki.cas", pkiBody(t, "root", ca, map[string]any{"keyRef": keyWrite(PKISecretName("ca_x"), ca.KeyPEM)}), "8")
	if err != nil {
		t.Fatalf("create CA: %s", faultText(err))
	}
	if !strings.HasPrefix(caID, "ca_") || p.State.Secrets.Scopes["core"][PKISecretName("ca_x")].Kind != "pki" {
		t.Fatalf("CA %s secrets %+v", caID, p.State.Secrets.Scopes["core"])
	}
	if bytes.Contains(p.ConfigBody, []byte("PRIVATE KEY")) {
		t.Fatal("private key in the declaration")
	}
	snap, err := publicSnapshot(p.State)
	if err != nil || bytes.Contains(snap.Value, []byte("PRIVATE KEY")) || !bytes.Contains(snap.Value, []byte(`"keyRef":{"secret":"pki_ca_x","isSet":true`)) {
		t.Fatalf("snapshot %s %v", snap.Value, err)
	}
	s = p.State

	issuer, _ := pki.ParseIssuer(ca.CertPEM, ca.KeyPEM)
	leaf, err := pki.NewLeaf(pki.LeafRequest{CommonName: "fw.example.com", Usage: "server", KeyAlgorithm: "rsa-4096", ValidDays: 30}, issuer)
	if err != nil {
		t.Fatal(err)
	}
	other, _ := pki.NewLeaf(pki.LeafRequest{CommonName: "other.example.com", Usage: "server", KeyAlgorithm: "rsa-4096", ValidDays: 30}, issuer)
	// A refused save leaves a secret it set in the state it was given, as a store transaction never would.
	attempt := 0
	certExtra := func(key secret.SecretValue) map[string]any {
		attempt++
		name := "pki_web"
		if attempt < 3 {
			name = "pki_try" + string(rune('0'+attempt))
		}
		return map[string]any{"caId": caID, "sans": leaf.Info.SANs, "keyAlgorithm": "rsa-4096", "keyRef": keyWrite(name, key)}
	}
	if _, _, err := pkiCreate(t, &s, "pki.certificates", pkiBody(t, "web", leaf, certExtra(other.KeyPEM)), "9"); !strings.Contains(faultText(err), "does not match") {
		t.Fatalf("mismatched key: %s", faultText(err))
	}
	wrongSerial := certExtra(leaf.KeyPEM)
	body := pkiBody(t, "web", leaf, wrongSerial)
	body = bytes.Replace(body, []byte(leaf.Info.Serial), []byte("abc"), 1)
	if _, _, err := pkiCreate(t, &s, "pki.certificates", body, "9"); !strings.Contains(faultText(err), "/certPem") {
		t.Fatalf("wrong serial: %s", faultText(err))
	}
	// An RSA-4096 key is over the old 4096-byte secret limit.
	if len(leaf.KeyPEM) <= 3000 {
		t.Fatalf("RSA-4096 key is %d bytes", len(leaf.KeyPEM))
	}
	crtID, p, err := pkiCreate(t, &s, "pki.certificates", pkiBody(t, "web", leaf, certExtra(leaf.KeyPEM)), "9")
	if err != nil {
		t.Fatalf("create certificate: %s", faultText(err))
	}
	s = p.State

	// Bound to management, the certificate cannot be deleted; neither can its CA.
	mgmt, _ := json.Marshal(map[string]any{"segment": s.Config.Segments[1].ID, "certificate": crtID})
	version := Version("0")
	c, _ := ObjectChange("replace", "management", "", &version, mgmt)
	s = mustSave(t, s, c, "10")
	if s.Config.Management.Certificate != crtID {
		t.Fatalf("management %+v", s.Config.Management)
	}
	del := func(collection Collection, id string) error {
		v := s.Versions[objectKey{collection, id}].Version
		c, _ := ObjectChange("delete", collection, id, &v, nil)
		_, err := prepareChanges(&s, c, "11", fixedTime)
		return err
	}
	if err := del("pki.certificates", crtID); !strings.Contains(faultText(err), "remains referenced") {
		t.Fatalf("delete bound certificate: %s", faultText(err))
	}
	if err := del("pki.cas", caID); !strings.Contains(faultText(err), "remains referenced") {
		t.Fatalf("delete CA of a certificate: %s", faultText(err))
	}

	// Unbound, the certificate deletes with its key.
	mv := s.Versions[listKey("management")].Version
	mgmt, _ = json.Marshal(map[string]any{"segment": s.Config.Segments[1].ID})
	c, _ = ObjectChange("replace", "management", "", &mv, mgmt)
	s = mustSave(t, s, c, "11")
	v := s.Versions[objectKey{"pki.certificates", crtID}].Version
	c, _ = ObjectChange("delete", "pki.certificates", crtID, &v, nil)
	s = mustSave(t, s, c, "12")
	if _, ok := s.Secrets.Scopes["core"]["pki_web"]; ok || len(s.Config.PKI.Certificates) != 0 {
		t.Fatal("deleted certificate's key kept")
	}
}

// A rename that leaves the key out keeps it, and a client may not invent an unresolved key.
// The CA's subject ends with a space, as an imported one may, and has to stay as the certificate has it.
func TestPKIReplaceKeepsKey(t *testing.T) {
	s := seededState(t)
	ca, _ := pki.NewCA(pki.CARequest{CommonName: "Andaru CA ", KeyAlgorithm: "ecdsa-p256", ValidDays: 365}, nil)
	caID, p, err := pkiCreate(t, &s, "pki.cas", pkiBody(t, "root", ca, map[string]any{"keyRef": keyWrite("pki_root", ca.KeyPEM)}), "8")
	if err != nil {
		t.Fatal(faultText(err))
	}
	s = p.State
	version := s.Versions[objectKey{"pki.cas", caID}].Version
	c, _ := ObjectChange("replace", "pki.cas", caID, &version, pkiBody(t, "renamed", ca, nil))
	s = mustSave(t, s, c, "9")
	if s.Config.PKI.CAs[0].Name != "renamed" || s.Config.PKI.CAs[0].KeyRef == nil || s.Config.PKI.CAs[0].KeyRef.Secret != "pki_root" {
		t.Fatalf("CA %+v", s.Config.PKI.CAs[0])
	}
	version = s.Versions[objectKey{"pki.cas", caID}].Version
	c, _ = ObjectChange("replace", "pki.cas", caID, &version, pkiBody(t, "renamed", ca, map[string]any{"keyRef": map[string]any{"secret": "pki_other", "unresolved": true}}))
	if _, err := prepareChanges(&s, c, "10", fixedTime); !strings.Contains(faultText(err), "must be set or exist") {
		t.Fatalf("invented unresolved key: %s", faultText(err))
	}
	key, _ := pki.TLSCryptV2ServerKey()
	if _, _, err := pkiCreate(t, &s, "pki.tlsCryptKeys", []byte(`{"name":"bad","keyRef":{"secret":"pki_bad","set":"not a key","expectedVersion":"0"}}`), "10"); !strings.Contains(faultText(err), "static key") {
		t.Fatalf("bad tls-crypt key: %s", faultText(err))
	}
	raw, _ := json.Marshal(map[string]any{"name": "tc", "keyRef": keyWrite("pki_tc", key)})
	tckID, p, err := pkiCreate(t, &s, "pki.tlsCryptKeys", raw, "10")
	if err != nil {
		t.Fatalf("tls-crypt key: %s", faultText(err))
	}
	s = p.State
	// Replacing tls-crypt key without keyRef keeps its stored key.
	tckVer := s.Versions[objectKey{"pki.tlsCryptKeys", tckID}].Version
	c, _ = ObjectChange("replace", "pki.tlsCryptKeys", tckID, &tckVer, []byte(`{"name":"tc-renamed"}`))
	s = mustSave(t, s, c, "11")
	if s.Config.PKI.TLSCryptKeys[0].Name != "tc-renamed" || s.Config.PKI.TLSCryptKeys[0].KeyRef.Secret != "pki_tc" {
		t.Fatalf("tlsCryptKey after rename: %+v", s.Config.PKI.TLSCryptKeys[0])
	}
	// Creating tls-crypt key without keyRef is still rejected.
	if _, _, err := pkiCreate(t, &s, "pki.tlsCryptKeys", []byte(`{"name":"no-key"}`), "12"); !strings.Contains(faultText(err), "key") {
		t.Fatalf("create tls-crypt without keyRef: %s", faultText(err))
	}
	// Replacing a leaf certificate without keyRef keeps its stored key.
	issuer, _ := pki.ParseIssuer(ca.CertPEM, ca.KeyPEM)
	leaf, _ := pki.NewLeaf(pki.LeafRequest{CommonName: "web.lan", Usage: "server", KeyAlgorithm: "ecdsa-p256", ValidDays: 30}, issuer)
	crtID, p, err := pkiCreate(t, &s, "pki.certificates", pkiBody(t, "web", leaf, map[string]any{
		"caId": caID, "sans": leaf.Info.SANs, "keyAlgorithm": leaf.Info.KeyAlgorithm, "keyRef": keyWrite("pki_leaf", leaf.KeyPEM),
	}), "12")
	if err != nil {
		t.Fatalf("create leaf: %s", faultText(err))
	}
	s = p.State
	crtVer := s.Versions[objectKey{"pki.certificates", crtID}].Version
	c, _ = ObjectChange("replace", "pki.certificates", crtID, &crtVer, pkiBody(t, "web-renamed", leaf, map[string]any{
		"caId": caID, "sans": leaf.Info.SANs, "keyAlgorithm": leaf.Info.KeyAlgorithm,
	}))
	s = mustSave(t, s, c, "13")
	if s.Config.PKI.Certificates[0].Name != "web-renamed" || s.Config.PKI.Certificates[0].KeyRef.Secret != "pki_leaf" {
		t.Fatalf("certificate after rename: %+v", s.Config.PKI.Certificates[0])
	}
}

// Another authority's certificate may hold a space at the end of its subject and of a name, and both stay as it has them.
func TestPKICertificateWithSpaces(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: "a.example "}, DNSNames: []string{"a.example "},
		NotBefore: fixedTime, NotAfter: fixedTime.AddDate(1, 0, 0)}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	imported, err := pki.Import(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), nil, secret.SecretValue(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})))
	if err != nil {
		t.Fatal(err)
	}
	s := seededState(t)
	if _, _, err := pkiCreate(t, &s, "pki.certificates", pkiBody(t, "web", pki.Issued{CertPEM: imported.CertPEM, Info: imported.Info}, map[string]any{
		"sans": imported.Info.SANs, "keyAlgorithm": imported.Info.KeyAlgorithm, "keyRef": keyWrite("pki_web", imported.KeyPEM),
	}), "8"); err != nil {
		t.Fatal(faultText(err))
	}
}

// An unresolved key blocks an apply only where it is served: management's certificate, not a CA.
func TestPKIUnresolvedKeysGateApply(t *testing.T) {
	s := seededState(t)
	d := s.Config
	d.PKI.CAs = []pkiCA{{identity: identity{ID: "ca_6c1f5d0e-2b3a-4c5d-8e9f-0a1b2c3d4e5f", Name: "root"}, KeyRef: &secretReference{Secret: "pki_root", Unresolved: true}}}
	d.PKI.Certificates = []pkiCertificate{{identity: identity{ID: "crt_6c1f5d0e-2b3a-4c5d-8e9f-0a1b2c3d4e5f", Name: "web"}, KeyRef: secretReference{Secret: "pki_web", Unresolved: true}}}
	if err := checkResolvedReferences(&d, nil); err != nil {
		t.Fatalf("unbound unresolved keys blocked an apply: %v", faultText(err))
	}
	d.Management = &management{Segment: d.Segments[0].ID, Certificate: d.PKI.Certificates[0].ID}
	if err := checkResolvedReferences(&d, nil); !strings.Contains(faultText(err), "/management/certificate") {
		t.Fatalf("unresolved management key: %s", faultText(err))
	}
	d.Management.Certificate = ""
	d.Addons = []addonConfig{{ID: "org.andaru.sample", Enabled: false, Settings: map[string]any{"tls": d.PKI.Certificates[0].ID}}}
	if err := checkResolvedReferences(&d, nil); err != nil {
		t.Fatalf("disabled add-on blocked an apply: %s", faultText(err))
	}
	d.Addons[0].Enabled = true
	if err := checkResolvedReferences(&d, nil); !strings.Contains(faultText(err), "/addons/0/settings") {
		t.Fatalf("enabled add-on's unresolved certificate: %s", faultText(err))
	}
}

// Saving or renewing a certificate needs no apply, but binding one to management does.
// A CA whose key a restore left unresolved is due once it has a CRL to lapse, so its failed renewal is noticed.
func TestCRLsDue(t *testing.T) {
	ca, err := pki.NewCA(pki.CARequest{CommonName: "Andaru CA", KeyAlgorithm: "ecdsa-p256", ValidDays: 365}, nil)
	if err != nil {
		t.Fatal(err)
	}
	due := time.Date(2026, 8, 1, 0, 0, 0, 0, time.UTC)
	mk := func(id string, unresolved bool, next string) pkiCA {
		c := pkiCA{identity: identity{ID: id, Name: id}, pkiCertInfo: pkiCertInfo{CertPEM: string(ca.CertPEM)}, KeyRef: &secretReference{Secret: "pki_" + id, Unresolved: unresolved}}
		if next != "" {
			c.CRL = &pkiCRL{NextUpdate: next}
		}
		return c
	}
	var d declaration
	d.PKI.CAs = []pkiCA{mk("none", false, ""), mk("lost", true, "2026-07-30T00:00:00Z"), mk("lostNone", true, ""), mk("later", false, "2026-09-01T00:00:00Z")}
	got := crlsDue(&d, due)
	want := []CRLDue{{ID: "none", Name: "none"}, {ID: "lost", Name: "lost", NextUpdate: time.Date(2026, 7, 30, 0, 0, 0, 0, time.UTC)}}
	if len(got) != len(want) || got[0] != want[0] || got[1] != want[1] {
		t.Fatalf("due %+v", got)
	}
}

func TestPKINeedsNoApply(t *testing.T) {
	a := []byte(`{"links":[],"pki":{"certificates":[{"id":"crt_1"}]}}`)
	b := []byte(`{"links":[],"pki":{"certificates":[{"id":"crt_2"}]}}`)
	if !SameRealization(RealizationInput{Value: a}, RealizationInput{Value: b}) {
		t.Fatal("a PKI change needs an apply")
	}
	c := []byte(`{"links":[],"management":{"segment":"s","certificate":"crt_1"}}`)
	if SameRealization(RealizationInput{Value: a}, RealizationInput{Value: c}) {
		t.Fatal("binding management's certificate needs no apply")
	}
}

// A batch creates PKI objects like any collection.
func TestPKIBatch(t *testing.T) {
	s := seededState(t)
	key, _ := pki.TLSCryptV2ServerKey()
	op, _ := json.Marshal(map[string]any{"operations": []any{map[string]any{"op": "create", "collection": "pki.tlsCryptKeys", "localId": "tc",
		"value": map[string]any{"name": "tc", "keyRef": keyWrite("pki_batch", key)}}}})
	c, err := DecodeChanges(op)
	if err != nil {
		t.Fatal(err)
	}
	p, err := prepareChanges(&s, c, "8", fixedTime)
	if err != nil || !strings.HasPrefix(p.Created["tc"], "tck_") || len(p.State.Config.PKI.TLSCryptKeys) != 1 {
		t.Fatalf("batch: %s %+v", faultText(err), p.Created)
	}
}

// A configuration's CA (a restore, or a generic object save) is held to the CA rules of Add trusted CA, with their keys.
func TestValidatePKIRefusesCAWithoutCertSign(t *testing.T) {
	key, err := pki.GenerateKey("ecdsa-p256")
	if err != nil {
		t.Fatal(err)
	}
	at := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "root"}, NotBefore: at, NotAfter: at.AddDate(1, 0, 0),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageDigitalSignature}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	d := &declaration{PKI: pkiSettings{CAs: []pkiCA{{identity: identity{ID: "ca_00000001-0000-4000-8000-000000000001", Name: "root"},
		pkiCertInfo: pkiCertInfo{CertPEM: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))}}}}}
	errs := validatePKI(d)
	if len(errs) != 1 || errs[0].Path != "/pki/cas/0/certPem" || errs[0].Key != "pki.caCannotSign" {
		t.Fatalf("errors %+v", errs)
	}
}

// A self-signed certificate that is no CA is a trust anchor only (#490): kept without a key or a parent, and never
// named as a CA that issues, whether a certificate's or a CA's issuer.
func TestValidatePKISelfSignedTrustAnchor(t *testing.T) {
	root := fixedCA(t, "root", nil)
	issuer, err := pki.ParseIssuer(root.CertPEM, root.KeyPEM)
	if err != nil {
		t.Fatal(err)
	}
	at := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(3), Subject: pkix.Name{CommonName: "a.example"}, DNSNames: []string{"a.example"}, NotBefore: at, NotAfter: at.AddDate(1, 0, 0)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, issuer.Cert, issuer.Key.Public(), issuer.Key)
	if err != nil {
		t.Fatal(err)
	}
	issued := pki.Issued{CertPEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})}
	if issued.Info, _, err = pki.Inspect(issued.CertPEM); err != nil {
		t.Fatal(err)
	}
	anchor := selfSignedLeaf(t)
	info := func(i pki.Issued) pkiCertInfo {
		return pkiCertInfo{Subject: i.Info.Subject, Serial: i.Info.Serial, FingerprintSHA256: i.Info.FingerprintSHA256, NotBefore: i.Info.NotBefore, NotAfter: i.Info.NotAfter, CertPEM: string(i.CertPEM)}
	}
	const rootID, anchorID = "ca_00000001-0000-4000-8000-000000000001", "ca_00000001-0000-4000-8000-000000000002"
	declare := func(anchorCA pkiCA) *declaration {
		anchorCA.identity, anchorCA.pkiCertInfo = identity{ID: anchorID, Name: "nas"}, info(anchor)
		return &declaration{PKI: pkiSettings{CAs: []pkiCA{{identity: identity{ID: rootID, Name: "root"}, pkiCertInfo: info(root)}, anchorCA}}}
	}
	if errs := validatePKI(declare(pkiCA{})); len(errs) != 0 {
		t.Fatalf("trust anchor: %+v", errs)
	}
	if errs := validatePKI(declare(pkiCA{KeyRef: &secretReference{Secret: "pki_anchor"}})); len(errs) != 1 || errs[0].Path != "/pki/cas/1/certPem" || errs[0].Key != string(pkiNotCA) {
		t.Fatalf("trust anchor with a key: %+v", errs)
	}
	if errs := validatePKI(declare(pkiCA{ParentCAID: rootID})); len(errs) != 1 || errs[0].Path != "/pki/cas/1/certPem" || errs[0].Key != string(pkiNotCA) {
		t.Fatalf("trust anchor with a parent: %+v", errs)
	}
	d := declare(pkiCA{})
	d.PKI.CAs[1].pkiCertInfo = info(issued)
	if errs := validatePKI(d); len(errs) != 1 || errs[0].Path != "/pki/cas/1/certPem" || errs[0].Key != string(pkiNotCA) {
		t.Fatalf("certificate a CA issued: %+v", errs)
	}
	d = declare(pkiCA{})
	d.PKI.CAs[0].ParentCAID = anchorID
	if errs := validatePKI(d); len(errs) != 1 || errs[0].Path != "/pki/cas/0/parentCaId" || errs[0].Key != string(pkiParentUnknown) {
		t.Fatalf("trust anchor as a parent: %+v", errs)
	}
	d = declare(pkiCA{})
	d.PKI.Certificates = []pkiCertificate{{identity: identity{ID: "crt_00000001-0000-4000-8000-000000000003", Name: "leaf"}, CAID: anchorID, pkiCertInfo: info(issued), SANs: issued.Info.SANs, KeyAlgorithm: issued.Info.KeyAlgorithm}}
	if errs := validatePKI(d); len(errs) != 1 || errs[0].Path != "/pki/certificates/0/caId" || errs[0].Key != string(pkiCaUnknown) {
		t.Fatalf("trust anchor as an issuer: %+v", errs)
	}
}

// A CA's parentCaId names the CA that signed it (#485), and a CA that is no root has one (#518): VPN instances
// write the chain it makes for their peers.
func TestValidatePKIParentSignedTheCA(t *testing.T) {
	root, other := fixedCA(t, "root", nil), fixedCA(t, "other", nil)
	rootIssuer, err := pki.ParseIssuer(root.CertPEM, root.KeyPEM)
	if err != nil {
		t.Fatal(err)
	}
	inter := fixedCA(t, "intermediate", &rootIssuer)
	ca := func(id string, issued pki.Issued, parent string) pkiCA {
		i := issued.Info
		return pkiCA{identity: identity{ID: id, Name: id}, ParentCAID: parent, pkiCertInfo: pkiCertInfo{Subject: i.Subject, Serial: i.Serial,
			FingerprintSHA256: i.FingerprintSHA256, NotBefore: i.NotBefore, NotAfter: i.NotAfter, CertPEM: string(issued.CertPEM)}}
	}
	const r, o, c = "ca_00000001-0000-4000-8000-000000000001", "ca_00000002-0000-4000-8000-000000000002", "ca_00000003-0000-4000-8000-000000000003"
	for parent, want := range map[string]string{r: "", o: "config.pki.parentNotIssuer", "": "config.field.caNoRoot"} {
		d := &declaration{PKI: pkiSettings{CAs: []pkiCA{ca(r, root, ""), ca(o, other, ""), ca(c, inter, parent)}}}
		errs := validatePKI(d)
		if want == "" {
			if len(errs) != 0 {
				t.Fatalf("its issuer refused: %+v", errs)
			}
		} else if len(errs) != 1 || errs[0].Path != "/pki/cas/2/parentCaId" || errs[0].Key != want {
			t.Fatalf("another root accepted: %+v", errs)
		}
	}
}
