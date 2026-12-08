package config

import (
	"crypto/x509"
	"math/big"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/andaru-project/andaru/internal/pki"
)

// A CA with its key issues a CRL, revokes a certificate it issued once, keeps both through a rename, and refuses a CRL
// whose record is not its PEM's.
func TestCRLRevokeAndRenew(t *testing.T) {
	// pki.NewLeaf reads the clock: the bubble's fake one, set inside fixedCA's validity, keeps the test off the real date.
	synctest.Test(t, testCRLRevokeAndRenew)
}

func testCRLRevokeAndRenew(t *testing.T) {
	time.Sleep(time.Until(time.Date(2026, 2, 1, 0, 0, 0, 0, time.UTC)))
	s := seededState(t)
	ca := fixedCA(t, "Andaru CA", nil)
	caID, p, err := pkiCreate(t, &s, "pki.cas", pkiBody(t, "root", ca, map[string]any{"keyRef": keyWrite("pki_root", ca.KeyPEM)}), "8")
	if err != nil {
		t.Fatal(faultText(err))
	}
	s = p.State
	issuer, _ := pki.ParseIssuer(ca.CertPEM, ca.KeyPEM)
	leaf, err := pki.NewLeaf(pki.LeafRequest{CommonName: "laptop", Usage: "client", KeyAlgorithm: "ecdsa-p256", ValidDays: 30}, issuer)
	if err != nil {
		t.Fatal(err)
	}
	crtID, p, err := pkiCreate(t, &s, "pki.certificates", pkiBody(t, "laptop", leaf, map[string]any{
		"caId": caID, "sans": leaf.Info.SANs, "keyAlgorithm": leaf.Info.KeyAlgorithm, "keyRef": keyWrite("pki_laptop", leaf.KeyPEM),
	}), "9")
	if err != nil {
		t.Fatal(faultText(err))
	}
	s = p.State
	save := func(caID, certID string, at time.Time, next Version) error {
		c, err := crlChanges(&s, caID, certID, nil, at)
		if err == nil {
			p, err = prepareChanges(&s, c, next, fixedTime)
		}
		if err == nil {
			s = p.State
		}
		return err
	}
	at := time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)
	if err := save(caID, "", at, "10"); err != nil {
		t.Fatalf("issue: %s", faultText(err))
	}
	crl := s.Config.PKI.CAs[0].CRL
	if crl == nil || crl.NextUpdate != "2026-08-28T12:00:00Z" || len(crl.Revoked) != 0 {
		t.Fatalf("first CRL %+v", crl)
	}
	first := *crl
	// A revocation of a certificate since replaced is refused: the operator confirmed another one.
	stale := Version("1")
	if _, err := crlChanges(&s, "", crtID, &stale, at); !strings.Contains(faultText(err), "PRECONDITION_FAILED") {
		t.Fatalf("stale revoke: %s", faultText(err))
	}
	current := s.Versions[objectKey{"pki.certificates", crtID}].Version
	c, err := crlChanges(&s, "", crtID, &current, at.Add(time.Hour))
	if err == nil {
		p, err = prepareChanges(&s, c, "11", fixedTime)
	}
	if err != nil {
		t.Fatalf("revoke: %s", faultText(err))
	}
	s = p.State
	crl = s.Config.PKI.CAs[0].CRL
	if want := []pkiRevocation{{Serial: leaf.Info.Serial, RevokedAt: "2026-03-01T13:00:00Z"}}; len(crl.Revoked) != 1 || crl.Revoked[0] != want[0] {
		t.Fatalf("revoked %+v", crl.Revoked)
	}
	parsed, err := pki.ParseCRL([]byte(crl.PEM), issuer.Cert)
	if err != nil || parsed.Number.Int64() != 2 {
		t.Fatalf("CRL number %v %v", parsed, err)
	}
	if err := save("", crtID, at.Add(2*time.Hour), "12"); !strings.Contains(faultText(err), "VALIDATION_FAILED") {
		t.Fatalf("revoked twice: %s", faultText(err))
	}
	revokedCRL := *crl
	// A renewal keeps the revocation and moves nextUpdate.
	if err := save(caID, "", at.Add(100*24*time.Hour), "12"); err != nil {
		t.Fatalf("renew: %s", faultText(err))
	}
	if crl = s.Config.PKI.CAs[0].CRL; len(crl.Revoked) != 1 || crl.NextUpdate != "2026-12-06T12:00:00Z" {
		t.Fatalf("renewed %+v", crl)
	}
	// A rename that leaves the CRL out keeps it.
	version := s.Versions[objectKey{"pki.cas", caID}].Version
	c, _ = ObjectChange("replace", "pki.cas", caID, &version, pkiBody(t, "renamed", ca, nil))
	s = mustSave(t, s, c, "13")
	if got := s.Config.PKI.CAs[0].CRL; got == nil || got.PEM != crl.PEM {
		t.Fatalf("rename dropped the CRL: %+v", got)
	}
	// A record that is not the PEM's is refused.
	forged := *crl
	forged.Revoked = []pkiRevocation{}
	version = s.Versions[objectKey{"pki.cas", caID}].Version
	c, _ = ObjectChange("replace", "pki.cas", caID, &version, pkiBody(t, "renamed", ca, map[string]any{"crl": forged}))
	if _, err := prepareChanges(&s, c, "14", fixedTime); !strings.Contains(faultText(err), "/crl") {
		t.Fatalf("forged record: %s", faultText(err))
	}
	// An older CRL the CA signed does not un-revoke.
	version = s.Versions[objectKey{"pki.cas", caID}].Version
	c, _ = ObjectChange("replace", "pki.cas", caID, &version, pkiBody(t, "renamed", ca, map[string]any{"crl": first}))
	if _, err := prepareChanges(&s, c, "14", fixedTime); !strings.Contains(faultText(err), "config.pki.crlRollback") {
		t.Fatalf("older CRL: %s", faultText(err))
	}
	// Nor does an older one that revokes the same: it lapses sooner, and the next CRL's number would repeat.
	c, _ = ObjectChange("replace", "pki.cas", caID, &version, pkiBody(t, "renamed", ca, map[string]any{"crl": revokedCRL}))
	if _, err := prepareChanges(&s, c, "14", fixedTime); !strings.Contains(faultText(err), "config.pki.crlRollback") {
		t.Fatalf("older CRL, same revocations: %s", faultText(err))
	}
	// A CA without its key holds no CRL, even one it signed.
	other := fixedCA(t, "Other CA", nil)
	otherIssuer, _ := pki.ParseIssuer(other.CertPEM, other.KeyPEM)
	otherPEM, err := pki.NewCRL(otherIssuer, big.NewInt(1), nil, at)
	if err != nil {
		t.Fatal(err)
	}
	otherCRL, _ := pki.ParseCRL(otherPEM, otherIssuer.Cert)
	if _, _, err := pkiCreate(t, &s, "pki.cas", pkiBody(t, "anchor", other, map[string]any{"crl": crlRecord(string(otherPEM), otherCRL)}), "14"); !strings.Contains(faultText(err), "config.pki.crlNoKey") {
		t.Fatalf("keyless CRL: %s", faultText(err))
	}
	// A CA with another key drops the CRL its old key signed; the same certificate keeps it.
	if keepsCRL(&s.Config.PKI.CAs[0], map[string]any{"certPem": string(other.CertPEM)}) || !keepsCRL(&s.Config.PKI.CAs[0], map[string]any{"certPem": string(ca.CertPEM)}) {
		t.Fatal("keepsCRL")
	}
	// A certificate no managed CA issued cannot be revoked.
	imported := selfSignedLeaf(t)
	extID, p, err := pkiCreate(t, &s, "pki.certificates", pkiBody(t, "ext", imported, map[string]any{
		"sans": imported.Info.SANs, "keyAlgorithm": imported.Info.KeyAlgorithm, "keyRef": keyWrite("pki_ext", imported.KeyPEM),
	}), "14")
	if err != nil {
		t.Fatal(faultText(err))
	}
	s = p.State
	if err := save("", extID, at, "15"); !strings.Contains(faultText(err), "VALIDATION_FAILED") {
		t.Fatalf("external revoked: %s", faultText(err))
	}
}

// A CA whose certificate lacks the cRLSign key usage is not due a CRL, and revoking under it is a keyed refusal.
func TestCRLUnsupported(t *testing.T) {
	s := seededState(t)
	ca := fixedCAUsage(t, "No CRL CA", nil, x509.KeyUsageCertSign)
	at := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	caID, p, err := pkiCreate(t, &s, "pki.cas", pkiBody(t, "root", ca, map[string]any{"keyRef": keyWrite("pki_root", ca.KeyPEM)}), "8")
	if err != nil {
		t.Fatal(faultText(err))
	}
	s = p.State
	if _, err := crlChanges(&s, caID, "", nil, at); !strings.Contains(faultText(err), "config.pki.crlUnsupported") {
		t.Fatalf("unsupported: %s", faultText(err))
	}
}
