package config

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/andaru-project/andaru/internal/pki"
)

// A CA with its key issues a CRL, revokes a certificate it issued once, keeps both through a rename, and refuses a CRL
// whose record is not its PEM's.
func TestCRLRevokeAndRenew(t *testing.T) {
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
		c, err := crlChanges(&s, caID, certID, at)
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
	if err := save("", crtID, at.Add(time.Hour), "11"); err != nil {
		t.Fatalf("revoke: %s", faultText(err))
	}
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
	// A renewal keeps the revocation and moves nextUpdate.
	if err := save(caID, "", at.Add(100*24*time.Hour), "12"); err != nil {
		t.Fatalf("renew: %s", faultText(err))
	}
	if crl = s.Config.PKI.CAs[0].CRL; len(crl.Revoked) != 1 || crl.NextUpdate != "2026-12-06T12:00:00Z" {
		t.Fatalf("renewed %+v", crl)
	}
	// A rename that leaves the CRL out keeps it.
	version := s.Versions[objectKey{"pki.cas", caID}].Version
	c, _ := ObjectChange("replace", "pki.cas", caID, &version, pkiBody(t, "renamed", ca, nil))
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
	// A CA without its key holds no CRL.
	raw, _ := json.Marshal(crl)
	var anchorCRL map[string]any
	_ = json.Unmarshal(raw, &anchorCRL)
	other := fixedCA(t, "Other CA", nil)
	if _, _, err := pkiCreate(t, &s, "pki.cas", pkiBody(t, "anchor", other, map[string]any{"crl": anchorCRL}), "14"); !strings.Contains(faultText(err), "/crl") {
		t.Fatalf("keyless CRL: %s", faultText(err))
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
