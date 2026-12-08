package generation

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"testing"
	"time"
)

var testIssuer = sync.OnceValues(func() (*x509.Certificate, *ecdsa.PrivateKey) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		panic(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "CA"}, IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign, SubjectKeyId: []byte{1},
		NotBefore: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC), NotAfter: time.Date(2036, 1, 1, 0, 0, 0, 0, time.UTC)}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		panic(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		panic(err)
	}
	return cert, key
})

// testCRL is a CRL numbered number, issued by the test CA, revoking serials.
func testCRL(t *testing.T, number int64, serials ...int64) string {
	t.Helper()
	cert, key := testIssuer()
	at := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC).Add(time.Duration(number) * time.Hour)
	list := &x509.RevocationList{Number: big.NewInt(number), ThisUpdate: at, NextUpdate: at.Add(180 * 24 * time.Hour)}
	for _, s := range serials {
		list.RevokedCertificateEntries = append(list.RevokedCertificateEntries, x509.RevocationListEntry{SerialNumber: big.NewInt(s), RevocationTime: at})
	}
	der, err := x509.CreateRevocationList(rand.Reader, list, cert, key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "X509 CRL", Bytes: der}))
}

// A CRL issued again with the same revocations is placed without the restart that drops every client; one that
// revokes another certificate restarts the instance, ending the revoked client's session.
func TestOpenVPNCRLSync(t *testing.T) {
	crl := "/run/andaru-openvpn/ovpn0/crl.pem"
	b := newBench(t)
	b.live(one)
	first := instance("dev ovpn0\ncrl-verify " + crl + "\n")
	first[crl] = testCRL(t, 1, 7)
	if err := b.applyConfirmed(first); err != nil {
		t.Fatal(err)
	}
	renewed := testCRL(t, 2, 7)
	from := len(b.net.argv)
	if err := b.r.SyncCertificates(t.Context(), CertSync{OpenVPN: map[string]map[string]string{"ovpn0": {"crl.pem": renewed}}}); err != nil {
		t.Fatal(err)
	}
	if data, _ := os.ReadFile(filepath.Join(b.net.root, crl)); string(data) != renewed {
		t.Fatal("the renewed CRL is not in place")
	}
	if got := b.openvpnCommands(from); len(got) != 0 {
		t.Fatalf("a renewed CRL restarted the instance: %q", got)
	}
	// The apply rendering it leaves the instance running too.
	next := instance("dev ovpn0\ncrl-verify " + crl + "\n")
	next[crl] = renewed
	from = len(b.net.argv)
	if err := b.applyConfirmed(next); err != nil {
		t.Fatal(err)
	}
	if got := b.openvpnCommands(from); slices.Contains(got, "systemctl stop "+ovpnUnit0) || slices.Contains(got, "systemctl restart "+ovpnUnit0) {
		t.Fatalf("an apply restarted the instance for a renewed CRL: %q", got)
	}
	from = len(b.net.argv)
	if err := b.r.SyncCertificates(t.Context(), CertSync{OpenVPN: map[string]map[string]string{"ovpn0": {"crl.pem": testCRL(t, 3, 7, 9)}}}); err != nil {
		t.Fatal(err)
	}
	if got := b.openvpnCommands(from); !slices.Equal(got, []string{"systemctl try-restart " + ovpnUnit0}) {
		t.Fatalf("a revocation did not restart the instance: %q", got)
	}
}
