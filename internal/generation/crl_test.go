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
	"strings"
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
		// Valid at any time: a real charon checks it against its own clock.
		NotBefore: time.Unix(0, 0), NotAfter: time.Date(9999, 12, 31, 0, 0, 0, 0, time.UTC)}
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

// A CRL cert-sync places ends the SAs of the connections that trust its CA when it revokes another certificate, which
// the next apply, finding it in place, would not (#603). One that revokes no other ends none, nor does a renewed
// certificate.
func TestIPsecCRLSyncEndsRevokedSAs(t *testing.T) {
	const ca = "ca_00000001-0000-4000-8000-000000000001"
	crl := ipsecDir + "/x509crl/" + ca + ".crl"
	conf := strings.Replace(swanctlConf(ipsA, ipsB), "\t"+ipsA+" {\n", "\t"+ipsA+" {\n\t\tcerts = "+ipsCertPEM+"\n\t\tcacerts = "+ipsecDir+"/x509ca/"+ca+".pem\n", 1)
	conf = strings.Replace(conf, "\t\t\t"+ipsA+" {\n", "\t\t\t"+ipsA+" {\n\t\t\t\tstart_action = start\n", 1)
	b := newBench(t)
	b.live(one)
	first := withIPsec(conf)
	first[ipsecDir+"/x509ca/"+ca+".pem"], first[crl] = "CA\n", testCRL(t, 1, 7)
	if err := b.applyConfirmed(first); err != nil {
		t.Fatal(err)
	}
	b.net.sas = sasOf(ipsA, ipsB)
	end := "swanctl --terminate --ike " + ipsA + " --force --timeout -1"
	sync := func(files map[string]string) error {
		b.net.argv = nil
		return b.r.SyncCertificates(t.Context(), CertSync{IPsec: files})
	}
	if err := sync(map[string]string{"x509crl/" + ca + ".crl": testCRL(t, 2, 7), "x509/" + ipsCrt + ".pem": "RENEWED\n"}); err != nil || b.net.ran("swanctl --load-all") != 1 || b.net.ran("swanctl --terminate") != 0 {
		t.Fatalf("a renewed CRL and certificate: %v %q", err, b.net.argv)
	}
	// A CRL issued after its CA's key was replaced starts empty: it refuses no peer.
	if err := sync(map[string]string{"x509crl/" + ca + ".crl": testCRL(t, 3)}); err != nil || b.net.ran("swanctl --load-all") != 1 || b.net.ran("swanctl --terminate") != 0 {
		t.Fatalf("a CRL that drops a revocation: %v %q", err, b.net.argv)
	}
	revoking := map[string]string{"x509crl/" + ca + ".crl": testCRL(t, 4, 7, 9)}
	// An apply could not end ipsB's SA: a revocation does not forget it.
	if err := b.r.writePendingTerminations([]string{ipsB}); err != nil {
		t.Fatal(err)
	}
	// Neither a reload nor an end that fails forgets the SA, though a retry finds the CRL in place.
	for _, fail := range []string{"swanctl --load-all", "swanctl --terminate"} {
		b.net.fail = fail
		if err := sync(revoking); err == nil {
			t.Fatalf("%s: the failure went unreported", fail)
		}
	}
	// One whose end failed starts again too: its SA may have gone by itself, and the retry would find none.
	if b.net.ran("swanctl --initiate --child "+ipsA) != 1 {
		t.Fatalf("the connection stays down: %q", b.net.argv)
	}
	// So does one that ended while another's did not, and only after that end was tried: a start can wait for DNS.
	b.net.fail = "swanctl --terminate --ike " + ipsB
	if err := sync(revoking); err == nil || b.net.ran(end) != 1 || b.net.ran("swanctl --initiate --child "+ipsA) != 1 {
		t.Fatalf("a revocation with an SA left: %v %q", err, b.net.argv)
	}
	if last := b.net.argv[len(b.net.argv)-1]; !strings.HasPrefix(last, "swanctl --initiate") {
		t.Fatalf("a start held up the end of another SA: %q", b.net.argv)
	}
	b.net.fail, b.net.sas = "", sasOf(ipsA, ipsB)
	if err := sync(revoking); err != nil || b.net.ran("swanctl --terminate --ike "+ipsB) != 1 || b.net.ran("swanctl --terminate") != 1 {
		t.Fatalf("the SA left: %v %q", err, b.net.argv)
	}
	if b.exists(ipsecTerminatePending) || b.exists(ipsecReloadPending) {
		t.Fatal("a marker stayed")
	}
	if err := sync(revoking); err != nil || len(b.net.argv) != 0 {
		t.Fatalf("nothing changed: %v %q", err, b.net.argv)
	}
	// A stopped strongSwan holds no SA to end once it starts.
	b.net.strongswan = false
	if err := sync(map[string]string{"x509crl/" + ca + ".crl": testCRL(t, 5, 7, 9, 11)}); err != nil || b.exists(ipsecTerminatePending) {
		t.Fatalf("stopped: %v, or a marker stayed", err)
	}
}
