package pki

import (
	"bytes"
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"math/big"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/andaru-project/andaru/internal/msg"
	"github.com/andaru-project/andaru/internal/secret"
)

func mustCA(t *testing.T, algorithm string, parent *Issuer) (Issued, Issuer) {
	t.Helper()
	ca, err := NewCA(CARequest{CommonName: "Andaru Test CA", Organization: "Andaru", KeyAlgorithm: algorithm, ValidDays: 365}, parent)
	if err != nil {
		t.Fatalf("NewCA(%s): %v", algorithm, err)
	}
	issuer, err := ParseIssuer(ca.CertPEM, ca.KeyPEM)
	if err != nil {
		t.Fatalf("ParseIssuer: %v", err)
	}
	return ca, issuer
}

func TestCAAndLeafEveryAlgorithm(t *testing.T) {
	for _, algorithm := range Algorithms {
		t.Run(algorithm, func(t *testing.T) {
			ca, root := mustCA(t, algorithm, nil)
			if !ca.Info.IsCA || ca.Info.KeyAlgorithm != algorithm || ca.Info.Subject != "CN=Andaru Test CA,O=Andaru" {
				t.Fatalf("CA info = %+v", ca.Info)
			}
			leaf, err := NewLeaf(LeafRequest{CommonName: "fw.example.com", SANs: []string{"fw.example.com", "192.0.2.1", "2001:db8::1"}, Usage: "server", KeyAlgorithm: algorithm, ValidDays: 30}, root)
			if err != nil {
				t.Fatalf("NewLeaf: %v", err)
			}
			info, cert, err := Inspect(leaf.CertPEM)
			if err != nil {
				t.Fatal(err)
			}
			if info.IsCA || info.KeyAlgorithm != algorithm || strings.Join(info.SANs, ",") != "fw.example.com,192.0.2.1,2001:db8::1" {
				t.Fatalf("leaf info = %+v", info)
			}
			if len(info.FingerprintSHA256) != 64 || info.FingerprintSHA256 != strings.ToLower(info.FingerprintSHA256) || info.Serial == "" {
				t.Fatalf("fingerprint/serial = %q/%q", info.FingerprintSHA256, info.Serial)
			}
			if _, err := time.Parse(time.RFC3339, info.NotAfter); err != nil || !strings.HasSuffix(info.NotAfter, "Z") {
				t.Fatalf("notAfter %q is not RFC 3339 UTC", info.NotAfter)
			}
			pool := x509.NewCertPool()
			pool.AddCert(root.Cert)
			if _, err := cert.Verify(x509.VerifyOptions{Roots: pool, DNSName: "fw.example.com"}); err != nil {
				t.Fatalf("leaf does not verify: %v", err)
			}
			key, err := ParseKey(leaf.KeyPEM)
			if err != nil || !Matches(cert, key) {
				t.Fatalf("leaf key: %v", err)
			}
		})
	}
}

func TestIntermediateAndUsage(t *testing.T) {
	_, root := mustCA(t, "ecdsa-p256", nil)
	inter, issuer := mustCA(t, "ecdsa-p384", &root)
	if err := issuer.Cert.CheckSignatureFrom(root.Cert); err != nil || !issuer.Cert.MaxPathLenZero {
		t.Fatalf("intermediate not signed by root as a path-length-zero CA: %v", err)
	}
	client, err := NewLeaf(LeafRequest{CommonName: "alice", Usage: "client", KeyAlgorithm: "ecdsa-p256", ValidDays: 3650}, issuer)
	if err != nil {
		t.Fatal(err)
	}
	_, cert, _ := Inspect(client.CertPEM)
	if len(cert.ExtKeyUsage) != 1 || cert.ExtKeyUsage[0] != x509.ExtKeyUsageClientAuth || len(cert.DNSNames) != 0 {
		t.Fatalf("client EKU/SANs = %v/%v", cert.ExtKeyUsage, cert.DNSNames)
	}
	if cert.NotAfter.After(issuer.Cert.NotAfter) {
		t.Fatal("leaf outlives its CA")
	}
	// The leaf imports with the intermediate as its chain.
	imported, err := Import(client.CertPEM, inter.CertPEM, client.KeyPEM)
	if err != nil {
		t.Fatalf("Import: %v", err)
	}
	if string(imported.ChainPEM) != string(inter.CertPEM) {
		t.Fatal("chain not kept")
	}
}

func TestLeafRejections(t *testing.T) {
	_, root := mustCA(t, "ecdsa-p256", nil)
	for name, req := range map[string]LeafRequest{
		"bad usage":    {CommonName: "x", Usage: "signing", KeyAlgorithm: "ecdsa-p256", ValidDays: 1},
		"bad days":     {CommonName: "x", Usage: "server", KeyAlgorithm: "ecdsa-p256", ValidDays: 3651},
		"bad SAN":      {CommonName: "x", SANs: []string{"not a name"}, Usage: "server", KeyAlgorithm: "ecdsa-p256", ValidDays: 1},
		"bad key":      {CommonName: "x", Usage: "server", KeyAlgorithm: "ed25519", ValidDays: 1},
		"control char": {CommonName: "x\n", Usage: "server", KeyAlgorithm: "ecdsa-p256", ValidDays: 1},
	} {
		if _, err := NewLeaf(req, root); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := NewCA(CARequest{CommonName: "x", KeyAlgorithm: "ecdsa-p256", ValidDays: 36501}, nil); err == nil {
		t.Error("CA validDays above 36500 accepted")
	}
}

func TestImportRejections(t *testing.T) {
	_, root := mustCA(t, "ecdsa-p256", nil)
	other, _ := mustCA(t, "ecdsa-p256", nil)
	leaf, err := NewLeaf(LeafRequest{CommonName: "a.example", Usage: "server", KeyAlgorithm: "ecdsa-p256", ValidDays: 10}, root)
	if err != nil {
		t.Fatal(err)
	}
	stranger, _ := NewLeaf(LeafRequest{CommonName: "b.example", Usage: "server", KeyAlgorithm: "ecdsa-p256", ValidDays: 10}, root)
	if _, err := Import(leaf.CertPEM, nil, stranger.KeyPEM); err == nil {
		t.Error("mismatched key accepted")
	}
	if _, err := Import(leaf.CertPEM, other.CertPEM, leaf.KeyPEM); err == nil {
		t.Error("chain that did not sign the leaf accepted")
	}
	if _, err := Import(append([]byte("junk\n"), leaf.CertPEM...), nil, leaf.KeyPEM); err == nil {
		t.Error("text before the PEM accepted")
	}
	if _, err := Import(leaf.CertPEM, nil, secret.SecretValue(leaf.CertPEM)); err == nil {
		t.Error("certificate as key accepted")
	}
	// A full chain pasted as the certificate splits into leaf and chain.
	imported, err := Import(leaf.CertPEM, nil, leaf.KeyPEM)
	if err != nil || imported.ChainPEM != nil {
		t.Fatalf("plain import = %v, chain %q", err, imported.ChainPEM)
	}
	full := append(append([]byte{}, leaf.CertPEM...), Encode(root.Cert)...)
	if imported, err = Import(full, nil, leaf.KeyPEM); err != nil || string(imported.ChainPEM) != string(Encode(root.Cert)) {
		t.Fatalf("full chain import = %v", err)
	}
	expired := now
	now = func() time.Time { return time.Now().AddDate(0, 0, 20) }
	defer func() { now = expired }()
	if _, err := Import(leaf.CertPEM, nil, leaf.KeyPEM); err == nil {
		t.Error("expired certificate accepted")
	}
}

// A server key and a client key for it that openvpn --genkey wrote.
const (
	openvpnV2Server = `-----BEGIN OpenVPN tls-crypt-v2 server key-----
eoltdH2ZftQkQ+RM66aUgE7da/cOX8qvyojAUR9Z75URi2QBHSxj4tSDmhLOvbfb
wAWHV8XVaKGmvZUgLBkjojocfbaweGQsqIFAKOXjuDZgMQrrfZyd4eZ+NbdDzmVl
tm3ddRAik6sZqpSrJ2yndcj5RteRKWyxZ3D5NVCPdBs=
-----END OpenVPN tls-crypt-v2 server key-----
`
	openvpnV2Client = `-----BEGIN OpenVPN tls-crypt-v2 client key-----
W3kj0zrL/KGq2cbwJwTvQTtfn90cGbLTanU+PkxzVvpnJ1aHcgGNdjFX7456YN8Z
EUK+0Fqivcu6EmepYNY7OvmStRikS30Tsm3dviqGURaBiP0bXUG5yhcFHkqrjtKg
S2wdJPW6gp8J1xhMtwGp5tJZxALhRlQ6tJmYnBTmJHmzEJOP6b1NMmj5pPvQBi9x
k4tPKXH+/ft1BHJknYzIK+0xr3PFxf29Hou/PAz9oI8Fqhh8jtb8vFVzDF5LAjkq
QWeSGU9Kz8TF4Ouhvi38LW/m0OCNh1YDYc0TU/5oPaAx37SJKBCEdImWcZWKoX8g
t+Bc8BvU3jrLrndLrO0RaJWJH8a4Dr9tntjJ8a0gIgScRHNaBrYL8y6KZkSKpV5l
DYTZ8CXpQEzHX1mcuaQgLnraIQGgedV9RPcKihF02+A2k8f0x3K3aNMau0McawbB
WmosUTlDedMM9+bUPcTwqyo8hBrKSIVBf+Fg2ux8c4sMkCywaRteRz3IwNvmILXp
srGIYoxHkUkG/+KM8GRSxsLpAC4pwEnzdDxoXhaIkty3rXO6CuZHff66pG43admE
Lj0Yphy3tBzWBje+g+LTB7+XMfIRhQXz6T1k0fbixfDjw04rgR6JhhKQWsy6S62Z
vXNPWL6PPyvc24rjYPI7I467lzKKADG9z0Jz2fn8wJV6chzz4XdiBeIZhcb/IFvq
2bB96wu2WXFzAtHstCY+P+EwR7MIvAduXAEr
-----END OpenVPN tls-crypt-v2 client key-----
`
)

// unwrapV2 is what an OpenVPN server does with a client key: it checks the wrapped copy with the server key, and
// returns the client key it holds, which must be the one beside it.
func unwrapV2(t *testing.T, server, client secret.SecretValue) {
	t.Helper()
	s, _ := pem.Decode([]byte(server))
	c, _ := pem.Decode([]byte(client))
	kc, wrapped := c.Bytes[:256], c.Bytes[256:]
	length, tag, encrypted := wrapped[len(wrapped)-2:], wrapped[:32], wrapped[32:len(wrapped)-2]
	if int(binary.BigEndian.Uint16(length)) != len(wrapped) {
		t.Fatalf("wrapped length %x for %d bytes", length, len(wrapped))
	}
	block, _ := aes.NewCipher(s.Bytes[:32])
	plain := make([]byte, len(encrypted))
	cipher.NewCTR(block, tag[:16]).XORKeyStream(plain, encrypted)
	mac := hmac.New(sha256.New, s.Bytes[64:96])
	mac.Write(length)
	mac.Write(plain)
	if !hmac.Equal(mac.Sum(nil), tag) || !bytes.Equal(plain[:256], kc) {
		t.Fatal("the server key does not unwrap the client key")
	}
}

func TestTLSCryptV2(t *testing.T) {
	unwrapV2(t, openvpnV2Server, openvpnV2Client) // the check above reads OpenVPN's own keys
	server, err := TLSCryptV2ServerKey()
	if err != nil {
		t.Fatal(err)
	}
	if TLSCryptKeyKind(server) != TLSCryptV2Server || TLSCryptKeyKind(openvpnV2Server) != TLSCryptV2Server {
		t.Fatalf("server key kind: %s", server)
	}
	client, err := TLSCryptV2ClientKey(server)
	if err != nil {
		t.Fatal(err)
	}
	if TLSCryptKeyKind(client) != TLSCryptV2Client || TLSCryptKeyKind(openvpnV2Client) != TLSCryptV2Client {
		t.Fatalf("client key kind: %s", client)
	}
	unwrapV2(t, server, client)
	if other, _ := TLSCryptV2ClientKey(server); other == client {
		t.Fatal("two client keys are the same")
	}
	if _, err := TLSCryptV2ClientKey(client); err == nil {
		t.Fatal("a client key wrapped a client key")
	}
	static := "-----BEGIN OpenVPN Static key V1-----\n" + strings.Repeat("0123456789abcdef0123456789abcdef\n", 16) + "-----END OpenVPN Static key V1-----\n"
	if got := TLSCryptKeyBlock(secret.SecretValue("#\r\n# 2048 bit OpenVPN static key\r\n#\r\n" + static + "\r\n")); string(got) != static {
		t.Fatalf("block %q", got)
	}
	for key, want := range map[string]TLSCryptKind{
		static: TLSCryptV1,
		strings.Replace(static, "0123", "zz23", 1):                                        TLSCryptInvalid,
		strings.Replace(openvpnV2Server, "eolt", "", 1):                                   TLSCryptInvalid,
		strings.Replace(openvpnV2Client, "2bB96wu2WXFzAtHstCY+P+EwR7MIvAduXAEr\n", "", 1): TLSCryptInvalid, // cut short
		openvpnV2Server + openvpnV2Client:                                                 TLSCryptInvalid,
		"client\n<tls-crypt-v2>\n" + openvpnV2Client:                                      TLSCryptInvalid,
		string(pem.EncodeToMemory(&pem.Block{Type: "OpenVPN tls-crypt-v2 client key", Bytes: append(make([]byte, 256+33), 0, 35)})): TLSCryptInvalid, // too short to wrap a key
		"": TLSCryptInvalid,
	} {
		if got := TLSCryptKeyKind(secret.SecretValue(key)); got != want {
			t.Errorf("%q: kind %d, want %d", key, got, want)
		}
	}
}

func TestSelfSignedAndImportCA(t *testing.T) {
	clock := now
	defer func() { now = clock }()
	issued := time.Date(2026, 3, 8, 12, 0, 0, 0, time.UTC)
	now = func() time.Time { return issued }
	root, issuer := mustCA(t, "ecdsa-p256", nil)
	inter, interIssuer := mustCA(t, "ecdsa-p256", &issuer)
	leaf, err := NewLeaf(LeafRequest{CommonName: "a.example", Usage: "server", KeyAlgorithm: "ecdsa-p256", ValidDays: 10}, interIssuer)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		pem  []byte
		want bool
	}{{"root", root.CertPEM, true}, {"intermediate", inter.CertPEM, false}, {"leaf", leaf.CertPEM, false}} {
		if _, c, err := Inspect(tc.pem); err != nil || SelfSigned(c) != tc.want {
			t.Errorf("%s: SelfSigned = %v (%v), want %v", tc.name, !tc.want, err, tc.want)
		}
	}

	// An external CA is a root's certificate alone, whatever its key; an intermediate whose issuer is not stored (which
	// gives a TLS client no root to stop at), a leaf, a bundle or a key is refused.
	if info, _, err := ImportCA(root.CertPEM, nil); err != nil || !info.IsCA || info.Subject != "CN=Andaru Test CA,O=Andaru" {
		t.Fatalf("ImportCA = %+v, %v", info, err)
	}
	p521, err := ecdsa.GenerateKey(elliptic.P521(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: "P-521 root"}, NotBefore: issued.Add(-time.Hour), NotAfter: issued.AddDate(1, 0, 0),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, p521.Public(), p521)
	if err != nil {
		t.Fatal(err)
	}
	if info, _, err := ImportCA(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), nil); err != nil || info.KeyAlgorithm != "" {
		t.Fatalf("P-521 root: %+v, %v", info, err)
	}
	rsa1024, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	der, err = x509.CreateCertificate(rand.Reader, tmpl, tmpl, rsa1024.Public(), rsa1024)
	if err != nil {
		t.Fatal(err)
	}
	for name, pem := range map[string][]byte{
		"weak key":     pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		"intermediate": inter.CertPEM,
		"leaf":         leaf.CertPEM,
		"bundle":       append(append([]byte{}, inter.CertPEM...), root.CertPEM...),
		"key":          []byte(root.KeyPEM),
		"junk":         append([]byte("junk\n"), root.CertPEM...),
	} {
		if _, _, err := ImportCA(pem, nil); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	now = func() time.Time { return issued.AddDate(2, 0, 0) }
	if _, _, err := ImportCA(root.CertPEM, nil); err == nil {
		t.Error("expired CA accepted")
	}
	now = func() time.Time { return issued.Add(-time.Hour) }
	if _, _, err := ImportCA(root.CertPEM, nil); err == nil {
		t.Error("CA not yet valid accepted")
	}
}

// A remote service's own self-signed certificate (CA:FALSE, a key usage without keyCertSign, as a NAS generates one)
// is a trust anchor too (#490); its key must still be one Andaru accepts.
func TestImportCASelfSignedCertificate(t *testing.T) {
	clock := now
	defer func() { now = clock }()
	issued := time.Date(2026, 3, 8, 12, 0, 0, 0, time.UTC)
	now = func() time.Time { return issued }
	selfSigned := func(key crypto.Signer) []byte {
		t.Helper()
		tmpl := &x509.Certificate{SerialNumber: big.NewInt(9), Subject: pkix.Name{CommonName: "nas.example"}, DNSNames: []string{"nas.example"},
			NotBefore: issued.Add(-time.Hour), NotAfter: issued.AddDate(1, 0, 0), BasicConstraintsValid: true,
			KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
		if err != nil {
			t.Fatal(err)
		}
		return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	}
	p256, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if info, _, err := ImportCA(selfSigned(p256), nil); err != nil || info.IsCA || info.Subject != "CN=nas.example" {
		t.Fatalf("self-signed certificate: %+v, %v", info, err)
	}
	// Any strong key, as a CA's: Andaru only verifies against it. It serves none of them.
	p521, err := ecdsa.GenerateKey(elliptic.P521(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	rsa3072, err := rsa.GenerateKey(rand.Reader, 3072)
	if err != nil {
		t.Fatal(err)
	}
	for name, key := range map[string]crypto.Signer{"P-521": p521, "RSA 3072": rsa3072} {
		if info, _, err := ImportCA(selfSigned(key), nil); err != nil || info.KeyAlgorithm != "" {
			t.Errorf("%s self-signed certificate: %+v, %v", name, info, err)
		}
	}
	keyPEM := func(key crypto.Signer) secret.SecretValue {
		der, err := x509.MarshalPKCS8PrivateKey(key)
		if err != nil {
			t.Fatal(err)
		}
		return secret.SecretValue(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
	}
	if _, err := Import(selfSigned(rsa3072), nil, keyPEM(rsa3072)); err == nil {
		t.Error("served a self-signed certificate with an RSA 3072 key")
	}
	if _, err := Import(selfSigned(p256), nil, keyPEM(p256)); err != nil {
		t.Errorf("self-signed P-256 certificate import: %v", err)
	}
	p224, err := ecdsa.GenerateKey(elliptic.P224(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := ImportCA(selfSigned(p224), nil); err == nil {
		t.Error("self-signed certificate with a P-224 key accepted")
	}
	_, issuer := mustCA(t, "ecdsa-p256", nil)
	leaf, err := NewLeaf(LeafRequest{CommonName: "a.example", Usage: "server", KeyAlgorithm: "ecdsa-p256", ValidDays: 10}, issuer)
	if err != nil {
		t.Fatal(err)
	}
	var refusal *msg.Error
	if _, _, err := ImportCA(leaf.CertPEM, nil); !errors.As(err, &refusal) || refusal.Key != notSelfSigned {
		t.Errorf("issued leaf: %v", err)
	}
	inter, _ := mustCA(t, "ecdsa-p256", &issuer)
	if _, _, err := ImportCA(inter.CertPEM, nil); !errors.As(err, &refusal) || refusal.Key != issuerNotStored {
		t.Errorf("intermediate: %v", err)
	}
}

// An intermediate CA's certificate is imported when a stored CA issued it, which becomes its parent (#506): the one
// whose key signed it, of those with its issuer's name; a CA issued by none is refused, and so is a leaf.
func TestImportCAIntermediate(t *testing.T) {
	clock := now
	defer func() { now = clock }()
	issued := time.Date(2026, 3, 8, 12, 0, 0, 0, time.UTC)
	now = func() time.Time { return issued }
	parse := func(p []byte) *x509.Certificate {
		t.Helper()
		_, c, err := Inspect(p)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	// Two roots of the same name: only the second signed the intermediate.
	sibling, _ := mustCA(t, "ecdsa-p256", nil)
	root, rootIssuer := mustCA(t, "ecdsa-p256", nil)
	inter, interIssuer := mustCA(t, "ecdsa-p256", &rootIssuer)
	leaf, err := NewLeaf(LeafRequest{CommonName: "a.example", Usage: "server", KeyAlgorithm: "ecdsa-p256", ValidDays: 10}, interIssuer)
	if err != nil {
		t.Fatal(err)
	}
	stored := []*x509.Certificate{parse(sibling.CertPEM), parse(root.CertPEM)}
	info, parent, err := ImportCA(inter.CertPEM, stored)
	if err != nil || !info.IsCA || parent != 1 {
		t.Fatalf("intermediate: %+v parent %v, %v", info, parent, err)
	}
	if _, parent, err := ImportCA(root.CertPEM, stored); err != nil || parent != -1 {
		t.Fatalf("a root has no parent: %v, %v", parent, err)
	}
	var refusal *msg.Error
	if _, _, err := ImportCA(inter.CertPEM, stored[:1]); !errors.As(err, &refusal) || refusal.Key != issuerNotStored {
		t.Errorf("issued by a root of the same name only: %v", err)
	}
	if _, _, err := ImportCA(leaf.CertPEM, append(stored, parse(inter.CertPEM))); !errors.As(err, &refusal) || refusal.Key != notSelfSigned {
		t.Errorf("leaf of a stored CA: %v", err)
	}
	// A renewed root keeps its name and key: its current certificate is the parent, wherever the expired one is listed.
	renewed := func(notBefore time.Time) *x509.Certificate {
		t.Helper()
		tmpl := *rootIssuer.Cert
		tmpl.SerialNumber, tmpl.NotBefore, tmpl.NotAfter = big.NewInt(notBefore.Unix()), notBefore, notBefore.AddDate(1, 0, 0)
		der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, rootIssuer.Key.Public(), rootIssuer.Key)
		if err != nil {
			t.Fatal(err)
		}
		return parse(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	}
	generations := []*x509.Certificate{renewed(issued.AddDate(-2, 0, 0)), renewed(issued.AddDate(0, -1, 0))}
	if _, parent, err := ImportCA(inter.CertPEM, generations); err != nil || parent != 1 {
		t.Errorf("expired generation listed first: parent %d, %v", parent, err)
	}
	if _, parent, err := ImportCA(inter.CertPEM, generations[:1]); err != nil || parent != 0 {
		t.Errorf("expired generation alone: parent %d, %v", parent, err)
	}
	now = func() time.Time { return issued.AddDate(2, 0, 0) }
	if _, _, err := ImportCA(inter.CertPEM, stored); err == nil {
		t.Error("expired intermediate accepted")
	}
}

// A CA enters Andaru with a key of the allowlist (NIST SP 800-57 Part 1: 112 bits of security or more) and, when its
// certificate states a key usage, keyCertSign (RFC 5280 4.2.1.3).
func TestCAKeyAndUsage(t *testing.T) {
	clock := now
	defer func() { now = clock }()
	issued := time.Date(2026, 3, 8, 12, 0, 0, 0, time.UTC)
	now = func() time.Time { return issued }
	root := func(key crypto.Signer, usage x509.KeyUsage, extra ...pkix.Extension) []byte {
		t.Helper()
		tmpl := &x509.Certificate{SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: "root"}, NotBefore: issued.Add(-time.Hour), NotAfter: issued.AddDate(1, 0, 0),
			IsCA: true, BasicConstraintsValid: true, KeyUsage: usage, ExtraExtensions: extra}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
		if err != nil {
			t.Fatal(err)
		}
		return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	}
	ecKey := func(c elliptic.Curve) crypto.Signer {
		k, err := ecdsa.GenerateKey(c, rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	_, ed, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	rsa1024, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	p256 := ecKey(elliptic.P256())
	emptyBits, err := asn1.Marshal(asn1.BitString{})
	if err != nil {
		t.Fatal(err)
	}
	for name, tc := range map[string]struct {
		pem  []byte
		want msg.Key // "" accepted
	}{
		"P-521":                     {root(ecKey(elliptic.P521()), x509.KeyUsageCertSign), ""},
		"Ed25519":                   {root(ed, x509.KeyUsageCertSign), ""},
		"no key usage":              {root(p256, 0), ""},
		"P-224":                     {root(ecKey(elliptic.P224()), x509.KeyUsageCertSign), caKeyUnsupported},
		"RSA 1024":                  {root(rsa1024, x509.KeyUsageCertSign), caKeyUnsupported},
		"key usage without signing": {root(p256, x509.KeyUsageDigitalSignature|x509.KeyUsageCRLSign), caCannotSign},
		"empty key usage":           {root(p256, 0, pkix.Extension{Id: asn1.ObjectIdentifier{2, 5, 29, 15}, Critical: true, Value: emptyBits}), caCannotSign},
	} {
		_, _, err := ImportCA(tc.pem, nil)
		m, _ := errors.AsType[*msg.Error](err)
		if tc.want == "" && err != nil || tc.want != "" && (m == nil || m.Key != tc.want) {
			t.Errorf("%s: ImportCA = %v, want %q", name, err, tc.want)
		}
		// Inspect, which reads every CA a configuration holds, refuses it too.
		if _, _, err := Inspect(tc.pem); (err == nil) != (tc.want == "") {
			t.Errorf("%s: Inspect = %v, want %q", name, err, tc.want)
		}
	}
}

// Ancestors follows parent links from a CA up to its self-signed root, and refuses any path that does not reach one.
func TestAncestors(t *testing.T) {
	root, rootIssuer := mustCA(t, "ecdsa-p256", nil)
	inter, _ := mustCA(t, "ecdsa-p256", &rootIssuer)
	other, _ := mustCA(t, "ecdsa-p256", nil)
	type ca struct{ pem, parent string }
	lookup := func(cas map[string]ca) func(string) (string, string, bool) {
		return func(id string) (string, string, bool) { c, ok := cas[id]; return c.pem, c.parent, ok }
	}
	good := map[string]ca{"root": {string(root.CertPEM), ""}, "inter": {string(inter.CertPEM), "root"}}
	for id, want := range map[string]string{"root": "", "inter": string(root.CertPEM)} {
		if got, ok := Ancestors(id, lookup(good)); !ok || got != want {
			t.Fatalf("%s: %v %q", id, ok, got)
		}
	}
	// Two CAs that each sign the other: a path that never reaches a root ends at the depth limit.
	keyA, _ := GenerateKey("ecdsa-p256")
	keyB, _ := GenerateKey("ecdsa-p256")
	at := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	tmpl := func(cn string) *x509.Certificate {
		return &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: cn}, NotBefore: at, NotAfter: at.AddDate(1, 0, 0),
			IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	}
	signed := func(cn string, key crypto.Signer, by string, byKey crypto.Signer) string {
		der, err := x509.CreateCertificate(rand.Reader, tmpl(cn), tmpl(by), key.Public(), byKey)
		if err != nil {
			t.Fatal(err)
		}
		return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	}
	cycle := map[string]ca{"inter": {signed("A", keyA, "B", keyB), "b"}, "b": {signed("B", keyB, "A", keyA), "inter"}}
	// A path of 10 parents reaches its root; one of 11 is refused.
	key, _ := GenerateKey("ecdsa-p256")
	long := map[string]ca{"0": {signed("0", key, "0", key), ""}}
	for i := 1; i <= 11; i++ {
		next, _ := GenerateKey("ecdsa-p256")
		long[strconv.Itoa(i)] = ca{signed(strconv.Itoa(i), next, strconv.Itoa(i-1), key), strconv.Itoa(i - 1)}
		key = next
	}
	if _, ok := Ancestors("10", lookup(long)); !ok {
		t.Fatal("10 parents refused")
	}
	if _, ok := Ancestors("11", lookup(long)); ok {
		t.Fatal("11 parents accepted")
	}
	for name, cas := range map[string]map[string]ca{
		"parent missing": {"inter": {string(inter.CertPEM), "root"}},
		"CA missing":     {},
		"not its parent": {"inter": {string(inter.CertPEM), "other"}, "other": {string(other.CertPEM), ""}},
		"rootless":       {"inter": {string(inter.CertPEM), ""}},
		"unparsable":     {"inter": {"x", "root"}, "root": {string(root.CertPEM), ""}},
		"cycle":          cycle,
		// Signed by the parent's key, but naming another issuer: a peer cannot build the path through this parent.
		"another issuer": {"inter": {signed("I", keyA, "Elsewhere", keyB), "b"}, "b": {signed("B", keyB, "B", keyB), ""}},
	} {
		if got, ok := Ancestors("inter", lookup(cas)); ok || got != "" {
			t.Fatalf("%s: accepted %q", name, got)
		}
	}
}
