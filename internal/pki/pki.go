// Package pki issues and inspects the X.509 certificates and OpenVPN static keys Andaru manages. It uses the
// standard library alone and performs no I/O: callers store what it returns.
package pki

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/andaru-project/andaru/internal/msg"
	"github.com/andaru-project/andaru/internal/secret"
)

const (
	caCannotSign     msg.Key = "pki.caCannotSign"
	caKeyUnsupported msg.Key = "pki.caKeyUnsupported"
	issuerNotStored  msg.Key = "pki.issuerNotStored"
	notSelfSigned    msg.Key = "pki.notSelfSigned"
)

// Algorithms are the key algorithms Andaru generates and accepts.
var Algorithms = []string{"ecdsa-p256", "ecdsa-p384", "rsa-2048", "rsa-4096"}

// Issuer is a CA certificate with its private key, able to sign.
type Issuer struct {
	Cert *x509.Certificate
	Key  crypto.Signer
}

// Info is what Andaru records of a certificate beside its PEM.
type Info struct {
	Subject           string
	SANs              []string
	Serial            string
	FingerprintSHA256 string
	NotBefore         string
	NotAfter          string
	KeyAlgorithm      string // empty for a CA whose key is none Andaru makes
	IsCA              bool
}

// Issued is a newly signed certificate and its new private key, both PEM.
type Issued struct {
	CertPEM []byte
	KeyPEM  secret.SecretValue
	Info    Info
}

// CARequest describes a root or intermediate CA.
type CARequest struct {
	CommonName, Organization, KeyAlgorithm string
	ValidDays                              int
}

// LeafRequest describes a certificate signed by a CA. Usage is server, client or both.
type LeafRequest struct {
	CommonName, Usage, KeyAlgorithm string
	SANs                            []string
	ValidDays                       int
}

var dnsName = regexp.MustCompile(`^(\*\.)?([a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)*[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$`)

// now is the clock certificates are dated by; tests replace it.
var now = time.Now

// GenerateKey makes a private key of one of Algorithms.
func GenerateKey(algorithm string) (crypto.Signer, error) {
	switch algorithm {
	case "ecdsa-p256":
		return ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	case "ecdsa-p384":
		return ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	case "rsa-2048":
		return rsa.GenerateKey(rand.Reader, 2048)
	case "rsa-4096":
		return rsa.GenerateKey(rand.Reader, 4096)
	}
	return nil, fmt.Errorf("unsupported key algorithm %q", algorithm)
}

// NewCA issues a CA: self-signed when parent is nil, otherwise an intermediate signed by parent.
func NewCA(req CARequest, parent *Issuer) (Issued, error) {
	if req.ValidDays < 1 || req.ValidDays > 36500 {
		return Issued{}, errors.New("validDays must be 1 to 36500")
	}
	if err := checkName(req.CommonName); err != nil {
		return Issued{}, err
	}
	if strings.ContainsFunc(req.Organization, isControl) || len(req.Organization) > 64 {
		return Issued{}, errors.New("organization must be at most 64 characters without control characters")
	}
	subject := pkix.Name{CommonName: req.CommonName}
	if req.Organization != "" {
		subject.Organization = []string{req.Organization}
	}
	template := &x509.Certificate{
		Subject:               subject,
		BasicConstraintsValid: true,
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
		MaxPathLen:            -1,
	}
	if parent != nil {
		if !parent.Cert.IsCA {
			return Issued{}, errors.New("the parent is not a CA")
		}
		if parent.Cert.KeyUsage != 0 && parent.Cert.KeyUsage&x509.KeyUsageCertSign == 0 {
			return Issued{}, errors.New("the parent CA cannot sign certificates")
		}
		if parent.Cert.MaxPathLenZero || parent.Cert.MaxPathLen == 0 {
			return Issued{}, errors.New("the parent CA cannot sign intermediate CAs")
		}
		template.MaxPathLen, template.MaxPathLenZero = 0, true
	}
	return issue(template, req.KeyAlgorithm, req.ValidDays, parent)
}

// NewLeaf issues a server, client or dual-use certificate signed by issuer.
func NewLeaf(req LeafRequest, issuer Issuer) (Issued, error) {
	if req.ValidDays < 1 || req.ValidDays > 3650 {
		return Issued{}, errors.New("validDays must be 1 to 3650")
	}
	if err := checkName(req.CommonName); err != nil {
		return Issued{}, err
	}
	template := &x509.Certificate{Subject: pkix.Name{CommonName: req.CommonName}, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageDigitalSignature}
	switch req.Usage {
	case "server":
		template.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
	case "client":
		template.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
	case "both":
		template.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}
	default:
		return Issued{}, errors.New(`usage must be "server", "client" or "both"`)
	}
	if strings.HasPrefix(req.KeyAlgorithm, "rsa-") {
		template.KeyUsage |= x509.KeyUsageKeyEncipherment
	}
	sans := req.SANs
	if len(sans) == 0 && req.Usage != "client" && validSAN(req.CommonName) {
		sans = []string{req.CommonName} // a TLS client checks a server's SANs alone
	}
	if len(sans) > 100 {
		return Issued{}, errors.New("at most 100 subject alternative names")
	}
	seenDNS := map[string]bool{}
	seenIP := map[string]bool{}
	for _, san := range sans {
		if a, err := netip.ParseAddr(san); err == nil && a.Zone() == "" {
			key := a.Unmap().String()
			if !seenIP[key] {
				seenIP[key] = true
				template.IPAddresses = append(template.IPAddresses, net.IP(a.AsSlice()))
			}
		} else if validSAN(san) {
			lower := strings.ToLower(san)
			if !seenDNS[lower] {
				seenDNS[lower] = true
				template.DNSNames = append(template.DNSNames, lower)
			}
		} else {
			return Issued{}, fmt.Errorf("subject alternative name %q is neither a DNS name nor an IP address", san)
		}
	}
	if !issuer.Cert.IsCA {
		return Issued{}, errors.New("the issuer is not a CA")
	}
	if issuer.Cert.KeyUsage != 0 && issuer.Cert.KeyUsage&x509.KeyUsageCertSign == 0 {
		return Issued{}, errors.New("the issuer CA cannot sign certificates")
	}
	return issue(template, req.KeyAlgorithm, req.ValidDays, &issuer)
}

func issue(template *x509.Certificate, algorithm string, days int, parent *Issuer) (Issued, error) {
	key, err := GenerateKey(algorithm)
	if err != nil {
		return Issued{}, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		return Issued{}, err
	}
	start := now().UTC().Truncate(time.Second)
	template.SerialNumber = new(big.Int).Add(serial, big.NewInt(1))
	template.NotBefore = start.Add(-5 * time.Minute) // tolerate a peer's clock running behind
	template.NotAfter = start.AddDate(0, 0, days)
	signerCert, signerKey := template, crypto.Signer(key)
	if parent != nil {
		if !parent.Cert.NotAfter.After(start) {
			return Issued{}, errors.New("the signing CA has expired")
		}
		signerCert, signerKey = parent.Cert, parent.Key
		// A certificate never outlives the CA that signs it.
		if parent.Cert.NotAfter.Before(template.NotAfter) {
			template.NotAfter = parent.Cert.NotAfter
		}
	}
	der, err := x509.CreateCertificate(rand.Reader, template, signerCert, key.Public(), signerKey)
	if err != nil {
		return Issued{}, err
	}
	keyPEM, err := EncodeKey(key)
	if err != nil {
		return Issued{}, err
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	info, _, err := Inspect(certPEM)
	if err != nil {
		return Issued{}, err
	}
	return Issued{CertPEM: certPEM, KeyPEM: keyPEM, Info: info}, nil
}

// EncodeKey is key as a PKCS #8 PEM private key.
func EncodeKey(key crypto.Signer) (secret.SecretValue, error) {
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return "", err
	}
	return secret.SecretValue(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})), nil
}

func checkName(cn string) error {
	if cn == "" || len(cn) > 64 || strings.ContainsFunc(cn, isControl) {
		return errors.New("commonName must be 1 to 64 characters without control characters")
	}
	return nil
}

func isControl(r rune) bool { return r < 0x20 || r == 0x7f }

func validSAN(s string) bool { return len(s) <= 253 && dnsName.MatchString(s) }

// Certificates decodes PEM holding only CERTIFICATE blocks, at least one. Text around the blocks is not allowed.
func Certificates(data []byte) ([]*x509.Certificate, error) {
	var out []*x509.Certificate
	rest := bytes.TrimSpace(data)
	for len(rest) > 0 {
		if len(out) >= 10 {
			return nil, errors.New("at most 10 certificates per PEM document")
		}
		block, next := pem.Decode(rest)
		// pem.Decode skips text before a block; none is allowed.
		if block == nil || !bytes.HasPrefix(rest, []byte("-----BEGIN ")) || block.Type != "CERTIFICATE" || len(block.Headers) != 0 {
			return nil, errors.New("expected PEM CERTIFICATE blocks only")
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("parse certificate: %w", err)
		}
		out = append(out, cert)
		rest = bytes.TrimSpace(next)
	}
	if len(out) == 0 {
		return nil, errors.New("expected a PEM certificate")
	}
	return out, nil
}

// Inspect reads PEM holding exactly one certificate.
func Inspect(certPEM []byte) (Info, *x509.Certificate, error) {
	certs, err := Certificates(certPEM)
	if err != nil {
		return Info{}, nil, err
	}
	if len(certs) != 1 {
		return Info{}, nil, errors.New("expected exactly one certificate")
	}
	c := certs[0]
	algorithm, err := keyAlgorithm(c.PublicKey)
	// A CA's key may be any strong one: Andaru signs with one only it made. So may a self-signed certificate's, which a
	// trust reference names (#490); Import holds one Andaru serves to its algorithms, as validatePKI does by keyAlgorithm.
	// Any other leaf's key is one Andaru serves with.
	if c.IsCA || SelfSigned(c) {
		err = checkCA(c)
	}
	if err != nil {
		return Info{}, nil, err
	}
	sum := sha256.Sum256(c.Raw)
	sans := slices.Clone(c.DNSNames)
	for _, ip := range c.IPAddresses {
		sans = append(sans, ip.String())
	}
	if sans == nil {
		sans = []string{}
	}
	return Info{
		Subject:           c.Subject.String(),
		SANs:              sans,
		Serial:            fmt.Sprintf("%x", c.SerialNumber),
		FingerprintSHA256: hex.EncodeToString(sum[:]),
		NotBefore:         c.NotBefore.UTC().Format(time.RFC3339),
		NotAfter:          c.NotAfter.UTC().Format(time.RFC3339),
		KeyAlgorithm:      algorithm,
		IsCA:              c.IsCA,
	}, c, nil
}

// checkCA refuses a CA or self-signed certificate whose key is weak or of a kind Andaru does not accept (NIST SP 800-57
// Part 1: 112 bits of security or more), or a CA whose key usage, when it states one, does not allow signing
// certificates (RFC 5280 4.2.1.3).
func checkCA(c *x509.Certificate) error {
	strong := false
	switch k := c.PublicKey.(type) {
	case *rsa.PublicKey:
		strong = k.N.BitLen() >= 2048
	case *ecdsa.PublicKey:
		strong = k.Curve == elliptic.P256() || k.Curve == elliptic.P384() || k.Curve == elliptic.P521()
	case ed25519.PublicKey:
		strong = true
	}
	if !strong {
		return msg.New(caKeyUnsupported)
	}
	// Go reads a key usage extension with no bit it knows as 0, as it reads no extension.
	stated := slices.ContainsFunc(c.Extensions, func(e pkix.Extension) bool { return e.Id.Equal(oidKeyUsage) })
	if c.IsCA && stated && c.KeyUsage&x509.KeyUsageCertSign == 0 {
		return msg.New(caCannotSign)
	}
	return nil
}

var oidKeyUsage = asn1.ObjectIdentifier{2, 5, 29, 15}

func keyAlgorithm(public any) (string, error) {
	switch k := public.(type) {
	case *ecdsa.PublicKey:
		switch k.Curve {
		case elliptic.P256():
			return "ecdsa-p256", nil
		case elliptic.P384():
			return "ecdsa-p384", nil
		}
	case *rsa.PublicKey:
		switch k.N.BitLen() {
		case 2048:
			return "rsa-2048", nil
		case 4096:
			return "rsa-4096", nil
		}
	}
	return "", errors.New("unsupported key: expected ECDSA P-256 or P-384, or RSA 2048 or 4096")
}

// ParseKey decodes one unencrypted PEM private key: PKCS #8, SEC 1 or PKCS #1.
func ParseKey(keyPEM secret.SecretValue) (crypto.Signer, error) {
	trimmed := bytes.TrimSpace([]byte(keyPEM))
	block, rest := pem.Decode(trimmed)
	if block == nil || !bytes.HasPrefix(trimmed, []byte("-----BEGIN ")) || len(bytes.TrimSpace(rest)) != 0 || len(block.Headers) != 0 {
		return nil, errors.New("expected exactly one unencrypted PEM private key")
	}
	var key any
	var err error
	switch block.Type {
	case "PRIVATE KEY":
		key, err = x509.ParsePKCS8PrivateKey(block.Bytes)
	case "EC PRIVATE KEY":
		key, err = x509.ParseECPrivateKey(block.Bytes)
	case "RSA PRIVATE KEY":
		key, err = x509.ParsePKCS1PrivateKey(block.Bytes)
	default:
		return nil, errors.New("expected an unencrypted PEM private key")
	}
	if err != nil {
		return nil, fmt.Errorf("parse private key: %w", err)
	}
	signer, ok := key.(crypto.Signer)
	if !ok {
		return nil, errors.New("unsupported private key")
	}
	if _, err := keyAlgorithm(signer.Public()); err != nil {
		return nil, err
	}
	return signer, nil
}

// Matches reports whether key is the private key of cert.
func Matches(cert *x509.Certificate, key crypto.Signer) bool {
	public, ok := key.Public().(interface{ Equal(crypto.PublicKey) bool })
	return ok && public.Equal(cert.PublicKey)
}

// ParseIssuer reads a CA certificate and its private key.
func ParseIssuer(certPEM []byte, keyPEM secret.SecretValue) (Issuer, error) {
	_, cert, err := Inspect(certPEM)
	if err != nil {
		return Issuer{}, err
	}
	key, err := ParseKey(keyPEM)
	if err != nil {
		return Issuer{}, err
	}
	if !cert.IsCA || !Matches(cert, key) {
		return Issuer{}, errors.New("the CA certificate and key do not form a signing CA")
	}
	return Issuer{Cert: cert, Key: key}, nil
}

// Imported is an external certificate checked and split into its leaf and chain.
type Imported struct {
	CertPEM, ChainPEM []byte
	KeyPEM            secret.SecretValue
	Info              Info
}

// Import checks an external leaf certificate, its optional chain and its private key: every block parses, the key is
// the leaf's, the leaf is not a CA and is current, and each chain certificate is a current CA that signed the previous
// certificate. Certificates after the first in certPEM are taken as the start of the chain.
func Import(certPEM, chainPEM []byte, keyPEM secret.SecretValue) (Imported, error) {
	certs, err := Certificates(certPEM)
	if err != nil {
		return Imported{}, err
	}
	if len(bytes.TrimSpace(chainPEM)) > 0 {
		chain, err := Certificates(chainPEM)
		if err != nil {
			return Imported{}, fmt.Errorf("chain: %w", err)
		}
		certs = append(certs, chain...)
	}
	if len(certs) > 10 {
		return Imported{}, errors.New("at most 9 chain certificates")
	}
	key, err := ParseKey(keyPEM)
	if err != nil {
		return Imported{}, err
	}
	leaf := certs[0]
	if leaf.IsCA {
		return Imported{}, errors.New("expected a leaf certificate, not a CA")
	}
	if _, err := keyAlgorithm(leaf.PublicKey); err != nil {
		return Imported{}, err // Inspect lets a self-signed certificate's other strong keys through: Andaru serves this one
	}
	if !Matches(leaf, key) {
		return Imported{}, errors.New("the private key does not match the certificate")
	}
	if err := current(leaf); err != nil {
		return Imported{}, err
	}
	currentTime := now()
	for i := 1; i < len(certs); i++ {
		if !certs[i].IsCA {
			return Imported{}, fmt.Errorf("chain certificate %d is not a CA", i)
		}
		if currentTime.After(certs[i].NotAfter) {
			return Imported{}, fmt.Errorf("chain certificate %d has expired", i)
		}
		if currentTime.Add(5 * time.Minute).Before(certs[i].NotBefore) {
			return Imported{}, fmt.Errorf("chain certificate %d is not yet valid", i)
		}
		if err := certs[i-1].CheckSignatureFrom(certs[i]); err != nil {
			return Imported{}, fmt.Errorf("chain certificate %d did not sign the certificate before it", i)
		}
	}
	encoded, err := EncodeKey(key)
	if err != nil {
		return Imported{}, fmt.Errorf("encode private key: %w", err)
	}
	out := Imported{CertPEM: Encode(certs[:1]...), KeyPEM: encoded}
	if len(certs) > 1 {
		out.ChainPEM = Encode(certs[1:]...)
	}
	if out.Info, _, err = Inspect(out.CertPEM); err != nil {
		return Imported{}, err
	}
	return out, nil
}

// ImportCA checks an external trust anchor's certificate, which Andaru trusts but holds no key of: exactly one
// certificate, current, with a valid serial number, and either self-signed (a root CA, or a remote service's own
// self-signed certificate (#490), which is no CA and so never issues) or an intermediate CA one of cas issued (#506).
// parent is the index in cas of that issuer, the first current CA that signed it, else the first that did (a renewed
// root keeps its key), and -1 for a self-signed certificate.
func ImportCA(certPEM []byte, cas []*x509.Certificate) (info Info, parent int, err error) {
	info, c, err := Inspect(certPEM)
	if err != nil {
		return Info{}, -1, err
	}
	parent = -1
	if !SelfSigned(c) {
		if !c.IsCA {
			return Info{}, -1, msg.New(notSelfSigned)
		}
		// A peer builds an intermediate's path to its root through its stored parents, which must come first.
		// IsCA: Go takes a version 1 certificate as an issuer, though Andaru stores one only as an anchor (#490).
		issued := func(ca *x509.Certificate) bool { return ca.IsCA && SignedBy(c, ca) }
		if parent = slices.IndexFunc(cas, func(ca *x509.Certificate) bool { return issued(ca) && current(ca) == nil }); parent < 0 {
			parent = slices.IndexFunc(cas, issued)
		}
		if parent < 0 {
			return Info{}, -1, msg.New(issuerNotStored)
		}
	}
	if err := current(c); err != nil {
		return Info{}, -1, err
	}
	return info, parent, nil
}

// SelfSigned says whether c is its own issuer and its signature is its own: a root, and so a trust anchor on its own.
func SelfSigned(c *x509.Certificate) bool {
	// CheckSignature, not CheckSignatureFrom: a self-signed leaf is not a CA, which CheckSignatureFrom requires.
	return bytes.Equal(c.RawIssuer, c.RawSubject) && c.CheckSignature(c.SignatureAlgorithm, c.RawTBSCertificate, c.Signature) == nil
}

// SignedBy says whether parent issued c: c names parent's subject as its issuer and parent's key signed it. A signature
// alone is not enough: a peer builds the path by issuer name.
func SignedBy(c, parent *x509.Certificate) bool {
	return bytes.Equal(c.RawIssuer, parent.RawSubject) && c.CheckSignatureFrom(parent) == nil
}

// Ancestors is the PEM of each CA above the CA id, nearest first, up to and including its self-signed root, which a
// peer needs to verify what the CA issued; it is "" for a root. ca gives a CA's PEM and its parent's ID ("" for
// none). ok is false for a path that reaches no root: a CA missing or unparsable, a parentless one not self-signed, one
// its parent did not sign, or more than 10 parents.
func Ancestors(id string, ca func(id string) (certPEM, parentID string, found bool)) (chain string, ok bool) {
	one := func(id string) (cert *x509.Certificate, certPEM, parent string, ok bool) {
		certPEM, parent, found := ca(id)
		certs, err := Certificates([]byte(certPEM))
		if !found || err != nil || len(certs) != 1 {
			return nil, "", "", false
		}
		return certs[0], certPEM, parent, true
	}
	cert, _, parent, ok := one(id)
	for range 11 {
		if !ok {
			return "", false
		}
		if SelfSigned(cert) {
			return chain, true
		}
		if parent == "" {
			return "", false
		}
		issuer, issuerPEM, next, found := one(parent)
		if !found || !SignedBy(cert, issuer) {
			return "", false
		}
		chain += strings.TrimRight(issuerPEM, "\n") + "\n"
		cert, parent = issuer, next
	}
	return "", false
}

// current checks that c is valid now, allowing for 5 minutes of clock skew, and has a valid serial number.
func current(c *x509.Certificate) error {
	currentTime := now()
	if currentTime.After(c.NotAfter) {
		return errors.New("the certificate has expired")
	}
	if currentTime.Add(5 * time.Minute).Before(c.NotBefore) {
		return errors.New("the certificate is not yet valid")
	}
	if c.SerialNumber == nil || c.SerialNumber.Sign() <= 0 || len(fmt.Sprintf("%x", c.SerialNumber)) > 64 {
		return errors.New("the certificate has an invalid serial number")
	}
	return nil
}

// Encode is certs as PEM.
func Encode(certs ...*x509.Certificate) []byte {
	var b bytes.Buffer
	for _, c := range certs {
		_ = pem.Encode(&b, &pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})
	}
	return b.Bytes()
}

// CRLValidity is how long a CRL Andaru issues stays current: its nextUpdate is this long after its thisUpdate.
const CRLValidity = 180 * 24 * time.Hour

// NewCRL is a PEM CRL issuer signs at thisUpdate, numbered number, listing revoked.
func NewCRL(issuer Issuer, number *big.Int, revoked []x509.RevocationListEntry, thisUpdate time.Time) ([]byte, error) {
	thisUpdate = thisUpdate.UTC().Truncate(time.Second)
	der, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{
		Number: number, ThisUpdate: thisUpdate, NextUpdate: thisUpdate.Add(CRLValidity), RevokedCertificateEntries: revoked,
	}, issuer.Cert, issuer.Key)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "X509 CRL", Bytes: der}), nil
}

// SignsCRLs reports whether CA cert can sign a CRL: x509 needs its cRLSign key usage and a subject key identifier.
func SignsCRLs(cert *x509.Certificate) bool {
	return cert.KeyUsage&x509.KeyUsageCRLSign != 0 && len(cert.SubjectKeyId) > 0
}

// ParseCRL reads PEM holding exactly one CRL, which issuer signed.
func ParseCRL(crlPEM []byte, issuer *x509.Certificate) (*x509.RevocationList, error) {
	trimmed := bytes.TrimSpace(crlPEM)
	block, rest := pem.Decode(trimmed)
	if block == nil || !bytes.HasPrefix(trimmed, []byte("-----BEGIN ")) || block.Type != "X509 CRL" || len(block.Headers) != 0 || len(bytes.TrimSpace(rest)) != 0 {
		return nil, errors.New("expected exactly one PEM X509 CRL")
	}
	crl, err := x509.ParseRevocationList(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse CRL: %w", err)
	}
	if err := crl.CheckSignatureFrom(issuer); err != nil {
		return nil, fmt.Errorf("the CA did not sign the CRL: %w", err)
	}
	return crl, nil
}
