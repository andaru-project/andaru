package engine

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/andaru-project/andaru/internal/config"
	"github.com/andaru-project/andaru/internal/msg"
	"github.com/andaru-project/andaru/internal/pki"
)

// ovpnTestPKI is a root, an intermediate under it, and a client and a server certificate of the intermediate with
// their keys.
type ovpnTestPKI struct {
	root, intermediate, server, other, client, serverLeaf pki.Issued
	tlsCrypt, tlsCryptV2                                  string
}

func newOVPNTestPKI(t *testing.T) ovpnTestPKI {
	t.Helper()
	issuer := func(i pki.Issued) *pki.Issuer {
		is, err := pki.ParseIssuer(i.CertPEM, i.KeyPEM)
		if err != nil {
			t.Fatal(err)
		}
		return &is
	}
	ca := func(cn string, parent *pki.Issuer) pki.Issued {
		i, err := pki.NewCA(pki.CARequest{CommonName: cn, KeyAlgorithm: "ecdsa-p256", ValidDays: 30}, parent)
		if err != nil {
			t.Fatal(err)
		}
		return i
	}
	var x ovpnTestPKI
	x.root = ca("Root", nil)
	x.intermediate = ca("Staff", issuer(x.root))
	x.server = ca("Servers", issuer(x.root))
	x.other = ca("Other", nil)
	client, err := pki.NewLeaf(pki.LeafRequest{CommonName: "laptop", Usage: "client", KeyAlgorithm: "ecdsa-p256", ValidDays: 30}, *issuer(x.intermediate))
	if err != nil {
		t.Fatal(err)
	}
	x.client = client
	if x.serverLeaf, err = pki.NewLeaf(pki.LeafRequest{CommonName: "vpn", Usage: "server", KeyAlgorithm: "ecdsa-p256", ValidDays: 30}, *issuer(x.intermediate)); err != nil {
		t.Fatal(err)
	}
	server, err := pki.TLSCryptV2ServerKey()
	if err != nil {
		t.Fatal(err)
	}
	v2, err := pki.TLSCryptV2ClientKey(server)
	if err != nil {
		t.Fatal(err)
	}
	x.tlsCryptV2 = string(v2)
	x.tlsCrypt = "-----BEGIN OpenVPN Static key V1-----\n" + strings.Repeat(strings.Repeat("0123456789abcdef", 2)+"\n", 16) + "-----END OpenVPN Static key V1-----\n"
	return x
}

func block(tag, body string) string {
	return "<" + tag + ">\n" + strings.TrimRight(body, "\n") + "\n</" + tag + ">\n"
}

// A profile as Andaru exports one parses into what an instance needs: the remote, the CA chain from the CA that
// issued the client up to its root, the client's certificate and key, the tls-crypt key and the pinned server name.
func TestParseOVPNAndaruProfile(t *testing.T) {
	x := newOVPNTestPKI(t)
	profile := "client\ndev tun\nproto tcp-client\nremote vpn.example.com 443\nresolv-retry infinite\nnobind\npersist-tun\nremote-cert-tls server\n" +
		"data-ciphers AES-256-GCM:CHACHA20-POLY1305\nverb 3\n" + block("ca", string(x.intermediate.CertPEM)+string(x.root.CertPEM)) +
		"verify-x509-name \"vpn.example.com\" name\n" + block("cert", string(x.client.CertPEM)) + block("key", string(x.client.KeyPEM)) + block("tls-crypt-v2", x.tlsCryptV2)
	p, m := parseOVPN(strings.ReplaceAll(profile, "\n", "\r\n"))
	if m != nil {
		t.Fatal(m)
	}
	if p.RemoteHost != "vpn.example.com" || p.Port != 443 || p.Protocol != "tcp" || p.ServerName != "vpn.example.com" || p.AuthUserPass ||
		strings.Join(p.DataCiphers, ":") != "AES-256-GCM:CHACHA20-POLY1305" || p.TLSCryptKind != pki.TLSCryptV2Client || p.Cert == nil ||
		len(p.CAs) != 2 || p.CAs[0].Subject.CommonName != "Staff" || p.CAs[1].Subject.CommonName != "Root" {
		t.Fatalf("%+v", p)
	}
}

func TestParseOVPNDefaultsAndPassword(t *testing.T) {
	x := newOVPNTestPKI(t)
	// Comments, quotes, and a remote's port and protocol over port and proto.
	profile := "# exported\n; also a comment\nclient\nport 1195\nproto tcp\nremote 'vpn one.example.com' # spaces are no host\n"
	if _, m := parseOVPN(profile + block("ca", string(x.root.CertPEM)) + "auth-user-pass\n"); m == nil || m.Key != ovpnImportValueInvalid || m.Params["directive"] != "remote" {
		t.Fatalf("quoted host: %v", m)
	}
	p, m := parseOVPN("client\nremote 192.0.2.1 1196 udp6 ; comment\nremote backup.example.com\nport 1195\nproto tcp\ncipher AES-256-CBC\nauth-user-pass\n" + block("ca", string(x.root.CertPEM)) + block("tls-crypt", "# 2048 bit OpenVPN static key\n"+x.tlsCrypt))
	if m != nil {
		t.Fatal(m)
	}
	if p.RemoteHost != "192.0.2.1" || p.Port != 1196 || p.Protocol != "udp" || !p.AuthUserPass || p.Cert != nil || p.ServerName != "" ||
		p.DataCiphers != nil || p.TLSCryptKind != pki.TLSCryptV1 || len(p.CAs) != 1 {
		t.Fatalf("%+v", p)
	}
	if p, m = parseOVPN("remote vpn.example.com\nauth-user-pass\n" + block("ca", string(x.root.CertPEM))); m != nil || p.Port != 1194 || p.Protocol != "udp" {
		t.Fatalf("defaults %+v %v", p, m)
	}
}

// A profile as pfSense's client export writes one: the directives that change nothing an instance keeps are skipped.
func TestParseOVPNPfSenseProfile(t *testing.T) {
	x := newOVPNTestPKI(t)
	profile := "dev tun\npersist-tun\npersist-key\ndata-ciphers AES-256-GCM:AES-128-GCM:CHACHA20-POLY1305\ndata-ciphers-fallback AES-256-CBC\n" +
		"auth SHA256\ntls-client\nclient\nresolv-retry infinite\nremote vpn.example.com 1194 udp4\nnobind\nverify-x509-name \"vpn.example.com\" name\n" +
		"auth-user-pass\nremote-cert-tls server\nexplicit-exit-notify\nsetenv opt block-outside-dns\nlport 0\nfloat\n" +
		block("ca", string(x.root.CertPEM)) + block("cert", string(x.client.CertPEM)) + block("key", string(x.client.KeyPEM)) +
		block("tls-crypt", "#\n# 2048 bit OpenVPN static key\n#\n"+x.tlsCrypt)
	p, m := parseOVPN(profile)
	if m != nil {
		t.Fatal(m)
	}
	if p.RemoteHost != "vpn.example.com" || p.Protocol != "udp" || !p.AuthUserPass || p.TLSCryptKind != pki.TLSCryptV1 || len(p.DataCiphers) != 3 {
		t.Fatalf("%+v", p)
	}
}

// Every refusal names its directive and line, never a value: a key in the wrong place is not repeated.
func TestParseOVPNRefusals(t *testing.T) {
	x := newOVPNTestPKI(t)
	ca := block("ca", string(x.root.CertPEM))
	pair := block("cert", string(x.client.CertPEM)) + block("key", string(x.client.KeyPEM))
	good := "client\nremote vpn.example.com\n" + block("ca", string(x.intermediate.CertPEM)+string(x.root.CertPEM)) + pair
	keyLine := strings.Split(string(x.client.KeyPEM), "\n")[1]
	for name, c := range map[string]struct {
		profile   string
		key       msg.Key
		directive string
		line      int
	}{
		"up":                     {good + "up /etc/openvpn/up.sh\n", ovpnImportDirectiveUnsupported, "up", 0},
		"down":                   {good + "down /bin/sh\n", ovpnImportDirectiveUnsupported, "down", 0},
		"route-up":               {good + "route-up x\n", ovpnImportDirectiveUnsupported, "route-up", 0},
		"script-security":        {"script-security 2\n" + good, ovpnImportDirectiveUnsupported, "script-security", 1},
		"plugin":                 {good + "plugin /lib/x.so\n", ovpnImportDirectiveUnsupported, "plugin", 0},
		"tls-verify":             {good + "tls-verify /bin/true\n", ovpnImportDirectiveUnsupported, "tls-verify", 0},
		"tls-auth":               {good + "tls-auth [inline] 1\n", ovpnImportTLSAuthUnsupported, "tls-auth", 0},
		"tls-auth block":         {good + block("tls-auth", x.tlsCrypt), ovpnImportTLSAuthUnsupported, "tls-auth", 0},
		"connection block":       {good + block("connection", "remote evil.example.com"), ovpnImportDirectiveUnsupported, "connection", 0},
		"subject match":          {good + "verify-x509-name 'CN=vpn'\n", ovpnImportTrustUnsupported, "verify-x509-name", 0},
		"prefix match":           {good + "verify-x509-name vpn name-prefix\n", ovpnImportTrustUnsupported, "verify-x509-name", 0},
		"bad pinned name":        {good + "verify-x509-name ' vpn' name\n", ovpnImportValueInvalid, "verify-x509-name", 0},
		"client cert tls":        {good + "remote-cert-tls client\n", ovpnImportTrustUnsupported, "remote-cert-tls", 0},
		"ca file":                {"client\nremote vpn.example.com\nca /etc/ca.crt\n" + pair, ovpnImportFileReference, "ca", 3},
		"key file":               {good + "key /etc/client.key\n", ovpnImportFileReference, "key", 0},
		"password file":          {good + "auth-user-pass /etc/pass\n", ovpnImportPasswordFile, "auth-user-pass", 0},
		"tap":                    {good + "dev tap\n", ovpnImportValueInvalid, "dev", 0},
		"server proto":           {good + "proto tcp-server\n", ovpnImportValueInvalid, "proto", 0},
		"port":                   {good + "port 70000\n", ovpnImportValueInvalid, "port", 0},
		"remote port":            {"remote vpn.example.com x\n" + ca + pair, ovpnImportValueInvalid, "port", 1},
		"remote words":           {"remote vpn.example.com 1194 udp extra\n" + ca + pair, ovpnImportValueInvalid, "remote", 1},
		"no cipher":              {good + "data-ciphers BF-CBC:AES-256-CBC\n", ovpnImportCipherUnsupported, "data-ciphers", 0},
		"repeated pin":           {good + "verify-x509-name a name\nverify-x509-name b name\n", ovpnImportDirectiveRepeated, "verify-x509-name", 0},
		"repeated block":         {good + ca, ovpnImportDirectiveRepeated, "ca", 0},
		"open block":             {good + "<tls-crypt>\n" + x.tlsCrypt, ovpnImportBlockUnterminated, "tls-crypt", 0},
		"open quote":             {good + "verify-x509-name \"vpn name\n", ovpnImportLineUnreadable, "", 0},
		"stray close":            {good + "</ca>\n", ovpnImportLineUnreadable, "", 0},
		"key outside its block":  {good + keyLine + "\n", ovpnImportLineUnsupported, "", 0},
		"hex outside its block":  {good + "0123456789abcdef0123456789abcdef\n", ovpnImportLineUnsupported, "", 0},
		"no remote":              {ca + pair, ovpnImportRemoteMissing, "", 0},
		"no ca":                  {"remote vpn.example.com\n" + pair, ovpnImportCaMissing, "", 0},
		"leaf as ca":             {"remote vpn.example.com\n" + block("ca", string(x.client.CertPEM)) + pair, ovpnImportCaInvalid, "ca", 0},
		"text in ca":             {"remote vpn.example.com\n" + block("ca", "junk\n"+string(x.root.CertPEM)) + pair, ovpnImportCaInvalid, "ca", 0},
		"no key":                 {"remote vpn.example.com\n" + ca + block("cert", string(x.client.CertPEM)), ovpnImportKeyMissing, "", 0},
		"placeholder key":        {"remote vpn.example.com\n" + ca + block("cert", string(x.client.CertPEM)) + block("key", "# Replace this line with the client's private key (PEM)."), ovpnImportKeyMissing, "", 0},
		"no cert":                {"remote vpn.example.com\n" + ca + block("key", string(x.client.KeyPEM)), ovpnImportCertificateMissing, "", 0},
		"no auth":                {"remote vpn.example.com\n" + ca, ovpnImportAuthMissing, "", 0},
		"wrong key":              {"remote vpn.example.com\n" + ca + block("cert", string(x.client.CertPEM)) + block("key", string(x.root.KeyPEM)), ovpnImportCertificateInvalid, "", 0},
		"v2 key as static":       {good + block("tls-crypt", x.tlsCryptV2), ovpnImportTLSCryptInvalid, "tls-crypt", 0},
		"static key as v2":       {good + block("tls-crypt-v2", x.tlsCrypt), ovpnImportTLSCryptInvalid, "tls-crypt-v2", 0},
		"both tls-crypt":         {good + block("tls-crypt", x.tlsCrypt) + block("tls-crypt-v2", x.tlsCryptV2), ovpnImportDirectiveRepeated, "", 0},
		"unrelated roots":        {"remote vpn.example.com\nauth-user-pass\n" + block("ca", string(x.root.CertPEM)+string(x.other.CertPEM)), ovpnImportCaAmbiguous, "", 0},
		"directive with a digit": {good + "a1b2c3\n", ovpnImportLineUnsupported, "", 0},
		"long persist":           {good + "persist-" + strings.Repeat("a", 30) + "\n", ovpnImportLineUnsupported, "", 0},
		"unknown directive":      {good + "evil-option 1\n", ovpnImportLineUnsupported, "", 0},
		"unknown block":          {good + block("evil", "x"), ovpnImportLineUnsupported, "", 0},
		"tls 1.3":                {good + "tls-version-min 1.3\n", ovpnImportTrustUnsupported, "tls-version-min", 0},
		"tls 1.3 or highest":     {good + "tls-version-min 1.3 or-highest\n", ovpnImportTrustUnsupported, "tls-version-min", 0},
		"tls 2.0":                {good + "tls-version-min 2.0\n", ovpnImportTrustUnsupported, "tls-version-min", 0},
		"tls 0.9":                {good + "tls-version-min 0.9\n", ovpnImportValueInvalid, "tls-version-min", 0},
		"tls word":               {good + "tls-version-min evil\n", ovpnImportValueInvalid, "tls-version-min", 0},
		"tls three parts":        {good + "tls-version-min 1.2.3\n", ovpnImportValueInvalid, "tls-version-min", 0},
		"tls signed":             {good + "tls-version-min +1.2\n", ovpnImportValueInvalid, "tls-version-min", 0},
		"tls fallback":           {good + "tls-version-min 1.2 evil\n", ovpnImportValueInvalid, "tls-version-min", 0},
		"tls-crypt no block":     {good + "tls-crypt [inline]\n", ovpnImportBlockMissing, "tls-crypt", 0},
		"tls-crypt-v2 no block":  {"tls-crypt-v2\n" + good, ovpnImportBlockMissing, "tls-crypt-v2", 1},
		"cert no block":          {"remote vpn.example.com\nauth-user-pass\ncert [inline]\n" + ca, ovpnImportBlockMissing, "cert", 3},
		"server certificate":     {"remote vpn.example.com\n" + ca + block("cert", string(x.serverLeaf.CertPEM)) + block("key", string(x.serverLeaf.KeyPEM)), ovpnImportCertificateNotClient, "", 0},
		"self-signed leaf as ca": {"remote vpn.example.com\nauth-user-pass\n" + block("ca", selfSignedLeaf(t)), ovpnImportCaInvalid, "ca", 0},
		"sibling roots":          {"remote vpn.example.com\n" + block("ca", string(x.root.CertPEM)+string(x.other.CertPEM)+string(x.intermediate.CertPEM)) + pair, ovpnImportCaAmbiguous, "", 0},
		"two intermediates":      {"remote vpn.example.com\n" + block("ca", string(x.intermediate.CertPEM)+string(x.server.CertPEM)+string(x.root.CertPEM)) + pair, ovpnImportCaAmbiguous, "", 0},
	} {
		t.Run(name, func(t *testing.T) {
			p, m := parseOVPN(c.profile)
			if m == nil || m.Key != c.key {
				t.Fatalf("got %+v %v, want %s", p, m, c.key)
			}
			// Every placeholder of the message's text has its value.
			if strings.Contains(m.Error(), "{") {
				t.Fatalf("unfilled placeholder: %s", m.Error())
			}
			if c.directive != "" && m.Params["directive"] != c.directive {
				t.Fatalf("directive %v, want %s", m.Params, c.directive)
			}
			if c.line != 0 && m.Params["line"] != c.line {
				t.Fatalf("line %v, want %d", m.Params, c.line)
			}
			// A name Andaru does not know is profile text: it is never named.
			if c.directive == "" && c.key != ovpnImportDirectiveRepeated {
				if _, named := m.Params["directive"]; named {
					t.Fatalf("names %v", m.Params)
				}
			}
			text := m.Error()
			for _, secret := range []string{keyLine, "0123456789abcdef", "/etc", "/bin", "evil", "CN=vpn", "a1b2c3", "persist-aaa", strings.Split(x.tlsCryptV2, "\n")[1]} {
				if strings.Contains(text, secret) || strings.Contains(strings.ReplaceAll(strings.Join(paramsText(m.Params), " "), "\n", ""), secret) {
					t.Fatalf("the refusal repeats the profile: %s %v", text, m.Params)
				}
			}
		})
	}
}

func paramsText(params map[string]any) []string {
	var out []string
	for k, v := range params {
		if s, ok := v.(string); ok && k != "detail" {
			out = append(out, s)
		}
	}
	return out
}

// The instance's CA is the bottom of the <ca> block's one chain, in any order.
func TestParseOVPNChainOrder(t *testing.T) {
	x := newOVPNTestPKI(t)
	pair := block("cert", string(x.client.CertPEM)) + block("key", string(x.client.KeyPEM))
	p, m := parseOVPN("remote vpn.example.com\n" + block("ca", string(x.root.CertPEM)+string(x.intermediate.CertPEM)) + pair)
	if m != nil {
		t.Fatal(m)
	}
	if names := []string{p.CAs[0].Subject.CommonName, p.CAs[len(p.CAs)-1].Subject.CommonName}; len(p.CAs) != 2 || names[0] != "Staff" || names[1] != "Root" {
		t.Fatalf("%v", p.CAs)
	}
	// The client's certificate with its intermediate, as Andaru exports one: the intermediate still verifies the server.
	withChain := block("cert", string(x.client.CertPEM)+string(x.intermediate.CertPEM)) + block("key", string(x.client.KeyPEM))
	if p, m = parseOVPN("remote vpn.example.com\n" + block("ca", string(x.intermediate.CertPEM)+string(x.root.CertPEM)) + withChain); m != nil || len(p.CAs) != 2 || p.CAs[0].Subject.CommonName != "Staff" {
		t.Fatalf("%+v %v", p, m)
	}
	// An intermediate alone, whose root this host must already hold.
	if p, m = parseOVPN("remote vpn.example.com\n" + block("ca", string(x.intermediate.CertPEM)) + pair); m != nil || len(p.CAs) != 1 || !p.CAs[0].Equal(mustCert(t, x.intermediate.CertPEM)) {
		t.Fatalf("%+v %v", p, m)
	}
}

func mustCert(t *testing.T, pemBytes []byte) *x509.Certificate {
	t.Helper()
	certs, err := pki.Certificates(pemBytes)
	if err != nil {
		t.Fatal(err)
	}
	return certs[0]
}

func TestOVPNWords(t *testing.T) {
	for line, want := range map[string]string{
		`remote a 1`:                  "remote|a|1",
		`verify-x509-name "a b" name`: "verify-x509-name|a b|name",
		`x "a\"b" 'c\d'`:              `x|a"b|c\d`,
		`x a#b # c`:                   "x|a#b",
		"x\ta ;c":                     "x|a",
	} {
		words, ok := ovpnWords(line)
		if !ok || strings.Join(words, "|") != want {
			t.Fatalf("%q: %q %v", line, words, ok)
		}
	}
	for _, line := range []string{`x "a`, `x 'a`, `x a\`} {
		if _, ok := ovpnWords(line); ok {
			t.Fatalf("%q read", line)
		}
	}
}

// selfSignedLeaf is a self-signed certificate that is no CA.
func selfSignedLeaf(t *testing.T) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	at := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "leaf"}, NotBefore: at, NotAfter: at.AddDate(10, 0, 0)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

// Two tls-crypt blocks, each with the other's kind of key, are refused for the same one on every run.
func TestParseOVPNTLSCryptOrder(t *testing.T) {
	x := newOVPNTestPKI(t)
	profile := "remote vpn.example.com\nauth-user-pass\n" + block("ca", string(x.root.CertPEM)) + block("tls-crypt-v2", x.tlsCrypt) + block("tls-crypt", x.tlsCryptV2)
	for range 20 {
		if _, m := parseOVPN(profile); m == nil || m.Key != ovpnImportTLSCryptInvalid || m.Params["directive"] != "tls-crypt" {
			t.Fatalf("%v", m)
		}
	}
}

func TestOVPNCAName(t *testing.T) {
	taken := []string{"hq", "hq (3)"}
	long := strings.Repeat("é", 128)
	for _, c := range []struct {
		name string
		i    int
		want string
	}{{"hq", 0, "hq (2)"}, {"hq", 1, "hq (4)"}, {"branch", 0, "branch"}, {"branch", 1, "branch (2)"}, {long, 1, strings.Repeat("é", 124) + " (2)"}} {
		if got := ovpnCAName(c.name, c.i, &taken); got != c.want {
			t.Fatalf("%q %d: %q, want %q", c.name, c.i, got, c.want)
		}
	}
}

// tls-version-min up to 1.2 asks no more than Andaru's client does, and a tls-crypt directive with its block is read.
func TestParseOVPNAccepted(t *testing.T) {
	x := newOVPNTestPKI(t)
	good := "client\nremote vpn.example.com\nauth-user-pass\n" + block("ca", string(x.root.CertPEM))
	for _, extra := range []string{"tls-version-min 1.0\n", "tls-version-min 1.1\n", "tls-version-min 1.2\n", "tls-version-min 1.2 or-highest\n",
		"tls-crypt\n" + block("tls-crypt", x.tlsCrypt), "tls-crypt-v2 [inline]\n" + block("tls-crypt-v2", x.tlsCryptV2)} {
		if _, m := parseOVPN(good + extra); m != nil {
			t.Fatalf("%q: %v", extra, m)
		}
	}
}

// A stored intermediate stands for the profile's only under the profile's CA above it.
func TestPlanCAsStoredIntermediate(t *testing.T) {
	x := newOVPNTestPKI(t)
	chain := []*x509.Certificate{mustCert(t, x.intermediate.CertPEM), mustCert(t, x.root.CertPEM)}
	root := config.PKIObject{ID: "ca_root", Name: "Root", CertPEM: string(x.root.CertPEM)}
	staff := func(parent string) config.PKIObject {
		return config.PKIObject{ID: "ca_staff", Name: "Staff", CertPEM: string(x.intermediate.CertPEM), ParentCAID: parent}
	}
	plan, err := planCAs(chain, []config.PKIObject{root, staff("ca_root")})
	if err != nil || plan[0].id != "ca_staff" || plan[1].id != "ca_root" {
		t.Fatalf("%+v %v", plan, err)
	}
	// The profile names no CA above it: the stored one's parent stands.
	if plan, err = planCAs(chain[:1], []config.PKIObject{staff("ca_elsewhere")}); err != nil || plan[0].id != "ca_staff" {
		t.Fatalf("%+v %v", plan, err)
	}
	for name, stored := range map[string][]config.PKIObject{
		"other parent":    {root, staff("ca_elsewhere")},
		"root not stored": {staff("ca_elsewhere")},
	} {
		if _, err := planCAs(chain, stored); err == nil || err.(*msg.Error).Key != ovpnImportCaStoredParent {
			t.Fatalf("%s: %v", name, err)
		}
	}
}

// crossSigned is a copy of the root, its subject and key, that the other root issued.
func crossSigned(t *testing.T, x ovpnTestPKI) []byte {
	t.Helper()
	root, other := mustCert(t, x.root.CertPEM), mustCert(t, x.other.CertPEM)
	key, err := pki.ParseKey(x.other.KeyPEM)
	if err != nil {
		t.Fatal(err)
	}
	template := *root
	template.SerialNumber = big.NewInt(7)
	der, err := x509.CreateCertificate(rand.Reader, &template, other, root.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func TestOVPNCrossSignedRoot(t *testing.T) {
	x := newOVPNTestPKI(t)
	cross := crossSigned(t, x)
	pair := block("cert", string(x.client.CertPEM)) + block("key", string(x.client.KeyPEM))
	// The block's cross-signed copy comes first: the chain still ends at the root.
	p, m := parseOVPN("remote vpn.example.com\n" + block("ca", string(cross)+string(x.root.CertPEM)+string(x.intermediate.CertPEM)) + pair)
	if m != nil || len(p.CAs) != 2 || !p.CAs[1].Equal(mustCert(t, x.root.CertPEM)) {
		t.Fatalf("%+v %v", p, m)
	}
	// A stored cross-signed copy also verifies the intermediate, which is stored under the profile's root all the same.
	plan, err := planCAs(p.CAs, []config.PKIObject{{ID: "ca_cross", Name: "Cross", CertPEM: string(cross), ParentCAID: "ca_other"}})
	if err != nil || plan[0].parent != plan[1].id {
		t.Fatalf("%+v %v", plan, err)
	}
}
