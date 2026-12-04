package generation

import (
	"context"
	"encoding/base64"
	"encoding/pem"
	"os"
	"strings"
	"testing"

	"github.com/andaru-project/andaru/internal/redact"
)

// The realize helpers learn the secrets they place, for their logs to scrub (a tool they run may print one): a
// generation's key files, the add-on bus tokens and the private keys cert-sync writes; not a certificate.
func TestHelpersLearnTheSecretsTheyPlace(t *testing.T) {
	defer redact.Learn(nil)
	known := func(v string) bool { return redact.Text(v, redact.Known()) == redact.Redacted }
	block := func(kind, body string) string {
		return string(pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: []byte(body)}))
	}
	encoded := func(body string) string { return base64.StdEncoding.EncodeToString([]byte(body)) }
	key, cert := block("PRIVATE KEY", "a private key's bytes"), block("CERTIFICATE", "a public certificate")
	ppp := "/run/andaru-ppp/ppp0.options"
	for _, c := range []struct{ path, data, want string }{
		{"/run/systemd/network/50-andaru-wg0.key", "wg-key\n", "wg-key\n"},
		{"/run/andaru-addons/proxy/certs/web.key", "not PEM", "not PEM"},
		{"/run/andaru-addons/proxy/certs/web.key", key, encoded("a private key's bytes")},
		{"/run/andaru-addons/proxy/certs/web.crt", "CERT", ""},
		{"/run/andaru-addons/proxy/certs/web.pem", cert + key, encoded("a private key's bytes")}, // a bundle: its key only
		// As its lines appear in the file: the body of a longer key, without the armour.
		{"/run/andaru-addons/proxy/certs/long.key", block("PRIVATE KEY", strings.Repeat("a longer key ", 8)), strings.Join(strings.Split(block("PRIVATE KEY", strings.Repeat("a longer key ", 8)), "\n")[1:4], "\n")},
		{"/run/andaru-openvpn/ovpn0/auth.txt", "alice\nvpn-pass\n", "vpn-pass\n"},
		{ppp, "user \"alice\"\npassword \"p\\\"w\\\\d\"\nnoauth\n", `p"w\d`},
		{ipsecConf, "secrets {\n  ike-a {\n    secret = 0sc2VjcmV0LXBzaw==\n  }\n}\n", "secret-psk"},
		{"/run/systemd/network/50-andaru-eth0.network", "password \"x\"\n", ""},
	} {
		if got := strings.Join(placedSecrets(c.path, []byte(c.data)), "|"); got != c.want {
			t.Errorf("placedSecrets(%s) = %q, want %q", c.path, got, c.want)
		}
	}

	b := newBench(t)
	b.live(one)
	if err := b.applyConfirmed(map[string]string{"50-andaru-eth0.network": uplinkDHCP, metricsConf: `{"port":9100,"tls":true,"auth":{"method":"none"}}`,
		metricsCert: "CERT-not-a-secret", metricsKey: "KEY-generation-file"}); err != nil {
		t.Fatal(err)
	}
	if err := b.r.SyncAddonBusTokens(t.Context(), map[string]string{"alpha": "tok-alpha-bus"}); err != nil {
		t.Fatal(err)
	}
	saved := lookupWebUser
	lookupWebUser = func() (int, int, error) { return os.Getuid(), os.Getgid(), nil }
	defer func() { lookupWebUser = saved }()
	r := b.r
	r.Root, r.StateDir = t.TempDir(), ""
	if err := os.MkdirAll(r.Root+"/run/andaru-web", 0o700); err != nil {
		t.Fatal(err)
	}
	r.Run = func(context.Context, string, ...string) ([]byte, error) { return nil, nil }
	if err := r.SyncCertificates(t.Context(), CertSync{Web: &CertPair{Cert: cert, Key: block("PRIVATE KEY", "the web server's key")},
		Addons:  map[string]map[string]string{"proxy": {"web.pem": cert + block("EC PRIVATE KEY", "an add-on's key")}},
		IPsec:   map[string]string{"private/crt_6c1f5d0e-2b3a-4c5d-8e9f-0a1b2c3d4e5f.key": block("RSA PRIVATE KEY", "an IPsec key"), "x509/crt_6c1f5d0e-2b3a-4c5d-8e9f-0a1b2c3d4e5f.pem": cert},
		OpenVPN: map[string]map[string]string{"ovpn0": {"cert.key": block("PRIVATE KEY", "an OpenVPN key")}}}); err != nil {
		t.Fatal(err)
	}
	for v, want := range map[string]bool{"KEY-generation-file": true, "tok-alpha-bus": true, encoded("the web server's key"): true,
		encoded("an add-on's key"): true, encoded("an IPsec key"): true, encoded("an OpenVPN key"): true,
		"CERT-not-a-secret": false, encoded("a public certificate"): false, "-----BEGIN PRIVATE KEY-----": false} {
		if known(v) != want {
			t.Errorf("%s learnt: %v", v, !want)
		}
	}
}
