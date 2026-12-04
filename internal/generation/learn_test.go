package generation

import (
	"context"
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
	ppp := "/run/andaru-ppp/ppp0.options"
	for _, c := range []struct{ path, data, want string }{
		{"/run/systemd/network/50-andaru-wg0.key", "wg-key\n", "wg-key\n"},
		{"/run/andaru-addons/proxy/certs/web.key", "PEM", "PEM"},
		{"/run/andaru-addons/proxy/certs/web.crt", "CERT", ""},
		{"/run/andaru-addons/proxy/certs/web.pem", "CERT\n-----BEGIN PRIVATE KEY-----\nK\n", "CERT\n-----BEGIN PRIVATE KEY-----\nK\n"},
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
	key := "-----BEGIN PRIVATE KEY-----\nMC4CAQAwBQYDK2VwBCIEIcert-sync-key\n-----END PRIVATE KEY-----\n"
	saved := lookupWebUser
	lookupWebUser = func() (int, int, error) { return os.Getuid(), os.Getgid(), nil }
	defer func() { lookupWebUser = saved }()
	r := b.r
	r.Root, r.StateDir = t.TempDir(), ""
	if err := os.MkdirAll(r.Root+"/run/andaru-web", 0o700); err != nil {
		t.Fatal(err)
	}
	r.Run = func(context.Context, string, ...string) ([]byte, error) { return nil, nil }
	if err := r.SyncCertificates(t.Context(), CertSync{Web: &CertPair{Cert: "CERT-web", Key: strings.ReplaceAll(key, "cert-sync-key", "web-key")},
		Addons: map[string]map[string]string{"proxy": {"web.key": strings.ReplaceAll(key, "cert-sync-key", "addon-key")}}, IPsec: map[string]string{"private/crt_6c1f5d0e-2b3a-4c5d-8e9f-0a1b2c3d4e5f.key": key, "x509/crt_6c1f5d0e-2b3a-4c5d-8e9f-0a1b2c3d4e5f.pem": "CERT-sync-not-a-secret"}}); err != nil {
		t.Fatal(err)
	}
	for v, want := range map[string]bool{"KEY-generation-file": true, "tok-alpha-bus": true, "MC4CAQAwBQYDK2VwBCIEIcert-sync-key": true, "MC4CAQAwBQYDK2VwBCIEIweb-key": true, "MC4CAQAwBQYDK2VwBCIEIaddon-key": true,
		"CERT-not-a-secret": false, "CERT-sync-not-a-secret": false} {
		if known(v) != want {
			t.Errorf("%s learnt: %v", v, !want)
		}
	}
}
