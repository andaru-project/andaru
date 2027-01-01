//go:build !integration

// The root suite runs this package's test binary outside the source tree, where the files it reads are not.
package config

import (
	"encoding/json"
	"os"
	"os/exec"
	"testing"

	"github.com/andaru-project/andaru/internal/pki"
)

// The install gate's services configuration (image/iso/gate/services.jq) saves on a box as the installer leaves it, so
// a change to the configuration model that breaks it fails here and not in the gate, which runs on releases. It turns on
// every service the gate is to start. It needs jq, as the gate's specs do.
func TestGateServicesSave(t *testing.T) {
	raw, err := os.ReadFile("../../image/iso/testdata/management.json")
	if err != nil {
		t.Fatal(err)
	}
	seed, refused := ReadInstallSeed(raw)
	if refused != nil {
		t.Fatal(refused)
	}
	batch, err := seed.Batch()
	if err != nil {
		t.Fatal(err)
	}
	s := initialState()
	mustRun(t, &s, string(batch))

	create := func(collection Collection, body []byte) string {
		t.Helper()
		id, p, err := pkiCreate(t, &s, collection, body, s.Version+"0")
		if err != nil {
			t.Fatal(faultText(err))
		}
		s = p.State
		return id
	}
	ca := testCA(t)
	caID := create("pki.cas", pkiBody(t, "gate", ca, map[string]any{"keyRef": keyWrite("pki_ca", ca.KeyPEM)}))
	issuer, err := pki.ParseIssuer(ca.CertPEM, ca.KeyPEM)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := pki.NewLeaf(pki.LeafRequest{CommonName: "gate.example.com", Usage: "server", KeyAlgorithm: "ecdsa-p256", ValidDays: 30}, issuer)
	if err != nil {
		t.Fatal(err)
	}
	certID := create("pki.certificates", pkiBody(t, "gate", leaf, map[string]any{"caId": caID, "sans": leaf.Info.SANs, "keyAlgorithm": "ecdsa-p256", "keyRef": keyWrite("pki_cert", leaf.KeyPEM)}))
	key, err := pki.TLSCryptV2ServerKey()
	if err != nil {
		t.Fatal(err)
	}
	tlsCrypt, _ := json.Marshal(map[string]any{"name": "gate", "keyRef": keyWrite("pki_tc", key)})
	tlsCryptID := create("pki.tlsCryptKeys", tlsCrypt)

	segment := s.Config.Segments[0]
	segments, _ := json.Marshal(map[string]any{"items": []any{map[string]any{"value": segment, "version": s.Versions[objectKey{"segments", segment.ID}].Version}}})
	management, _ := json.Marshal(map[string]any{"value": s.Config.Management, "version": s.Versions[objectKey{"management", "management"}].Version})
	// Read here and not by jq, so that go test does not answer from its cache after a change to it.
	program, err := os.ReadFile("../../image/iso/gate/services.jq")
	if err != nil {
		t.Fatal(err)
	}
	file := t.TempDir() + "/segments.json"
	if err := os.WriteFile(file, segments, 0o600); err != nil {
		t.Fatal(err)
	}
	out, err := exec.Command("jq", "-c", "--arg", "wan_mac", "52:54:00:41:4e:02", "--arg", "ca", caID, "--arg", "cert", certID, "--arg", "tls_crypt", tlsCryptID,
		"--arg", "psk", "0123456789abcdef", "--arg", "rule", s.Config.Rules[0].ID, "--arg", "refused", "8099", "--arg", "wan_client", "198.51.100.4", "--argjson", "management", string(management), string(program), file).CombinedOutput()
	if err != nil {
		t.Fatalf("jq: %v: %s", err, out)
	}
	mustRun(t, &s, string(out))

	c := s.Config
	for name, on := range map[string]bool{
		"DHCPv4":         len(c.DHCP) == 1,
		"DHCPv6":         len(c.DHCP6) == 1,
		"DNS":            c.DNS != nil && len(c.DNS.Segments) == 1,
		"SSH":            c.Management.SSH != nil && c.Management.SSH.Enabled,
		"OpenVPN server": len(c.VPN.OpenVPN) == 1 && c.VPN.OpenVPN[0].Enabled && c.VPN.OpenVPN[0].Role == "server",
		"IPsec":          len(c.VPN.IPsec) == 1 && c.VPN.IPsec[0].Enabled,
		"UPnP":           c.UPnP != nil && c.UPnP.Enabled,
		"metrics":        c.Metrics != nil && c.Metrics.Enabled && c.Metrics.NodeExporter,
		"log forwarding": c.Logs != nil && c.Logs.Forwarding != nil && c.Logs.Forwarding.Enabled,
		"default policy": c.Logs != nil && c.Logs.Firewall != nil && c.Logs.Firewall.DefaultPolicy,
		"logged rule":    c.Rules[0].Log && c.Rules[0].Action == "reject",
		"logged list":    len(c.PfBlockerNG.IPLists) == 1 && c.PfBlockerNG.IPLists[0].Log == nil, // the default
	} {
		if !on {
			t.Errorf("%s is not on", name)
		}
	}
}
