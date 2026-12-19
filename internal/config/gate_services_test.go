package config

import (
	"encoding/json"
	"os"
	"os/exec"
	"testing"

	"github.com/andaru-project/andaru/internal/pki"
)

// The install gate's services configuration (image/iso/gate/services.jq) saves on a box as the installer leaves it, so
// a change to the configuration model that breaks it fails here and not in the gate, which runs on releases.
func TestGateServicesSave(t *testing.T) {
	if _, err := exec.LookPath("jq"); err != nil {
		t.Skip("needs jq, which CI has")
	}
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

	create := func(collection string, body []byte) string {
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
	file := t.TempDir() + "/segments.json"
	if err := os.WriteFile(file, segments, 0o600); err != nil {
		t.Fatal(err)
	}
	out, err := exec.Command("jq", "-c", "--arg", "wan_mac", "52:54:00:41:4e:02", "--arg", "ca", caID, "--arg", "cert", certID, "--arg", "tls_crypt", tlsCryptID,
		"--arg", "psk", "0123456789abcdef", "--argjson", "management", string(management), "-f", "../../image/iso/gate/services.jq", file).CombinedOutput()
	if err != nil {
		t.Fatalf("jq: %v: %s", err, out)
	}
	mustRun(t, &s, string(out))
}
