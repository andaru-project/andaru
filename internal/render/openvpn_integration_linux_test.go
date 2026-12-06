//go:build integration

package render

import (
	"bufio"
	"crypto"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/andaru-project/andaru/internal/pki"
)

// handshakePKI is a root with two intermediates under it, staff and contractor, and leaves they issued.
type handshakePKI struct {
	root, staff, contractor               pki.Issued
	server, staffClient, contractorClient pki.Issued
}

// issueForHandshake is a certificate OpenVPN accepts whenever the test runs: its dates are fixed, and wide.
func issueForHandshake(t *testing.T, cn string, parent *pki.Issued, usage x509.ExtKeyUsage) pki.Issued {
	t.Helper()
	key, err := pki.GenerateKey("ecdsa-p256")
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: cn}, BasicConstraintsValid: true,
		NotBefore: time.Date(2000, 1, 1, 0, 0, 0, 0, time.UTC), NotAfter: time.Date(9999, 12, 31, 0, 0, 0, 0, time.UTC)}
	if usage == 0 {
		tmpl.IsCA, tmpl.KeyUsage = true, x509.KeyUsageCertSign
	} else {
		tmpl.KeyUsage, tmpl.ExtKeyUsage = x509.KeyUsageDigitalSignature, []x509.ExtKeyUsage{usage}
	}
	issuer, signer := tmpl, crypto.Signer(key)
	if parent != nil {
		p, err := pki.ParseIssuer(parent.CertPEM, parent.KeyPEM)
		if err != nil {
			t.Fatal(err)
		}
		issuer, signer = p.Cert, p.Key
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, issuer, key.Public(), signer)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return pki.Issued{CertPEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), KeyPEM: pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})}
}

// handshake runs an OpenVPN server and client on the loopback, without a tunnel device, and reports whether the
// server accepted the client, or either refused the other, with what both logged. Both trust ca and check pin.
func handshake(t *testing.T, ca, pin string, server, client pki.Issued) (bool, string) {
	t.Helper()
	dir := t.TempDir()
	write := func(name, content string) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	// A free port: what the kernel gave a socket now closed.
	c, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := c.LocalAddr().(*net.UDPAddr).Port
	c.Close()
	common := []string{"dev null", "proto udp4", "verb 3", "ca " + write("ca.crt", ca)}
	if pin != "" {
		common = append(common, pin)
	}
	serverConf := append(common, "tls-server", "dh none", "remote-cert-tls client", fmt.Sprintf("local 127.0.0.1\nlport %d", port),
		"cert "+write("server.crt", string(server.CertPEM)), "key "+write("server.key", string(server.KeyPEM)))
	clientConf := append(common, "tls-client", "nobind", "remote-cert-tls server", fmt.Sprintf("remote 127.0.0.1 %d", port),
		"cert "+write("client.crt", string(client.CertPEM)), "key "+write("client.key", string(client.KeyPEM)))
	// Both logs in one stream, in the order each wrote them; buffered, so a reader is never left blocked.
	lines := make(chan string, 4096)
	run := func(name string, conf []string) {
		cmd := exec.Command("openvpn", "--config", write(name+".conf", strings.Join(conf, "\n")+"\n"))
		out, err := cmd.StdoutPipe()
		if err != nil {
			t.Fatal(err)
		}
		cmd.Stderr = cmd.Stdout
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { cmd.Process.Kill(); cmd.Wait() })
		go func() {
			scanner := bufio.NewScanner(out)
			for scanner.Scan() {
				lines <- name + ": " + scanner.Text()
			}
		}()
	}
	run("server", serverConf)
	var log strings.Builder
	timeout := time.After(60 * time.Second) // fails a handshake that never ends; it decides nothing
	for {
		select {
		case line := <-lines:
			log.WriteString(line + "\n")
			switch {
			case strings.HasPrefix(line, "server: ") && strings.Contains(line, "UDPv4 link local (bound)"):
				run("client", clientConf) // once the server listens
			case strings.HasPrefix(line, "server: ") && strings.Contains(line, "Initialization Sequence Completed"):
				return true, log.String()
			case strings.Contains(line, "VERIFY ERROR") || strings.Contains(line, "verification failed"):
				return false, log.String()
			}
		case <-timeout:
			t.Fatalf("no handshake:\n%s", log.String())
		}
	}
}

// A real OpenVPN accepts a peer of the instance's intermediate CA with what render writes, and refuses a peer of
// another intermediate under the same root (#485). The intermediate alone, as before, refuses every peer; the root
// without the pin accepts the other intermediate's.
func TestOpenVPNHandshakeIntermediateCA(t *testing.T) {
	if _, err := exec.LookPath("openvpn"); err != nil {
		skipMissingTool(t, "openvpn not installed")
	}
	var p handshakePKI
	p.root = issueForHandshake(t, "root", nil, 0)
	p.staff = issueForHandshake(t, "staff", &p.root, 0)
	p.contractor = issueForHandshake(t, "contractor", &p.root, 0)
	p.server = issueForHandshake(t, "server", &p.staff, x509.ExtKeyUsageServerAuth)
	p.staffClient = issueForHandshake(t, "staff client", &p.staff, x509.ExtKeyUsageClientAuth)
	p.contractorClient = issueForHandshake(t, "contractor client", &p.contractor, x509.ExtKeyUsageClientAuth)
	// It sends its intermediate, as an instance's cert.crt does: the root then makes a chain of it.
	p.contractorClient.CertPEM = append(p.contractorClient.CertPEM, p.contractor.CertPEM...)
	const contractorID = "ca_00000003-0000-4000-8000-000000000003"
	r := render(t, change(t, fixture(t, "openvpn"), func(d map[string]any) {
		d["pki"].(map[string]any)["cas"] = []any{
			map[string]any{"id": rootCAID, "name": "root", "certPem": string(p.root.CertPEM)},
			map[string]any{"id": interCAID, "name": "staff", "parentCaId": rootCAID, "certPem": string(p.staff.CertPEM)},
			map[string]any{"id": contractorID, "name": "contractor", "parentCaId": rootCAID, "certPem": string(p.contractor.CertPEM)},
		}
		item(d["vpn"].(map[string]any), "openvpn", 0)["caId"] = interCAID
	}))
	ca := fileEnding(t, r, "/run/andaru-openvpn/ovpn0/ca.crt").Content
	pin := ""
	for line := range strings.SplitSeq(fileEnding(t, r, "/run/andaru-openvpn/ovpn0/openvpn.conf").Content, "\n") {
		if strings.HasPrefix(line, "verify-hash ") {
			pin = line
		}
	}
	for name, c := range map[string]struct {
		ca, pin  string
		client   pki.Issued
		accepted bool
	}{
		"staff client":              {ca, pin, p.staffClient, true},
		"contractor client":         {ca, pin, p.contractorClient, false},
		"contractor client, no pin": {ca, "", p.contractorClient, true},
		"staff client, CA alone":    {string(p.staff.CertPEM), "", p.staffClient, false},
	} {
		if accepted, log := handshake(t, c.ca, c.pin, p.server, c.client); accepted != c.accepted {
			t.Errorf("%s: accepted %v, want %v:\n%s", name, accepted, c.accepted, log)
		}
	}
}
