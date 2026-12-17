//go:build integration

package render

import (
	"bufio"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/andaru-project/andaru/internal/pki"
	"github.com/andaru-project/andaru/internal/secret"
)

// handshakePKI is a root with two intermediates under it, staff and contractor, and leaves they issued.
type handshakePKI struct {
	root, staff, contractor               pki.Issued
	server, staffClient, contractorClient pki.Issued
}

// handshake runs an OpenVPN server and client on the loopback, without a tunnel device, and reports whether the
// server accepted the client, or either refused the other, with what both logged. Both trust ca and check pin; the
// server also has the lines of serverConf, the client those of clientConf.
func handshake(t *testing.T, ca, pin string, server, client pki.Issued, serverConf []string, clientConf ...string) (bool, string) {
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
	serverConf = slices.Concat(common, serverConf, []string{"tls-server", "dh none", "remote-cert-tls client", fmt.Sprintf("local 127.0.0.1\nlport %d", port),
		"cert " + write("server.crt", string(server.CertPEM)), "key " + write("server.key", string(server.KeyPEM))})
	clientConf = slices.Concat(common, clientConf, []string{"tls-client", "nobind", "remote-cert-tls server", fmt.Sprintf("remote 127.0.0.1 %d", port),
		"cert " + write("client.crt", string(client.CertPEM)), "key " + write("client.key", string(client.KeyPEM))})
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
			case strings.Contains(line, "VERIFY ERROR") || strings.Contains(line, "VERIFY X509NAME ERROR") || strings.Contains(line, "verification failed") ||
				strings.Contains(line, "Can not unwrap tls-crypt-v2 client key"):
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
	p.root = testCertificate(t, "root", nil, 0)
	p.staff = testCertificate(t, "staff", &p.root, 0)
	p.contractor = testCertificate(t, "contractor", &p.root, 0)
	p.server = testCertificate(t, "server", &p.staff, x509.ExtKeyUsageServerAuth)
	p.staffClient = testCertificate(t, "staff client", &p.staff, x509.ExtKeyUsageClientAuth)
	p.contractorClient = testCertificate(t, "contractor client", &p.contractor, x509.ExtKeyUsageClientAuth)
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
		if accepted, log := handshake(t, c.ca, c.pin, p.server, c.client, nil); accepted != c.accepted {
			t.Errorf("%s: accepted %v, want %v:\n%s", name, accepted, c.accepted, log)
		}
	}
}

// A real OpenVPN client instance accepts the server whose certificate has the name it pins, and refuses another server
// certificate of the same CA (#505).
func TestOpenVPNHandshakeServerName(t *testing.T) {
	if _, err := exec.LookPath("openvpn"); err != nil {
		skipMissingTool(t, "openvpn not installed")
	}
	root := testCertificate(t, "root", nil, 0)
	server := testCertificate(t, "vpn.example.com", &root, x509.ExtKeyUsageServerAuth)
	other := testCertificate(t, "other.example.com", &root, x509.ExtKeyUsageServerAuth)
	client := testCertificate(t, "branch", &root, x509.ExtKeyUsageClientAuth)
	r := render(t, change(t, fixture(t, "openvpn"), func(d map[string]any) {
		d["pki"].(map[string]any)["cas"] = []any{map[string]any{"id": rootCAID, "name": "root", "certPem": string(root.CertPEM)}}
		item(d["vpn"].(map[string]any), "openvpn", 1)["caId"] = rootCAID
	}))
	pin := ""
	for line := range strings.SplitSeq(fileEnding(t, r, "/run/andaru-openvpn/ovpn1/openvpn.conf").Content, "\n") {
		if strings.HasPrefix(line, "verify-x509-name ") {
			pin = line
		}
	}
	if pin == "" {
		t.Fatal("the client instance pins no name")
	}
	for name, c := range map[string]struct {
		server   pki.Issued
		accepted bool
	}{
		"the named server": {server, true},
		"another server":   {other, false},
	} {
		if accepted, log := handshake(t, string(root.CertPEM), "", c.server, client, nil, pin); accepted != c.accepted {
			t.Errorf("%s: accepted %v, want %v:\n%s", name, accepted, c.accepted, log)
		}
	}
}

// A profile of a server with an intermediate CA trusts the root, so a server with the same name from another CA under
// it passes the certificate checks (#505). With a tls-crypt-v2 key, as an exported profile carries one, that server
// cannot answer the client, whatever key it has of its own; a static key every profile holds does not keep it out.
func TestOpenVPNHandshakeTLSCryptV2(t *testing.T) {
	if _, err := exec.LookPath("openvpn"); err != nil {
		skipMissingTool(t, "openvpn not installed")
	}
	root := testCertificate(t, "root", nil, 0)
	staff := testCertificate(t, "staff", &root, 0)
	contractor := testCertificate(t, "contractor", &root, 0)
	server := testCertificate(t, "vpn.example.com", &staff, x509.ExtKeyUsageServerAuth)
	server.CertPEM = append(server.CertPEM, staff.CertPEM...)
	impostor := testCertificate(t, "vpn.example.com", &contractor, x509.ExtKeyUsageServerAuth)
	impostor.CertPEM = append(impostor.CertPEM, contractor.CertPEM...)
	client := testCertificate(t, "laptop", &staff, x509.ExtKeyUsageClientAuth)
	inline := func(tag string, key secret.SecretValue) string {
		return "<" + tag + ">\n" + string(key) + "</" + tag + ">"
	}
	serverKey, err := pki.TLSCryptV2ServerKey()
	if err != nil {
		t.Fatal(err)
	}
	impostorKey, err := pki.TLSCryptV2ServerKey()
	if err != nil {
		t.Fatal(err)
	}
	clientKey, err := pki.TLSCryptV2ClientKey(serverKey)
	if err != nil {
		t.Fatal(err)
	}
	static := staticTLSCryptKey
	// What an exported profile holds: the chain up to the root and the server's name.
	ca, name := string(staff.CertPEM)+string(root.CertPEM), `verify-x509-name "vpn.example.com" name`
	for label, c := range map[string]struct {
		server               pki.Issued
		serverConf, clientTC string
		accepted             bool
	}{
		"the server":                      {server, inline("tls-crypt-v2", serverKey), inline("tls-crypt-v2", clientKey), true},
		"impostor, no tls-crypt":          {impostor, "", "", true},
		"impostor, its own tls-crypt-v2":  {impostor, inline("tls-crypt-v2", impostorKey), inline("tls-crypt-v2", clientKey), false},
		"impostor, the shared static key": {impostor, inline("tls-crypt", static), inline("tls-crypt", static), true},
	} {
		clientConf := []string{name}
		if c.clientTC != "" {
			clientConf = append(clientConf, c.clientTC)
		}
		var serverConf []string
		if c.serverConf != "" {
			serverConf = []string{c.serverConf}
		}
		if accepted, log := handshake(t, ca, "", c.server, client, serverConf, clientConf...); accepted != c.accepted {
			t.Errorf("%s: accepted %v, want %v:\n%s", label, accepted, c.accepted, log)
		}
	}
}

// A real OpenVPN server refuses a client its CA's CRL revokes, with the crl.pem render writes: the CRLs of the CAs on
// the path. A CA above without one, as a root Andaru holds no key of, is taken as revoking nothing.
func TestOpenVPNHandshakeCRL(t *testing.T) {
	if _, err := exec.LookPath("openvpn"); err != nil {
		skipMissingTool(t, "openvpn not installed")
	}
	root := testCertificate(t, "root", nil, 0)
	staff := testCertificate(t, "staff", &root, 0)
	server := testCertificate(t, "server", &staff, x509.ExtKeyUsageServerAuth)
	client := testCertificate(t, "laptop", &staff, x509.ExtKeyUsageClientAuth)
	stolen := testCertificate(t, "stolen laptop", &staff, x509.ExtKeyUsageClientAuth)
	// Dated as testCertificate's certificates are, so a real OpenVPN takes them as current whenever a test runs.
	crl := func(ca pki.Issued, revoked ...pki.Issued) string {
		issuer, err := pki.ParseIssuer(ca.CertPEM, ca.KeyPEM)
		if err != nil {
			t.Fatal(err)
		}
		var entries []x509.RevocationListEntry
		for _, c := range revoked {
			_, cert, _ := pki.Inspect(c.CertPEM)
			entries = append(entries, x509.RevocationListEntry{SerialNumber: cert.SerialNumber, RevocationTime: time.Date(2001, 1, 1, 0, 0, 0, 0, time.UTC)})
		}
		der, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{Number: big.NewInt(1), ThisUpdate: time.Date(2000, 1, 1, 0, 0, 0, 0, time.UTC),
			NextUpdate: time.Date(9999, 1, 1, 0, 0, 0, 0, time.UTC), RevokedCertificateEntries: entries}, issuer.Cert, issuer.Key)
		if err != nil {
			t.Fatal(err)
		}
		return string(pem.EncodeToMemory(&pem.Block{Type: "X509 CRL", Bytes: der}))
	}
	rendered := func(cas ...map[string]any) (ca, crlPEM string) {
		r := render(t, change(t, fixture(t, "openvpn"), func(d map[string]any) {
			d["pki"].(map[string]any)["cas"] = []any{cas[0], cas[1]}
			item(d["vpn"].(map[string]any), "openvpn", 0)["caId"] = interCAID
		}))
		if hasFile(r, "/run/andaru-openvpn/ovpn0/crl.pem") {
			crlPEM = fileEnding(t, r, "/run/andaru-openvpn/ovpn0/crl.pem").Content
		}
		return fileEnding(t, r, "/run/andaru-openvpn/ovpn0/ca.crt").Content, crlPEM
	}
	staffCRL := crl(staff, stolen)
	ca, crlPEM := rendered(
		map[string]any{"id": rootCAID, "name": "root", "certPem": string(root.CertPEM), "crl": map[string]any{"pem": crl(root)}},
		map[string]any{"id": interCAID, "name": "staff", "parentCaId": rootCAID, "certPem": string(staff.CertPEM), "crl": map[string]any{"pem": staffCRL}})
	if crlPEM == "" {
		t.Fatal("no crl.pem rendered")
	}
	verify := func(content string) []string {
		path := filepath.Join(t.TempDir(), "crl.pem")
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		return []string{"crl-verify " + path}
	}
	for name, c := range map[string]struct {
		crl      string
		client   pki.Issued
		accepted bool
	}{
		"client":                       {crlPEM, client, true},
		"revoked client":               {crlPEM, stolen, false},
		"client, the staff CRL alone":  {staffCRL, client, true},
		"revoked, the staff CRL alone": {staffCRL, stolen, false},
	} {
		if accepted, log := handshake(t, ca, "", server, c.client, verify(c.crl)); accepted != c.accepted {
			t.Errorf("%s: accepted %v, want %v:\n%s", name, accepted, c.accepted, log)
		}
	}
}

// A real OpenVPN server runs on what render writes, whatever its tunnel networks and fixed addresses (#615). A client
// with a fixed address gets it, with the IPv6 address beside it, though the clients that connected before it have the
// whole pool where that is two addresses.
func TestOpenVPNHandshakeFixedAddress(t *testing.T) {
	if _, err := exec.LookPath("openvpn"); err != nil {
		skipMissingTool(t, "openvpn not installed")
	}
	if os.Geteuid() != 0 {
		t.Skip("a tunnel device and network namespaces need root")
	}
	root := testCertificate(t, "root", nil, 0)
	server := testCertificate(t, "server", &root, x509.ExtKeyUsageServerAuth)
	clients := map[string]pki.Issued{}
	for _, cn := range []string{"a", "b", "branch-1"} {
		clients[cn] = testCertificate(t, cn, &root, x509.ExtKeyUsageClientAuth)
	}
	for name, c := range map[string]struct {
		net4, net6, fixed string
		pool              []string // what a and b get, in either order
		want              string   // what branch-1 gets
	}{
		"IPv6":                        {"10.8.0.0/24", "fd00:8::/64", "", []string{"10.8.0.2 fd00:8::1000/64", "10.8.0.3 fd00:8::1001/64"}, "10.8.0.4 fd00:8::1002/64"},
		"fixed":                       {"10.8.0.0/29", "", "10.8.0.4", []string{"10.8.0.5 ", "10.8.0.6 "}, "10.8.0.4 "},
		"fixed and IPv6":              {"10.8.0.0/29", "fd00:8::/64", "10.8.0.4", []string{"10.8.0.5 fd00:8::5/64", "10.8.0.6 fd00:8::6/64"}, "10.8.0.4 fd00:8::4/64"},
		"fixed and IPv6, the largest": {"10.8.0.0/16", "fd00:8::/112", "10.8.255.252", []string{"10.8.255.253 fd00:8::fffd/112", "10.8.255.254 fd00:8::fffe/112"}, "10.8.255.252 fd00:8::fffc/112"},
	} {
		t.Run(name, func(t *testing.T) {
			r := render(t, change(t, fixture(t, "openvpn"), func(d map[string]any) {
				o := item(d["vpn"].(map[string]any), "openvpn", 0)
				delete(o, "tlsCryptKeyId")
				delete(o, "pushRoutes")
				o["tunnelNetwork4"], o["tunnelNetwork6"] = c.net4, c.net6
				override := map[string]any{"commonName": "branch-1"}
				if c.fixed != "" {
					override["staticIp4"] = c.fixed
				}
				o["clientOverrides"] = []any{override}
			}))
			dir := workDir(t)
			for _, path := range []string{"run", "ovpn0/ccd"} {
				if err := os.MkdirAll(filepath.Join(dir, path), 0o700); err != nil {
					t.Fatal(err)
				}
			}
			const base = "/run/andaru-openvpn/"
			for _, f := range r.Files {
				if path, ok := strings.CutPrefix(f.Path, base); ok && strings.HasPrefix(path, "ovpn0/") {
					write(t, filepath.Join(dir, path), strings.ReplaceAll(f.Real(), base, dir+"/"))
				}
			}
			write(t, filepath.Join(dir, "ovpn0/ca.crt"), string(root.CertPEM))
			write(t, filepath.Join(dir, "ovpn0/cert.crt"), string(server.CertPEM))
			write(t, filepath.Join(dir, "ovpn0/cert.key"), string(server.KeyPEM))
			ns := namespace(t)
			ip(t, "-n", ns, "link", "set", "lo", "up")
			// until runs OpenVPN in the namespace, where it stays, and returns its first line that contains text.
			until := func(conf, text string) string {
				cmd := exec.Command("ip", "netns", "exec", ns, "openvpn", "--config", conf)
				out, err := cmd.StdoutPipe()
				if err != nil {
					t.Fatal(err)
				}
				cmd.Stderr = cmd.Stdout
				if err := cmd.Start(); err != nil {
					t.Fatal(err)
				}
				hung := time.AfterFunc(60*time.Second, func() { cmd.Process.Kill() }) // fails a wait that never ends
				t.Cleanup(func() { hung.Stop(); cmd.Process.Kill(); cmd.Wait() })
				var log strings.Builder
				for scanner := bufio.NewScanner(out); scanner.Scan(); {
					log.WriteString(scanner.Text() + "\n")
					if strings.Contains(scanner.Text(), text) {
						hung.Stop()
						go io.Copy(io.Discard, out)
						return scanner.Text()
					}
				}
				t.Fatalf("%s ended without %q:\n%s", conf, text, log.String())
				return ""
			}
			until(filepath.Join(dir, "ovpn0/openvpn.conf"), "Initialization Sequence Completed")
			connect := func(cn string) string {
				cert, key, conf := filepath.Join(dir, cn+".crt"), filepath.Join(dir, cn+".key"), filepath.Join(dir, cn+".conf")
				write(t, cert, string(clients[cn].CertPEM))
				write(t, key, string(clients[cn].KeyPEM))
				write(t, conf, strings.Join([]string{"client", "dev null", "nobind", "verb 3", "remote 127.0.0.1 1194 udp4", "ca " + dir + "/ovpn0/ca.crt", "cert " + cert, "key " + key}, "\n")+"\n")
				reply := until(conf, "PUSH_REPLY")
				var ip4, ip6 string
				for option := range strings.SplitSeq(reply, ",") {
					switch f := strings.Fields(option); {
					case len(f) > 1 && f[0] == "ifconfig":
						ip4 = f[1]
					case len(f) > 1 && f[0] == "ifconfig-ipv6":
						ip6 = f[1]
					}
				}
				return ip4 + " " + ip6
			}
			pool := []string{connect("a"), connect("b")}
			slices.Sort(pool)
			if !slices.Equal(pool, c.pool) {
				t.Errorf("clients without a fixed address got %q, want %q", pool, c.pool)
			}
			if got := connect("branch-1"); got != c.want {
				t.Errorf("branch-1 got %q, want %q", got, c.want)
			}
		})
	}
}
