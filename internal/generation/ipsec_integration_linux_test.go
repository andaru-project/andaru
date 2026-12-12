//go:build integration

package generation

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

// charonPeer is a strongSwan of its own in a network namespace, with its own /run.
type charonPeer struct {
	t    *testing.T
	ns   string
	root string // its /run is root's
	pid  string
}

func startCharon(t *testing.T, ns string, files map[string]string) *charonPeer {
	t.Helper()
	p := &charonPeer{t: t, ns: ns, root: t.TempDir()}
	for path, body := range files {
		writeFile(t, p.root+path, body)
	}
	writeFile(t, p.root+"/run/strongswan/test.conf", "include /etc/strongswan/strongswan.conf\ncharon-systemd {\n\tfilelog {\n\t\tstderr {\n\t\t\tdefault = 1\n\t\t}\n\t}\n}\n")
	log, err := os.Create(p.root + "/charon.log")
	if err != nil {
		t.Fatal(err)
	}
	defer log.Close()
	// ip netns exec gives it a mount namespace too, so the bind is its own.
	cmd := exec.Command("ip", "netns", "exec", ns, "sh", "-c", `mount --bind "$1" /run && exec env STRONGSWAN_CONF=/run/strongswan/test.conf charon-systemd`, "sh", p.root+"/run")
	cmd.Stdout, cmd.Stderr = log, log
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	p.pid = strconv.Itoa(cmd.Process.Pid)
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		if t.Failed() {
			out, _ := os.ReadFile(p.root + "/charon.log")
			t.Logf("%s:\n%s", ns, out[max(0, len(out)-8000):])
		}
	})
	// Its own socket first: until the bind, swanctl would reach a strongSwan of the host.
	p.wait("charon listens", func() bool { _, err := os.Lstat(p.root + "/run/strongswan/charon.vici"); return err == nil })
	p.wait("charon answers", func() bool { _, err := p.run(t.Context(), swanctl, "--stats"); return err == nil })
	if out, err := p.run(t.Context(), swanctl, "--load-all", "--clear", "--file", ipsecConf, "--noprompt"); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	return p
}

// run is a Realizer's Run: swanctl goes to this peer, and systemd says its strongSwan runs.
func (p *charonPeer) run(ctx context.Context, name string, args ...string) ([]byte, error) {
	if name == "/usr/bin/systemctl" {
		return []byte("active\n"), nil
	}
	return exec.CommandContext(ctx, "nsenter", append([]string{"-t", p.pid, "-m", "-n", name}, args...)...).CombinedOutput()
}

func (p *charonPeer) sas() []IPsecSA {
	p.t.Helper()
	out, err := p.run(p.t.Context(), swanctl, "--list-sas", "--pretty")
	if err != nil {
		p.t.Fatalf("%v: %s", err, out)
	}
	sas, err := ParseSwanctlSAs(out)
	if err != nil {
		p.t.Fatal(err)
	}
	return sas
}

// up returns the unique id of the one established SA whose child is installed, or "".
func (p *charonPeer) up() string {
	for _, sa := range p.sas() {
		if sa.State == "ESTABLISHED" && len(sa.ChildSAs) > 0 && sa.ChildSAs[0].State == "INSTALLED" {
			return sa.UniqueID
		}
	}
	return ""
}

func (p *charonPeer) wait(what string, done func() bool) {
	p.t.Helper()
	for end := time.Now().Add(60 * time.Second); !done(); time.Sleep(20 * time.Millisecond) {
		if time.Now().After(end) {
			p.t.Fatalf("never: %s", what)
		}
	}
}

// Against a real strongSwan, the commands endSAs gives: a terminated SA is gone when swanctl returns, whether its peer
// answers or not, so the initiation after it never joins that SA, and the connection starts again. A peer a
// CRL revokes loses its SA and gets no other.
func TestIPsecEndsSAsOnStrongSwan(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("a network namespace needs root")
	}
	for _, tool := range []string{"charon-systemd", swanctl, "ip", "nft", "nsenter"} {
		if _, err := exec.LookPath(tool); err != nil {
			if os.Getenv("ANDARU_TEST_REQUIRE_TOOLS") != "" {
				t.Fatal(err)
			}
			t.Skip(err)
		}
	}
	must := func(args ...string) {
		t.Helper()
		if out, err := exec.Command(args[0], args[1:]...).CombinedOutput(); err != nil {
			t.Fatalf("%q: %v %s", args, err, out)
		}
	}
	nsA, nsB := fmt.Sprintf("andaru-ips-a%d", os.Getpid()), fmt.Sprintf("andaru-ips-b%d", os.Getpid())
	for _, ns := range []string{nsA, nsB} {
		must("ip", "netns", "add", ns)
		t.Cleanup(func() { _ = exec.Command("ip", "netns", "del", ns).Run() })
	}
	must("ip", "-n", nsA, "link", "add", "v0", "type", "veth", "peer", "name", "v0", "netns", nsB)
	for ns, address := range map[string]string{nsA: "192.0.2.1/24", nsB: "192.0.2.2/24"} {
		must("ip", "-n", ns, "address", "add", address, "dev", "v0")
		must("ip", "-n", ns, "link", "set", "lo", "up")
		must("ip", "-n", ns, "link", "set", "v0", "up")
	}

	const ca = "ca_00000001-0000-4000-8000-000000000001"
	issuer, issuerKey := testIssuer()
	encode := func(kind string, der []byte, err error) string {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		return string(pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: der}))
	}
	caPEM := encode("CERTIFICATE", issuer.Raw, nil)
	peer := func(serial int64, local, remote, address, start string) map[string]string {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: local}, DNSNames: []string{local},
			KeyUsage: x509.KeyUsageDigitalSignature, NotBefore: issuer.NotBefore, NotAfter: issuer.NotAfter}, issuer, &key.PublicKey, issuerKey)
		cert := encode("CERTIFICATE", der, err)
		der, err = x509.MarshalPKCS8PrivateKey(key)
		return map[string]string{ipsCertPEM: cert, ipsKey: encode("PRIVATE KEY", der, err), ipsecDir + "/x509ca/" + ca + ".pem": caPEM,
			ipsecConf: "connections {\n\t" + ipsA + " {\n\t\tversion = 2\n\t\tremote_addrs = " + address + "\n" +
				"\t\tlocal {\n\t\t\tauth = pubkey\n\t\t\tid = \"" + local + "\"\n\t\t\tcerts = " + ipsCertPEM + "\n\t\t}\n" +
				"\t\tremote {\n\t\t\tauth = pubkey\n\t\t\tid = \"" + remote + "\"\n\t\t\tcacerts = " + ipsecDir + "/x509ca/" + ca + ".pem\n\t\t}\n" +
				"\t\tchildren {\n\t\t\t" + ipsA + " {\n\t\t\t\tstart_action = " + start + "\n\t\t\t}\n\t\t}\n\t}\n}\n"}
	}
	startCharon(t, nsB, peer(8, "b.example.net", "a.example.net", "192.0.2.1", "none"))
	a := startCharon(t, nsA, peer(7, "a.example.net", "b.example.net", "192.0.2.2", "start"))
	var old string
	ended := 0
	r := Realizer{Root: a.root, Run: func(ctx context.Context, name string, args ...string) ([]byte, error) {
		out, err := a.run(ctx, name, args...)
		if slices.Contains(args, "--terminate") {
			ended++
			if sas := a.sas(); err != nil || slices.ContainsFunc(sas, func(sa IPsecSA) bool { return sa.UniqueID == old }) {
				t.Errorf("SA %s after its termination (%v %s): %+v", old, err, out, sas)
			}
		}
		return out, err
	}}
	end := func() {
		t.Helper()
		a.wait("the tunnel is up", func() bool { old = a.up(); return old != "" })
		conf, err := os.ReadFile(a.root + ipsecConf)
		if err != nil {
			t.Fatal(err)
		}
		fingerprints, starts := ipsecConnectionFingerprints([]placed{{path: ipsecConf, data: conf}})
		if err := r.endSAs(t.Context(), []string{ipsA}, false, fingerprints, starts); err != nil {
			t.Fatal(err)
		}
		if _, err := os.Lstat(a.root + ipsecTerminatePending); err == nil {
			t.Fatal("the pending terminations stayed")
		}
	}
	const rounds = 3 // 20 passed on strongSwan 6.1.0
	again := func() bool { id := a.up(); return id != "" && id != old }
	for range rounds {
		end()
		a.wait("the tunnel is up again", again)
	}
	for range rounds {
		// It answers nothing: the first retransmission after this finds it back.
		a.wait("the tunnel is up", func() bool { return a.up() != "" })
		must("ip", "netns", "exec", nsB, "nft", "add table inet dead; add chain inet dead in { type filter hook input priority 0; policy drop; }")
		end()
		must("ip", "netns", "exec", nsB, "nft", "delete table inet dead")
		a.wait("the tunnel is up once its peer is back", again)
	}
	crl := func(number int64, serials ...int64) map[string]string {
		list := &x509.RevocationList{Number: big.NewInt(number), ThisUpdate: issuer.NotBefore, NextUpdate: issuer.NotAfter}
		for _, s := range serials {
			list.RevokedCertificateEntries = append(list.RevokedCertificateEntries, x509.RevocationListEntry{SerialNumber: big.NewInt(s), RevocationTime: issuer.NotBefore})
		}
		der, err := x509.CreateRevocationList(rand.Reader, list, issuer, issuerKey)
		return map[string]string{"x509crl/" + ca + ".crl": encode("X509 CRL", der, err)}
	}
	for i := range int64(rounds) {
		// Unrevoked again, as no CA does, to repeat it.
		if err := r.SyncCertificates(t.Context(), CertSync{IPsec: crl(2*i + 1)}); err != nil {
			t.Fatal(err)
		}
		if i > 0 {
			if out, err := a.run(t.Context(), swanctl, "--initiate", "--child", ipsA, "--timeout", "30"); err != nil {
				t.Fatalf("%v: %s", err, out)
			}
		}
		a.wait("the tunnel is up", func() bool { old = a.up(); return old != "" })
		before := ended
		if err := r.SyncCertificates(t.Context(), CertSync{IPsec: crl(2*i+2, 8)}); err != nil {
			t.Fatal(err)
		}
		if ended != before+1 {
			t.Fatal("the revoked peer's SA was not ended")
		}
		// charon is done with the attempt endSAs queued once no SA is left; another is refused as well.
		a.wait("the attempt ends", func() bool { return len(a.sas()) == 0 })
		out, err := a.run(t.Context(), swanctl, "--initiate", "--child", ipsA, "--timeout", "30")
		if err == nil || !bytes.Contains(out, []byte("was revoked")) || a.up() != "" {
			t.Fatalf("a revoked peer connects: %v %s", err, out)
		}
	}
	if log, _ := os.ReadFile(filepath.Join(a.root, "charon.log")); strings.Count(string(log), "was revoked") < 2*rounds {
		t.Fatal("an attempt after a revocation was not refused for it")
	}
}
