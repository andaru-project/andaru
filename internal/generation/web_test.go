package generation

import (
	"crypto/x509"
	"encoding/pem"
	"errors"
	"io/fs"
	"net"
	"net/netip"
	"os"
	"slices"
	"strings"
	"testing"
)

// andaru-web starts with its files and a certificate naming its addresses; the engine restarts for its new web
// arguments; an apply that leaves them alone touches neither; a new address replaces the certificate; and when the files
// go, andaru-web stops and the engine restarts without them.
func TestWebLifecycle(t *testing.T) {
	saved := lookupWebUser
	lookupWebUser = func() (int, int, error) { return os.Getuid(), os.Getgid(), nil }
	defer func() { lookupWebUser = saved }()
	b := newBench(t)
	b.live(one)
	files := func(listen string) map[string]string {
		return map[string]string{"50-andaru-eth0.network": uplinkDHCP,
			webConf:       "ANDARU_WEB_ARGS=--listen " + listen + " --origin https://" + listen + "\n",
			engineWebConf: "ANDARU_ENGINE_WEB_ARGS=--web-origin https://" + listen + "\n"}
	}
	step := func(set map[string]string) {
		t.Helper()
		b.net.argv = nil
		id := b.gen(set)
		if err := b.r.Activate(t.Context(), id); err != nil {
			t.Fatal(err)
		}
		if err := b.r.Confirm(t.Context(), id); err != nil {
			t.Fatal(err)
		}
	}
	certificate := func() *x509.Certificate {
		t.Helper()
		data, err := os.ReadFile(b.r.Root + webTLSCertificate)
		if err != nil {
			t.Fatal(err)
		}
		block, _ := pem.Decode(data)
		c, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	restartsEngine := "systemctl try-restart --no-block " + engineUnit

	step(files("192.0.2.1:8443"))
	if b.net.ran("systemctl restart --no-block "+webUnit) != 1 || b.net.ran(restartsEngine) != 1 {
		t.Fatalf("not started: %q", b.net.argv)
	}
	first := certificate()
	if len(first.IPAddresses) != 1 || !first.IPAddresses[0].Equal(netip.MustParseAddr("192.0.2.1").AsSlice()) {
		t.Fatalf("certificate names %v", first.IPAddresses)
	}
	if info, err := os.Stat(b.r.Root + webTLSKey); err != nil || info.Mode().Perm() != 0o400 {
		t.Fatalf("key %v %v", info, err)
	}

	same := files("192.0.2.1:8443")
	same["50-andaru-eth0.network"] = uplinkStatic
	step(same)
	if b.net.ran("systemctl restart --no-block "+webUnit) != 0 || b.net.ran(restartsEngine) != 0 || certificate().SerialNumber.Cmp(first.SerialNumber) != 0 {
		t.Fatalf("unchanged files: %q", b.net.argv)
	}

	// A key that is not the certificate's renews both, and the new certificate reaches andaru-web under an unchanged
	// web.conf.
	if err := os.Chmod(b.r.Root+webTLSKey, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(b.r.Root+webTLSKey, []byte("not the certificate's key"), 0o400); err != nil {
		t.Fatal(err)
	}
	step(files("192.0.2.1:8443"))
	if b.net.ran("systemctl try-restart "+webUnit) != 1 || certificate().SerialNumber.Cmp(first.SerialNumber) == 0 {
		t.Fatalf("renewed certificate: %q", b.net.argv)
	}

	step(files("[2001:db8::1]:8443"))
	if b.net.ran("systemctl restart --no-block "+webUnit) != 1 || b.net.ran(restartsEngine) != 1 {
		t.Fatalf("new address: %q", b.net.argv)
	}
	if c := certificate(); len(c.IPAddresses) != 1 || !c.IPAddresses[0].Equal(netip.MustParseAddr("2001:db8::1").AsSlice()) {
		t.Fatalf("certificate names %v", c.IPAddresses)
	}

	step(one)
	if b.net.ran("systemctl stop "+webUnit) != 1 || b.net.ran(restartsEngine) != 1 || b.exists(webConf[1:]) {
		t.Fatalf("not stopped: %q", b.net.argv)
	}
}

// On a dynamically addressed management segment, andaru-web and the engine follow the address the interface holds:
// the apply writes it with the certificate naming it, a run with nothing new touches nothing, a new lease replaces
// it, a lost carrier or a card that is gone keeps it, and a generation with static management removes it.
func TestWebFollowsTheManagementAddress(t *testing.T) {
	saved := lookupWebUser
	lookupWebUser = func() (int, int, error) { return os.Getuid(), os.Getgid(), nil }
	defer func() { lookupWebUser = saved }()
	b := newBench(t)
	b.live(one)
	dynamic := map[string]string{"50-andaru-eth0.network": uplinkDHCP,
		webConf: "ANDARU_WEB_ARGS=\nANDARU_WEB_INTERFACE=eth0\n", engineWebConf: "ANDARU_ENGINE_WEB_ARGS=\n"}
	id := b.gen(dynamic)
	if err := b.r.Activate(t.Context(), id); err != nil {
		t.Fatal(err)
	}
	if err := b.r.Confirm(t.Context(), id); err != nil {
		t.Fatal(err)
	}
	env := func() string {
		t.Helper()
		data, err := os.ReadFile(b.r.Root + WebDynamicEnv)
		if errors.Is(err, fs.ErrNotExist) {
			return ""
		}
		if err != nil {
			t.Fatal(err)
		}
		return string(data)
	}
	names := func(addr string) bool {
		t.Helper()
		data, err := os.ReadFile(b.r.Root + webTLSCertificate)
		if err != nil {
			t.Fatal(err)
		}
		block, _ := pem.Decode(data)
		if block == nil {
			t.Fatal("no certificate")
		}
		c, err := x509.ParseCertificate(block.Bytes)
		return err == nil && slices.ContainsFunc(c.IPAddresses, func(ip net.IP) bool { return ip.Equal(net.ParseIP(addr)) })
	}
	restarts := func() bool {
		return b.net.ran("systemctl try-restart --no-block "+engineUnit) >= 1 && b.net.ran("systemctl restart --no-block "+webUnit) >= 1
	}
	want := "ANDARU_WEB_ARGS=--listen 10.0.1.19:8443 --origin https://10.0.1.19:8443\n" +
		"ANDARU_ENGINE_WEB_ARGS=--web-socket /run/andaru-web/engine.sock --web-origin https://10.0.1.19:8443\n"
	if !strings.HasSuffix(env(), want) || !names("10.0.1.19") || !restarts() {
		t.Fatalf("applied: %q %q", env(), b.net.argv)
	}

	b.net.argv = nil
	if err := b.r.SyncPrefixes(t.Context()); err != nil || b.net.ran("systemctl") != 0 {
		t.Fatalf("nothing new: %v %q", err, b.net.argv)
	}

	// A new lease and a SLAAC address, listed out of order, beside addresses that are no place to serve from.
	b.net.address["eth0"] = []string{"fe80::1/64", "2001:db8::9/64", "2001:db8::a/64 temporary", "2001:db8::b/64 tentative",
		"2001:db8::c/64 deprecated", "2001:db8::d/64 dadfailed", "10.0.1.20/20"}
	if err := b.r.SyncPrefixes(t.Context()); err != nil ||
		!strings.Contains(env(), "ANDARU_WEB_ARGS=--listen 10.0.1.20:8443 --listen [2001:db8::9]:8443 --origin https://10.0.1.20:8443 --origin https://[2001:db8::9]:8443\n") ||
		!names("10.0.1.20") || names("10.0.1.19") || !restarts() {
		t.Fatalf("new lease: %v %q %q", err, env(), b.net.argv)
	}
	b.net.address["eth0"] = []string{"10.0.1.20/20", "2001:db8::9/64"}
	b.net.argv = nil
	if err := b.r.SyncPrefixes(t.Context()); err != nil || b.net.ran("systemctl") != 0 {
		t.Fatalf("same addresses in another order: %v %q", err, b.net.argv)
	}

	// A carrier lost for a moment takes the lease's address: the file stays, and nothing restarts.
	b.net.argv = nil
	b.net.address["eth0"] = nil
	if err := b.r.SyncPrefixes(t.Context()); err != nil || !strings.Contains(env(), "10.0.1.20") || b.net.ran("systemctl") != 0 {
		t.Fatalf("carrier lost: %v %q %q", err, env(), b.net.argv)
	}

	// An address held lists exactly what is held: one lost for good is no longer trusted as an origin.
	b.net.address["eth0"] = []string{"10.0.1.20/20"}
	if err := b.r.SyncPrefixes(t.Context()); err != nil || strings.Contains(env(), "2001:db8::9") || !restarts() {
		t.Fatalf("IPv6 lost: %v %q %q", err, env(), b.net.argv)
	}
	b.net.address["eth0"] = nil
	b.net.argv = nil

	b.net.devices["eth1"] = true
	delete(b.net.devices, "eth0")
	if err := b.r.FollowWeb(t.Context()); err != nil || !strings.Contains(env(), "10.0.1.20") || b.net.ran("systemctl") != 0 {
		t.Fatalf("card gone: %v %q %q", err, env(), b.net.argv)
	}
	b.net.devices["eth0"] = true

	// A generation that adds a static address while the interface holds none: the old file goes, and with it its
	// listeners, as web.conf's own take over.
	b.net.address["eth0"] = nil
	withStatic := map[string]string{"50-andaru-eth0.network": uplinkDHCP,
		webConf:       "ANDARU_WEB_ARGS=--listen 192.0.2.7:8443 --origin https://192.0.2.7:8443\nANDARU_WEB_INTERFACE=eth0\n",
		engineWebConf: "ANDARU_ENGINE_WEB_ARGS=--web-origin https://192.0.2.7:8443\n"}
	b.net.noLease = true
	if id = b.gen(withStatic); b.r.Activate(t.Context(), id) != nil || b.r.Confirm(t.Context(), id) != nil || env() != "" {
		t.Fatalf("new static address: %q", env())
	}
	// And web.conf drops it while the carrier is lost: the old file, which listed it, goes too.
	b.net.address["eth0"] = []string{"10.0.1.21/20"}
	if err := b.r.SyncPrefixes(t.Context()); err != nil || !strings.Contains(env(), "--listen 192.0.2.7:8443 --listen 10.0.1.21:8443") {
		t.Fatalf("lease beside a static address: %v %q", err, env())
	}
	b.net.address["eth0"] = nil
	if err := os.WriteFile(b.r.Root+webConf, []byte(dynamic[webConf]), 0o644); err != nil {
		t.Fatal(err)
	}
	b.net.argv = nil
	if err := b.r.FollowWeb(t.Context()); err != nil || env() != "" || !restarts() {
		t.Fatalf("static address dropped: %v %q %q", err, env(), b.net.argv)
	}
	b.net.noLease = false

	static := map[string]string{"50-andaru-eth0.network": uplinkStatic,
		webConf:       "ANDARU_WEB_ARGS=--listen 192.0.2.1:8443 --origin https://192.0.2.1:8443\n",
		engineWebConf: "ANDARU_ENGINE_WEB_ARGS=--web-origin https://192.0.2.1:8443\n"}
	if id = b.gen(static); b.r.Activate(t.Context(), id) != nil || env() != "" {
		t.Fatalf("static: %q", env())
	}
}

func TestWebPaths(t *testing.T) {
	for _, path := range []string{webConf, engineWebConf} {
		if !allowed(path) || modeFor(path) != "0644" {
			t.Errorf("%s: allowed %v, mode %s", path, allowed(path), modeFor(path))
		}
	}
	if allowed("/run/andaru-web/tls.key") || allowed(webTLSKey) {
		t.Fatal("only the rendered configuration")
	}
}
