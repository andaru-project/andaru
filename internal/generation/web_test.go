package generation

import (
	"crypto/x509"
	"encoding/pem"
	"net/netip"
	"os"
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

// An andaru-web unit left failed at its start limit while web.conf exists is reset and started at the next sync;
// without web.conf it is left alone.
func TestSyncStartsAFailedWeb(t *testing.T) {
	b := zoneBench(t, "100.64.0.1")
	b.net.failed = map[string]bool{webUnit: true}
	b.net.metrics[webUnit] = false
	b.net.argv = nil
	if err := b.r.SyncPrefixes(t.Context()); err != nil {
		t.Fatal(err)
	}
	reset, start := b.index("systemctl reset-failed "+webUnit), b.index("systemctl start "+webUnit)
	if reset < 0 || start < reset || b.net.failed[webUnit] || !b.net.metrics[webUnit] {
		t.Fatalf("not started: %q", b.net.argv)
	}
	b.net.argv = nil
	if err := b.r.SyncPrefixes(t.Context()); err != nil || b.net.ran("systemctl reset-failed") != 0 || b.net.ran("systemctl start") != 0 {
		t.Fatalf("a running andaru-web started again: %v %q", err, b.net.argv)
	}

	if err := os.Remove(b.r.Root + webConf); err != nil {
		t.Fatal(err)
	}
	b.net.failed = map[string]bool{webUnit: true}
	b.net.argv = nil
	if err := b.r.SyncPrefixes(t.Context()); err != nil {
		t.Fatal(err)
	}
	if b.net.ran("systemctl is-failed") != 0 || b.net.ran("systemctl reset-failed") != 0 || b.net.ran("systemctl start") != 0 {
		t.Fatalf("started without web.conf: %q", b.net.argv)
	}
}
