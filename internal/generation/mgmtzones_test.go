package generation

import (
	"crypto/x509"
	"encoding/pem"
	"net"
	"os"
	"slices"
	"strings"
	"testing"
)

// The management zone's interface, tailscale0, is given its addresses at runtime: the filter is loaded with them in
// mgmt_zone_4/6 and andaru-web listens there, under a certificate that names them. The sync follows a new address,
// does nothing while none changed, and when the interface holds none, andaru-web listens on management alone.
func TestManagementZonesFollowTheirAddresses(t *testing.T) {
	saved := lookupWebUser
	lookupWebUser = func() (int, int, error) { return os.Getuid(), os.Getgid(), nil }
	defer func() { lookupWebUser = saved }()
	b := newBench(t)
	if err := os.MkdirAll(b.net.root+"/run/andaru-web", 0o710); err != nil { // tmpfiles.d makes it on the box
		t.Fatal(err)
	}
	b.net.held = map[string][]string{"tailscale0": {"100.64.0.1", "fe80::1", "fd7a:115c:a1e0::1"}, "eth0": {"192.0.2.9"}}
	id := b.gen(map[string]string{"50-andaru-eth0.network": uplinkDHCP,
		filterEntry: `# management-zones ["tailscale0"]` + "\n" + script("aa"),
		webConf:     "ANDARU_WEB_ARGS=--listen 192.0.2.1:8443 --origin https://192.0.2.1:8443\n"})
	if err := b.r.Activate(t.Context(), id); err != nil {
		t.Fatal(err)
	}
	if err := b.r.Confirm(t.Context(), id); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(b.net.script, "add element inet andaru mgmt_zone_4 { 100.64.0.1 }\n") ||
		!strings.Contains(b.net.script, "add element inet andaru mgmt_zone_6 { fd7a:115c:a1e0::1 }\n") {
		t.Fatalf("loaded %q", b.net.script)
	}
	env := func() string { data, _ := os.ReadFile(b.r.Root + ZoneEnv); return string(data) }
	if !strings.Contains(env(), "ANDARU_WEB_ZONE_ARGS=--listen 100.64.0.1:8443 --origin https://100.64.0.1:8443 --listen [fd7a:115c:a1e0::1]:8443 --origin https://[fd7a:115c:a1e0::1]:8443\n") {
		t.Fatalf("zone file %q", env())
	}
	names := func() []string {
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
		var out []string
		for _, ip := range c.IPAddresses {
			out = append(out, ip.String())
		}
		return out
	}
	for _, want := range []string{"192.0.2.1", "100.64.0.1", "fd7a:115c:a1e0::1"} {
		if !slices.Contains(names(), want) {
			t.Fatalf("certificate names %v, not %s", names(), want)
		}
	}
	restarts := func() int { return b.net.ran("systemctl try-restart " + webUnit) }
	before := restarts()
	if before == 0 {
		t.Fatalf("andaru-web not restarted: %q", b.net.argv)
	}

	// Nothing changed: nothing is restarted.
	if err := b.r.SyncPrefixes(t.Context()); err != nil || restarts() != before {
		t.Fatalf("unchanged sync: %v, %d restarts", err, restarts()-before)
	}

	b.net.held["tailscale0"] = []string{"100.64.0.2"}
	if err := b.r.SyncPrefixes(t.Context()); err != nil {
		t.Fatal(err)
	}
	if b.net.script != "flush set inet andaru mgmt_zone_4\nadd element inet andaru mgmt_zone_4 { 100.64.0.2 }\nflush set inet andaru mgmt_zone_6\n" ||
		!strings.Contains(env(), "--listen 100.64.0.2:8443 --origin https://100.64.0.2:8443\n") || restarts() != before+1 {
		t.Fatalf("new address: loaded %q, zone file %q, %d restarts", b.net.script, env(), restarts()-before)
	}
	if !slices.ContainsFunc(names(), func(n string) bool { return net.ParseIP(n).Equal(net.ParseIP("100.64.0.2")) }) {
		t.Fatalf("certificate names %v", names())
	}
	if got := ZoneListens(b.r.Root); !slices.Equal(got, []string{"100.64.0.2:8443"}) {
		t.Fatalf("zone listens %v", got)
	}

	// The interface is down: the sets match nothing, andaru-web listens on management alone, and nothing fails.
	delete(b.net.held, "tailscale0")
	if err := b.r.SyncPrefixes(t.Context()); err != nil {
		t.Fatal(err)
	}
	if b.net.script != "flush set inet andaru mgmt_zone_4\nflush set inet andaru mgmt_zone_6\n" || env() != "" || restarts() != before+2 {
		t.Fatalf("interface down: loaded %q, zone file %q, %d restarts", b.net.script, env(), restarts()-before)
	}
}

// Without a management-zones line the sync lists no addresses and touches neither the filter nor andaru-web.
func TestManagementZonesAbsent(t *testing.T) {
	b := newBench(t)
	id := b.gen(map[string]string{"50-andaru-eth0.network": uplinkDHCP, filterEntry: script("aa")})
	if err := b.r.Activate(t.Context(), id); err != nil {
		t.Fatal(err)
	}
	if err := b.r.Confirm(t.Context(), id); err != nil {
		t.Fatal(err)
	}
	b.net.argv = nil
	if err := b.r.FollowManagementZones(t.Context()); err != nil {
		t.Fatal(err)
	}
	if b.net.ran("ip -j address show") != 0 || b.net.ran("nft") != 0 || b.net.ran("systemctl try-restart "+webUnit) != 0 {
		t.Fatalf("ran %q", b.net.argv)
	}
}
