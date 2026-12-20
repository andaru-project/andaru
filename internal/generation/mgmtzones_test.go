package generation

import (
	"crypto/x509"
	"encoding/pem"
	"log/slog"
	"maps"
	"os"
	"slices"
	"strings"
	"testing"
)

// zoneBench is a bench whose live generation has management zones on tailscale0, with andaru-web's directory as
// tmpfiles.d makes it on the box, the web user, and tailscale0's addresses.
func zoneBench(t *testing.T, held ...string) *bench {
	t.Helper()
	saved := lookupWebUser
	lookupWebUser = func() (int, int, error) { return os.Getuid(), os.Getgid(), nil }
	t.Cleanup(func() { lookupWebUser = saved })
	b := newBench(t)
	if err := os.MkdirAll(b.net.root+"/run/andaru-web", 0o710); err != nil {
		t.Fatal(err)
	}
	b.net.held = map[string][]string{"tailscale0": held, "eth0": {"192.0.2.9"}}
	b.net.down = map[string]bool{}
	id := b.gen(map[string]string{"50-andaru-eth0.network": uplinkDHCP,
		filterEntry: `# management-zones ["tailscale0"]` + "\n" + script("aa"),
		webConf:     "ANDARU_WEB_ARGS=--listen 192.0.2.1:8443 --origin https://192.0.2.1:8443\n"})
	if err := b.r.Activate(t.Context(), id); err != nil {
		t.Fatal(err)
	}
	if err := b.r.Confirm(t.Context(), id); err != nil {
		t.Fatal(err)
	}
	return b
}

func (b *bench) zoneFile() string { data, _ := os.ReadFile(b.r.Root + ZoneEnv); return string(data) }

func (b *bench) webRestarts() int { return b.net.ran("systemctl restart " + webUnit) }

// The management zone's interface, tailscale0, is given its addresses at runtime: the filter is loaded with them in
// mgmt_zone_4/6 and andaru-web listens there, under a certificate that names them. The sync follows a new address,
// does nothing while none changed, and when the interface holds none, andaru-web listens on management alone.
func TestManagementZonesFollowTheirAddresses(t *testing.T) {
	b := zoneBench(t, "100.64.0.1", "fe80::1", "fd7a:115c:a1e0::1")
	if !strings.Contains(b.net.script, zoneFill("mgmt_zone_4", "100.64.0.1")) ||
		!strings.Contains(b.net.script, zoneFill("mgmt_zone_6", "fd7a:115c:a1e0::1")) {
		t.Fatalf("loaded %q", b.net.script)
	}
	if !strings.Contains(b.zoneFile(), "ANDARU_WEB_ZONE_ARGS=--listen 100.64.0.1:8443 --origin https://100.64.0.1:8443 --listen [fd7a:115c:a1e0::1]:8443 --origin https://[fd7a:115c:a1e0::1]:8443\n") {
		t.Fatalf("zone file %q", b.zoneFile())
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
	before := b.webRestarts()
	if before == 0 {
		t.Fatalf("andaru-web not restarted: %q", b.net.argv)
	}

	// Nothing changed: nothing is loaded or restarted. The syncs restart andaru-web, never try-restart it, which
	// succeeds on a failed unit.
	tries := b.net.ran("systemctl try-restart " + webUnit)
	t.Cleanup(func() {
		if b.net.ran("systemctl try-restart "+webUnit) != tries {
			t.Error("a sync try-restarted andaru-web")
		}
	})
	loads := b.net.ran("nft -f")
	if err := b.r.SyncPrefixes(t.Context()); err != nil || b.webRestarts() != before || b.net.ran("nft -f") != loads {
		t.Fatalf("unchanged sync: %v, %d restarts, %d loads", err, b.webRestarts()-before, b.net.ran("nft -f")-loads)
	}

	b.net.held["tailscale0"] = []string{"100.64.0.2"}
	if err := b.r.SyncPrefixes(t.Context()); err != nil {
		t.Fatal(err)
	}
	if b.net.script != zoneSetsOf("100.64.0.2") ||
		!strings.Contains(b.zoneFile(), "--listen 100.64.0.2:8443 --origin https://100.64.0.2:8443\n") || b.webRestarts() != before+1 {
		t.Fatalf("new address: loaded %q, zone file %q, %d restarts", b.net.script, b.zoneFile(), b.webRestarts()-before)
	}
	if !slices.Contains(names(), "100.64.0.2") {
		t.Fatalf("certificate names %v", names())
	}
	if got := ZoneListens(b.r.Root); !slices.Equal(got, []string{"100.64.0.2:8443"}) {
		t.Fatalf("zone listens %v", got)
	}

	// The interface is down but keeps its address: the sets match nothing, andaru-web listens on management alone.
	b.net.down["tailscale0"] = true
	if err := b.r.SyncPrefixes(t.Context()); err != nil {
		t.Fatal(err)
	}
	if b.net.script != "flush set inet andaru mgmt_zone_4\nflush set inet andaru mgmt_zone_6\n" || b.zoneFile() != "" || b.webRestarts() != before+2 {
		t.Fatalf("interface down: loaded %q, zone file %q, %d restarts", b.net.script, b.zoneFile(), b.webRestarts()-before)
	}
}

// A restart that fails is tried again at the next sync, and the engine keeps trusting the addresses andaru-web may
// still listen on meanwhile.
func TestManagementZonesRetryAFailedRestart(t *testing.T) {
	b := zoneBench(t, "100.64.0.1")
	b.net.held["tailscale0"] = []string{"100.64.0.2"}
	b.net.fail = "systemctl restart " + webUnit
	if err := b.r.SyncPrefixes(t.Context()); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(b.zoneFile(), "100.64.0.2:8443") || !slices.Contains(ZoneListens(b.r.Root), "100.64.0.1:8443") {
		t.Fatalf("zone file %q, listens %v", b.zoneFile(), ZoneListens(b.r.Root))
	}
	b.net.fail = ""
	before := b.webRestarts()
	if err := b.r.SyncPrefixes(t.Context()); err != nil {
		t.Fatal(err)
	}
	if b.webRestarts() != before+1 || !slices.Equal(ZoneListens(b.r.Root), []string{"100.64.0.2:8443"}) {
		t.Fatalf("%d restarts, listens %v", b.webRestarts()-before, ZoneListens(b.r.Root))
	}
	if err := b.r.SyncPrefixes(t.Context()); err != nil || b.webRestarts() != before+1 {
		t.Fatalf("restarted again: %v", err)
	}
}

// Addresses that cannot be read change nothing: the sync keeps the listeners and their sets, and a filter load fills
// the sets with the addresses andaru-web listens on.
func TestManagementZonesKeepListenersWhenAddressesCannotBeRead(t *testing.T) {
	b := zoneBench(t, "100.64.0.1")
	want := b.zoneFile()
	b.net.fail = "ip -j address show"
	before, loads := b.webRestarts(), b.net.ran("nft -f")
	if err := b.r.SyncPrefixes(t.Context()); err != nil {
		t.Fatal(err)
	}
	if b.zoneFile() != want || b.webRestarts() != before || b.net.ran("nft -f") != loads {
		t.Fatalf("zone file %q, %d restarts, %d loads", b.zoneFile(), b.webRestarts()-before, b.net.ran("nft -f")-loads)
	}
	b.reload(t, "")
	if !strings.Contains(b.net.script, zoneSetsOf("100.64.0.1")) || b.zoneFile() != want || b.webRestarts() != before {
		t.Fatalf("reload: loaded %q, zone file %q, %d restarts", b.net.script, b.zoneFile(), b.webRestarts()-before)
	}
}

// An apply that changes the management zones, while their addresses cannot be read, drops the old listeners: no
// set entry, no listener, no trust.
func TestManagementZonesChangedWhileAddressesCannotBeRead(t *testing.T) {
	b := zoneBench(t, "100.64.0.1")
	b.net.fail = "ip -j address show"
	b.net.scripts = nil
	b.reload(t, `# management-zones ["wg0"]`)
	if len(b.net.scripts) != 2 || !strings.Contains(b.net.scripts[0], zoneSetsOf("100.64.0.1")) {
		t.Fatalf("the load dropped the old address before andaru-web was told: %q", b.net.scripts)
	}
	if b.zoneFile() != "" || len(ZoneListens(b.r.Root)) != 0 || b.net.script != zoneSetsOf() {
		t.Fatalf("zone file %q, listens %v, loaded %q", b.zoneFile(), ZoneListens(b.r.Root), b.net.script)
	}
}

// After a failed restart, the sets hold both the new addresses and those andaru-web was last told, also through a
// filter load whose address read fails, until a restart succeeds; then the old ones go.
func TestManagementZonesCoverAPendingRestart(t *testing.T) {
	b := zoneBench(t, "100.64.0.1")
	b.net.held["tailscale0"] = []string{"100.64.0.2"}
	b.net.fail = "systemctl restart " + webUnit
	if err := b.r.SyncPrefixes(t.Context()); err != nil {
		t.Fatal(err)
	}
	both := zoneSetsOf("100.64.0.1", "100.64.0.2")
	if b.net.script != both {
		t.Fatalf("after a failed restart: %q", b.net.script)
	}
	// The load's own read fails; the restart it retries then succeeds, and narrows the sets.
	b.net.fail = "ip -j address show"
	b.net.scripts = nil
	b.reload(t, "")
	if len(b.net.scripts) != 2 || !strings.Contains(b.net.scripts[0], both) || b.net.scripts[1] != zoneSetsOf("100.64.0.2") ||
		!strings.Contains(b.zoneFile(), "100.64.0.2:8443") {
		t.Fatalf("reload with a failed read: loaded %q, zone file %q", b.net.scripts, b.zoneFile())
	}
	b.net.fail = ""
	if err := b.r.SyncPrefixes(t.Context()); err != nil {
		t.Fatal(err)
	}
	if b.net.script != zoneSetsOf("100.64.0.2") || !slices.Equal(ZoneListens(b.r.Root), []string{"100.64.0.2:8443"}) {
		t.Fatalf("after the restart: loaded %q, listens %v", b.net.script, ZoneListens(b.r.Root))
	}
}

// The apply's restart of andaru-web does not block (--no-block), so the old andaru-web may still listen after it: only
// the zone restart, which blocks, settles a pending one.
func TestManagementZonesApplyRestartKeepsThePendingOne(t *testing.T) {
	b := zoneBench(t, "100.64.0.1")
	b.net.held["tailscale0"] = []string{"100.64.0.2"}
	b.net.fail = "systemctl restart " + webUnit
	if err := b.r.SyncPrefixes(t.Context()); err != nil {
		t.Fatal(err)
	}
	// The zone retry keeps failing; the apply's own restart of andaru-web, for its new web.conf, succeeds.
	id := b.gen(map[string]string{"50-andaru-eth0.network": uplinkDHCP,
		filterEntry: `# management-zones ["tailscale0"]` + "\n" + script("aa"),
		webConf:     "ANDARU_WEB_ARGS=--listen 192.0.2.2:8443 --origin https://192.0.2.2:8443\n"})
	if err := b.r.Activate(t.Context(), id); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(b.r.Root + zonePending); err != nil {
		t.Fatalf("pending restart dropped: %v", err)
	}
}

// andaru-web may have read any zone file written since its last zone restart, an apply's restart among them: the
// sets and the trusted origins keep each of them until a zone restart succeeds.
func TestManagementZonesCoverEveryFileSinceTheLastRestart(t *testing.T) {
	b := zoneBench(t, "100.64.0.1")
	b.net.fail = "systemctl restart " + webUnit
	for _, addr := range []string{"100.64.0.2", "100.64.0.3"} {
		b.net.held["tailscale0"] = []string{addr}
		if err := b.r.SyncPrefixes(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	all := []string{"100.64.0.1:8443", "100.64.0.2:8443", "100.64.0.3:8443"}
	if got := ZoneListens(b.r.Root); !slices.Equal(got, all) {
		t.Fatalf("listens %v", got)
	}
	if got := b.net.zoneSets["mgmt_zone_4"]; !slices.Equal(slices.Sorted(slices.Values(got)), []string{"100.64.0.1", "100.64.0.2", "100.64.0.3"}) {
		t.Fatalf("sets hold %v", got)
	}
}

// An apply that removes every management zone stops andaru-web listening there before the table without their drop
// loads.
func TestManagementZonesStopListeningBeforeTheirFilterGoes(t *testing.T) {
	b := zoneBench(t, "100.64.0.1")
	b.net.argv = nil
	id := b.gen(map[string]string{"50-andaru-eth0.network": uplinkDHCP, filterEntry: script("bb"),
		webConf: "ANDARU_WEB_ARGS=--listen 192.0.2.1:8443 --origin https://192.0.2.1:8443\n"})
	if err := b.r.Activate(t.Context(), id); err != nil {
		t.Fatal(err)
	}
	restart, load := b.index("systemctl restart "+webUnit), b.index("nft -f")
	if restart < 0 || load < 0 || restart > load || b.zoneFile() != "" {
		t.Fatalf("restart at %d, load at %d, zone file %q: %q", restart, load, b.zoneFile(), b.net.argv)
	}
}

// A zone interface may hold an address andaru-web already listens on, as a WireGuard interface given the management
// address: the zone file leaves it out, so andaru-web never binds it twice.
func TestManagementZonesLeaveOutTheManagementAddress(t *testing.T) {
	b := zoneBench(t, "192.0.2.1", "100.64.0.1")
	if got := b.zoneFile(); strings.Contains(got, "192.0.2.1") || !strings.Contains(got, "--listen 100.64.0.1:8443 --origin https://100.64.0.1:8443\n") {
		t.Fatalf("zone file %q", got)
	}
	b.net.held["tailscale0"] = []string{"192.0.2.1"}
	if err := b.r.SyncPrefixes(t.Context()); err != nil {
		t.Fatal(err)
	}
	if got := b.zoneFile(); got != "" {
		t.Fatalf("zone file %q", got)
	}
}

// An apply that removes every management zone while a restart is owed leaves it to the sync, which tries it again.
func TestManagementZonesRetryARestartOnceAllAreGone(t *testing.T) {
	b := zoneBench(t, "100.64.0.1")
	b.net.fail = "systemctl restart " + webUnit
	id := b.gen(map[string]string{"50-andaru-eth0.network": uplinkDHCP, filterEntry: script("bb"),
		webConf: "ANDARU_WEB_ARGS=--listen 192.0.2.1:8443 --origin https://192.0.2.1:8443\n"})
	if err := b.r.Activate(t.Context(), id); err != nil {
		t.Fatal(err)
	}
	if err := b.r.Confirm(t.Context(), id); err != nil {
		t.Fatal(err)
	}
	if b.zoneFile() != "" || !slices.Equal(ZoneListens(b.r.Root), []string{"100.64.0.1:8443"}) {
		t.Fatalf("zone file %q, listens %v", b.zoneFile(), ZoneListens(b.r.Root))
	}
	b.net.fail = ""
	before := b.webRestarts()
	if err := b.r.SyncPrefixes(t.Context()); err != nil {
		t.Fatal(err)
	}
	if b.webRestarts() != before+1 || len(ZoneListens(b.r.Root)) != 0 {
		t.Fatalf("%d restarts, listens %v", b.webRestarts()-before, ZoneListens(b.r.Root))
	}
}

// Management zones without an address have no zone file to say which interfaces it was written for: a failed read
// then drops nothing, and says nothing changed.
func TestManagementZonesWithoutAddressesWhileTheyCannotBeRead(t *testing.T) {
	b := zoneBench(t)
	b.net.fail = "ip -j address show"
	buf := &strings.Builder{}
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(buf, nil)))
	t.Cleanup(func() { slog.SetDefault(old) })
	before := b.webRestarts()
	if err := b.r.SyncPrefixes(t.Context()); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(buf.String(), "changed") || b.webRestarts() != before || b.zoneFile() != "" {
		t.Fatalf("logged %q, %d restarts, zone file %q", buf.String(), b.webRestarts()-before, b.zoneFile())
	}
}

// zoneFill is the line that gives a management zone's set its addresses.
func zoneFill(set string, addrs ...string) string {
	typ := map[string]string{"mgmt_zone_4": "ipv4_addr", "mgmt_zone_6": "ipv6_addr"}[set]
	return "table inet andaru { set " + set + " { type " + typ + "; elements = { " + strings.Join(addrs, ", ") + " }; }; }\n"
}

func zoneSetsOf(addrs ...string) string {
	out := "flush set inet andaru mgmt_zone_4\n"
	if len(addrs) > 0 {
		out += zoneFill("mgmt_zone_4", addrs...)
	}
	return out + "flush set inet andaru mgmt_zone_6\n"
}

// reload loads the live generation's filter again, with its management-zones line replaced by line when one is given.
func (b *bench) reload(t *testing.T, line string) {
	t.Helper()
	data, comment, err := b.r.liveFilter()
	if err != nil {
		t.Fatal(err)
	}
	if line != "" {
		data = zonesComment.ReplaceAll(data, []byte(line))
	}
	path := b.r.Root + "/live.nft"
	writeFile(t, path, string(data))
	if err := b.r.loadFilter(t.Context(), path, comment); err != nil {
		t.Fatal(err)
	}
}

// The sync compares what the sets hold, not only that they exist: an element changed behind it is put right, in either
// set. Sets that cannot be read change nothing.
func TestManagementZonesPutChangedElementsRight(t *testing.T) {
	b := zoneBench(t, "100.64.0.1", "fd7a:115c:a1e0::1")
	want := map[string][]string{"mgmt_zone_4": {"100.64.0.1"}, "mgmt_zone_6": {"fd7a:115c:a1e0::1"}}
	for name, changed := range map[string][]string{"mgmt_zone_4": {"100.64.0.9"}, "mgmt_zone_6": nil} {
		b.net.zoneSets[name] = changed
		b.net.fail = "nft -j list set inet andaru " + name
		loads := b.net.ran("nft -f")
		if err := b.r.FollowManagementZones(t.Context()); err == nil || b.net.ran("nft -f") != loads {
			t.Fatalf("%s cannot be read: %v, %d loads", name, err, b.net.ran("nft -f")-loads)
		}
		b.net.fail = ""
		if err := b.r.FollowManagementZones(t.Context()); err != nil {
			t.Fatal(err)
		}
		if !maps.EqualFunc(b.net.zoneSets, want, slices.Equal) {
			t.Fatalf("%s changed: the sets hold %v", name, b.net.zoneSets)
		}
	}
}

// While a deny-all filter stands in for the live one, the sync touches neither the filter nor andaru-web.
func TestManagementZonesWaitForTheLiveFilter(t *testing.T) {
	b := zoneBench(t, "100.64.0.1")
	b.net.table = denyAllComment
	b.net.held["tailscale0"] = []string{"100.64.0.2"}
	b.net.argv = nil
	if err := b.r.FollowManagementZones(t.Context()); err != nil {
		t.Fatal(err)
	}
	if b.net.ran("nft -f") != 0 || b.net.ran("ip -j address show") != 0 || b.webRestarts() != 0 {
		t.Fatalf("ran %q", b.net.argv)
	}
}

// Every way the live filter goes takes the management zones' listeners with it.
func TestManagementZonesEndWithTheFilter(t *testing.T) {
	for name, drop := range map[string]func(b *bench) error{
		"deleteTable": func(b *bench) error { return b.r.deleteTable(t.Context()) },
		"dropFilter":  func(b *bench) error { return b.r.dropFilter(t.Context()) },
		"dropFilter without a table": func(b *bench) error {
			b.net.table = ""
			return b.r.dropFilter(t.Context())
		},
		"loadStatic": func(b *bench) error { return b.r.DenyAll(t.Context()) },
	} {
		t.Run(name, func(t *testing.T) {
			b := zoneBench(t, "100.64.0.1")
			if b.zoneFile() == "" {
				t.Fatal("no zone file to remove")
			}
			if err := drop(b); err != nil {
				t.Fatal(err)
			}
			if _, err := os.Stat(b.r.Root + ZoneEnv); !os.IsNotExist(err) {
				t.Fatalf("zone file kept: %v", err)
			}
		})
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
	if b.net.ran("ip -j address show") != 0 || b.net.ran("nft") != 0 || b.webRestarts() != 0 {
		t.Fatalf("ran %q", b.net.argv)
	}
}
