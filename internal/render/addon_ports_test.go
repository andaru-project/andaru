package render

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/andaru-project/andaru/internal/addon"
	"github.com/andaru-project/andaru/internal/host"
)

// portsFixture renders the rootless add-on with a fixed port and ports of the administrator's: on addresses, on a
// virtual address (vip_1, at 203.0.113.9 unless vip says otherwise), and on the LAN and WAN interfaces.
func portsFixture(t *testing.T, ports string, vip ...string) Result {
	vipAddress := "203.0.113.9"
	if len(vip) > 0 {
		vipAddress = vip[0]
	}
	t.Helper()
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "proxy"), 0o755); err != nil {
		t.Fatal(err)
	}
	manifest := strings.Replace(renderTestRootlessManifest, `"storage":`, `"ports": { "fixed": [{ "name": "admin", "protocol": "tcp", "port": 9443 }], "userDefined": true }, "storage":`, 1)
	// A UDP endpoint of its own: its loopback exception must keep to the family of a port's address.
	manifest = strings.Replace(manifest, `"exposure": "internal" }]`, `"exposure": "internal" }, { "name": "stats", "protocol": "udp", "port": 8125, "exposure": "internal" }]`, 1)
	if err := os.WriteFile(filepath.Join(dir, "proxy", "manifest.json"), []byte(manifest), 0o644); err != nil {
		t.Fatal(err)
	}
	cat, err := addon.LoadCatalog(dir)
	if err != nil {
		t.Fatal(err)
	}
	facts := allFacts
	facts.PodmanTool = true
	facts.StagedImages = []string{addon.StagedKey("proxy", "user", renderTestTailscaleDigest)}
	facts.AddonUsers = map[string]addon.User{"proxy": {UID: 901, GID: 901, SubUID: 1065536, SubGID: 1065536}}
	res, err := Network(Input{
		Declaration: json.RawMessage(`{
			"links": [{"id":"lnk_lan","kind":"ethernet","mtu":1500,"enabled":true,"permanentMac":"02:00:00:00:00:01"},
				{"id":"lnk_wan","kind":"ethernet","mtu":1500,"enabled":true,"permanentMac":"02:00:00:00:00:02"}],
			"segments": [{"id":"seg_lan","link":"lnk_lan","zone":"zon_lan","addressing":{"ipv4":{"mode":"static","addresses":["10.0.0.1/24"]},"ipv6":{"mode":"none"}}},
				{"id":"seg_wan","link":"lnk_wan","zone":"zon_wan","addressing":{"ipv4":{"mode":"static","addresses":["203.0.113.5/24"]},"ipv6":{"mode":"static","addresses":["2001:db8::5/64"]}}},
				{"id":"seg_guest","zone":"zon_lan"}],
			"zones": [{"id":"zon_lan"},{"id":"zon_wan"}],
			"virtualAddresses": [{"id":"vip_1","kind":"address","address":"` + vipAddress + `","segment":"seg_wan"}],
			"management": {"segment":"seg_lan"},
			"addons": [{"id":"org.andaru.proxy","enabled":true,"settings":{"token":{"secret":"token"}},
				"busGrants":{"publish":{"notification/addon.proxy":"granted"}},
				"ports": ` + ports + `}]
		}`),
		AddonSecrets: map[string]map[string]string{"org.andaru.proxy": {"token": "s3cret"}},
		Catalog:      cat,
		Links: []host.LinkStatus{
			{IfIndex: 2, Name: "enp1s0", LinkType: "ether", LinkAddress: "02:00:00:00:00:01", PermanentAddress: "02:00:00:00:00:01"},
			{IfIndex: 3, Name: "enp2s0", LinkType: "ether", LinkAddress: "02:00:00:00:00:02", PermanentAddress: "02:00:00:00:00:02"},
		},
		Facts: facts,
	})
	if err != nil {
		t.Fatal(err)
	}
	return res
}

const testPorts = `[
	{"name":"admin","protocol":"tcp","port":9443,"listen":["seg_lan"]},
	{"name":"https","protocol":"tcp","port":443,"listen":["203.0.113.5","2001:db8::5"]},
	{"name":"quic","protocol":"udp","port":443,"listen":["seg_wan","seg_lan"]},
	{"name":"rtp","protocol":"udp","port":10000,"lastPort":10001,"listen":["vip_1"]}
]`

func matchGolden(t *testing.T, name, content string) {
	t.Helper()
	file := filepath.Join("testdata", name)
	if *update {
		if err := os.WriteFile(file, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(file)
	if err != nil || string(want) != content {
		t.Fatalf("%s mismatch (%v); run go test -update and review the diff.\n%s", name, err, content)
	}
}

func TestRenderAddonPorts(t *testing.T) {
	res := portsFixture(t, testPorts)
	if !res.Realizable {
		t.Fatalf("findings: %+v", res.Findings)
	}
	byPath := map[string]File{}
	for _, f := range res.Files {
		byPath[f.Path] = f
	}
	// The addresses' unit first, then one unit per interface by name: descriptors 3 to 9 in that order.
	for path, name := range map[string]string{
		"/run/systemd/system/andaru-addon-proxy.service":       "addon-ports.service.golden",
		"/run/systemd/system/andaru-addon-proxy.socket":        "addon-ports-addresses.socket.golden",
		"/run/systemd/system/andaru-addon-proxy@enp1s0.socket": "addon-ports-enp1s0.socket.golden",
		"/run/systemd/system/andaru-addon-proxy@enp2s0.socket": "addon-ports-enp2s0.socket.golden",
		"/run/andaru-addons/proxy/settings/ports.json":         "addon-ports.json.golden",
	} {
		f, ok := byPath[path]
		if !ok || f.Mode != map[bool]string{true: "0400", false: "0644"}[strings.HasSuffix(path, ".json")] {
			t.Fatalf("%s = %+v", path, f)
		}
		matchGolden(t, name, f.Content)
	}
	for _, dev := range []string{"enp1s0", "enp2s0"} {
		dropIn := byPath["/run/systemd/system/sys-subsystem-net-devices-"+dev+".device.d/andaru-addon-proxy.conf"]
		if dropIn.Content != "[Unit]\nWants=andaru-addon-proxy.service\n" {
			t.Fatalf("%s drop-in = %q", dev, dropIn.Content)
		}
	}
	env := byPath["/run/andaru-addons/proxy/andaru-addon-proxy.env"].Content
	for _, want := range []string{
		"ANDARU_PORT_HTTPS=fd@3,fd@4\n", "ANDARU_PORT_RTP=fd@5,fd@6\n", "ANDARU_PORT_RTP_10000=fd@5\n", "ANDARU_PORT_RTP_10001=fd@6\n",
		"ANDARU_PORT_ADMIN=fd@7\n", "ANDARU_PORT_QUIC=fd@8,fd@9\n",
	} {
		if !strings.Contains(env, want) {
			t.Errorf("env lacks %q:\n%s", want, env)
		}
	}
	// Nothing new leaves an inherited port, TCP or UDP, for the box: by protocol and source port only, as a socket may
	// send from another address (IP_PKTINFO), and with no exceptions.
	nft := byPath[nftPath].Content
	for _, want := range []string{
		`meta skuid 0 tcp sport { 443, 9443 } tcp flags & (syn | ack) == syn ct state new fib daddr type { local, broadcast, multicast } drop comment "inherited ports"`,
		`meta skuid 0 udp sport { 443, 10000-10001 } ct state new fib daddr type { local, broadcast, multicast } drop comment "inherited ports"`,
	} {
		if !strings.Contains(nft, want) {
			t.Errorf("nft lacks %s", want)
		}
	}
	if strings.Count(nft, "meta skuid 0 tcp sport") != 1 || strings.Count(nft, "meta skuid 0 udp sport") != 1 ||
		strings.Contains(nft, "saddr 203.0.113") || strings.Contains(nft, `"addon proxy ports"`) {
		t.Errorf("an inherited port got an exception or a source address:\n%s", nft)
	}
}

func TestRenderAddonPortsRefused(t *testing.T) {
	for _, tc := range []struct{ ports, code, path string }{
		{`[{"name":"admin","protocol":"tcp","port":9443,"listen":["seg_gone"]}]`, "ADDON_PORT_UNAVAILABLE", "/addons/0/ports/0/listen/0"},
		{`[{"name":"admin","protocol":"tcp","port":9443,"listen":["vip_gone"]}]`, "ADDON_PORT_UNAVAILABLE", "/addons/0/ports/0/listen/0"},
		{`[{"name":"admin","protocol":"tcp","port":9443,"listen":["vip_gone"]}]`, "ADDON_PORT_UNAVAILABLE", "vip_gone is not an interface, virtual address or address of this firewall."},
		{`[{"name":"admin","protocol":"udp","port":9443,"listen":["seg_lan"]}]`, "ADDON_PORT_INVALID", "/addons/0/ports/0"},
		{`[{"name":"wide","protocol":"tcp","port":1000,"lastPort":1256,"listen":["seg_lan"]}]`, "ADDON_PORT_INVALID", "/addons/0/ports/0"},
	} {
		res := portsFixture(t, tc.ports)
		found := false
		for _, f := range res.Findings {
			found = found || f.Code == tc.code && (f.Path == tc.path || f.Message == tc.path)
		}
		if res.Realizable || !found {
			t.Errorf("%s: findings %+v, want %s at %s", tc.ports, res.Findings, tc.code, tc.path)
		}
		for _, f := range res.Files {
			if strings.HasPrefix(f.Path, "/run/systemd/system/andaru-addon-proxy") {
				t.Errorf("%s: rendered %s", tc.ports, f.Path)
			}
		}
	}
}

// A port on a virtual address listens on its current address: moving the address moves the socket.
func TestRenderAddonPortFollowsItsVirtualAddress(t *testing.T) {
	res := portsFixture(t, `[{"name":"rtp","protocol":"udp","port":10000,"listen":["vip_1"]}]`, "203.0.113.42")
	for _, f := range res.Files {
		if f.Path == "/run/systemd/system/andaru-addon-proxy.socket" && strings.Contains(f.Content, "ListenDatagram=203.0.113.42:10000\n") && strings.Contains(f.Content, "FreeBind=yes") {
			return
		}
	}
	t.Fatalf("no socket on the virtual address's new address: %+v", res.Findings)
}

// A virtual address written as a /32 is a single address too.
func TestRenderAddonPortOnASlash32(t *testing.T) {
	res := portsFixture(t, `[{"name":"rtp","protocol":"udp","port":10000,"listen":["vip_1"]}]`, "203.0.113.42/32")
	for _, f := range res.Files {
		if f.Path == "/run/systemd/system/andaru-addon-proxy.socket" && strings.Contains(f.Content, "ListenDatagram=203.0.113.42:10000\n") {
			return
		}
	}
	t.Fatalf("no socket on 203.0.113.42: %+v", res.Findings)
}

// Two add-ons may hold one port number on different addresses: the rule is the same for both, so it is written once.
func TestInheritedPortsOutputOnce(t *testing.T) {
	got := inheritedOutput(map[string][]int{"udp": {443, 443, 10000}, "tcp": {80}})
	want := []string{
		`meta skuid 0 tcp sport { 80 } tcp flags & (syn | ack) == syn ct state new fib daddr type { local, broadcast, multicast } drop comment "inherited ports"`,
		`meta skuid 0 udp sport { 443, 10000 } ct state new fib daddr type { local, broadcast, multicast } drop comment "inherited ports"`,
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("got:\n%s", strings.Join(got, "\n"))
	}
}

// A port on a segment not bound on this node listens there only where it is bound: here it is left out, not refused.
func TestRenderAddonPortOnUnboundSegment(t *testing.T) {
	res := portsFixture(t, `[{"name":"web","protocol":"tcp","port":8080,"listen":["seg_lan","seg_guest"]}]`)
	if !res.Realizable {
		t.Fatalf("findings: %+v", res.Findings)
	}
	for _, f := range res.Files {
		if strings.Contains(f.Path, "andaru-addon-") && strings.HasSuffix(f.Path, ".socket") && !strings.Contains(f.Path, "enp1s0") {
			t.Errorf("unexpected socket unit %s", f.Path)
		}
	}
	// An unknown place is still refused.
	res = portsFixture(t, `[{"name":"web","protocol":"tcp","port":8080,"listen":["seg_none"]}]`)
	if res.Realizable {
		t.Fatal("an unknown listen place was accepted")
	}
}
