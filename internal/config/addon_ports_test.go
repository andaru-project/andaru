package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/andaru-project/andaru/internal/addon"
)

// portsDeclaration has a LAN with the management address, a WAN, a held virtual address, a WireGuard tunnel and two
// enabled add-ons.
func portsDeclaration() *declaration {
	d := &declaration{
		Segments: []segment{
			{identity: identity{ID: "seg_lan", Name: "LAN"}, Link: "lnk_lan", Addressing: addressing{IPv4: ipv4{Mode: "static", Addresses: []string{"192.168.1.1/24"}}, IPv6: ipv6{Mode: "static", Addresses: []string{"fd00::1/64"}}}},
			{identity: identity{ID: "seg_wan", Name: "WAN"}, Link: "lnk_wan", Addressing: addressing{IPv4: ipv4{Mode: "static", Addresses: []string{"203.0.113.5/24"}}}},
		},
		Management:       &management{Segment: "seg_lan"},
		VirtualAddresses: []virtualAddress{{identity: identity{ID: "vip_1"}, Address: "203.0.113.9", Segment: "seg_wan"}, {identity: identity{ID: "vip_2"}, Kind: "proxyArp", Address: "203.0.113.10", Segment: "seg_wan"}},
		VPN:              vpnSettings{WireGuard: []wireguardInterface{{identity: identity{ID: "wg_1"}, Ifname: "wg0", Enabled: true, ListenPort: 51820}}},
		Addons: []addonConfig{
			{ID: "org.example.proxy", Enabled: true, Ports: []addonPort{
				{Name: "https", Protocol: "tcp", Port: 443, Addresses: []string{"203.0.113.5", "203.0.113.9"}},
				{Name: "quic", Protocol: "udp", Port: 443, Interfaces: []string{"seg_wan", "wg_1"}},
			}},
			{ID: "org.example.media", Enabled: true, Ports: []addonPort{
				{Name: "rtp", Protocol: "udp", Port: 10000, LastPort: 10255, Interfaces: []string{"seg_lan"}},
			}},
		},
	}
	return d
}

func portErrors(d *declaration) string {
	var out []string
	for _, e := range validateAddons(d) {
		out = append(out, e.Path+": "+e.Message)
	}
	return strings.Join(out, "\n")
}

func TestAddonPortsValid(t *testing.T) {
	if got := portErrors(portsDeclaration()); got != "" {
		t.Fatalf("unexpected errors:\n%s", got)
	}
	// An address as the segment's own may be written, not only in its canonical form.
	d := portsDeclaration()
	d.Addons[0].Ports[0].Addresses = []string{"FD00:0::1"}
	if got := portErrors(d); got != "" {
		t.Fatalf("unexpected errors:\n%s", got)
	}
}

func TestAddonPortsRefused(t *testing.T) {
	for _, tc := range []struct {
		name   string
		mutate func(d *declaration)
		want   string
	}{
		{"name", func(d *declaration) { d.Addons[0].Ports[0].Name = "HTTPS" }, "/addons/0/ports/0/name"},
		{"duplicate name", func(d *declaration) { d.Addons[0].Ports[1].Name = "https" }, "/addons/0/ports/1/name: Another port of this add-on has this name."},
		{"protocol", func(d *declaration) { d.Addons[0].Ports[0].Protocol = "sctp" }, "/addons/0/ports/0/protocol"},
		{"range", func(d *declaration) { d.Addons[1].Ports[0].LastPort = 10256 }, "/addons/1/ports/0/lastPort"},
		{"nowhere", func(d *declaration) { d.Addons[0].Ports[0].Addresses = nil }, "/addons/0/ports/0: Choose the interfaces or the addresses this port listens on."},
		{"both", func(d *declaration) { d.Addons[0].Ports[0].Interfaces = []string{"seg_lan"} }, "/addons/0/ports/0: A port listens on interfaces or on addresses, not both."},
		{"unknown interface", func(d *declaration) { d.Addons[0].Ports[1].Interfaces[0] = "seg_gone" }, "/addons/0/ports/1/interfaces/0: Expected a segment or an enabled WireGuard interface."},
		{"disabled WireGuard", func(d *declaration) { d.VPN.WireGuard[0].Enabled = false }, "/addons/0/ports/1/interfaces/1: Expected a segment or an enabled WireGuard interface."},
		{"name of a range's variable", func(d *declaration) {
			d.Addons[1].Ports = append(d.Addons[1].Ports, addonPort{Name: "rtp_10000", Protocol: "tcp", Port: 8000, Interfaces: []string{"seg_wan"}})
		}, "/addons/1/ports/1/name: Port rtp's range already uses this name; choose another."},
		{"both sides of a conflict", func(d *declaration) {
			d.Addons[1].Ports = append(d.Addons[1].Ports, addonPort{Name: "quic", Protocol: "udp", Port: 443, Interfaces: []string{"wg_1"}})
		}, "/addons/0/ports/1/port: Port 443/udp is taken by port quic of org.example.media."},
		{"interface twice", func(d *declaration) { d.Addons[0].Ports[1].Interfaces[1] = "seg_wan" }, "/addons/0/ports/1/interfaces/1: This interface is listed twice."},
		{"not the box's", func(d *declaration) { d.Addons[0].Ports[0].Addresses[0] = "203.0.113.77" }, "/addons/0/ports/0/addresses/0: Expected an address of this firewall."},
		{"proxied", func(d *declaration) { d.Addons[0].Ports[0].Addresses[0] = "203.0.113.10" }, "/addons/0/ports/0/addresses/0: Expected an address of this firewall."},
		{"same add-on, same address", func(d *declaration) {
			d.Addons[0].Ports = append(d.Addons[0].Ports, addonPort{Name: "alt", Protocol: "tcp", Port: 400, LastPort: 450, Addresses: []string{"203.0.113.9"}})
		}, "/addons/0/ports/2/port: Port 443/tcp is taken on 203.0.113.9 by port https of this add-on."},
		{"other add-on, same interface", func(d *declaration) {
			d.Addons[1].Ports = append(d.Addons[1].Ports, addonPort{Name: "quic", Protocol: "udp", Port: 443, Interfaces: []string{"wg_1"}})
		}, "/addons/1/ports/1/port: Port 443/udp is taken by port quic of org.example.proxy."},
		{"interface against address", func(d *declaration) {
			d.Addons[1].Ports = append(d.Addons[1].Ports, addonPort{Name: "web", Protocol: "tcp", Port: 443, Interfaces: []string{"seg_lan"}})
		}, "/addons/1/ports/1/port: Port 443/tcp is taken by port https of org.example.proxy."},
		// On UDP the source port is all the output rule knows an add-on's datagrams by, so no two add-ons share one.
		{"UDP port of another add-on on another interface", func(d *declaration) {
			d.Addons[1].Ports = append(d.Addons[1].Ports, addonPort{Name: "quic", Protocol: "udp", Port: 443, Interfaces: []string{"seg_lan"}})
		}, "/addons/1/ports/1/port: Port 443/udp is taken by port quic of org.example.proxy."},
		// A port that the web interface takes still tells the add-on port it collides with.
		{"host service and add-on", func(d *declaration) {
			d.Addons[0].Ports[0].Port, d.Addons[0].Ports[0].Addresses = 8443, []string{"203.0.113.5"}
			d.Addons[1].Ports = append(d.Addons[1].Ports, addonPort{Name: "web", Protocol: "tcp", Port: 8443, Interfaces: []string{"seg_wan"}})
		}, "/addons/0/ports/0/port: Port 8443/tcp is taken by port web of org.example.media."},
		{"web interface", func(d *declaration) { d.Addons[0].Ports[0].Port, d.Addons[0].Ports[0].Addresses = 8443, []string{"192.168.1.1"} }, "/addons/0/ports/0/port: Port 8443/tcp is taken by the web interface."},
		{"DNS", func(d *declaration) { d.Addons[1].Ports[0].Port, d.Addons[1].Ports[0].LastPort = 53, 60 }, "/addons/1/ports/0/port: Port 53/udp is taken by DNS."},
		{"WireGuard", func(d *declaration) { d.Addons[0].Ports[1].Port = 51820 }, "/addons/0/ports/1/port: Port 51820/udp is taken by WireGuard."},
		{"too many descriptors", func(d *declaration) {
			for _, name := range []string{"a", "b", "c"} {
				d.Addons[1].Ports = append(d.Addons[1].Ports, addonPort{Name: name, Protocol: "tcp", Port: 20000 + 1000*int(name[0]-'a'), LastPort: 20255 + 1000*int(name[0]-'a'), Interfaces: []string{"seg_lan"}})
			}
		}, "/addons/1/ports: An add-on listens on at most 512 sockets."},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := portsDeclaration()
			tc.mutate(d)
			if got := portErrors(d); !strings.Contains(got, tc.want) {
				t.Fatalf("errors:\n%s\nwant %s", got, tc.want)
			}
		})
	}
}

// The web interface listens only on the management segment's addresses: an add-on may take 8443 elsewhere, but not
// on an interface, whose socket would take the port from every address.
func TestAddonPortsBesideTheWebInterface(t *testing.T) {
	d := portsDeclaration()
	d.Addons[0].Ports[0].Port = 8443
	d.Addons[0].Ports[0].Addresses = []string{"203.0.113.5"}
	if got := portErrors(d); got != "" {
		t.Fatalf("8443 on the WAN address refused:\n%s", got)
	}
	d.Addons[0].Ports[1].Protocol, d.Addons[0].Ports[1].Port = "tcp", 8443
	if got := portErrors(d); !strings.Contains(got, "/addons/0/ports/1/port: Port 8443/tcp is taken by the web interface.") {
		t.Fatalf("errors:\n%s", got)
	}
}

// A disabled add-on may keep a port on a disabled WireGuard interface, so disabling the interface is not refused; a
// name with a leading zero is no range's variable; a port two others collide with hears of it once.
func TestAddonPortsEdges(t *testing.T) {
	d := portsDeclaration()
	d.VPN.WireGuard[0].Enabled = false
	d.Addons[0].Enabled = false
	d.Addons[1].Ports = append(d.Addons[1].Ports, addonPort{Name: "rtp_010000", Protocol: "tcp", Port: 8000, Interfaces: []string{"seg_wan"}})
	if got := portErrors(d); got != "" {
		t.Fatalf("unexpected errors:\n%s", got)
	}
	d = portsDeclaration()
	for _, name := range []string{"b", "c"} {
		d.Addons[1].Ports = append(d.Addons[1].Ports, addonPort{Name: name, Protocol: "udp", Port: 443, Interfaces: []string{"wg_1"}})
	}
	if got := portErrors(d); strings.Count(got, "/addons/0/ports/1/port:") != 1 {
		t.Fatalf("errors:\n%s", got)
	}
	// A port on an interface collides with two that do not collide with each other: all three hear of it.
	d = portsDeclaration()
	d.Addons[0].Ports[0].Addresses = []string{"203.0.113.5"}
	d.Addons[0].Ports = append(d.Addons[0].Ports, addonPort{Name: "alt", Protocol: "tcp", Port: 443, Addresses: []string{"203.0.113.9"}})
	d.Addons[1].Ports = append(d.Addons[1].Ports, addonPort{Name: "web", Protocol: "tcp", Port: 443, Interfaces: []string{"seg_lan"}})
	if got := portErrors(d); !strings.Contains(got, "/addons/0/ports/0/port:") || !strings.Contains(got, "/addons/0/ports/2/port:") || !strings.Contains(got, "/addons/1/ports/1/port:") {
		t.Fatalf("errors:\n%s", got)
	}
}

// Only enabled add-ons hold their ports; a disabled one's are checked when it is enabled.
func TestAddonPortsOfDisabledAddons(t *testing.T) {
	d := portsDeclaration()
	d.Addons[1].Ports = append(d.Addons[1].Ports, addonPort{Name: "web", Protocol: "tcp", Port: 443, Interfaces: []string{"seg_lan"}})
	d.Addons[1].Enabled = false
	if got := portErrors(d); got != "" {
		t.Fatalf("unexpected errors:\n%s", got)
	}
}

const portsTestManifest = `{
  "manifestVersion": 1, "description": "Test add-on.", "id": "org.example.proxy", "slug": "proxy", "name": "Proxy", "version": "1.0.0",
  "application": { "name": "Proxy", "version": "1.0.0" },
  "requires": [{ "name": "andaru.extension-api", "version": ">=1.0.0 <2.0.0" }],
  "permissions": [{ "name": "view", "title": "View" }],
  "runtime": {
    "image": "ghcr.io/example/proxy@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef", "imageTag": "v1",
    "network": "host", "profile": "unprivileged", "settingsActivation": "recreate", "stopTimeoutSeconds": 3
  },
  "ports": PORTS
}`

func portsCatalog(t *testing.T, ports string) *addon.Catalog {
	t.Helper()
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "proxy"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "proxy", "manifest.json"), []byte(strings.Replace(portsTestManifest, "PORTS", ports, 1)), 0o644); err != nil {
		t.Fatal(err)
	}
	cat, err := addon.LoadCatalog(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := cat.ByID("org.example.proxy"); !ok {
		t.Fatal("test manifest did not load")
	}
	return cat
}

func TestAddonPortsAgainstTheManifest(t *testing.T) {
	fixed := portsCatalog(t, `{ "fixed": [{ "name": "admin", "protocol": "tcp", "port": 9443 }] }`)
	open := portsCatalog(t, `{ "fixed": [{ "name": "admin", "protocol": "tcp", "port": 9443 }], "userDefined": true }`)
	admin := addonPort{Name: "admin", Protocol: "tcp", Port: 9443, Interfaces: []string{"seg_lan"}}
	extra := addonPort{Name: "web", Protocol: "tcp", Port: 443, Interfaces: []string{"seg_wan"}}
	for _, tc := range []struct {
		name    string
		cat     *addon.Catalog
		enabled bool
		ports   []addonPort
		want    string
	}{
		{"fixed port placed", fixed, true, []addonPort{admin}, ""},
		{"fixed port unplaced", fixed, true, nil, "/addons/0/ports: Choose where port admin listens."},
		{"disabled without places", fixed, false, nil, ""},
		{"fixed port changed", fixed, true, []addonPort{{Name: "admin", Protocol: "udp", Port: 9443, Interfaces: []string{"seg_lan"}}}, "/addons/0/ports/0/port: Port admin is 9443/tcp."},
		{"own port refused", fixed, true, []addonPort{admin, extra}, "/addons/0/ports/1/name: This add-on takes no ports of your own."},
		{"own port allowed", open, true, []addonPort{admin, extra}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := portsDeclaration()
			d.Addons = []addonConfig{{ID: "org.example.proxy", Enabled: tc.enabled, Ports: tc.ports}}
			var got []string
			for _, e := range validateAddonsAgainstCatalog(tc.cat, d, nil, nil) {
				got = append(got, e.Path+": "+e.Message)
			}
			if all := strings.Join(got, "\n"); tc.want == "" && all != "" || !strings.Contains(all, tc.want) {
				t.Fatalf("errors:\n%s\nwant %q", all, tc.want)
			}
		})
	}
}

// A write that disables an add-on whose pin does not load keeps everything else, its ports included.
func TestOnlyDisablesKeepsPorts(t *testing.T) {
	saved := portsDeclaration().Addons[0]
	entry := saved
	entry.Enabled = false
	if !onlyDisables(saved, entry) {
		t.Fatal("a plain disable refused")
	}
	entry.Ports = entry.Ports[:1]
	if onlyDisables(saved, entry) {
		t.Fatal("a disable that drops a port passed")
	}
}
