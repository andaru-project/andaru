package config

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/andaru-project/andaru/internal/addon"
	"github.com/andaru-project/andaru/internal/pfblockerng"
	"github.com/andaru-project/andaru/internal/render"
)

// portsDeclaration has a LAN with the management address, a WAN, a held virtual address, one answered by proxy ARP, a
// WireGuard tunnel and two enabled add-ons.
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
				{Name: "https", Protocol: "tcp", Port: 443, Listen: []string{"203.0.113.5", "vip_1"}},
				{Name: "quic", Protocol: "udp", Port: 443, Listen: []string{"seg_wan", "wg_1"}},
			}},
			{ID: "org.example.media", Enabled: true, Ports: []addonPort{
				{Name: "rtp", Protocol: "udp", Port: 10000, LastPort: 10255, Listen: []string{"seg_lan"}},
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
	// An address as the segment's own may be written, not only in its canonical form; interfaces, virtual addresses
	// and addresses mix in one list.
	d := portsDeclaration()
	d.Addons[0].Ports[0].Listen = []string{"FD00:0::1", "seg_wan", "vip_1"}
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
		{"nowhere", func(d *declaration) { d.Addons[0].Ports[0].Listen = nil }, "/addons/0/ports/0: Choose where this port listens."},
		{"unknown place", func(d *declaration) { d.Addons[0].Ports[1].Listen[0] = "seg_gone" }, "/addons/0/ports/1/listen/0: Expected a segment, a WireGuard interface, a virtual address or an address of this firewall."},
		{"disabled WireGuard", func(d *declaration) { d.VPN.WireGuard[0].Enabled = false }, "/addons/0/ports/1/listen/1: This WireGuard interface is disabled."},
		// A deleted virtual address is refused where a port still names it, as the DNS service's are.
		{"deleted virtual address", func(d *declaration) { d.VirtualAddresses = d.VirtualAddresses[1:] }, "/addons/0/ports/0/listen/1: Expected a segment, a WireGuard interface, a virtual address or an address of this firewall."},
		{"virtual address by its address", func(d *declaration) { d.Addons[0].Ports[0].Listen[1] = "203.0.113.9" }, "/addons/0/ports/0/listen/1: Expected a segment"},
		{"proxied", func(d *declaration) { d.Addons[0].Ports[0].Listen[1] = "vip_2" }, "/addons/0/ports/0/listen/1: Expected a segment"},
		{"not the box's", func(d *declaration) { d.Addons[0].Ports[0].Listen[0] = "203.0.113.77" }, "/addons/0/ports/0/listen/0: Expected a segment"},
		{"name of a range's variable", func(d *declaration) {
			d.Addons[1].Ports = append(d.Addons[1].Ports, addonPort{Name: "rtp_10000", Protocol: "tcp", Port: 8000, Listen: []string{"seg_wan"}})
		}, "/addons/1/ports/1/name: Port rtp's range already uses this name; choose another."},
		{"place twice", func(d *declaration) { d.Addons[0].Ports[1].Listen[1] = "seg_wan" }, "/addons/0/ports/1/listen/1: This place is listed twice."},
		{"web interface", func(d *declaration) {
			d.Addons[0].Ports[0].Port, d.Addons[0].Ports[0].Listen = 8443, []string{"192.168.1.1"}
		}, "/addons/0/ports/0/port: Port 8443/tcp is taken by the web interface."},
		{"DNS", func(d *declaration) { d.Addons[1].Ports[0].Port, d.Addons[1].Ports[0].LastPort = 53, 60 }, "/addons/1/ports/0/port: Port 53/udp is taken by DNS."},
		{"WireGuard", func(d *declaration) { d.Addons[0].Ports[1].Port = 51820 }, "/addons/0/ports/1/port: Port 51820/udp is taken by WireGuard."},
		{"too many descriptors", func(d *declaration) {
			for _, name := range []string{"a", "b", "c"} {
				d.Addons[1].Ports = append(d.Addons[1].Ports, addonPort{Name: name, Protocol: "tcp", Port: 20000 + 1000*int(name[0]-'a'), LastPort: 20255 + 1000*int(name[0]-'a'), Listen: []string{"seg_lan"}})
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

// The web interface listens only on the management and recovery segments' addresses: an add-on may take 8443
// elsewhere, but not on an interface, whose socket would take the port from every address.
func TestAddonPortsBesideTheWebInterface(t *testing.T) {
	d := portsDeclaration()
	d.Addons[0].Ports[0].Port = 8443
	if got := portErrors(d); got != "" {
		t.Fatalf("8443 on WAN addresses refused:\n%s", got)
	}
	// In management recovery the web interface moves to a recovery segment's address.
	d.Management.RecoverySegments = []string{"seg_wan"}
	if got := portErrors(d); !strings.Contains(got, "/addons/0/ports/0/port: Port 8443/tcp is taken by the web interface.") {
		t.Fatalf("8443 on a recovery segment's address allowed:\n%s", got)
	}
	d.Management.RecoverySegments = nil
	d.Addons[0].Ports[1].Protocol, d.Addons[0].Ports[1].Port = "tcp", 8443
	if got := portErrors(d); !strings.Contains(got, "/addons/0/ports/1/port: Port 8443/tcp is taken by the web interface.") {
		t.Fatalf("errors:\n%s", got)
	}
}

// chronyd listens on UDP 323 on loopback only (#615), where no add-on does: one may take the port, on an address and on
// an interface alike.
func TestAddonPortsBesideChrony(t *testing.T) {
	d := portsDeclaration()
	quic := &d.Addons[0].Ports[1]
	quic.Port, quic.Listen = 323, []string{"203.0.113.5", "seg_lan"}
	if got := portErrors(d); got != "" {
		t.Fatalf("323 refused:\n%s", got)
	}
}

// TCP ports of add-ons that clash with each other are the kernel's to refuse when the apply binds them; a disabled
// add-on may keep a port on a disabled WireGuard interface; a name with a leading zero is no range's variable.
func TestAddonPortsLeftToTheKernel(t *testing.T) {
	d := portsDeclaration()
	d.Addons[1].Ports = append(d.Addons[1].Ports, addonPort{Name: "web", Protocol: "tcp", Port: 443, Listen: []string{"vip_1"}})
	d.Addons[0].Ports = append(d.Addons[0].Ports, addonPort{Name: "alt", Protocol: "tcp", Port: 400, LastPort: 450, Listen: []string{"vip_1"}})
	if got := portErrors(d); got != "" {
		t.Fatalf("unexpected errors:\n%s", got)
	}
	d = portsDeclaration()
	d.VPN.WireGuard[0].Enabled = false
	d.Addons[0].Enabled = false
	d.Addons[1].Ports = append(d.Addons[1].Ports, addonPort{Name: "rtp_010000", Protocol: "tcp", Port: 8000, Listen: []string{"seg_wan"}})
	if got := portErrors(d); got != "" {
		t.Fatalf("unexpected errors:\n%s", got)
	}
}

// Two UDP sockets that systemd opened both bind one place (SO_REUSEADDR; lab, slice 2) and split its datagrams, so
// saving refuses UDP ports that collide; ones on different addresses, or interfaces, may share a number.
func TestAddonUDPPortsThatCollide(t *testing.T) {
	for _, tc := range []struct {
		name string
		port addonPort
		want string
	}{
		{"same interface", addonPort{Name: "quic", Protocol: "udp", Port: 443, Listen: []string{"wg_1"}}, "/addons/1/ports/1/port: Port 443/udp is taken by port quic of org.example.proxy."},
		{"interface over an address", addonPort{Name: "rtp2", Protocol: "udp", Port: 10000, Listen: []string{"192.168.1.1"}}, "/addons/1/ports/1/port: Port 10000/udp is taken by port rtp of this add-on."},
	} {
		d := portsDeclaration()
		d.Addons[1].Ports = append(d.Addons[1].Ports, tc.port)
		if got := portErrors(d); !strings.Contains(got, tc.want) {
			t.Errorf("%s: errors:\n%s\nwant %s", tc.name, got, tc.want)
		}
	}
	// The earlier port hears of it too.
	d := portsDeclaration()
	d.Addons[1].Ports = append(d.Addons[1].Ports, addonPort{Name: "quic", Protocol: "udp", Port: 443, Listen: []string{"wg_1"}})
	if got := portErrors(d); !strings.Contains(got, "/addons/0/ports/1/port: Port 443/udp is taken by port quic of org.example.media.") {
		t.Errorf("errors:\n%s", got)
	}
	d = portsDeclaration()
	d.Addons[1].Ports = append(d.Addons[1].Ports, addonPort{Name: "quic", Protocol: "udp", Port: 443, Listen: []string{"seg_lan"}})
	if got := portErrors(d); got != "" {
		t.Fatalf("UDP 443 on another interface refused:\n%s", got)
	}
}

// Only enabled add-ons are checked against the firewall's services.
func TestAddonPortsOfDisabledAddons(t *testing.T) {
	d := portsDeclaration()
	d.Addons[1].Ports = append(d.Addons[1].Ports, addonPort{Name: "dns", Protocol: "udp", Port: 53, Listen: []string{"seg_lan"}})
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
	admin := addonPort{Name: "admin", Protocol: "tcp", Port: 9443, Listen: []string{"seg_lan"}}
	extra := addonPort{Name: "web", Protocol: "tcp", Port: 443, Listen: []string{"seg_wan"}}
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
		{"fixed port changed", fixed, true, []addonPort{{Name: "admin", Protocol: "udp", Port: 9443, Listen: []string{"seg_lan"}}}, "/addons/0/ports/0/port: Port admin is 9443/tcp."},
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

// An OpenVPN server and an add-on on every address of a segment have that port too, which is theirs without a DNS service.
func TestUnboundPortTakenByOpenVPNAndAddons(t *testing.T) {
	d := portsDeclaration()
	d.VPN.OpenVPN = []openvpnInstance{{identity: identity{ID: "ovp_1"}, Enabled: true, Role: "server", Protocol: "udp", Port: pfblockerng.UnboundProxyPort}}
	d.Addons = d.Addons[:1]
	d.Addons[0].Ports[0] = addonPort{Name: "https", Protocol: "tcp", Port: pfblockerng.UnboundProxyPort, Listen: []string{"seg_lan"}}
	for name, c := range map[string]struct {
		dns  *dnsService
		want []string
	}{
		"recursive":      {defaultDNS("seg_lan"), []string{"/addons/0/ports/0/port", "/vpn/openvpn/0/port"}},
		"no DNS service": {nil, nil},
	} {
		d.DNS = c.dns
		raw, err := json.Marshal(d)
		if err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, e := range UnboundPortTaken(raw) {
			if strings.HasSuffix(e.Path, "/port") { // the fixture is no whole configuration
				got = append(got, e.Path)
			}
		}
		if !slices.Equal(got, c.want) {
			t.Errorf("%s: %q, not %q", name, got, c.want)
		}
	}
}

// An add-on's endpoint has no port that a service of the firewall has where the endpoint listens: on loopback when it is
// internal, on any address when it is managed.
func TestAddonEndpointPortsTaken(t *testing.T) {
	const id = "org.example.proxy"
	for name, c := range map[string]struct {
		change   func(d *declaration)
		endpoint addon.EndpointSpec
		want     string
	}{
		"free":                                  {nil, addon.EndpointSpec{Protocol: "http", Port: 8080, Exposure: addon.ExposureManaged}, ""},
		"SSH":                                   {func(d *declaration) { d.Management.SSH = &managementSSH{Enabled: true, Port: 2222} }, addon.EndpointSpec{Protocol: "tcp", Port: 2222, Exposure: addon.ExposureInternal}, "/addons/0: Port 2222/tcp is taken by SSH."},
		"UDP on an SSH port":                    {func(d *declaration) { d.Management.SSH = &managementSSH{Enabled: true, Port: 2222} }, addon.EndpointSpec{Protocol: "udp", Port: 2222, Exposure: addon.ExposureManaged}, ""},
		"WireGuard":                             {nil, addon.EndpointSpec{Protocol: "udp", Port: 51820, Exposure: addon.ExposureManaged}, "/addons/0: Port 51820/udp is taken by WireGuard."},
		"the web interface, by a setting":       {func(d *declaration) { d.Addons[0].Settings = map[string]any{"httpPort": 8443} }, addon.EndpointSpec{Protocol: "https", Port: 8080, PortSetting: "/httpPort", Exposure: addon.ExposureManaged}, "/addons/0/settings/httpPort: Port 8443/tcp is taken by the web interface."},
		"beside the web interface":              {nil, addon.EndpointSpec{Protocol: "https", Port: 8443, Exposure: addon.ExposureInternal}, ""},
		"DNS":                                   {func(d *declaration) { d.DNS = defaultDNS("seg_lan") }, addon.EndpointSpec{Protocol: "udp", Port: 53, Exposure: addon.ExposureInternal}, "/addons/0: Port 53/udp is taken by DNS."},
		"the web interface, which does not run": {func(d *declaration) { d.Management = nil }, addon.EndpointSpec{Protocol: "https", Port: 8443, Exposure: addon.ExposureManaged}, ""},
		"systemd-resolved over TCP":             {nil, addon.EndpointSpec{Protocol: "tcp", Port: 53, Exposure: addon.ExposureManaged}, "/addons/0: Port 53/tcp is taken by DNS."},
		"beside systemd-resolved":               {nil, addon.EndpointSpec{Protocol: "udp", Port: 53, Exposure: addon.ExposureInternal}, ""},
		"beside systemd-resolved over TCP":      {nil, addon.EndpointSpec{Protocol: "tcp", Port: 53, Exposure: addon.ExposureInternal}, ""},
		"systemd-resolved":                      {nil, addon.EndpointSpec{Protocol: "udp", Port: 53, Exposure: addon.ExposureManaged}, "/addons/0: Port 53/udp is taken by DNS."},
		"a DHCP server":                         {func(d *declaration) { d.DHCP = []dhcpEntry{{Segment: "seg_lan"}} }, addon.EndpointSpec{Protocol: "udp", Port: 67, Exposure: addon.ExposureManaged}, "/addons/0: Port 67/udp is taken by DHCP."},
		"beside a DHCP server":                  {func(d *declaration) { d.DHCP = []dhcpEntry{{Segment: "seg_lan"}} }, addon.EndpointSpec{Protocol: "udp", Port: 67, Exposure: addon.ExposureInternal}, ""},
		"without a DHCP server":                 {nil, addon.EndpointSpec{Protocol: "udp", Port: 67, Exposure: addon.ExposureManaged}, ""},
		"a DHCPv6 server":                       {func(d *declaration) { d.DHCP6 = []dhcp6Entry{{Segment: "seg_lan"}} }, addon.EndpointSpec{Protocol: "udp", Port: 547, Exposure: addon.ExposureManaged}, "/addons/0: Port 547/udp is taken by DHCPv6."},
		"beside a DHCPv6 server":                {func(d *declaration) { d.DHCP6 = []dhcp6Entry{{Segment: "seg_lan"}} }, addon.EndpointSpec{Protocol: "udp", Port: 547, Exposure: addon.ExposureInternal}, ""},
		"without a DHCPv6 server":               {nil, addon.EndpointSpec{Protocol: "udp", Port: 547, Exposure: addon.ExposureManaged}, ""},
		"a DHCP client":                         {nil, addon.EndpointSpec{Protocol: "udp", Port: 68, Exposure: addon.ExposureManaged}, "/addons/0: Port 68/udp is taken by DHCP."},
		"beside a DHCP client":                  {nil, addon.EndpointSpec{Protocol: "udp", Port: 68, Exposure: addon.ExposureInternal}, ""},
		"DNS over TCP":                          {func(d *declaration) { d.DNS = defaultDNS("seg_lan") }, addon.EndpointSpec{Protocol: "tcp", Port: 53, Exposure: addon.ExposureInternal}, "/addons/0: Port 53/tcp is taken by DNS."},
		"a DHCPv6 client":                       {nil, addon.EndpointSpec{Protocol: "udp", Port: 546, Exposure: addon.ExposureManaged}, "/addons/0: Port 546/udp is taken by DHCPv6."},
		"beside a DHCPv6 client":                {nil, addon.EndpointSpec{Protocol: "udp", Port: 546, Exposure: addon.ExposureInternal}, ""},
		"UPnP":                                  {func(d *declaration) { d.UPnP = &upnpService{Enabled: true, UPnP: true, NATPMP: true} }, addon.EndpointSpec{Protocol: "tcp", Port: 2869, Exposure: addon.ExposureInternal}, "/addons/0: Port 2869/tcp is taken by UPnP."},
		"NAT-PMP":                               {func(d *declaration) { d.UPnP = &upnpService{Enabled: true, UPnP: true, NATPMP: true} }, addon.EndpointSpec{Protocol: "udp", Port: 5351, Exposure: addon.ExposureManaged}, "/addons/0: Port 5351/udp is taken by NAT-PMP."},
		"beside NAT-PMP":                        {func(d *declaration) { d.UPnP = &upnpService{Enabled: true, UPnP: true, NATPMP: true} }, addon.EndpointSpec{Protocol: "udp", Port: 5351, Exposure: addon.ExposureInternal}, ""},
		"the metrics":                           {func(d *declaration) { d.Metrics = &metricsService{Enabled: true, Port: 9100} }, addon.EndpointSpec{Protocol: "http", Port: 9100, Exposure: addon.ExposureManaged}, "/addons/0: Port 9100/tcp is taken by the metrics listener."},
		"beside the metrics":                    {func(d *declaration) { d.Metrics = &metricsService{Enabled: true, Port: 9100} }, addon.EndpointSpec{Protocol: "http", Port: 9100, Exposure: addon.ExposureInternal}, ""},
		"Unbound":                               {func(d *declaration) { d.DNS = defaultDNS("seg_lan") }, addon.EndpointSpec{Protocol: "tcp", Port: pfblockerng.UnboundProxyPort, Exposure: addon.ExposureInternal}, "/addons/0: Port 10053/tcp is taken by the DNS service, which uses it inside the firewall in recursive mode. Choose another port."},
		"without Unbound there, forwarding":     {func(d *declaration) { d.DNS = defaultDNS("seg_lan"); d.DNS.Mode = render.DNSForward }, addon.EndpointSpec{Protocol: "tcp", Port: pfblockerng.UnboundProxyPort, Exposure: addon.ExposureInternal}, ""},
		"without Unbound there":                 {nil, addon.EndpointSpec{Protocol: "tcp", Port: pfblockerng.UnboundProxyPort, Exposure: addon.ExposureInternal}, ""},
		"a disabled add-on":                     {func(d *declaration) { d.Addons[0].Enabled = false }, addon.EndpointSpec{Protocol: "udp", Port: 51820, Exposure: addon.ExposureManaged}, ""},
		"an uninstalled add-on":                 {func(d *declaration) { off := false; d.Addons[0].Installed = &off }, addon.EndpointSpec{Protocol: "udp", Port: 51820, Exposure: addon.ExposureManaged}, ""},
	} {
		d := portsDeclaration()
		if c.change != nil {
			c.change(d)
		}
		c.endpoint.Name = "main"
		catalog := addon.ComposeCatalog(map[string]*addon.Manifest{id: {ID: id, Slug: "proxy", Endpoints: []addon.EndpointSpec{c.endpoint}}}, nil, nil)
		raw, err := json.Marshal(d)
		if err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, e := range AddonEndpointPortsTaken(raw, catalog) {
			got = append(got, e.Path+": "+e.Message)
		}
		if strings.Join(got, "; ") != c.want {
			t.Errorf("%s: %q, not %q", name, got, c.want)
		}
	}
	// Every endpoint of every add-on is looked at, but for an add-on whose own manifest does not load.
	free := addon.EndpointSpec{Name: "free", Protocol: "http", Port: 8080, Exposure: addon.ExposureManaged}
	taken := addon.EndpointSpec{Name: "a", Protocol: "udp", Port: 51820, Exposure: addon.ExposureManaged}
	second := addon.EndpointSpec{Name: "b", Protocol: "udp", Port: 51820, PortSetting: "/port", Exposure: addon.ExposureManaged}
	d := portsDeclaration()
	d.Addons = append([]addonConfig{{ID: "org.example.off"}, {ID: "org.example.unknown", Enabled: true}}, d.Addons...)
	raw, err := json.Marshal(d)
	if err != nil {
		t.Fatal(err)
	}
	manifests := map[string]*addon.Manifest{id: {ID: id, Slug: "proxy", Endpoints: []addon.EndpointSpec{free, taken, second}}, "org.example.off": {ID: "org.example.off", Slug: "off"}}
	if got := AddonEndpointPortsTaken(raw, addon.ComposeCatalog(manifests, nil, nil)); len(got) != 2 || got[0].Path != "/addons/2" || got[1].Path != "/addons/2/settings/port" {
		t.Errorf("two endpoints: %v", got)
	}
	if got := AddonEndpointPortsTaken(raw, addon.ComposeCatalog(nil, map[string]bool{id: true}, addon.ComposeCatalog(manifests, nil, nil))); len(got) != 0 {
		t.Errorf("a manifest that does not load: %v", got)
	}
}

// Behind pfB-DNS, Unbound has a port of loopback, which an apply keeps the other services off.
func TestUnboundPortTaken(t *testing.T) {
	const taken = pfblockerng.UnboundProxyPort
	for name, c := range map[string]struct {
		mode                    render.DNSMode
		ssh, wireguard, metrics int
		want                    []string
	}{
		"SSH and WireGuard": {render.DNSRecursive, taken, taken, 9100, []string{"/vpn/wireguard/0/listenPort", "/management/ssh/port"}},
		"the metrics":       {render.DNSRecursive, 2222, 51820, taken, nil}, // not on loopback
		"another port":      {render.DNSRecursive, taken + 1, taken + 1, 9100, nil},
		"forward mode":      {render.DNSForward, taken, taken, 9100, nil},
	} {
		d := withSSH(wgFixture(t, wgIface(map[string]any{"listenPort": c.wireguard})), true, c.ssh)
		d["metrics"] = metricsMap(map[string]any{"port": c.metrics})
		dns := map[string]any{"mode": c.mode, "segments": []any{}}
		if c.mode == render.DNSForward {
			dns["upstreams"] = []any{map[string]any{"protocol": "do53", "address": "192.0.2.53"}}
		}
		d["dns"] = dns
		// A configuration saved before still opens. The engine has the gate read it with what is known of its secrets.
		state := seededState(t)
		state.Config = accepted(t, d)
		for _, name := range []string{"WG0_KEY", "metrics_pw"} {
			state.Secrets.Scopes["core"][name] = secretEntry{Kind: "password", Value: "TEST_ONLY", Version: "7"}
		}
		saved, err := publicSnapshot(state)
		if err != nil || !strings.Contains(string(saved.Value), `"isSet"`) {
			t.Fatalf("%s %v", saved.Value, err)
		}
		var got []string
		for _, e := range UnboundPortTaken(saved.Value) {
			got = append(got, e.Path)
		}
		if !slices.Equal(got, c.want) {
			t.Errorf("%s: %q, not %q", name, got, c.want)
		}
	}
}
