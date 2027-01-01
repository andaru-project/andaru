package traffic

import (
	"net/netip"
	"slices"

	"github.com/pfBlockerNG/pfBlockerNG/go/fwsim"
)

// vpnSettings is what the simulator reads of the VPN connections: enough to say that one of them may take a packet, as
// internal/render sets them up. Where the packet goes then, it does not know yet.
type vpnSettings struct {
	WireGuard []struct {
		ID      string `json:"id"`
		Enabled bool   `json:"enabled"`
		vpnListener
		ListenPort int      `json:"listenPort"`
		Addresses  []string `json:"addresses"`
		Peers      []struct {
			Enabled         bool     `json:"enabled"`
			AllowedIPs      []string `json:"allowedIps"`
			RouteAllowedIPs *bool    `json:"routeAllowedIps"`
		} `json:"peers"`
	} `json:"wireguard"`
	OpenVPN []struct {
		ID      string `json:"id"`
		Enabled bool   `json:"enabled"`
		vpnListener
		Role            string `json:"role"`
		Protocol        string `json:"protocol"`
		Port            int    `json:"port"`
		TunnelNetwork4  string `json:"tunnelNetwork4"`
		TunnelNetwork6  string `json:"tunnelNetwork6"`
		PullRoutes      bool   `json:"pullRoutes"`
		ClientOverrides []struct {
			RemoteSubnets []string `json:"remoteSubnets"`
		} `json:"clientOverrides"`
	} `json:"openvpn"`
	IPsec []ipsecSettings `json:"ipsec"`
}

type ipsecSettings struct {
	ID              string   `json:"id"`
	Enabled         bool     `json:"enabled"`
	Mode            string   `json:"mode"`
	LocalSegment    string   `json:"localSegment"`
	LocalSubnets    []string `json:"localSubnets"`
	RemoteSubnets   []string `json:"remoteSubnets"`
	TunnelAddresses []string `json:"tunnelAddresses"`
	VirtualPool     []string `json:"virtualPool"`
	NATTraversal    *bool    `json:"natTraversal"`
}

type vpnListener struct {
	AllowListenPort     *bool    `json:"allowListenPort"`
	AllowListenSegments []string `json:"allowListenSegments"`
}

// vpnRoute is the routing step of a packet a VPN connection may have to do with.
func vpnRoute() []fwsim.Route { return []fwsim.Route{{ID: "route:vpn", Why: whyVPN}} }

// vpnListens says whether an enabled VPN connection takes p, which is for the firewall itself, on its port.
func (sc *simContext) vpnListens(p fwsim.Packet) bool {
	port := func(l vpnListener, proto uint8, port int) bool {
		segments := l.AllowListenSegments
		if len(segments) == 0 {
			segments = sc.allUplinkSegmentIDs()
		}
		return (l.AllowListenPort == nil || *l.AllowListenPort) && p.Proto == proto && int(p.Dst.Port.First) == port && slices.Contains(segments, sc.ingressSegment.ID)
	}
	for _, w := range sc.d.VPN.WireGuard {
		if w.Enabled && port(w.vpnListener, ipProtoUDP, w.ListenPort) {
			return true
		}
	}
	for _, o := range sc.d.VPN.OpenVPN {
		proto := ipProtoUDP
		if o.Protocol == "tcp" {
			proto = ipProtoTCP
		}
		if o.Enabled && o.Role == "server" && port(o.vpnListener, proto, o.Port) {
			return true
		}
	}
	for _, c := range sc.d.VPN.IPsec {
		var l vpnListener
		if c.LocalSegment != "" {
			l.AllowListenSegments = []string{c.LocalSegment}
		}
		if c.Enabled && (port(l, ipProtoUDP, 500) || (c.NATTraversal == nil || *c.NATTraversal) && port(l, ipProtoUDP, 4500)) {
			return true
		}
	}
	return false
}

// vpnNetworks are the networks behind the enabled VPN connections: their own, and what is routed into them or, with
// sources, what may come out of them.
// shortcut: the tunnel network of an OpenVPN client is not in the configuration and is missing here, until the
// simulator reads the live routes (#1151).
func (sc *simContext) vpnNetworks(sources bool) []netip.Prefix {
	var out []netip.Prefix
	add := func(raw ...string) {
		for _, r := range raw {
			if px, ok := parsePrefix(r); ok {
				out = append(out, px.Masked())
			}
		}
	}
	enabled := map[string]bool{}
	for _, w := range sc.d.VPN.WireGuard {
		if !w.Enabled {
			continue
		}
		enabled[w.ID] = true
		add(w.Addresses...)
		for _, p := range w.Peers {
			if p.Enabled && (sources || p.RouteAllowedIPs == nil || *p.RouteAllowedIPs) {
				add(p.AllowedIPs...)
			}
		}
	}
	for _, o := range sc.d.VPN.OpenVPN {
		if !o.Enabled {
			continue
		}
		enabled[o.ID] = true
		add(o.TunnelNetwork4, o.TunnelNetwork6)
		for _, c := range o.ClientOverrides {
			add(c.RemoteSubnets...)
		}
		if o.Role == "client" && o.PullRoutes {
			add("0.0.0.0/0", "::/0") // what the server pushes is not in the configuration
		}
	}
	for _, c := range sc.d.VPN.IPsec {
		if c.Enabled {
			enabled[c.ID] = true
			add(c.TunnelAddresses...)
			add(c.VirtualPool...)
			if sources {
				add(c.RemoteSubnets...)
			}
		}
	}
	for _, r := range sc.d.Routes {
		if r.Enabled && enabled[r.Target.ID] {
			add(r.Destination)
		}
	}
	return out
}

// vpnPolicy says whether a policy-based IPsec connection takes what goes from one address to the other, whatever the
// routes say.
func (sc *simContext) vpnPolicy(from, to netip.Addr) bool {
	in := func(a netip.Addr, networks []string) bool {
		return slices.ContainsFunc(networks, func(n string) bool {
			px, ok := parsePrefix(n)
			return ok && px.Contains(a)
		})
	}
	return slices.ContainsFunc(sc.d.VPN.IPsec, func(c ipsecSettings) bool {
		return c.Enabled && c.Mode == "policy-based" && in(to, c.RemoteSubnets) && in(from, c.LocalSubnets)
	})
}

// longest is the length of the longest of the prefixes that holds a, -1 when none does.
func longest(prefixes []netip.Prefix, a netip.Addr) int {
	bits := -1
	for _, px := range prefixes {
		if px.Contains(a) {
			bits = max(bits, px.Bits())
		}
	}
	return bits
}

// segmentBits is the length of the longest prefix that holds a and leads to a segment, connected or by a static route,
// -1 when none does.
func (sc *simContext) segmentBits(a netip.Addr) int {
	bits := -1
	for _, e := range sc.usablePrefixes {
		if e.prefix.Contains(a) {
			bits = max(bits, e.prefix.Bits())
		}
	}
	for _, r := range sc.d.Routes {
		if px, ok := parsePrefix(r.Destination); ok && r.Enabled && r.Target.Kind == "segment" && sc.usableLinks[sc.segmentsByID[r.Target.ID].Link] && px.Contains(a) {
			bits = max(bits, px.Bits())
		}
	}
	return bits
}

// fromVPN says whether a packet may come out of a tunnel, or is one that IPsec takes from its tunnel alone.
func (sc *simContext) fromVPN(src, dst netip.Addr) bool {
	if isLinkLocalIPv6(src) || src.IsUnspecified() {
		return false
	}
	if sc.vpnPolicy(dst, src) {
		return true
	}
	bits := longest(sc.vpnNetworks(true), src)
	// Any public address can come in on an uplink, also one of the wide networks of a tunnel for the internet.
	if bits <= 16 && !src.IsPrivate() && slices.Contains(sc.allUplinkSegmentIDs(), sc.ingressSegment.ID) {
		return false
	}
	// A tunnel for everything (0.0.0.0/0, or its two halves) says nothing of a source.
	return bits > 1 && bits > sc.segmentBits(src)
}
