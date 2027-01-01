package traffic_test

import (
	"testing"

	"github.com/andaru-project/andaru/internal/traffic"
)

// The simulator does not know VPN connections yet. What one of them may carry or receive is unknown, and all else is judged as before.
func TestVPNIsUnknown(t *testing.T) {
	with := func(vpn map[string]any, routes ...any) map[string]any {
		cfg := baseConfig()
		cfg["vpn"] = vpn
		cfg["routes"] = append([]any{}, routes...)
		return cfg
	}
	list := func(v map[string]any) []any { return []any{v} }
	wireguard := func(more map[string]any) map[string]any {
		w := map[string]any{"id": "wgi_1", "ifname": "wg0", "enabled": true, "listenPort": 51820, "addresses": []any{"10.9.0.1/24"},
			"peers": list(map[string]any{"enabled": true, "allowedIps": []any{"10.9.0.2/32", "10.77.0.0/16"}})}
		for k, v := range more {
			w[k] = v
		}
		return map[string]any{"wireguard": list(w)}
	}
	openvpn := func(o map[string]any) map[string]any {
		o["id"], o["enabled"] = "ovp_1", true
		return map[string]any{"openvpn": list(o)}
	}
	ipsec := func(c map[string]any) map[string]any {
		c["id"], c["enabled"] = "ips_1", true
		return map[string]any{"ipsec": list(c)}
	}
	route := func(kind, id, destination string) map[string]any {
		return map[string]any{"id": "rte_1", "destination": destination, "target": map[string]any{"kind": kind, "id": id}, "enabled": true}
	}
	type packet struct {
		segment, protocol, from, to string
		port                        int
	}
	toFirewall := func(protocol string, port int) packet {
		return packet{"seg_wan", protocol, "1.1.1.1", "203.0.113.2", port}
	}
	fromLAN := func(to string) packet { return packet{"seg_lan", "tcp", "192.168.1.50", to, 443} }
	fromLAN6 := func(to string) packet { return packet{"seg_lan", "tcp", "fd00:1::50", to, 443} }
	peer := func(network string) map[string]any {
		return wireguard(map[string]any{"peers": list(map[string]any{"enabled": true, "allowedIps": []any{network}})})
	}
	proxyARP := func(cfg map[string]any) map[string]any {
		cfg["virtualAddresses"] = list(map[string]any{"id": "vip_range", "name": "Range", "address": "203.0.113.64/28", "kind": "proxyArp", "segment": "seg_wan"})
		return cfg
	}
	proxyNDP := func(cfg map[string]any) map[string]any {
		cfg["virtualAddresses"] = list(map[string]any{"id": "vip_host", "name": "Host", "address": "2001:db8:1::70", "kind": "proxyNdp", "segment": "seg_wan", "hostSegment": "seg_dmz"})
		return cfg
	}
	unlinked := func(cfg map[string]any) map[string]any {
		cfg["segments"] = append(cfg["segments"].([]any), map[string]any{"id": "seg_off", "name": "Off", "zone": "zon_dmz"})
		return cfg
	}
	pool := func(cfg map[string]any) map[string]any {
		cfg["dhcp6"] = list(map[string]any{"id": "dh6_lan", "name": "LAN", "segment": "seg_lan", "prefixDelegation": map[string]any{"prefix": "fd42::/48"}})
		return cfg
	}
	server := map[string]any{"role": "server", "protocol": "tcp", "port": 1194, "tunnelNetwork4": "10.8.0.0/24",
		"clientOverrides": list(map[string]any{"remoteSubnets": []any{"10.88.0.0/16"}})}
	policy := map[string]any{"mode": "policy-based", "localSubnets": []any{"192.168.1.0/24"}, "remoteSubnets": []any{"10.99.0.0/16"}}

	for _, tc := range []struct {
		name    string
		cfg     map[string]any
		packet  packet
		unknown bool
	}{
		{"WireGuard's port", with(wireguard(nil)), toFirewall("udp", 51820), true},
		{"WireGuard's port, not by that protocol", with(wireguard(nil)), toFirewall("tcp", 51820), false},
		{"WireGuard's port, closed", with(wireguard(map[string]any{"allowListenPort": false})), toFirewall("udp", 51820), false},
		{"WireGuard's port, open to another segment alone", with(wireguard(map[string]any{"allowListenSegments": []any{"seg_lan"}})), toFirewall("udp", 51820), false},
		{"WireGuard, off", with(wireguard(map[string]any{"enabled": false})), toFirewall("udp", 51820), false},
		{"OpenVPN's port", with(openvpn(server)), toFirewall("tcp", 1194), true},
		{"IPsec's port", with(ipsec(policy)), toFirewall("udp", 4500), true},
		{"to a WireGuard peer's network", with(wireguard(nil)), fromLAN("10.77.1.1"), true},
		{"to WireGuard's own address", with(wireguard(nil)), fromLAN("10.9.0.1"), true},
		{"to a static route through WireGuard", with(wireguard(nil), route("wireguard", "wgi_1", "172.20.0.0/16")), fromLAN("172.20.1.1"), true},
		{"to a static route through a tunnel that is off", with(wireguard(map[string]any{"enabled": false}), route("wireguard", "wgi_1", "172.20.0.0/16")), fromLAN("172.20.1.1"), false},
		{"to a network behind an OpenVPN client", with(openvpn(server)), fromLAN("10.88.1.1"), true},
		{"through an OpenVPN server's pushed routes", with(openvpn(map[string]any{"role": "client", "pullRoutes": true})), fromLAN("1.1.1.1"), true},
		{"to an IPsec peer's network", with(ipsec(policy)), fromLAN("10.99.1.1"), true},
		{"to an IPsec peer's network, from one the connection does not carry", with(ipsec(policy)), packet{"seg_dmz", "tcp", "10.20.0.50", "10.99.1.1", 443}, false},
		{"from an IPsec peer's network", with(ipsec(policy)), packet{"seg_wan", "tcp", "10.99.1.1", "192.168.1.50", 443}, true},
		{"to the clients of a road-warrior connection", with(ipsec(map[string]any{"mode": "road-warrior", "virtualPool": []any{"10.66.0.0/24"}})), fromLAN("10.66.0.5"), true},
		{"a route-based connection takes what its routes give it", with(ipsec(map[string]any{"mode": "route-based", "remoteSubnets": []any{"0.0.0.0/0"}})), fromLAN("1.1.1.1"), false},
		{"everything through WireGuard", with(wireguard(map[string]any{"peers": list(map[string]any{"enabled": true, "allowedIps": []any{"0.0.0.0/0"}})})), fromLAN("1.1.1.1"), true},
		{"everything through WireGuard, but to a segment", with(wireguard(map[string]any{"peers": list(map[string]any{"enabled": true, "allowedIps": []any{"0.0.0.0/0"}})})), packet{"seg_wan", "tcp", "1.1.1.1", "203.0.113.2", 9999}, false},
		{"from a tunnel", with(wireguard(nil)), packet{"seg_lan", "tcp", "10.77.1.1", "1.1.1.1", 443}, true},
		{"past the tunnels", with(wireguard(nil)), fromLAN("1.1.1.1"), false},
		{"IPsec's first port", with(ipsec(policy)), toFirewall("udp", 500), true},
		{"IPsec's second port, without NAT traversal", with(ipsec(map[string]any{"mode": "policy-based", "natTraversal": false})), toFirewall("udp", 4500), false},
		{"IPsec's port, open to another segment alone", with(ipsec(map[string]any{"mode": "policy-based", "localSegment": "seg_lan"})), toFirewall("udp", 500), false},
		{"the port of an OpenVPN client", with(openvpn(map[string]any{"role": "client", "protocol": "udp", "port": 1194})), toFirewall("udp", 1194), false},
		{"to an OpenVPN server's clients", with(openvpn(server)), fromLAN("10.8.0.6"), true},
		{"to an OpenVPN server's clients, IPv6", with(openvpn(map[string]any{"role": "server", "tunnelNetwork6": "fd08::/64"})), fromLAN6("fd08::6"), true},
		{"through an OpenVPN server's pushed routes, IPv6", with(openvpn(map[string]any{"role": "client", "pullRoutes": true})), fromLAN6("2001:db8:9::1"), true},
		{"past an OpenVPN client that takes no routes", with(openvpn(map[string]any{"role": "client"})), fromLAN("1.1.1.1"), false},
		{"to a WireGuard peer that is off", with(wireguard(map[string]any{"peers": list(map[string]any{"enabled": false, "allowedIps": []any{"10.77.0.0/16"}})})), fromLAN("10.77.1.1"), false},
		{"to a WireGuard peer without routes", with(wireguard(map[string]any{"peers": list(map[string]any{"enabled": true, "routeAllowedIps": false, "allowedIps": []any{"10.77.0.0/16"}})})), fromLAN("10.77.1.1"), false},
		{"a static route to a segment is as long as the tunnel's", with(wireguard(nil), route("segment", "seg_dmz", "10.77.0.0/16")), fromLAN("10.77.1.1"), true},
		{"a static route to a segment is longer than the tunnel's", with(wireguard(nil), route("segment", "seg_dmz", "10.77.1.0/24")), fromLAN("10.77.1.1"), false},
		{"a segment's network is a WireGuard peer's too", with(peer("10.20.0.0/24")), fromLAN("10.20.0.15"), true},
		{"a WireGuard peer in a proxy ARP range", proxyARP(with(peer("203.0.113.70/32"))), fromLAN("203.0.113.70"), true},
		{"a proxy ARP range in a WireGuard peer's network", proxyARP(with(peer("203.0.0.0/16"))), fromLAN("203.0.113.70"), false},
		{"link-local, with a link-local address on WireGuard", with(wireguard(map[string]any{"addresses": []any{"fe80::1/64"}})), packet{"seg_lan", "tcp", "fe80::50", "fd00:1::1", 443}, false},
		{"to a link-local address, everything through WireGuard", with(peer("::/0")), fromLAN6("fe80::99"), false},
		{"from a network behind a router, in a wider network of a tunnel", with(peer("10.0.0.0/8"), route("segment", "seg_lan", "10.5.0.0/16")), packet{"seg_lan", "tcp", "10.5.1.1", "1.1.1.1", 443}, false},
		{"from a segment, in a wider network of a tunnel", with(peer("192.168.0.0/16")), fromLAN("1.1.1.1"), false},
		{"from the internet, the public networks through WireGuard", with(peer("1.0.0.0/8")), toFirewall("tcp", 9999), false},
		{"from a tunnel, seen on WAN", with(wireguard(nil)), packet{"seg_wan", "tcp", "10.77.1.1", "203.0.113.2", 9999}, true},
		{"from a segment in an IPsec peer's network to one the connection carries", with(ipsec(map[string]any{"mode": "policy-based", "localSubnets": []any{"10.20.0.0/24"}, "remoteSubnets": []any{"192.168.0.0/16"}})), fromLAN("10.20.0.15"), true},
		{"to another segment, everything through WireGuard", with(peer("0.0.0.0/0")), fromLAN("10.20.0.15"), false},
		{"WireGuard's port, from a segment that is no uplink", with(wireguard(nil)), packet{"seg_lan", "udp", "192.168.1.50", "192.168.1.1", 51820}, false},
		{"a proxy ARP range is a WireGuard peer's too", proxyARP(with(peer("203.0.113.64/28"))), fromLAN("203.0.113.70"), true},
		{"a proxy NDP address is a WireGuard peer's too", proxyNDP(with(peer("2001:db8:1::70/128"))), fromLAN6("2001:db8:1::70"), true},
		{"a proxy NDP address in a WireGuard peer's network", proxyNDP(with(peer("2001:db8::/32"))), fromLAN6("2001:db8:1::70"), false},
		{"a DHCPv6 pool is a WireGuard peer's too", pool(with(peer("fd42::/48"))), fromLAN6("fd42::123"), true},
		{"a DHCPv6 pool in a WireGuard peer's network", pool(with(peer("fd42::/32"))), fromLAN6("fd42::123"), false},
		{"a DHCP client without an address, a wide network through WireGuard", with(peer("0.0.0.0/5")), packet{"seg_lan", "udp", "0.0.0.0", "255.255.255.255", 9999}, false},
		{"from a tunnel with public addresses, seen on WAN", with(peer("198.18.7.0/24")), packet{"seg_wan", "tcp", "198.18.7.5", "203.0.113.2", 9999}, true},
		{"from the internet, the longest network taken as a tunnel for it", with(peer("198.18.0.0/16")), packet{"seg_wan", "tcp", "198.18.0.5", "203.0.113.2", 9999}, false},
		{"from a tunnel with public addresses, the shortest network", with(peer("198.18.0.0/17")), packet{"seg_wan", "tcp", "198.18.0.5", "203.0.113.2", 9999}, true},
		{"from a tunnel, with a longer route to a segment without a link", unlinked(with(peer("10.77.0.0/16"), route("segment", "seg_off", "10.77.1.0/24"))), packet{"seg_lan", "tcp", "10.77.1.1", "1.1.1.1", 443}, true},
		{"from a tunnel with shared addresses, seen on WAN", with(peer("100.64.0.0/24")), packet{"seg_wan", "tcp", "100.64.0.2", "203.0.113.2", 9999}, true},
		{"from a WireGuard peer without routes", with(wireguard(map[string]any{"peers": list(map[string]any{"enabled": true, "routeAllowedIps": false, "allowedIps": []any{"10.78.0.0/16"}})})), packet{"seg_wan", "tcp", "10.78.1.1", "192.168.1.50", 443}, true},
		{"from a route-based IPsec connection", with(ipsec(map[string]any{"mode": "route-based", "remoteSubnets": []any{"10.99.0.0/16"}})), packet{"seg_wan", "tcp", "10.99.1.1", "192.168.1.50", 443}, true},
		{"from an IPsec peer's network, to a forwarded port", with(ipsec(policy)), packet{"seg_wan", "tcp", "10.99.1.1", "203.0.113.2", 443}, true},
		{"link-local, all IPv6 through IPsec", with(ipsec(map[string]any{"mode": "policy-based", "localSubnets": []any{"fd00:1::/64"}, "remoteSubnets": []any{"::/0"}})), packet{"seg_lan", "tcp", "fe80::50", "fd00:1::1", 443}, false},
		{"an IPsec connection that is off", with(map[string]any{"ipsec": list(map[string]any{"mode": "policy-based", "localSubnets": []any{"192.168.1.0/24"}, "remoteSubnets": []any{"10.99.0.0/16"}})}), fromLAN("10.99.1.1"), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := tc.packet
			r := sim(t, tc.cfg, traffic.Request{Mode: traffic.ModeLive, IngressSegmentID: p.segment, Protocol: traffic.Protocol(p.protocol), SrcIP: p.from, Destination: p.to, DstPort: &p.port})
			step := findStep(r, traffic.StageRouting)
			if unknown := r.Verdict == traffic.VerdictUnknown; unknown != tc.unknown {
				t.Errorf("verdict %s, routing %+v", r.Verdict, step)
			} else if unknown && (step == nil || step.Code != "unknown.vpn" || r.Steps[len(r.Steps)-1].Code != "verdict.unknown.vpn") {
				t.Errorf("steps %+v", r.Steps)
			}
		})
	}
}
