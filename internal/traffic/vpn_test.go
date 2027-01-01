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
