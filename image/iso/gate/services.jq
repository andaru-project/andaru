# The install gate's services step (gate.sh): one batch for POST /api/v1/config/changes that turns on every service
# Andaru runs itself and that starts without a peer. The input is the management segment, as GET
# /api/v1/config/segments lists it. $wan_mac is the WAN port's MAC address, $ca, $cert and $tls_crypt name the OpenVPN
# server's generated PKI objects, and $management is the management settings, as the API gives them.
# The WAN has carrier and no one else on it, so its addresses, and those of the services' peers, are documentation ones.
def create($collection; $local): {op: "create", collection: $collection, localId: $local, value: .};
def put($collection; $version): {op: "replace", collection: $collection, expectedVersion: $version, value: .};
. as $lan | {operations: [
	({name: "gate-wan"} | create("zones"; "wanZone")),
	({name: "gate-vpn"} | create("zones"; "vpnZone")),
	({name: "gate-wan", kind: "ethernet", mtu: 1500, enabled: true, permanentMac: $wan_mac} | create("links"; "wanLink")),
	({name: "gate-wan", link: "@wanLink", zone: "@wanZone", addressing: {
		ipv4: {mode: "static", addresses: ["198.51.100.2/24"], gateway: "198.51.100.1"}, ipv6: {mode: "none"}}}
		| create("segments"; "wan")),
	# DHCPv6 serves a segment with an IPv6 address.
	($lan.value | .addressing.ipv6 = {mode: "static", addresses: ["fd00:a4da::1/64"], ra: {enabled: true, managed: true, otherInfo: true}}
		| put("segments"; $lan.version) + {id: $lan.value.id}),
	({name: "gate-lan6", segment: $lan.value.id, ranges: [{first: "fd00:a4da::100", last: "fd00:a4da::1ff"}]} | create("dhcp6"; "lan6")),
	({mode: "recursive", segments: [$lan.value.id]} | put("dns"; "0")),
	($management.value + {ssh: {enabled: true, port: 2222, passwords: true}} | put("management"; $management.version)),
	({name: "gate-road", enabled: true, role: "server", ifname: "ovpn0", zone: "@vpnZone", protocol: "udp", port: 1195,
		caId: $ca, certId: $cert, tlsCryptKeyId: $tls_crypt, tunnelNetwork4: "10.8.0.0/24"} | create("vpn.openvpn"; "road")),
	({name: "gate-site", enabled: true, mode: "route-based", ifname: "ipsec0", xfrmIfId: 1, zone: "@vpnZone", tunnelAddresses: ["169.254.42.1/30"],
		localSegment: "@wan", remoteAddress: "198.51.100.3", ikeVersion: 2, startAction: "none",
		auth: {localType: "psk", remoteType: "psk", localId: "gate.example.com", remoteId: "site.example.com",
			pskRef: {secret: "GATE_IPSEC", set: $psk, expectedVersion: "0"}}} | create("vpn.ipsec"; "site")),
	({enabled: true, externalSegment: "@wan", listenSegments: [$lan.value.id], upnp: true, natpmp: true} | put("upnp"; "0")),
	({enabled: true, nodeExporter: true, segments: [$lan.value.id], port: 9100, auth: {method: "none"}} | put("metrics"; "0")),
	({forwarding: {enabled: true, host: "192.168.1.2", port: 514, transport: "tcp", sources: ["firewall", "dhcp", "dns", "andaru"]}}
		| put("logs"; "0"))
]}
