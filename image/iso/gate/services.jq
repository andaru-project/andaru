# The install gate's services step (gate.sh): one batch for POST /api/v1/config/changes that turns on every service
# Andaru runs itself and that starts without a peer. DHCPv4 and DNS are on since the install. The input is GET
# /api/v1/config/segments' answer, whose only segment is the management LAN. $wan_mac is the WAN port's MAC address;
# $ca, $cert and $tls_crypt are the IDs of the OpenVPN server's generated PKI objects; $psk is the IPsec connection's
# key; $management is the management settings, as the API gives them; $rule is the first rule's ID, and $refused the
# port a logged rule ahead of it refuses the LAN; $wan_client is the address on the WAN that a list of pfBlockerNG holds.
# Nothing answers on the WAN, so its addresses and the IPsec peer's are documentation ones.
def create($collection; $local): {op: "create", collection: $collection, localId: $local, value: .};
def put($collection; $version): {op: "replace", collection: $collection, expectedVersion: $version, value: .};
.items[0] as $lan | {operations: [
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
	($management.value + {ssh: {enabled: true, port: 2222, passwords: true}} | put("management"; $management.version)),
	({name: "gate-road", enabled: true, role: "server", ifname: "ovpn0", zone: "@vpnZone", protocol: "udp", port: 1195,
		caId: $ca, certId: $cert, tlsCryptKeyId: $tls_crypt, tunnelNetwork4: "10.8.0.0/24"} | create("vpn.openvpn"; "road")),
	({name: "gate-site", enabled: true, mode: "route-based", ifname: "ipsec0", xfrmIfId: 1, zone: "@vpnZone", tunnelAddresses: ["169.254.42.1/30"],
		localSegment: "@wan", remoteAddress: "198.51.100.3", ikeVersion: 2, startAction: "none",
		auth: {localType: "psk", remoteType: "psk", localId: "gate.example.com", remoteId: "site.example.com",
			pskRef: {secret: "GATE_IPSEC", set: $psk, expectedVersion: "0"}}} | create("vpn.ipsec"; "site")),
	# miniupnpd maps no port on a private or documentation address, so this names a public one. Nothing is sent to it.
	({enabled: true, externalSegment: "@wan", externalAddress: "9.9.9.9", listenSegments: [$lan.value.id], upnp: true, natpmp: true,
		acl: [{action: "allow", address: "192.168.1.0/24", ports: "1024-65535"}]} | put("upnp"; "0")),
	({enabled: true, nodeExporter: true, segments: [$lan.value.id], port: 9100, auth: {method: "none"}} | put("metrics"; "0")),
	({name: "gate-refused", protocol: "tcp", ports: [$refused]} | create("aliases.ports"; "refused")),
	({name: "gate-refused", enabled: true, action: "reject", log: true, ports: ["@refused"],
		from: {zones: [$lan.value.zone], addresses: []}, to: {zones: ["zon_firewall"], addresses: []}}
		| create("rules"; "refuse") + {before: $rule}),
	# The documentation addresses are reserved ones. The list only counts and logs, which is the default, so what it matches still meets the default policy.
	({id: "00000000-0000-4000-8000-000000000001", name: "gate", family: "ipv4", kind: "custom", text: $wan_client} | create("pfblockerng.ipFeeds"; "feed")),
	({name: "gate", enabled: true, family: "ipv4", action: "match", inbound: {},
		entries: [{kind: "feed", ref: "00000000-0000-4000-8000-000000000001", enabled: true}]} | create("pfblockerng.ipLists"; "list")),
	({place: "listsFirst", scheduledUpdates: false, updateAt: {weekday: 1, hour: 0, minute: 0}, checkText: false, blockPrivateHosts: true,
		reservedFilter: false} | put("pfblockerng.ipSettings"; "0")),
	({firewall: {retentionDays: 14, maxSizeMB: 512, defaultPolicy: true},
		forwarding: {enabled: true, host: "192.168.1.2", port: 514, transport: "tcp", sources: ["firewall", "dhcp", "dns", "andaru"]}}
		| put("logs"; "0"))
]}
