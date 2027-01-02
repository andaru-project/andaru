package render

// LinkKind is what a declared link is.
type LinkKind string

const (
	LinkEthernet LinkKind = "ethernet"
	LinkVLAN     LinkKind = "vlan"
	LinkBridge   LinkKind = "bridge"
	LinkBond     LinkKind = "bond"
	LinkPPPoE    LinkKind = "pppoe"
)

// IPv4Mode is how a segment gets its IPv4 addresses.
type IPv4Mode string

const (
	IPv4None   IPv4Mode = "none"
	IPv4Static IPv4Mode = "static"
	IPv4DHCP   IPv4Mode = "dhcp"
	IPv4PPP    IPv4Mode = "ppp" // from the provider, on a PPPoE link
)

// IPv6Mode is how a segment gets its IPv6 addresses.
type IPv6Mode string

const (
	IPv6None      IPv6Mode = "none"
	IPv6Static    IPv6Mode = "static"
	IPv6SLAAC     IPv6Mode = "slaac"
	IPv6DHCP6     IPv6Mode = "dhcp6"
	IPv6Delegated IPv6Mode = "delegated" // a subnet of the prefix an uplink is delegated
)

// RAMode is what a segment's router advertisements tell its clients.
type RAMode string

const (
	RADisabled  RAMode = "disabled"
	RARouter    RAMode = "router"    // the router alone: no prefix
	RAUnmanaged RAMode = "unmanaged" // addresses by SLAAC
	RAManaged   RAMode = "managed"   // addresses by DHCPv6
	RAAssisted  RAMode = "assisted"  // addresses by SLAAC and DHCPv6
	RAStateless RAMode = "stateless" // addresses by SLAAC, the other settings by DHCPv6
)

// DNSMode is how the DNS service finds an answer.
type DNSMode string

const (
	DNSRecursive DNSMode = "recursive"
	DNSForward   DNSMode = "forward"
)

// UpstreamProtocol is how the DNS service asks an upstream server.
type UpstreamProtocol string

const (
	UpstreamDo53 UpstreamProtocol = "do53" // plain DNS
	UpstreamDoT  UpstreamProtocol = "dot"  // DNS over TLS
	UpstreamDoH  UpstreamProtocol = "doh"  // DNS over HTTPS
	UpstreamDoQ  UpstreamProtocol = "doq"  // DNS over QUIC
	UpstreamODoH UpstreamProtocol = "odoh" // Oblivious DNS over HTTPS
)

// Encrypted says whether the server proves its name with a certificate.
func (p UpstreamProtocol) Encrypted() bool { return p != UpstreamDo53 }
