package config

// Collection names a part of the saved configuration that is written and versioned on its own: a list of objects, or
// a singleton.
type Collection string

const (
	CollectionLinks                  Collection = "links"
	CollectionSegments               Collection = "segments"
	CollectionZones                  Collection = "zones"
	CollectionRoles                  Collection = "roles"
	CollectionAddressAliases         Collection = "aliases.addresses"
	CollectionPortAliases            Collection = "aliases.ports"
	CollectionRules                  Collection = "rules"
	CollectionPortForwards           Collection = "nat.portForwards"
	CollectionOneToOneNAT            Collection = "nat.oneToOne"
	CollectionOutboundNAT            Collection = "nat.outbound"
	CollectionDHCP                   Collection = "dhcp"
	CollectionDHCP6                  Collection = "dhcp6"
	CollectionVirtualAddresses       Collection = "virtualAddresses"
	CollectionChannels               Collection = "notifications.channels"
	CollectionAddons                 Collection = "addons"
	CollectionCAs                    Collection = "pki.cas"
	CollectionCertificates           Collection = "pki.certificates"
	CollectionTLSCryptKeys           Collection = "pki.tlsCryptKeys"
	CollectionACMEAccounts           Collection = "acme.accounts"
	CollectionACMEOrders             Collection = "acme.orders"
	CollectionRoutes                 Collection = "routes"
	CollectionWireGuard              Collection = "vpn.wireguard"
	CollectionWireGuardPeers         Collection = "vpn.wireguard.peers" // inside a tunnel: it only has an ID prefix
	CollectionIPsec                  Collection = "vpn.ipsec"
	CollectionOpenVPN                Collection = "vpn.openvpn"
	CollectionDDNS                   Collection = "ddns"
	CollectionPfBlockerNGFeeds       Collection = "pfblockerng.ipFeeds"
	CollectionPfBlockerNGLists       Collection = "pfblockerng.ipLists"
	CollectionPfBlockerNGScripts     Collection = "pfblockerng.scripts"
	CollectionPfBlockerNGHooks       Collection = "pfblockerng.hooks"
	CollectionPfBlockerNGCredentials Collection = "pfblockerng.credentials"
	CollectionPfBlockerNGSettings    Collection = "pfblockerng.ipSettings"
	CollectionManagement             Collection = "management"
	CollectionDNS                    Collection = "dns"
	CollectionUPnP                   Collection = "upnp"
	CollectionMetrics                Collection = "metrics"
	CollectionLogs                   Collection = "logs"
	CollectionSystem                 Collection = "system"
	CollectionOIDC                   Collection = "oidc"
)

// Op is what an Operation does to its collection.
type Op string

const (
	OpCreate  Op = "create"
	OpReplace Op = "replace"
	OpDelete  Op = "delete"
	OpOrder   Op = "order"
)
