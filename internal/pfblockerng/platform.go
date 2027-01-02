package pfblockerng

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
)

// PlatformFile is the platform document: what Core's pfB-DNS has to know of the box to serve DNS on it.
const PlatformFile = "/run/pfblockerng/dns_platform.json"

// DNSCertificateFile is the certificate of DNS over TLS, HTTPS and QUIC, its chain and its key, which Core reads again when it is
// told of a change.
const DNSCertificateFile = "/run/pfblockerng/dns_tls.pem"

// ZoneFile is the time zone that Core reads the times of Schedules and of its own Updates in, a file as of the time zone
// database. A generation has the zone's name in its place.
const ZoneFile = "/run/pfblockerng/zoneinfo"

const (
	// DNSPort is the port that clients ask on.
	DNSPort = 53
	// DNSTLSPort is the port of a server that is asked over TLS or QUIC.
	DNSTLSPort = 853
	// DNSHTTPSPort is the port of a server that is asked over HTTPS.
	DNSHTTPSPort = 443
	// DoHListenPort is where the box itself answers DNS over HTTPS unless another port is set. Core's unit opens none below 1024 for it.
	DoHListenPort = 4443
	// UnboundAddress and UnboundProxyPort are where pfB-DNS asks Unbound in recursive mode, with a PROXYv2 header that names
	// the client.
	UnboundAddress   = "127.0.0.1"
	UnboundProxyPort = 10053
)

// Platform is what the DNS service is configured with, for Core.
type Platform struct {
	// Listen are the addresses it is served on, beside loopback, where Core always serves: those of a segment, or a virtual
	// one, together. Core answers a query for the name of encrypted DNS with the addresses beside the one that it was sent to.
	Listen [][]string
	// ResolverVIPs are active dedicated Resolver VIPs for pfB-DNS; Auto ones are served on standard ports (53, 443, 853).
	ResolverVIPs []ResolverVIP
	// Clients are the networks that may ask on every address. Core refuses all others, but on the addresses in Open, of Listen,
	// where everyone may ask whom the filter lets through.
	Clients, Open []string
	Domain        string
	// Upstreams are the servers to forward to, all over one protocol; no server is recursive mode, which asks Unbound.
	Upstreams []Upstream
	Static    []Name // the static leases' names
	// Aliases and Schedules are those that a policy may refer to, by their IDs.
	Aliases   map[string]Alias
	Schedules map[string][]PlatformRange
}

// ResolverVIP is an active Resolver VIP in Core's platform document.
type ResolverVIP struct {
	Address string `json:"address"`
	ID      string `json:"id"`
	Auto    bool   `json:"auto"`
}

// Alias is an address alias: its networks, or for one whose members are fetched or resolved, which no generation knows, the hash
// of its source.
type Alias struct {
	Networks []string
	Feed     string
}

// Upstream is a DNS server. ODoH uses its hostname and the relay URL. Other transports use an address with a port and TLS name.
type Upstream struct {
	Address string `json:"address"`
	Host    string `json:"host"`
	Relay   string `json:"relay,omitempty"`
}

// Name is a host name of the local domain and its address.
type Name struct {
	Hostname string `json:"hostname"`
	Domain   string `json:"domain"`
	Address  string `json:"address"`
}

// The states of a section. An absent one says that the box has nothing of the kind.
type sectionState string

const (
	sectionLoaded sectionState = "loaded"
	sectionAbsent sectionState = "absent"
)

const documentVersion = 1

type docSection struct {
	State sectionState `json:"state"`
}

type listenInterface struct {
	State     string   `json:"state"`
	Addresses []string `json:"addresses"`
}

// carrier is an interface of the box, whose addresses stand for each other.
type carrier struct {
	Addresses []string `json:"addresses"`
}

type aclRow struct {
	Netblock string `json:"netblock"`
	Action   string `json:"action"`
}

type lease struct {
	Hostname string `json:"hostname"`
	Address  string `json:"address"`
}

type leases struct {
	docSection
	Leases []lease `json:"leases"`
}

// document is the platform document, as Core reads it.
type document struct {
	Version int `json:"version"`
	DNS     struct {
		Interfaces struct {
			docSection
			Interfaces   map[string]listenInterface `json:"interfaces"`
			Carriers     []carrier                  `json:"carriers"`
			ResolverVIPs []ResolverVIP              `json:"resolverVips,omitempty"`
		} `json:"interfaces"`
		Resolver struct {
			docSection
			Enabled     bool   `json:"enabled"`
			Port        string `json:"port"`
			BackendPort string `json:"backendPort"`
			Loopback    string `json:"loopback"`
		} `json:"resolver"`
		System struct {
			docSection
			Domain string `json:"domain"`
			// DomainLocal has Core answer for the domain's unknown names itself: they must not reach an upstream server.
			DomainLocal bool       `json:"domainLocal"`
			Servers     []Upstream `json:"servers"`
		} `json:"system"`
		Overrides docSection `json:"overrides"`
		ACLs      struct {
			docSection
			Rows          []aclRow `json:"rows"`
			OpenListeners []string `json:"openListeners"`
		} `json:"acls"`
		DHCP struct {
			Static struct {
				docSection
				Maps []Name `json:"maps"`
			} `json:"static"`
			Leases struct {
				V4 leases `json:"v4"`
				V6 leases `json:"v6"`
			} `json:"leases"`
		} `json:"dhcp"`
	} `json:"dns"`
	// Firewall is what Core calls the clients in the entries of the firewall log, by their addresses.
	Firewall struct {
		docSection
		Clients map[string]string `json:"clients"`
	} `json:"firewall"`
	Aliases struct {
		docSection
		Aliases map[string][]string `json:"aliases,omitempty"`
	} `json:"aliases"`
	Schedules struct {
		docSection
		Schedules map[string][]PlatformRange `json:"schedules,omitempty"`
	} `json:"schedules"`
	// Feeds are the hashes of the sources of Aliases whose members are fetched or resolved. Only a generation's document has
	// them: Placed fills those aliases.
	Feeds map[string]string `json:"andaruFeeds,omitempty"`
}

// Document is p as Core's platform document, without a DHCP client's name.
func (p Platform) Document() []byte {
	var d document
	d.Version = documentVersion
	loaded, absent := docSection{sectionLoaded}, docSection{sectionAbsent}
	dns := &d.DNS
	dns.Interfaces.docSection = loaded
	// Core's setting for the interfaces to serve on is "all" unless it is given another.
	dns.Interfaces.Interfaces = map[string]listenInterface{"all": {State: "up", Addresses: append([]string{}, slices.Concat(p.Listen...)...)}}
	dns.Interfaces.Carriers = []carrier{}
	for _, addresses := range p.Listen {
		dns.Interfaces.Carriers = append(dns.Interfaces.Carriers, carrier{addresses})
	}
	if len(p.ResolverVIPs) > 0 {
		dns.Interfaces.ResolverVIPs = append([]ResolverVIP{}, p.ResolverVIPs...)
	}
	dns.Resolver.docSection = loaded
	dns.Resolver.Enabled = len(p.Upstreams) == 0
	dns.Resolver.Port, dns.Resolver.BackendPort, dns.Resolver.Loopback = strconv.Itoa(DNSPort), strconv.Itoa(UnboundProxyPort), UnboundAddress
	// No name of the box: nothing answers for it today.
	dns.System.docSection = loaded
	dns.System.Domain, dns.System.DomainLocal, dns.System.Servers = p.Domain, true, append([]Upstream{}, p.Upstreams...)
	dns.Overrides = absent // Andaru has none
	dns.ACLs.docSection = loaded
	dns.ACLs.Rows = []aclRow{}
	for _, c := range p.Clients {
		if row := (aclRow{c, "allow"}); !slices.Contains(dns.ACLs.Rows, row) { // Core takes each network once
			dns.ACLs.Rows = append(dns.ACLs.Rows, row)
		}
	}
	dns.ACLs.OpenListeners = append([]string{}, p.Open...)
	dns.DHCP.Static.docSection = loaded
	dns.DHCP.Static.Maps = append([]Name{}, p.Static...)
	d.setClients(nil)
	d.Aliases.docSection, d.Schedules.docSection = absent, absent
	if len(p.Aliases) > 0 {
		d.Aliases.docSection, d.Aliases.Aliases, d.Feeds = loaded, map[string][]string{}, map[string]string{}
		for id, a := range p.Aliases {
			d.Aliases.Aliases[id] = append([]string{}, a.Networks...)
			if a.Feed != "" {
				d.Feeds[id] = a.Feed
			}
		}
	}
	if len(p.Schedules) > 0 {
		d.Schedules.docSection, d.Schedules.Schedules = loaded, p.Schedules
	}
	return d.encode()
}

// ListenAddresses are the addresses, beside loopback, that a platform document has DNS served on.
func ListenAddresses(platform []byte) ([]netip.Addr, error) {
	var d document
	if json.Unmarshal(platform, &d) != nil {
		return nil, errors.New("the platform document does not read")
	}
	var out []netip.Addr
	for _, i := range d.DNS.Interfaces.Interfaces {
		for _, raw := range i.Addresses {
			a, err := netip.ParseAddr(raw)
			if err != nil {
				return nil, errors.New("an address in the platform document does not read")
			}
			out = append(out, a)
		}
	}
	return out, nil
}

func (d *document) encode() []byte {
	raw, _ := json.MarshalIndent(d, "", "  ")
	return append(raw, '\n')
}

// setClients gives d the names of DHCP clients, and the firewall log those and the static ones. They state no end: the
// lease sync takes an ended one out, as it does for Unbound. A renewal changes them only where it decides which of two
// clients with one name has it. Core gives a lease no name that a static one has, so a client that had the name before
// does not keep it.
func (d *document) setClients(names []Name) {
	dhcp := &d.DNS.DHCP
	v4, v6 := &dhcp.Leases.V4, &dhcp.Leases.V6
	*v4, *v6 = leases{docSection{sectionLoaded}, []lease{}}, leases{docSection{sectionLoaded}, []lease{}}
	for _, n := range names {
		a, err := netip.ParseAddr(n.Address)
		if err != nil {
			continue
		}
		family := v6
		if a.Is4() {
			family = v4
		}
		family.Leases = append(family.Leases, lease{n.Hostname + "." + n.Domain, n.Address})
	}
	d.Firewall.docSection, d.Firewall.Clients = docSection{sectionLoaded}, map[string]string{}
	for _, n := range slices.Concat(names, dhcp.Static.Maps) { // a static name comes before a client's own
		if a, err := netip.ParseAddr(n.Address); err == nil { // Core looks up the canonical form
			d.Firewall.Clients[a.String()] = n.Hostname
		}
	}
}

// Placed is raw, a document as Document makes it, with what no generation knows: the names of DHCP clients, the static names
// whose addresses are in a delegated prefix, and the members of each alias that a source fills.
func Placed(raw []byte, static, clients []Name, members func(alias, source string) []string) ([]byte, error) {
	var d document
	if err := json.Unmarshal(raw, &d); err != nil {
		return nil, fmt.Errorf("read the platform document: %w", err)
	}
	d.DNS.DHCP.Static.Maps = append(d.DNS.DHCP.Static.Maps, static...)
	d.setClients(clients)
	for id, source := range d.Feeds {
		d.Aliases.Aliases[id] = Networks(members(id, source))
	}
	d.Feeds = nil
	return d.encode(), nil
}
