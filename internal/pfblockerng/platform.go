package pfblockerng

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
)

// PlatformFile is the platform document: what Core's pfB-DNS has to know of the box to serve DNS on it.
const PlatformFile = "/run/pfblockerng/dns_platform.json"

const (
	// DNSPort is the port that clients ask on.
	DNSPort = 53
	// UnboundAddress and UnboundProxyPort are where pfB-DNS asks Unbound in recursive mode, with a PROXYv2 header that names
	// the client.
	UnboundAddress   = "127.0.0.1"
	UnboundProxyPort = 10053
)

// Platform is what the DNS service is configured with, for Core.
type Platform struct {
	// Listen are the addresses it is served on, beside loopback, where Core always serves.
	Listen []string
	// Clients are the networks that may ask. Core refuses all others.
	Clients []string
	Domain  string
	// Upstreams are the servers to forward to; none is recursive mode, which asks Unbound.
	Upstreams []Upstream
	Static    []Name // the static leases' names
}

// Upstream is a DNS server: its address, with a port or without, and the name in its TLS certificate, if it is asked over TLS.
type Upstream struct {
	Address string `json:"address"`
	Host    string `json:"host"`
}

// Name is a host name of the local domain and its address.
type Name struct {
	Hostname string `json:"hostname"`
	Domain   string `json:"domain"`
	Address  string `json:"address"`
}

// The states of a section. An absent one says that the box has nothing of the kind.
const (
	sectionLoaded = "loaded"
	sectionAbsent = "absent"
)

const documentVersion = 1

type docSection struct {
	State string `json:"state"`
}

type listenInterface struct {
	State     string   `json:"state"`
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
			Interfaces map[string]listenInterface `json:"interfaces"`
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
			Domain  string     `json:"domain"`
			Servers []Upstream `json:"servers"`
		} `json:"system"`
		Overrides docSection `json:"overrides"`
		ACLs      struct {
			docSection
			Rows []aclRow `json:"rows"`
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
	Firewall  docSection `json:"firewall"`
	Aliases   docSection `json:"aliases"`
	Schedules docSection `json:"schedules"`
}

// Document is p as Core's platform document, without a DHCP client's name.
func (p Platform) Document() []byte {
	var d document
	d.Version = documentVersion
	loaded, absent := docSection{sectionLoaded}, docSection{sectionAbsent}
	dns := &d.DNS
	dns.Interfaces.docSection = loaded
	// Core's setting for the interfaces to serve on is "all" unless it is given another.
	dns.Interfaces.Interfaces = map[string]listenInterface{"all": {State: "up", Addresses: append([]string{}, p.Listen...)}}
	dns.Resolver.docSection = loaded
	dns.Resolver.Enabled = len(p.Upstreams) == 0
	dns.Resolver.Port, dns.Resolver.BackendPort, dns.Resolver.Loopback = strconv.Itoa(DNSPort), strconv.Itoa(UnboundProxyPort), UnboundAddress
	// No name of the box: nothing answers for it today.
	dns.System.docSection = loaded
	dns.System.Domain, dns.System.Servers = p.Domain, append([]Upstream{}, p.Upstreams...)
	dns.Overrides = absent // Andaru has none
	dns.ACLs.docSection = loaded
	dns.ACLs.Rows = []aclRow{}
	for _, c := range p.Clients {
		if row := (aclRow{c, "allow"}); !slices.Contains(dns.ACLs.Rows, row) { // Core takes each network once
			dns.ACLs.Rows = append(dns.ACLs.Rows, row)
		}
	}
	dns.DHCP.Static.docSection = loaded
	dns.DHCP.Static.Maps = append([]Name{}, p.Static...)
	d.setLeases(nil)
	// What a firewall event names, and what a policy for a client refers to: Andaru has Core do neither.
	d.Firewall, d.Aliases, d.Schedules = absent, absent, absent
	return d.encode()
}

func (d *document) encode() []byte {
	raw, _ := json.MarshalIndent(d, "", "  ")
	return append(raw, '\n')
}

// setLeases gives d the names of DHCP clients. They state no end: the lease sync takes an ended one out, as it does for Unbound,
// and a renewal changes nothing.
func (d *document) setLeases(names []Name) {
	dhcp := &d.DNS.DHCP
	v4, v6 := &dhcp.Leases.V4, &dhcp.Leases.V6
	*v4, *v6 = leases{docSection{sectionLoaded}, []lease{}}, leases{docSection{sectionLoaded}, []lease{}}
	static := map[string]bool{}
	for _, s := range dhcp.Static.Maps {
		static[strings.ToLower(s.Hostname)] = true
	}
	for _, n := range names {
		a, err := netip.ParseAddr(n.Address)
		if err != nil {
			continue
		}
		// Core gives no lease a static name. The lease sync gives one only to the same static host: its address in a
		// delegated prefix, which no generation knows.
		if static[strings.ToLower(n.Hostname)] {
			dhcp.Static.Maps = append(dhcp.Static.Maps, n)
			continue
		}
		family := v6
		if a.Is4() {
			family = v4
		}
		family.Leases = append(family.Leases, lease{n.Hostname + "." + n.Domain, n.Address})
	}
}

// WithLeases is raw, a document as Document makes it, with the names of DHCP clients.
func WithLeases(raw []byte, names []Name) ([]byte, error) {
	var d document
	if err := json.Unmarshal(raw, &d); err != nil {
		return nil, fmt.Errorf("read the platform document: %w", err)
	}
	d.setLeases(names)
	return d.encode(), nil
}

// Listeners are the addresses that the document raw has DNS served on, beside loopback.
func Listeners(raw []byte) ([]string, error) {
	var d document
	if err := json.Unmarshal(raw, &d); err != nil {
		return nil, fmt.Errorf("read the platform document: %w", err)
	}
	return d.DNS.Interfaces.Interfaces["all"].Addresses, nil
}
