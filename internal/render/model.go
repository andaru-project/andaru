// Package render turns a saved network declaration into the files Andaru
// would hand to systemd-networkd and pppd. It performs no I/O.
package render

import (
	"encoding/json"

	"github.com/andaru-project/andaru/internal/addon"
	"github.com/andaru-project/andaru/internal/addonscript"
	"github.com/andaru-project/andaru/internal/aliasfeed"
	"github.com/andaru-project/andaru/internal/host"
	"github.com/andaru-project/andaru/internal/secret"
)

// The structs below decode the public snapshot JSON; the served JSON Schema is the contract.
type secretRef struct {
	Secret     string `json:"secret"`
	Unresolved bool   `json:"unresolved"`
}

type link struct {
	ID                 string     `json:"id"`
	Kind               LinkKind   `json:"kind"`
	MTU                int        `json:"mtu"`
	Enabled            bool       `json:"enabled"`
	PermanentMac       string     `json:"permanentMac"`
	Parent             string     `json:"parent"`
	VLANID             *int       `json:"vlanId"`
	Members            []string   `json:"members"`
	Mode               string     `json:"mode"`
	STP                *bool      `json:"stp"`
	STPPriority        *int       `json:"stpPriority"`
	ForwardDelay       *int       `json:"forwardDelay"`
	HelloTime          *int       `json:"helloTime"`
	MaxAge             *int       `json:"maxAge"`
	MulticastSnooping  *bool      `json:"multicastSnooping"`
	LACPRate           string     `json:"lacpRate"`
	MIIMonitorMs       *int       `json:"miiMonitorMs"`
	TransmitHashPolicy string     `json:"transmitHashPolicy"`
	LLDP               string     `json:"lldp"`
	EmitLLDP           string     `json:"emitLldp"`
	Username           string     `json:"username"`
	Password           *secretRef `json:"password"`
	// Offloads holds only the offloads the operator set; the device default stands for the rest.
	Offloads map[string]bool `json:"offloads"`
}
type advertisement struct {
	Mode              RAMode `json:"mode"`
	Priority          string `json:"priority"`
	RouterLifetime    *int   `json:"routerLifetime"`
	ValidLifetime     *int   `json:"validLifetime"`
	PreferredLifetime *int   `json:"preferredLifetime"`
	DNS               *struct {
		Servers       []string `json:"servers"`
		SearchDomains []string `json:"searchDomains"`
	} `json:"dns"`
	PREF64 string `json:"pref64"`
	// The form saved before modes existed.
	Enabled   bool `json:"enabled"`
	Managed   bool `json:"managed"`
	OtherInfo bool `json:"otherInfo"`
}

// mode is the advertisement mode, the legacy form mapped onto it; none at all is "disabled".
func (a *advertisement) mode() RAMode {
	switch {
	case a == nil:
		return RADisabled
	case a.Mode != "":
		return a.Mode
	case !a.Enabled:
		return RADisabled
	case a.Managed:
		return RAManaged
	case a.OtherInfo:
		return RAStateless
	}
	return RAUnmanaged
}

type ipv4 struct {
	Mode      IPv4Mode `json:"mode"`
	Addresses []string `json:"addresses"`
	Gateway   string   `json:"gateway"`
}
type ipv6 struct {
	Mode                IPv6Mode       `json:"mode"`
	Addresses           []string       `json:"addresses"`
	Gateway             string         `json:"gateway"`
	RequestPrefixLength *int           `json:"requestPrefixLength"`
	From                string         `json:"from"`
	SubnetID            string         `json:"subnetId"`
	RA                  *advertisement `json:"ra"`
	PrefixOnly          bool           `json:"prefixOnly"`
	WithoutRA           bool           `json:"withoutRA"`
	SendRelease         bool           `json:"sendRelease"`
	DUID                string         `json:"duid"`
}
type segment struct {
	ID         string `json:"id"`
	Name       string `json:"name"`
	Link       string `json:"link"`
	Zone       string `json:"zone"`
	Addressing struct {
		IPv4 ipv4 `json:"ipv4"`
		IPv6 ipv6 `json:"ipv6"`
		DNS  *struct {
			Servers       []string `json:"servers"`
			SearchDomains []string `json:"searchDomains"`
		} `json:"dns"`
	} `json:"addressing"`
}
type address struct {
	ID, Kind, Address, Prefix, First, Last, URL string
	Members, Names                              []string
}

// source is the hash of what an alias whose members are fetched or resolved is filled from, and "" for any other.
func (a address) source() string {
	if a.Kind != "url" && a.Kind != "hostnames" {
		return ""
	}
	return aliasfeed.Hash(a.Kind, a.URL, a.Names)
}

type service struct {
	ID, Protocol          string
	Ports, Types, Members []string
}

// firewallZone is the built-in zone that is the box itself: a rule to it belongs to the input chain.
const firewallZone = "zon_firewall"

// ruleSide is a zone part and an address part, and both must match. Not makes the addresses "none of these".
type ruleSide struct {
	Zones, Addresses []string
	Not              bool
}
type rule struct {
	ID, Action   string
	Enabled, Log bool
	From, To     ruleSide
	Ports        []string
	// Schedule is the Schedule the rule follows; CutConnections, unless false, ends its connections with it.
	Schedule       string
	CutConnections *bool
}

// cuts reports that the rule's Schedule also ends connections that are open.
func (r rule) cuts() bool {
	return r.Schedule != "" && (r.CutConnections == nil || *r.CutConnections)
}

// schedule is a named set of weekly times; an End that is not after Start is on the next day.
type schedule struct {
	ID     string
	Ranges []struct {
		Weekdays   []int
		Start, End string
	}
}
type declaration struct {
	Links    []link    `json:"links"`
	Segments []segment `json:"segments"`
	Zones    []struct {
		ID string `json:"id"`
	} `json:"zones"`
	Aliases struct {
		Addresses []address `json:"addresses"`
		Ports     []service `json:"ports"`
	} `json:"aliases"`
	Rules     []rule     `json:"rules"`
	Schedules []schedule `json:"schedules"`
	Clock     struct {
		TimeZone string `json:"timeZone"`
	} `json:"clock"`
	NAT struct {
		Outbound struct {
			Mode string `json:"mode"`
		} `json:"outbound"`
		PortForwards []portForward `json:"portForwards"`
		OneToOne     []oneToOne    `json:"oneToOne"`
	} `json:"nat"`
	Management *struct {
		Segment          string   `json:"segment"`
		AllowedSources   []string `json:"allowedSources"`
		RecoverySegments []string `json:"recoverySegments"`
		Zones            []string `json:"zones"`
		SSH              *struct {
			Enabled   bool     `json:"enabled"`
			Port      int      `json:"port"`
			Passwords bool     `json:"passwords"`
			Keys      []string `json:"keys"`
			Segments  []string `json:"segments"`
		} `json:"ssh"`
	} `json:"management"`
	DHCP  []dhcpEntry  `json:"dhcp"`
	DHCP6 []dhcp6Entry `json:"dhcp6"`
	DNS   *dnsService  `json:"dns"`
	// VirtualAddresses are held on the dummy device andaru-vip, or of kind proxyArp routed to it and answered on a
	// segment, or of kind proxyNdp answered on a segment and routed to the host's segment.
	VirtualAddresses []virtualAddress `json:"virtualAddresses"`
	Addons           []addonEntry     `json:"addons"`
	PKI              struct {
		CAs          []certificate `json:"cas"`
		Certificates []certificate `json:"certificates"`
		TLSCryptKeys []tlsCryptKey `json:"tlsCryptKeys"`
	} `json:"pki"`
	ACME struct {
		Orders []acmeOrder `json:"orders"`
	} `json:"acme"`
	Routes []route `json:"routes"`
	VPN    struct {
		WireGuard []wireguardInterface `json:"wireguard"`
		IPsec     []ipsecConnection    `json:"ipsec"`
		OpenVPN   []openvpnInstance    `json:"openvpn"`
	} `json:"vpn"`
	UPnP    *upnpService    `json:"upnp"`
	Metrics *metricsService `json:"metrics"`
	Logs    *struct {
		RetentionDays int `json:"retentionDays"`
		Firewall      *struct {
			RetentionDays int  `json:"retentionDays"`
			MaxSizeMB     int  `json:"maxSizeMB"`
			DefaultPolicy bool `json:"defaultPolicy"`
		} `json:"firewall"`
		DNS *struct {
			Enabled bool `json:"enabled"`
		} `json:"dns"`
		Forwarding *struct {
			Enabled   bool     `json:"enabled"`
			Host      string   `json:"host"`
			Port      int      `json:"port"`
			Transport string   `json:"transport"`
			Sources   []string `json:"sources"`
			CAID      string   `json:"caId"`
		} `json:"forwarding"`
	} `json:"logs"`
}

// acmeOrder is what the packet filter needs of an ACME order: whether it answers HTTP-01, and on which segments.
type acmeOrder struct {
	ID        string `json:"id"`
	Enabled   bool   `json:"enabled"`
	Challenge struct {
		Type   string `json:"type"`
		HTTP01 *struct {
			ListenSegments []string `json:"listenSegments"`
		} `json:"http01"`
	} `json:"challenge"`
}

// route is a static route; the target kind names the interface it leaves by.
type route struct {
	ID          string `json:"id"`
	Destination string `json:"destination"`
	Target      struct {
		Kind string `json:"kind"`
		ID   string `json:"id"`
	} `json:"target"`
	Gateway string `json:"gateway"`
	Metric  uint32 `json:"metric"`
	Enabled bool   `json:"enabled"`
}

// certificate is a managed certificate's public part; its key is in Input.CertificateKeys.
type certificate struct {
	ID       string `json:"id"`
	CertPEM  string `json:"certPem"`
	ChainPEM string `json:"chainPem"`
	// ParentCAID is a CA's issuer.
	ParentCAID string `json:"parentCaId"`
	// CRL is a CA's revocation list.
	CRL *struct {
		PEM string `json:"pem"`
	} `json:"crl"`
}

type addonInterface struct {
	Name string `json:"name"`
	Zone string `json:"zone"`
}

type addonBusGrants struct {
	Publish   map[string]string `json:"publish"`
	Subscribe map[string]string `json:"subscribe"`
}

type addonEntry struct {
	ID         string           `json:"id"`
	Enabled    bool             `json:"enabled"`
	Settings   map[string]any   `json:"settings"`
	Interfaces []addonInterface `json:"interfaces"`
	BusGrants  addonBusGrants   `json:"busGrants"`
	Ports      []addonPort      `json:"ports"`
}

type virtualAddress struct {
	ID      string `json:"id"`
	Kind    string `json:"kind"`
	Address string `json:"address"`
	Segment string `json:"segment"`
	// HostSegment is a proxyNdp entry's: the segment the inside host is on.
	HostSegment string `json:"hostSegment"`
}

// proxied says whether v is answered by proxy ARP rather than held by the firewall.
func (v virtualAddress) proxied() bool { return v.Kind == "proxyArp" }

// proxyNDP says whether v is an inside host's address answered by proxy NDP and routed to its host segment.
func (v virtualAddress) proxyNDP() bool { return v.Kind == "proxyNdp" }

// held says whether the firewall holds v: neither proxy ARP nor proxy NDP answers for it.
func (v virtualAddress) held() bool { return !v.proxied() && !v.proxyNDP() }

type dhcpOption struct {
	Code       int    `json:"code"`
	Type       string `json:"type"`
	Data       string `json:"data"`
	AlwaysSend bool   `json:"alwaysSend"`
}

type dhcp6Entry struct {
	ID, Segment  string
	Ranges       []struct{ First, Last string }
	LeaseTime    int
	DNSServers   []string
	DomainSearch []string `json:"domainSearch"`
	NTPServers   []string `json:"ntpServers"`
	Options      []dhcpOption
	StaticLeases []struct {
		DUID, Address, Prefix, PrefixID, Hostname string
	}
	PrefixDelegation *struct {
		Prefix, SubnetID        string
		Length, DelegatedLength int
		ExcludedPrefix          string
	}
}

type natPoint struct {
	Self    bool   `json:"self"`
	Address string `json:"address"`
}
type portForward struct {
	ID, Protocol, Ports, FilterRule  string
	Enabled, FromNegated, NoRedirect bool
	ToNegated, Reflection, Log       bool
	IngressZones, From               []string
	To                               natPoint
	Target                           *natPoint
	TargetPort                       *int
	Family                           string
}
type oneToOne struct {
	ID, Zone, External, Internal                     string
	Enabled, NoBinat, Reflection, DestinationNegated bool
	Destination                                      []string
}

// filtered reports that the declaration switches the packet filter on: a management segment is set.
func (d declaration) filtered() bool { return d.Management != nil && d.Management.Segment != "" }

// Input is everything a render depends on. Secrets holds real values.
type Input struct {
	Declaration  json.RawMessage
	Secrets      map[string]secret.SecretValue
	AddonSecrets map[string]map[string]string
	// CertificateKeys are the private keys of the certificates enabled add-ons, IPsec connections and OpenVPN instances name, by
	// certificate ID: not of one an add-on only trusts.
	CertificateKeys map[string]secret.SecretValue
	Catalog         *addon.Catalog
	StateDir        string
	Links           []host.LinkStatus
	Facts           host.RealizerFacts
	// Script runs one job of slug's add-on scripts, sandboxed; nil fails every add-on that renders with a script.
	Script func(slug string, req addonscript.Request) (addonscript.Answer, error)
	// Lists are pfBlockerNG's sets and the place of their rules; nil renders none.
	Lists *Lists
}

// File is one rendered file. Content is safe to show; Real is not.
type File struct {
	Path string `json:"path"`
	Mode string `json:"mode"`
	// Owner is "user:group" when the file is not root's alone; the realizer gives such a file that group.
	Owner   string   `json:"owner,omitempty"`
	Secret  bool     `json:"secret"`
	Content string   `json:"content"`
	Sources []string `json:"sources"`
	real    string
}

// Real returns the content with secret values in place.
func (f File) Real() string {
	if f.Secret {
		return f.real
	}
	return f.Content
}

type Finding struct {
	Severity string `json:"severity"`
	Code     string `json:"code"`
	Path     string `json:"path"`
	Message  string `json:"message"`
	// Key and Params name the message in the web UI's catalog, as config.FieldError's do.
	Key    string         `json:"key,omitempty"`
	Params map[string]any `json:"params,omitempty"`
}
type Resolution struct {
	Link      string `json:"link"`
	Interface string `json:"interface"`
}
type Result struct {
	Realizable bool         `json:"realizable"`
	Resolved   []Resolution `json:"resolved"`
	Files      []File       `json:"files"`
	Findings   []Finding    `json:"findings"`
}
