package render

import (
	"cmp"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"hash/fnv"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"github.com/andaru-project/andaru/internal/delegation"
	"github.com/andaru-project/andaru/internal/msg"
	"github.com/andaru-project/andaru/internal/pfblockerng"
)

// Message keys of service findings.
const (
	servicesDelegatedPoolSegmentTooShort msg.Key = "render.services.delegatedPoolSegmentTooShort"
	servicesDelegatedPoolTooShort        msg.Key = "render.services.delegatedPoolTooShort"
	servicesDelegatedSubnetTooShort      msg.Key = "render.services.delegatedSubnetTooShort"
	servicesDhcp6Unannounced             msg.Key = "render.services.dhcp6Unannounced"
	servicesDhcpWithoutDns               msg.Key = "render.services.dhcpWithoutDns"
	servicesDnsNotApplied                msg.Key = "render.services.dnsNotApplied"
	servicesKea6Missing                  msg.Key = "render.services.kea6Missing"
	servicesDnsLinkLocal                 msg.Key = "render.services.dnsLinkLocal"
	servicesDnsUpstreamSelf              msg.Key = "render.services.dnsUpstreamSelf"
	servicesKeaMissing                   msg.Key = "render.services.keaMissing"
	servicesUnboundMissing               msg.Key = "render.services.unboundMissing"
)

const (
	keaPath  = "/run/andaru-kea/kea-dhcp4.conf"
	kea6Path = "/run/andaru-kea/kea-dhcp6.conf"
	// kea6TemplatePath holds delegated segments' subnets, which root fills with the WAN's prefix.
	kea6TemplatePath = "/run/andaru-kea/kea-dhcp6.template.json"
	unboundPath      = "/run/andaru-unbound/andaru.conf"
	resolvedPath     = "/run/systemd/resolved.conf.d/50-andaru.conf"

	// RFC 9463 DHCPv4 / DHCPv6 option codes for Discovery of Network-designated Resolvers (DNR).
	dhcp4OptionDNR = 162
	dhcp6OptionDNR = 144
)

type dhcpEntry struct {
	ID           string `json:"id"`
	Segment      string `json:"segment"`
	Ranges       []struct{ First, Last string }
	LeaseTime    int          `json:"leaseTime"`
	Gateway      string       `json:"gateway"`
	DNSServers   []string     `json:"dnsServers"`
	DomainName   string       `json:"domainName"`
	DomainSearch []string     `json:"domainSearch"`
	NTPServers   []string     `json:"ntpServers"`
	NextServer   string       `json:"nextServer"`
	BootFileName string       `json:"bootFileName"`
	Options      []dhcpOption `json:"options"`
	StaticLeases []struct {
		MAC, Address, Hostname string
	} `json:"staticLeases"`
}
type dnsService struct {
	Mode           DNSMode       `json:"mode"`
	Upstreams      []dnsUpstream `json:"upstreams"`
	Segments       []string      `json:"segments"`
	LocalDomain    string        `json:"localDomain"`
	SearchDomains  []string      `json:"searchDomains"`
	RegisterLeases *bool         `json:"registerLeases"`
	// VirtualAddresses the DNS service also listens on, by ID.
	VirtualAddresses []string `json:"virtualAddresses"`
	Encrypted        *struct {
		DoT, DoH, DoQ     bool
		DoHPort           int
		Name, Certificate string
		DNR               bool
		DNRDoHPort        int
	} `json:"encrypted"`
	ResolverVIP *struct {
		IPv4    *resolverVIPFamily `json:"ipv4"`
		IPv6    *resolverVIPFamily `json:"ipv6"`
		VIPOnly bool               `json:"vipOnly"`
	} `json:"resolverVip"`
}

type resolverVIPFamily struct {
	Mode             string `json:"mode"`
	Address          string `json:"address"`
	VirtualAddressID string `json:"virtualAddressId"`
}

const (
	resolverVIPModeAuto = "auto"
	resolverVIPModeVIP  = "vip"
)

type dnsUpstream struct {
	Relay    string `json:"relay,omitempty"`
	Address  string
	Protocol UpstreamProtocol
	TLSName  string `json:"tlsName"`
}

// served is a segment's interface name and static IPv4 address, when it has both.
func (r *renderer) served(id string) (string, netip.Prefix, bool) {
	for _, s := range r.d.Segments {
		if s.ID != id || !r.usable[s.Link] || s.Addressing.IPv4.Mode != IPv4Static {
			continue
		}
		for _, raw := range s.Addressing.IPv4.Addresses {
			if p, err := netip.ParsePrefix(raw); err == nil && p.Addr().Is4() {
				return r.name[s.Link], p, true
			}
		}
	}
	return "", netip.Prefix{}, false
}

// dnsV4 is the static IPv4 address that the DNS service has on a segment: the first that is not link-local, on which pfB-DNS
// does not serve, and a link-local one when there is no other.
func (r *renderer) dnsV4(id string) (netip.Prefix, bool) {
	_, first, ok := r.served(id)
	if !ok || !first.Addr().IsLinkLocalUnicast() {
		return first, ok
	}
	i := slices.IndexFunc(r.d.Segments, func(s segment) bool { return s.ID == id })
	for _, raw := range r.d.Segments[i].Addressing.IPv4.Addresses {
		if p, err := netip.ParsePrefix(raw); err == nil && p.Addr().Is4() && !p.Addr().IsLinkLocalUnicast() {
			return p, true
		}
	}
	return first, true
}

// servedV6 is a usable static or delegated segment's interface name, first static IPv6 address that is not
// link-local (the stable address the DNS service answers on, whatever prefix the upstream delegates) and mode.
func (r *renderer) servedV6(id string) (string, netip.Prefix, IPv6Mode, bool) {
	for _, s := range r.d.Segments {
		if s.ID != id || !r.usable[s.Link] || (s.Addressing.IPv6.Mode != IPv6Static && s.Addressing.IPv6.Mode != IPv6Delegated) {
			continue
		}
		for _, raw := range s.Addressing.IPv6.Addresses {
			if p, err := netip.ParsePrefix(raw); err == nil && p.Addr().Is6() && !p.Addr().IsLinkLocalUnicast() {
				return r.name[s.Link], p, s.Addressing.IPv6.Mode, true
			}
		}
	}
	return "", netip.Prefix{}, "", false
}

// pfbDNS is what pfB-DNS, in pfBlockerNG's Core, does for the DNS service: it answers, and asks Unbound or the upstream servers.
func (r *renderer) pfbDNS() pfblockerng.DNS {
	switch {
	case r.d.DNS == nil:
		return pfblockerng.DNSOff
	case r.d.DNS.Mode != DNSForward:
		return pfblockerng.DNSRecursive
	}
	for _, u := range r.d.DNS.Upstreams { // one protocol for all
		switch u.Protocol {
		case UpstreamDoT:
			return pfblockerng.DNSForwardTLS
		case UpstreamDoH:
			return pfblockerng.DNSForwardHTTPS
		case UpstreamDoQ:
			return pfblockerng.DNSForwardQUIC
		case UpstreamODoH:
			return pfblockerng.DNSForwardODoH
		}
	}
	return pfblockerng.DNSForward
}

// encryptedDNS is what the DNS service answers beside plain DNS.
func (r *renderer) encryptedDNS() pfblockerng.Encrypted {
	v4, v6, vipOnly := r.resolverVIPs()
	hasVIP := v4 != nil || v6 != nil
	if r.d.DNS == nil || r.d.DNS.Encrypted == nil {
		return pfblockerng.Encrypted{VIPOnly: vipOnly}
	}
	e := r.d.DNS.Encrypted
	if !e.DoT && !e.DoH && !e.DoQ {
		return pfblockerng.Encrypted{VIPOnly: vipOnly}
	}
	return pfblockerng.Encrypted{DoT: e.DoT, DoH: e.DoH, DoQ: e.DoQ, DoHPort: e.DoHPort, Name: e.Name, DDR: hasVIP, VIPOnly: vipOnly}
}

// resolverVIPs resolves the active IPv4 and IPv6 Resolver VIPs and vipOnly flag.
func (r *renderer) resolverVIPs() (v4, v6 *pfblockerng.ResolverVIP, vipOnly bool) {
	if r.d.DNS == nil || r.d.DNS.ResolverVIP == nil {
		return nil, nil, false
	}
	rv := r.d.DNS.ResolverVIP
	resolve := func(f *resolverVIPFamily, isV6 bool) *pfblockerng.ResolverVIP {
		if f == nil {
			return nil
		}
		switch f.Mode {
		case resolverVIPModeAuto:
			addr := f.Address
			if addr == "" {
				if isV6 {
					addr = "fd00:53:53::1"
				} else {
					addr = "10.255.255.53"
				}
			}
			if a, err := netip.ParseAddr(addr); err == nil && a.Is6() == isV6 {
				id := "auto-v4"
				if isV6 {
					id = "auto-v6"
				}
				return &pfblockerng.ResolverVIP{Address: a.Unmap().String(), ID: id, Auto: true}
			}
		case resolverVIPModeVIP:
			for _, v := range r.d.VirtualAddresses {
				if v.ID != f.VirtualAddressID || !v.held() {
					continue
				}
				if p := prefixOf(v.Address); p.IsValid() && p.IsSingleIP() && p.Addr().Is6() == isV6 {
					return &pfblockerng.ResolverVIP{Address: p.Addr().String(), ID: v.ID, Auto: false}
				}
			}
		}
		return nil
	}
	v4 = resolve(rv.IPv4, false)
	v6 = resolve(rv.IPv6, true)
	return v4, v6, rv.VIPOnly && (v4 != nil || v6 != nil)
}

// dnrInstances formats RFC 9463 DNR option instances for Kea (v4-dnr / v6-dnr) using addrs as the resolver IP(s).
func (r *renderer) dnrInstances(addrs ...string) []string {
	return r.dnrInstancesWithDoHPort(0, addrs...)
}

func (r *renderer) dnrInstancesWithDoHPort(overrideDoHPort int, addrs ...string) []string {
	var valid []string
	for _, a := range addrs {
		if a != "" {
			valid = append(valid, a)
		}
	}
	if len(valid) == 0 || r.d.DNS == nil || r.d.DNS.Encrypted == nil {
		return nil
	}
	e := r.d.DNS.Encrypted
	if !e.DNR || e.Name == "" || (!e.DoT && !e.DoH && !e.DoQ) {
		return nil
	}
	adn := strings.TrimSuffix(e.Name, ".") + "."
	addrList := strings.Join(valid, " ")
	dohPort := cmp.Or(e.DNRDoHPort, overrideDoHPort, e.DoHPort, pfblockerng.DoHListenPort)
	dohDefault := dohPort == pfblockerng.DNSHTTPSPort

	var baseALPN []string
	if e.DoT {
		baseALPN = append(baseALPN, "dot")
	}
	if e.DoQ {
		baseALPN = append(baseALPN, "doq")
	}
	if e.DoH && dohDefault {
		baseALPN = append(baseALPN, "h2")
	}

	var instances []string
	if len(baseALPN) > 0 {
		params := "alpn=" + strings.Join(baseALPN, `\,`)
		if e.DoH && dohDefault {
			params += " dohpath=/dns-query{?dns}"
		}
		instances = append(instances, fmt.Sprintf("%d, %s, %s, %s", len(instances)+1, adn, addrList, params))
	}
	if e.DoH && !dohDefault {
		params := fmt.Sprintf("alpn=h2 port=%d dohpath=/dns-query{?dns}", dohPort)
		instances = append(instances, fmt.Sprintf("%d, %s, %s, %s", len(instances)+1, adn, addrList, params))
	}
	return instances
}

// dnsCertificate renders the certificate of DNS over TLS, HTTPS and QUIC.
func (r *renderer) dnsCertificate() {
	if e := r.encryptedDNS(); !e.DoT && !e.DoH && !e.DoQ {
		return
	}
	const path = "/dns/encrypted/certificate"
	id := r.d.DNS.Encrypted.Certificate
	i := slices.IndexFunc(r.d.PKI.Certificates, func(c certificate) bool { return c.ID == id })
	if i < 0 {
		r.find("error", "CERTIFICATE_UNAVAILABLE", path, msg.New(certificatesNotFound).With(map[string]any{"id": id}))
		return
	}
	key, ok := r.In.CertificateKeys[id]
	if !ok {
		r.find("error", "SECRET_UNAVAILABLE", path, msg.New(certificatesKeyUnavailable).With(map[string]any{"id": id}))
	}
	c := r.d.PKI.Certificates[i]
	r.result.Files = append(r.result.Files, File{Path: pfblockerng.DNSCertificateFile, Mode: "0640", Owner: "root:pfb-core", Secret: true,
		Content: OpenVPNPEM(OpenVPNCertificate(c.CertPEM, c.ChainPEM)) + redacted + "\n", real: DNSCertificate(c.CertPEM, c.ChainPEM, string(key)), Sources: []string{"/dns", "/pki"}})
}

// DNSCertificate is the content of pfblockerng.DNSCertificateFile: the certificate, its chain, and its key.
func DNSCertificate(certPEM, chainPEM, key string) string {
	return OpenVPNPEM(OpenVPNCertificate(certPEM, chainPEM)) + OpenVPNPEM(key)
}

// UpstreamAddress is where an upstream server is asked: at the port in its address, or else at its protocol's.
func UpstreamAddress(address string, protocol UpstreamProtocol) (netip.AddrPort, error) {
	a, err := netip.ParseAddr(address)
	switch {
	case err != nil:
		return netip.ParseAddrPort(address)
	case protocol == UpstreamDoT || protocol == UpstreamDoQ:
		return netip.AddrPortFrom(a, pfblockerng.DNSTLSPort), nil
	case protocol == UpstreamDoH:
		return netip.AddrPortFrom(a, pfblockerng.DNSHTTPSPort), nil
	}
	return netip.AddrPortFrom(a, pfblockerng.DNSPort), nil
}

// services renders the DHCP server, the DNS service and the host's resolver.
func (r *renderer) services() {
	d := r.d
	if len(d.DHCP) > 0 && (!r.In.Facts.KeaTool || r.In.Facts.KeaHooks == "") {
		r.find("error", "TOOL_MISSING", "/dhcp", msg.New(servicesKeaMissing))
	}
	if r.pfbDNS() == pfblockerng.DNSRecursive && !r.In.Facts.UnboundTool {
		r.find("error", "TOOL_MISSING", "/dns", msg.New(servicesUnboundMissing))
	}
	if d.DNS != nil && !r.In.Facts.ResolvedInCharge {
		r.find("warning", "DNS_NOT_APPLIED", "/dns", msg.New(servicesDnsNotApplied))
	}
	dnsServes := func(segment string) bool { return d.DNS != nil && slices.Contains(d.DNS.Segments, segment) }
	register := d.DNS != nil && (d.DNS.RegisterLeases == nil || *d.DNS.RegisterLeases)
	vip4, vip6, vipOnly := r.resolverVIPs()

	var interfaces []string
	var subnets []map[string]any
	var names []pfblockerng.Name // of static leases, published by the DNS service
	ids := map[uint32]bool{}
	for i, e := range d.DHCP {
		name, own, ok := r.served(e.Segment)
		if !ok {
			continue // the segment's own finding says why
		}
		interfaces = append(interfaces, name)
		servers := e.DNSServers
		var dnrInsts []string
		if len(servers) == 0 && dnsServes(e.Segment) {
			dns, _ := r.dnsV4(e.Segment)
			segAddr := ""
			if !dns.Addr().IsLinkLocalUnicast() {
				segAddr = dns.Addr().String()
			}
			switch {
			case vip4 != nil && vipOnly:
				servers = []string{vip4.Address}
			case vip4 != nil:
				servers = []string{vip4.Address, dns.Addr().String()}
			case !vipOnly:
				servers = []string{dns.Addr().String()}
			}
			if !hasCustomDHCPOption(e.Options, dhcp4OptionDNR) {
				switch {
				case vip4 != nil && vip4.Auto:
					// Auto-managed Resolver VIPs serve DoH directly on port 443.
					dnrInsts = r.dnrInstancesWithDoHPort(pfblockerng.DNSHTTPSPort, vip4.Address)
				case vip4 != nil && vipOnly:
					dnrInsts = r.dnrInstances(vip4.Address)
				case vip4 != nil:
					dnrInsts = r.dnrInstances(vip4.Address, segAddr)
				case !vipOnly:
					dnrInsts = r.dnrInstances(segAddr)
				}
			}
		}
		if len(servers) == 0 {
			r.find("warning", "DHCP_WITHOUT_DNS", fmt.Sprintf("/dhcp/%d/dnsServers", i), msg.New(servicesDhcpWithoutDns))
		}
		options := []map[string]any{{"name": "routers", "data": cmp.Or(e.Gateway, own.Addr().String())}}
		if len(servers) > 0 {
			options = append(options, map[string]any{"name": "domain-name-servers", "data": strings.Join(servers, ", ")})
		}
		if len(dnrInsts) > 0 {
			options = append(options, map[string]any{"name": "v4-dnr", "data": strings.Join(dnrInsts, " | ")})
		}
		domain := ""
		if d.DNS != nil {
			domain = d.DNS.LocalDomain
		}
		if optDomain := cmp.Or(e.DomainName, domain); optDomain != "" {
			options = append(options, map[string]any{"name": "domain-name", "data": optDomain})
		}
		if len(e.DomainSearch) > 0 {
			options = append(options, map[string]any{"name": "domain-search", "data": strings.Join(e.DomainSearch, ", ")})
		}
		if len(e.NTPServers) > 0 {
			options = append(options, map[string]any{"name": "ntp-servers", "data": strings.Join(e.NTPServers, ", ")})
		}
		options = append(options, customDHCPOptions(e.Options)...)
		pools := []map[string]any{}
		for _, rg := range e.Ranges {
			pools = append(pools, map[string]any{"pool": rg.First + " - " + rg.Last})
		}
		reservations := []map[string]any{}
		for _, l := range e.StaticLeases {
			res := map[string]any{"hw-address": l.MAC, "ip-address": l.Address}
			if l.Hostname != "" {
				res["hostname"] = l.Hostname
				if dnsServes(e.Segment) {
					names = append(names, pfblockerng.Name{Hostname: l.Hostname, Domain: domain, Address: l.Address})
				}
			}
			reservations = append(reservations, res)
		}
		subnet := map[string]any{
			"id": subnetID(e.Segment, ids), "subnet": own.Masked().String(), "pools": pools, "valid-lifetime": e.LeaseTime,
			// Without it Kea goes by the first address the kernel lists, which may be one of another subnet of the segment.
			"interface":    name,
			"reservations": reservations, "option-data": options,
			// The lease sync reads this, so it needs nothing but Kea's own configuration.
			"user-context": map[string]any{"andaru": map[string]any{"segment": e.Segment, "domain": domain, "register": register && dnsServes(e.Segment)}},
		}
		if e.NextServer != "" {
			subnet["next-server"] = e.NextServer
		}
		if e.BootFileName != "" {
			subnet["boot-file-name"] = e.BootFileName
		}
		subnets = append(subnets, subnet)
	}
	if len(subnets) > 0 {
		kea := map[string]any{"Dhcp4": map[string]any{
			// Kea starts before networkd has the addresses; it binds as they appear.
			"interfaces-config": map[string]any{"interfaces": interfaces, "service-sockets-max-retries": 30, "service-sockets-retry-wait-time": 2000},
			// Kea 3 accepts only its own socket directory, compared as written: Fedora builds it as /var/run/kea.
			"control-socket": map[string]any{"socket-type": "unix", "socket-name": "/var/run/kea/kea4-ctrl-socket"},
			"lease-database": map[string]any{"type": "memfile", "persist": true, "lfc-interval": 3600},
			"hooks-libraries": []map[string]any{
				{"library": r.In.Facts.KeaHooks + "/libdhcp_lease_cmds.so"},
				{"library": r.In.Facts.KeaHooks + "/libdhcp_run_script.so", "parameters": map[string]any{"name": "/usr/share/kea/scripts/andaru-lease-event", "sync": false}},
			},
			"subnet4": subnets,
		}}
		raw, _ := json.MarshalIndent(kea, "", "  ")
		r.file(keaPath, "0644", string(raw)+"\n", []string{"/dhcp"})
	}

	names = append(names, r.dhcp6(dnsServes, register)...)
	r.delegatedFit()

	if d.DNS == nil {
		return
	}
	platform := pfblockerng.Platform{Domain: d.DNS.LocalDomain, Static: names}
	allow := func(network string) { platform.Clients = append(platform.Clients, network) }
	// open is a listener where every source the filter lets through may ask.
	open := func(address string) { platform.Open = append(platform.Open, address) }
	allow("127.0.0.0/8")
	allow("::1/128")
	for i, id := range d.DNS.Segments {
		var listen []string
		if own, ok := r.dnsV4(id); ok {
			if !vipOnly {
				if own.Addr().IsLinkLocalUnicast() {
					at := slices.IndexFunc(d.Segments, func(s segment) bool { return s.ID == id })
					r.find("error", "APPLY_UNSUPPORTED", fmt.Sprintf("/dns/segments/%d", i), msg.New(servicesDnsLinkLocal).With(map[string]any{"segment": d.Segments[at].Name}))
				}
				listen = append(listen, own.Addr().String())
			}
			allow(own.Masked().String())
			// The DHCP server's clients are in the first address's network.
			if _, first, _ := r.served(id); first != own {
				allow(first.Masked().String())
			}
		}
		if _, own, mode, ok := r.servedV6(id); ok {
			if !vipOnly {
				listen = append(listen, own.Addr().String())
			}
			if mode == IPv6Delegated {
				// The delegated prefix is unknown when this is written, so every source reaching the listener is
				// allowed; applying a delegated segment requires the filter, which decides who reaches it.
				if !vipOnly {
					open(own.Addr().String())
				}
			} else {
				// Every static subnet is advertised, so each one's clients may ask.
				for _, s := range r.d.Segments {
					if s.ID != id {
						continue
					}
					for _, raw := range s.Addressing.IPv6.Addresses {
						if p, err := netip.ParsePrefix(raw); err == nil && p.Addr().Is6() && !p.Addr().IsLinkLocalUnicast() {
							allow(p.Masked().String())
						}
					}
				}
			}
		}
		if listen != nil {
			platform.Listen = append(platform.Listen, listen)
		}
	}
	// A virtual address is on no segment: every source the filter lets reach it may ask.
	if !vipOnly {
		for _, id := range d.DNS.VirtualAddresses {
			for _, v := range d.VirtualAddresses {
				if v.ID == id {
					platform.Listen = append(platform.Listen, []string{v.Address})
					open(v.Address)
				}
			}
		}
	}
	var rvCarrier []string
	for _, rv := range []*pfblockerng.ResolverVIP{vip4, vip6} {
		if rv == nil {
			continue
		}
		platform.ResolverVIPs = append(platform.ResolverVIPs, *rv)
		if !slices.Contains(slices.Concat(platform.Listen...), rv.Address) {
			rvCarrier = append(rvCarrier, rv.Address)
		}
		if !slices.Contains(platform.Open, rv.Address) {
			open(rv.Address)
		}
	}
	if len(rvCarrier) > 0 {
		platform.Listen = append(platform.Listen, rvCarrier)
	}
	// Hosts behind a downstream router are numbered from the segment's delegation pool.
	for _, e := range d.DHCP6 {
		if _, _, _, ok := r.servedV6(e.Segment); ok && slices.Contains(d.DNS.Segments, e.Segment) && e.PrefixDelegation != nil && e.PrefixDelegation.Prefix != "" {
			allow(e.PrefixDelegation.Prefix)
		}
	}
	if d.DNS.Mode == DNSForward {
		for i, u := range d.DNS.Upstreams {
			if u.Protocol == UpstreamODoH {
				platform.Upstreams = append(platform.Upstreams, pfblockerng.Upstream{Host: u.TLSName, Relay: u.Relay})
				continue
			}
			at, err := UpstreamAddress(u.Address, u.Protocol)
			if err != nil {
				continue // a save refuses it
			}
			at = netip.AddrPortFrom(at.Addr().Unmap(), at.Port())
			// A save refuses the segment's first address. The one served instead is refused here, as a saved configuration has to load.
			if at.Port() == pfblockerng.DNSPort && slices.Contains(slices.Concat(platform.Listen...), at.Addr().String()) {
				r.find("error", "APPLY_UNSUPPORTED", fmt.Sprintf("/dns/upstreams/%d/address", i), msg.New(servicesDnsUpstreamSelf).With(map[string]any{"address": at.Addr().String()}))
			}
			upstream := pfblockerng.Upstream{Address: at.String()}
			if u.Protocol.Encrypted() {
				upstream.Host = u.TLSName
			}
			platform.Upstreams = append(platform.Upstreams, upstream)
		}
	} else {
		r.recursion(names)
	}
	r.policyRefs(&platform)
	r.result.Files = append(r.result.Files, File{Path: pfblockerng.PlatformFile, Mode: "0640", Owner: "root:pfb-core",
		Content: string(platform.Document()), Sources: []string{"/dhcp", "/dhcp6", "/dns", "/pfblockerng", "/aliases", "/schedules"}})

	r.dnsCertificate()

	// The firewall resolves through the DNS service; links stop taking servers from DHCP.
	resolve := []string{"DNS=127.0.0.1 ::1"}
	if len(d.DNS.SearchDomains) > 0 {
		resolve = append(resolve, "Domains="+strings.Join(d.DNS.SearchDomains, " "))
	}
	r.file(resolvedPath, "0644", ini(section{"Resolve", resolve}), []string{"/dns"})
}

// recursion renders the resolver that pfB-DNS asks in recursive mode, with the static leases' names.
func (r *renderer) recursion(names []pfblockerng.Name) {
	// pfB-DNS answers the clients and asks Unbound, with a header that names the client, whom Unbound judges too: pfB-DNS has
	// done that already, and nothing else reaches this address.
	backend := fmt.Sprintf("%s@%d", pfblockerng.UnboundAddress, pfblockerng.UnboundProxyPort)
	lines := []string{"server:", "\tinterface: " + backend, fmt.Sprintf("\tproxy-protocol-port: %d", pfblockerng.UnboundProxyPort),
		"\tinterface-action: " + backend + " allow", fmt.Sprintf("\tlocal-zone: %q static", r.d.DNS.LocalDomain+".")}
	for _, n := range names {
		record, fqdn := "A", n.Hostname+"."+n.Domain+"."
		if strings.Contains(n.Address, ":") {
			record = "AAAA"
		}
		lines = append(lines, fmt.Sprintf("\tlocal-data: %q", fqdn+" 3600 IN "+record+" "+n.Address), fmt.Sprintf("\tlocal-data-ptr: %q", n.Address+" 3600 "+fqdn))
	}
	// IPv6 that leads nowhere would delay names, or fail them for a minute when a DNSSEC key is asked for over it
	// (#791). The realizer knows recursive mode by this line, and there has Unbound leave IPv6 name servers alone
	// while the box has no route for them.
	lines = append(lines, "\tprefer-ip4: yes")
	r.file(unboundPath, "0644", strings.Join(lines, "\n")+"\n", []string{"/dhcp", "/dns"})
}

// subnetID is the served segment's Kea subnet ID. Kea's leases name their subnet by it, so it must not change
// when other entries come or go; it is derived from the segment's identity.
// Two segments hashing alike take the next free ID in declaration order, recorded in used.
func subnetID(segment string, used map[uint32]bool) uint32 {
	h := fnv.New32a()
	h.Write([]byte(segment))
	id := h.Sum32()%4294967294 + 1 // Kea's range is 1 to 4294967294
	for used[id] {
		id = id%4294967294 + 1
	}
	if used != nil {
		used[id] = true
	}
	return id
}

// delegated6 is a usable delegated segment's interface, its uplink's interface and its subnet ID.
func (r *renderer) delegated6(id string) (name, uplink, subnetID string, ok bool) {
	for _, s := range r.d.Segments {
		if s.ID != id || !r.usable[s.Link] || s.Addressing.IPv6.Mode != IPv6Delegated {
			continue
		}
		for _, up := range r.d.Segments {
			if up.ID == s.Addressing.IPv6.From && r.usable[up.Link] {
				return r.name[s.Link], r.name[up.Link], s.Addressing.IPv6.SubnetID, true
			}
		}
	}
	return "", "", "", false
}

// delegatedFit reports the delegated segments and pools the prefix each WAN last received has no room for.
// They are applied, and served once a prefix with room arrives; nothing is judged before a prefix is seen.
func (r *renderer) delegatedFit() {
	current := func(uplink string) (netip.Prefix, bool) {
		w, ok := r.In.Facts.Delegated.WANs[uplink]
		if !ok || w.Current == nil {
			return netip.Prefix{}, false
		}
		return w.Current.Prefix, true
	}
	for i, s := range r.d.Segments {
		if s.Addressing.IPv6.Mode != IPv6Delegated {
			continue
		}
		_, uplink, subnetHex, ok := r.delegated6(s.ID)
		base, seen := current(uplink)
		n, _ := strconv.ParseUint(subnetHex, 16, 16)
		if _, fits := delegation.Place(base, n, 64); ok && seen && !fits {
			r.find("warning", "DELEGATED_PREFIX_TOO_SHORT", fmt.Sprintf("/segments/%d/addressing/ipv6/subnetId", i), msg.New(servicesDelegatedSubnetTooShort).With(map[string]any{"prefix": base.String()}))
		}
	}
	for i, e := range r.d.DHCP6 {
		_, uplink, subnetHex, ok := r.delegated6(e.Segment)
		base, seen := current(uplink)
		if pd := e.PrefixDelegation; ok && seen && pd != nil {
			lan, _ := strconv.ParseUint(subnetHex, 16, 16)
			n, _ := strconv.ParseUint(pd.SubnetID, 16, 16)
			_, lanFits := delegation.Place(base, lan, 64)
			path := fmt.Sprintf("/dhcp6/%d/prefixDelegation", i)
			if _, fits := delegation.Place(base, n, pd.Length); !lanFits {
				// A pool is served only with its segment's subnet.
				r.find("warning", "DELEGATED_PREFIX_TOO_SHORT", path, msg.New(servicesDelegatedPoolSegmentTooShort).With(map[string]any{"prefix": base.String()}))
			} else if !fits {
				r.find("warning", "DELEGATED_PREFIX_TOO_SHORT", path, msg.New(servicesDelegatedPoolTooShort).With(map[string]any{"prefix": base.String()}))
			}
		}
	}
}

// served6 is a usable segment's interface and the /64 DHCPv6 serves: its first static one that is not link-local.
func (r *renderer) served6(id string) (string, netip.Prefix, bool) {
	for _, s := range r.d.Segments {
		if s.ID != id || !r.usable[s.Link] || s.Addressing.IPv6.Mode != IPv6Static {
			continue
		}
		for _, raw := range s.Addressing.IPv6.Addresses {
			if p, err := netip.ParsePrefix(raw); err == nil && p.Addr().Is6() && !p.Addr().IsLinkLocalUnicast() && p.Bits() == 64 {
				return r.name[s.Link], p, true
			}
		}
	}
	return "", netip.Prefix{}, false
}

// dhcp6 renders Kea's DHCPv6 configuration and returns the static lease names the DNS service publishes.
func (r *renderer) dhcp6(dnsServes func(string) bool, register bool) (names []pfblockerng.Name) {
	d := r.d
	if len(d.DHCP6) == 0 {
		return nil
	}
	_, vip6, vipOnly := r.resolverVIPs()
	if !r.In.Facts.Kea6Tool || r.In.Facts.KeaHooks == "" {
		r.find("error", "TOOL_MISSING", "/dhcp6", msg.New(servicesKea6Missing))
	}
	var interfaces []string
	subnets := []map[string]any{}
	var delegated []delegation.TemplateSubnet
	ids := map[uint32]bool{}
	for i, e := range d.DHCP6 {
		name, own, ok := r.served6(e.Segment)
		name6, uplink, subnetHex, isDelegated := r.delegated6(e.Segment)
		if !ok && !isDelegated {
			continue
		}
		if isDelegated {
			name = name6
		}
		if len(e.Ranges) > 0 {
			if mode := r.raMode(e.Segment); mode != RAManaged && mode != RAAssisted {
				r.find("warning", "DHCP6_UNANNOUNCED", fmt.Sprintf("/dhcp6/%d", i), msg.New(servicesDhcp6Unannounced))
			}
		}
		interfaces = append(interfaces, name)
		servers := e.DNSServers
		var dnrInsts []string
		if len(servers) == 0 && dnsServes(e.Segment) {
			segAddr := ""
			if _, stable, _, ok := r.servedV6(e.Segment); ok {
				segAddr = stable.Addr().String()
			}
			switch {
			case vip6 != nil && (vipOnly || segAddr == ""):
				servers = []string{vip6.Address}
			case vip6 != nil:
				servers = []string{vip6.Address, segAddr}
			case !vipOnly && segAddr != "":
				servers = []string{segAddr}
			}
			if !hasCustomDHCPOption(e.Options, dhcp6OptionDNR) {
				switch {
				case vip6 != nil && vip6.Auto:
					dnrInsts = r.dnrInstancesWithDoHPort(pfblockerng.DNSHTTPSPort, vip6.Address)
				case vip6 != nil && vipOnly:
					dnrInsts = r.dnrInstances(vip6.Address)
				case vip6 != nil:
					dnrInsts = r.dnrInstances(vip6.Address, segAddr)
				case !vipOnly:
					dnrInsts = r.dnrInstances(segAddr)
				}
			}
		}
		options := []map[string]any{} // Kea refuses null
		if len(servers) > 0 {
			options = append(options, map[string]any{"name": "dns-servers", "data": strings.Join(servers, ", ")})
		}
		if len(dnrInsts) > 0 {
			// Kea's Option6Dnr parses one instance per option-data entry and Dhcpv6Srv sends one option per code.
			options = append(options, map[string]any{"name": "v6-dnr", "data": dnrInsts[0]})
		}
		domain := ""
		if d.DNS != nil {
			domain = d.DNS.LocalDomain
		}
		switch {
		case len(e.DomainSearch) > 0:
			options = append(options, map[string]any{"name": "domain-search", "data": strings.Join(e.DomainSearch, ", ")})
		case d.DNS != nil:
			options = append(options, map[string]any{"name": "domain-search", "data": strings.Join(append([]string{domain}, d.DNS.SearchDomains...), ", ")})
		}
		if len(e.NTPServers) > 0 {
			options = append(options, map[string]any{"name": "sntp-servers", "data": strings.Join(e.NTPServers, ", ")})
		}
		options = append(options, customDHCPOptions(e.Options)...)
		pools := []map[string]any{}
		for _, rg := range e.Ranges {
			pools = append(pools, map[string]any{"pool": rg.First + " - " + rg.Last})
		}
		if isDelegated {
			sub := delegation.TemplateSubnet{
				ID: subnetID(e.Segment, ids), Interface: name, Uplink: uplink, SubnetID: subnetHex, Ranges: []delegation.TemplateRange{},
				Reservations: []delegation.TemplateReservation{}, Valid: e.LeaseTime, Preferred: e.LeaseTime * 5 / 8, Options: options,
				// names: the DNS service serves the segment, so the lease sync publishes its static names.
				UserContext: map[string]any{"andaru": map[string]any{"segment": e.Segment, "domain": domain, "register": register && dnsServes(e.Segment), "names": dnsServes(e.Segment)}},
			}
			for _, rg := range e.Ranges {
				sub.Ranges = append(sub.Ranges, delegation.TemplateRange{First: rg.First, Last: rg.Last})
			}
			for _, l := range e.StaticLeases {
				sub.Reservations = append(sub.Reservations, delegation.TemplateReservation{DUID: l.DUID, Address: l.Address, PrefixID: l.PrefixID, Hostname: l.Hostname})
			}
			if pd := e.PrefixDelegation; pd != nil {
				sub.Pool = &delegation.TemplatePool{SubnetID: pd.SubnetID, Length: pd.Length, DelegatedLength: pd.DelegatedLength}
			}
			delegated = append(delegated, sub)
			continue
		}
		var pdPools []map[string]any
		if pd := e.PrefixDelegation; pd != nil {
			pool, _ := netip.ParsePrefix(pd.Prefix)
			entry := map[string]any{"prefix": pool.Addr().String(), "prefix-len": pool.Bits(), "delegated-len": pd.DelegatedLength}
			if x, err := netip.ParsePrefix(pd.ExcludedPrefix); err == nil {
				entry["excluded-prefix"], entry["excluded-prefix-len"] = x.Addr().String(), x.Bits()
			}
			pdPools = append(pdPools, entry)
		}
		reservations := []map[string]any{}
		for _, l := range e.StaticLeases {
			res := map[string]any{"duid": l.DUID}
			if l.Address != "" {
				res["ip-addresses"] = []string{l.Address}
			}
			if l.Prefix != "" {
				res["prefixes"] = []string{l.Prefix}
			}
			if l.Hostname != "" {
				res["hostname"] = l.Hostname
				if l.Address != "" && dnsServes(e.Segment) {
					names = append(names, pfblockerng.Name{Hostname: l.Hostname, Domain: domain, Address: l.Address})
				}
			}
			reservations = append(reservations, res)
		}
		subnet := map[string]any{
			"id": subnetID(e.Segment, ids), "subnet": own.Masked().String(), "interface": name, "pools": pools, "reservations": reservations,
			// Kea's default ratio: the preferred lifetime is five-eighths of the valid one.
			"valid-lifetime": e.LeaseTime, "preferred-lifetime": e.LeaseTime * 5 / 8, "option-data": options,
			"user-context": map[string]any{"andaru": map[string]any{"segment": e.Segment, "domain": domain, "register": register && dnsServes(e.Segment)}},
		}
		if pdPools != nil {
			subnet["pd-pools"] = pdPools
		}
		subnets = append(subnets, subnet)
	}
	if len(subnets) == 0 && len(delegated) == 0 {
		return names
	}
	if len(delegated) > 0 {
		raw, _ := json.MarshalIndent(delegation.Template{Subnets: delegated}, "", "  ")
		r.file(kea6TemplatePath, "0644", string(raw)+"\n", []string{"/dhcp6"})
	}
	kea := map[string]any{"Dhcp6": map[string]any{
		// Kea never listens on an interface that was down when it started, unless it retries.
		"interfaces-config": map[string]any{"interfaces": interfaces, "service-sockets-max-retries": 30, "service-sockets-retry-wait-time": 2000},
		"control-socket":    map[string]any{"socket-type": "unix", "socket-name": "/var/run/kea/kea6-ctrl-socket"},
		"lease-database":    map[string]any{"type": "memfile", "persist": true, "lfc-interval": 3600},
		"hooks-libraries": []map[string]any{
			{"library": r.In.Facts.KeaHooks + "/libdhcp_lease_cmds.so"},
			{"library": r.In.Facts.KeaHooks + "/libdhcp_run_script.so", "parameters": map[string]any{"name": "/usr/share/kea/scripts/andaru-lease-event", "sync": false}},
		},
		"subnet6": subnets,
	}}
	raw, _ := json.MarshalIndent(kea, "", "  ")
	r.file(kea6Path, "0644", string(raw)+"\n", []string{"/dhcp6"})
	return names
}

// raMode is a segment's router advertisement mode.
func (r *renderer) raMode(id string) RAMode {
	for _, s := range r.d.Segments {
		if s.ID == id {
			return s.Addressing.IPv6.RA.mode()
		}
	}
	return RADisabled
}

func hasCustomDHCPOption(opts []dhcpOption, code int) bool {
	return slices.ContainsFunc(opts, func(opt dhcpOption) bool { return opt.Code == code })
}

func customDHCPOptions(opts []dhcpOption) []map[string]any {
	var out []map[string]any
	for _, opt := range opts {
		entry := map[string]any{
			"code":       opt.Code,
			"csv-format": false,
			"data":       encodeDHCPOptionHex(opt),
		}
		if opt.AlwaysSend {
			entry["always-send"] = true
		}
		out = append(out, entry)
	}
	return out
}

func encodeDHCPOptionHex(opt dhcpOption) string {
	switch opt.Type {
	case "string":
		return hex.EncodeToString([]byte(opt.Data))
	case "ip":
		var b []byte
		for part := range strings.SplitSeq(opt.Data, ",") {
			if a, err := netip.ParseAddr(strings.TrimSpace(part)); err == nil {
				b = append(b, a.AsSlice()...)
			}
		}
		return hex.EncodeToString(b)
	case "uint8":
		v, _ := strconv.ParseUint(opt.Data, 10, 8)
		return fmt.Sprintf("%02x", v)
	case "uint16":
		v, _ := strconv.ParseUint(opt.Data, 10, 16)
		return fmt.Sprintf("%04x", v)
	case "uint32":
		v, _ := strconv.ParseUint(opt.Data, 10, 32)
		return fmt.Sprintf("%08x", v)
	case "boolean":
		if opt.Data == "true" {
			return "01"
		}
		return "00"
	case "hex":
		return strings.ToLower(strings.ReplaceAll(opt.Data, ":", ""))
	}
	return ""
}
