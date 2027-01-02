package config

import (
	"cmp"
	"crypto/x509"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/andaru-project/andaru/internal/msg"
	"github.com/andaru-project/andaru/internal/pfblockerng"
	"github.com/andaru-project/andaru/internal/render"
)

// Message keys of the DHCP and DNS services.
const (
	dhcp6DelegatedLengthRange     msg.Key = "config.dhcp6.delegatedLengthRange"
	dhcp6DuidInvalid              msg.Key = "config.dhcp6.duidInvalid"
	dhcp6DuidTaken                msg.Key = "config.dhcp6.duidTaken"
	dhcp6ExcludedPrefixInvalid    msg.Key = "config.dhcp6.excludedPrefixInvalid"
	dhcp6HostnameTaken            msg.Key = "config.dhcp6.hostnameTaken"
	dhcp6LeaseAddressOutside      msg.Key = "config.dhcp6.leaseAddressOutside"
	dhcp6LeaseEmpty               msg.Key = "config.dhcp6.leaseEmpty"
	dhcp6LeaseInRange             msg.Key = "config.dhcp6.leaseInRange"
	dhcp6LeasePrefixLength        msg.Key = "config.dhcp6.leasePrefixLength"
	dhcp6LeasePrefixOutsidePool   msg.Key = "config.dhcp6.leasePrefixOutsidePool"
	dhcp6LeasePrefixRequired      msg.Key = "config.dhcp6.leasePrefixRequired"
	dhcp6LeasePrefixTaken         msg.Key = "config.dhcp6.leasePrefixTaken"
	dhcp6PoolHoldsVirtual         msg.Key = "config.dhcp6.poolHoldsVirtual"
	dhcp6PoolLiteralPrefix        msg.Key = "config.dhcp6.poolLiteralPrefix"
	dhcp6PoolOverlapsPool         msg.Key = "config.dhcp6.poolOverlapsPool"
	dhcp6PoolOverlapsSegment      msg.Key = "config.dhcp6.poolOverlapsSegment"
	dhcp6PoolPrefixInvalid        msg.Key = "config.dhcp6.poolPrefixInvalid"
	dhcp6PoolPrefixScope          msg.Key = "config.dhcp6.poolPrefixScope"
	dhcp6RangeAddresses           msg.Key = "config.dhcp6.rangeAddresses"
	dhcp6SegmentInvalid           msg.Key = "config.dhcp6.segmentInvalid"
	dhcp6SegmentServed            msg.Key = "config.dhcp6.segmentServed"
	dhcp6UnicastNotLinkLocal      msg.Key = "config.dhcp6.unicastNotLinkLocal"
	dhcpBootFileNameInvalid       msg.Key = "config.dhcp.bootFileNameInvalid"
	dhcpDnsServerInvalid          msg.Key = "config.dhcp.dnsServerInvalid"
	dhcpDomainNameInvalid         msg.Key = "config.dhcp.domainNameInvalid"
	dhcpGatewayInRange            msg.Key = "config.dhcp.gatewayInRange"
	dhcpGatewayInvalid            msg.Key = "config.dhcp.gatewayInvalid"
	dhcpHostnameInvalid           msg.Key = "config.dhcp.hostnameInvalid"
	dhcpHostnameTaken             msg.Key = "config.dhcp.hostnameTaken"
	dhcpLeaseAddressOutside       msg.Key = "config.dhcp.leaseAddressOutside"
	dhcpLeaseAddressTaken         msg.Key = "config.dhcp.leaseAddressTaken"
	dhcpLeaseIsNetwork            msg.Key = "config.dhcp.leaseIsNetwork"
	dhcpLeaseIsOwn                msg.Key = "config.dhcp.leaseIsOwn"
	dhcpLeaseTimeRange            msg.Key = "config.dhcp.leaseTimeRange"
	dhcpMacInvalid                msg.Key = "config.dhcp.macInvalid"
	dhcpMacTaken                  msg.Key = "config.dhcp.macTaken"
	dhcpOptionBooleanInvalid      msg.Key = "config.dhcpOption.booleanInvalid"
	dhcpOptionCodeDuplicate       msg.Key = "config.dhcpOption.codeDuplicate"
	dhcpOptionCodeRange           msg.Key = "config.dhcpOption.codeRange"
	dhcpOptionCodeReserved        msg.Key = "config.dhcpOption.codeReserved"
	dhcpOptionHexInvalid          msg.Key = "config.dhcpOption.hexInvalid"
	dhcpOptionHexTooLong          msg.Key = "config.dhcpOption.hexTooLong"
	dhcpOptionIntegerRange        msg.Key = "config.dhcpOption.integerRange"
	dhcpOptionIpv4ListInvalid     msg.Key = "config.dhcpOption.ipv4ListInvalid"
	dhcpOptionIpv6ListInvalid     msg.Key = "config.dhcpOption.ipv6ListInvalid"
	dhcpOptionTextInvalid         msg.Key = "config.dhcpOption.textInvalid"
	dhcpRangeAddresses            msg.Key = "config.dhcp.rangeAddresses"
	dhcpRangeHoldsNetwork         msg.Key = "config.dhcp.rangeHoldsNetwork"
	dhcpRangeHoldsOwn             msg.Key = "config.dhcp.rangeHoldsOwn"
	dhcpOutsideServed             msg.Key = "config.dhcp.outsideServed"
	dhcpRangeOverlaps             msg.Key = "config.dhcp.rangeOverlaps"
	dhcpRangeReversed             msg.Key = "config.dhcp.rangeReversed"
	dhcpSegmentInvalid            msg.Key = "config.dhcp.segmentInvalid"
	dhcpSegmentServed             msg.Key = "config.dhcp.segmentServed"
	dhcpUnicastIPv4               msg.Key = "config.dhcp.unicastIPv4"
	dnsForwardingNeedsUpstream    msg.Key = "config.dns.forwardingNeedsUpstream"
	dnsLocalDomainInvalid         msg.Key = "config.dns.localDomainInvalid"
	dnsRecursiveNoUpstream        msg.Key = "config.dns.recursiveNoUpstream"
	dnsSearchDomainInvalid        msg.Key = "config.dns.searchDomainInvalid"
	dnsSegmentInvalid             msg.Key = "config.dns.segmentInvalid"
	dnsSegmentServersMove         msg.Key = "config.dns.segmentServersMove"
	dnsTlsNameRequired            msg.Key = "config.dns.tlsNameRequired"
	dnsEncryptedDnrNoTransport    msg.Key = "config.dns.encryptedDnrNoTransport"
	dnsEncryptedName              msg.Key = "config.dns.encryptedName"
	dnsEncryptedNoCertificate     msg.Key = "config.dns.encryptedNoCertificate"
	dnsResolverVipAddressInvalid  msg.Key = "config.dns.resolverVipAddressInvalid"
	dnsResolverVipFamilyMismatch  msg.Key = "config.dns.resolverVipFamilyMismatch"
	dnsResolverVipOnlyNeedsVip    msg.Key = "config.dns.resolverVipOnlyNeedsVip"
	dnsResolverVipUnexpectedField msg.Key = "config.dns.resolverVipUnexpectedField"
	dnsCertificateEnded           msg.Key = "config.dns.certificateEnded"
	dnsCertificateNotServer       msg.Key = "config.dns.certificateNotServer"
	dnsCertificateOtherName       msg.Key = "config.dns.certificateOtherName"
	dnsUpstreamAddressInvalid     msg.Key = "config.dns.upstreamAddressInvalid"
	dnsUpstreamProtocolMixed      msg.Key = "config.dns.upstreamProtocolMixed"
	dnsUpstreamODoHHost           msg.Key = "config.dns.upstreamODoHHost"
	dnsUpstreamODoHRelay          msg.Key = "config.dns.upstreamODoHRelay"
	dnsUpstreamODoHAddress        msg.Key = "config.dns.upstreamODoHAddress"
	dnsUpstreamRelayOnlyODoH      msg.Key = "config.dns.upstreamRelayOnlyODoH"
	dnsUpstreamResolvedLoop       msg.Key = "config.dns.upstreamResolvedLoop"
	dnsUpstreamSelf               msg.Key = "config.dns.upstreamSelf"
	objectDuplicateId             msg.Key = "config.object.duplicateId"
	objectNameExists              msg.Key = "config.object.nameExists"
	objectSegmentListedTwice      msg.Key = "config.object.segmentListedTwice"
)

// dnsLabel is one name label: what a static lease's hostname may be and what a lease name is cut to.
var dnsLabel = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?$`)

var (
	dhcpHexPlain = regexp.MustCompile(`^([0-9A-Fa-f]{2})+$`)
	dhcpHexColon = regexp.MustCompile(`^[0-9A-Fa-f]{2}(:[0-9A-Fa-f]{2})*$`)
)

// servedPrefix is a segment's first static IPv4 address with its prefix; ok is false for any other segment.
func servedPrefix(d *declaration, id string) (netip.Prefix, bool) {
	all := ownAddresses(d, id)
	if len(all) == 0 {
		return netip.Prefix{}, false
	}
	return all[0], true
}

// servedV6 is a static or delegated segment's first static IPv6 address that is not link-local: the stable
// address the DNS service listens on, whatever prefix the upstream delegates.
func servedV6(d *declaration, id string) (netip.Prefix, bool) {
	i := slices.IndexFunc(d.Segments, func(s segment) bool { return s.ID == id })
	if i < 0 || (d.Segments[i].Addressing.IPv6.Mode != render.IPv6Static && d.Segments[i].Addressing.IPv6.Mode != render.IPv6Delegated) {
		return netip.Prefix{}, false
	}
	for _, raw := range d.Segments[i].Addressing.IPv6.Addresses {
		if p, e := netip.ParsePrefix(raw); e == nil && p.Addr().Is6() && !p.Addr().IsLinkLocalUnicast() {
			return p, true
		}
	}
	return netip.Prefix{}, false
}

// outsideServed refuses value, an address or a range of the DHCP server called name, as outside the network it serves: that
// of the segment's first address DHCP can serve. It names both, for a user who changed that address and not the server.
func outsideServed(value, name string, subnet netip.Prefix) *msg.Error {
	return msg.New(dhcpOutsideServed).With(map[string]any{"value": value, "name": name, "subnet": subnet.Masked().String()})
}

// ownAddresses are a static segment's IPv4 addresses, none of which DHCP may hand out.
func ownAddresses(d *declaration, id string) []netip.Prefix {
	i := slices.IndexFunc(d.Segments, func(s segment) bool { return s.ID == id })
	if i < 0 || d.Segments[i].Addressing.IPv4.Mode != render.IPv4Static {
		return nil
	}
	var out []netip.Prefix
	// In the order the user gave them: the first decides the served subnet.
	for _, raw := range d.Segments[i].Addressing.IPv4.Addresses {
		if p, e := netip.ParsePrefix(raw); e == nil && p.Addr().Is4() {
			out = append(out, p)
		}
	}
	return out
}

// validateServices checks the DHCP and DNS sections against each other and the topology.
func validateServices(d *declaration) []FieldError {
	var out []FieldError
	add := func(e FieldError) {
		if len(out) < 100 {
			out = append(out, e)
		}
	}
	bad := func(path string, m *msg.Error) {
		add(fieldError(path, m))
	}
	served := map[string]bool{}
	seen := map[string]bool{}
	// Static lease names share the local domain, so one name names one device across every segment.
	names := map[string]bool{}
	for i := range d.DHCP {
		e := &d.DHCP[i]
		p := fmt.Sprintf("/dhcp/%d", i)
		if seen[e.ID] {
			bad(p+"/id", msg.New(objectDuplicateId))
		}
		if invalidText(e.Name, true) {
			bad(p+"/name", msg.New(objectControlOrFormat))
		}
		if seen["name:"+e.Name] {
			bad(p+"/name", msg.New(objectNameExists))
		}
		seen[e.ID], seen["name:"+e.Name] = true, true
		own, ok := servedPrefix(d, e.Segment)
		switch {
		case !ok && !unbound(d, e.Segment):
			bad(p+"/segment", msg.New(dhcpSegmentInvalid))
			continue
		case served[e.Segment]:
			bad(p+"/segment", msg.New(dhcpSegmentServed))
		}
		served[e.Segment] = true
		subnet := own.Masked()
		// An unbound segment has no subnet on this node: what needs one is checked by the node that binds it.
		inSubnet := func(a netip.Addr) bool { return !ok || subnet.Contains(a) }
		mine := ownAddresses(d, e.Segment)
		holdsOwn := func(first, last netip.Addr) bool {
			return slices.ContainsFunc(mine, func(p netip.Prefix) bool { return !p.Addr().Less(first) && !last.Less(p.Addr()) })
		}
		edge := func(a netip.Addr) bool { return ok && subnetEdge(own, a) }
		if e.LeaseTime != 0 && (e.LeaseTime < 300 || e.LeaseTime > 604800) {
			bad(p+"/leaseTime", msg.New(dhcpLeaseTimeRange))
		}
		var taken []addressRange
		for j, r := range e.Ranges {
			rp := fmt.Sprintf("%s/ranges/%d", p, j)
			first, e1 := netip.ParseAddr(r.First)
			last, e2 := netip.ParseAddr(r.Last)
			switch {
			case e1 != nil || e2 != nil || !first.Is4() || !last.Is4():
				bad(rp, msg.New(dhcpRangeAddresses))
			case last.Less(first):
				bad(rp, msg.New(dhcpRangeReversed))
			case !inSubnet(first) || !inSubnet(last):
				bad(rp, outsideServed(r.First+"–"+r.Last, e.Name, subnet))
			case holdsOwn(first, last):
				bad(rp, msg.New(dhcpRangeHoldsOwn))
			case edge(first) || edge(last):
				bad(rp, msg.New(dhcpRangeHoldsNetwork))
			case slices.ContainsFunc(taken, func(t addressRange) bool { return !last.Less(t.first) && !t.last.Less(first) }):
				bad(rp, msg.New(dhcpRangeOverlaps))
			default:
				taken = append(taken, addressRange{first, last})
			}
		}
		for j, raw := range e.DNSServers {
			if a, err := netip.ParseAddr(raw); err != nil || !a.Is4() {
				bad(fmt.Sprintf("%s/dnsServers/%d", p, j), msg.New(dhcpDnsServerInvalid))
			}
		}
		if e.Gateway != "" {
			a, err := netip.ParseAddr(e.Gateway)
			switch {
			case err == nil && a.Is4() && !inSubnet(a):
				bad(p+"/gateway", outsideServed(e.Gateway, e.Name, subnet))
			case err != nil || !a.Is4() || edge(a):
				bad(p+"/gateway", msg.New(dhcpGatewayInvalid))
			case slices.ContainsFunc(taken, func(t addressRange) bool { return !a.Less(t.first) && !t.last.Less(a) }):
				bad(p+"/gateway", msg.New(dhcpGatewayInRange))
			}
		}
		if e.DomainName != "" && !searchDomain.MatchString(e.DomainName) {
			bad(p+"/domainName", msg.New(dhcpDomainNameInvalid))
		}
		for j, name := range e.DomainSearch {
			if !searchDomain.MatchString(name) {
				bad(fmt.Sprintf("%s/domainSearch/%d", p, j), msg.New(dnsSearchDomainInvalid))
			}
		}
		for j, raw := range e.NTPServers {
			if a, err := netip.ParseAddr(raw); err != nil || !validV4ServerAddr(a) {
				bad(fmt.Sprintf("%s/ntpServers/%d", p, j), msg.New(dhcpUnicastIPv4))
			}
		}
		if e.NextServer != "" {
			if a, err := netip.ParseAddr(e.NextServer); err != nil || !validV4ServerAddr(a) {
				bad(p+"/nextServer", msg.New(dhcpUnicastIPv4))
			}
		}
		if e.BootFileName != "" && (len(e.BootFileName) > 127 || !printableASCII(e.BootFileName)) {
			bad(p+"/bootFileName", msg.New(dhcpBootFileNameInvalid))
		}
		validateDHCPOptions(e.Options, false, p, bad)
		macs, addresses := map[string]bool{}, map[netip.Addr]bool{}
		for j, l := range e.StaticLeases {
			lp := fmt.Sprintf("%s/staticLeases/%d", p, j)
			if hw, err := net.ParseMAC(l.MAC); err != nil || len(hw) != 6 {
				bad(lp+"/mac", msg.New(dhcpMacInvalid))
			} else if macs[hw.String()] {
				bad(lp+"/mac", msg.New(dhcpMacTaken))
			} else {
				macs[hw.String()] = true
				e.StaticLeases[j].MAC = hw.String()
			}
			a, err := netip.ParseAddr(l.Address)
			switch {
			case err != nil || !a.Is4():
				bad(lp+"/address", msg.New(dhcpLeaseAddressOutside))
			case !inSubnet(a):
				bad(lp+"/address", outsideServed(l.Address, e.Name, subnet))
			case holdsOwn(a, a):
				bad(lp+"/address", msg.New(dhcpLeaseIsOwn))
			case edge(a):
				bad(lp+"/address", msg.New(dhcpLeaseIsNetwork))
			case addresses[a]:
				bad(lp+"/address", msg.New(dhcpLeaseAddressTaken))
			default:
				addresses[a] = true
			}
			if l.Hostname != "" && !dnsLabel.MatchString(l.Hostname) {
				bad(lp+"/hostname", msg.New(dhcpHostnameInvalid))
			} else if name := strings.ToLower(l.Hostname); name != "" && names[name] {
				bad(lp+"/hostname", msg.New(dhcpHostnameTaken))
			} else {
				names[name] = true
			}
		}
	}

	validateDHCP6(d, bad)
	validateVirtual(d, bad)
	validateChannels(d, bad)

	s := d.DNS
	if s == nil {
		return out
	}
	// The host's servers live in one place: the service's upstreams.
	for i, seg := range d.Segments {
		if seg.Addressing.DNS != nil {
			bad(fmt.Sprintf("/segments/%d/addressing/dns", i), msg.New(dnsSegmentServersMove))
		}
	}
	switch {
	case s.Mode == render.DNSForward && len(s.Upstreams) == 0:
		bad("/dns/upstreams", msg.New(dnsForwardingNeedsUpstream))
	case s.Mode == render.DNSRecursive && len(s.Upstreams) > 0:
		bad("/dns/upstreams", msg.New(dnsRecursiveNoUpstream))
	}
	for j, u := range s.Upstreams {
		up := fmt.Sprintf("/dns/upstreams/%d", j)
		if u.Protocol == render.UpstreamODoH {
			target := strings.TrimSuffix(u.TLSName, ".")
			if net.ParseIP(target) != nil || !searchDomain.MatchString(strings.ToLower(target)) {
				bad(up+"/tlsName", msg.New(dnsUpstreamODoHHost))
			}
			if !odohRelay(u.Relay) {
				bad(up+"/relay", msg.New(dnsUpstreamODoHRelay))
			}
			if u.Address != "" {
				bad(up+"/address", msg.New(dnsUpstreamODoHAddress))
			}
		} else {
			if u.Relay != "" {
				bad(up+"/relay", msg.New(dnsUpstreamRelayOnlyODoH))
			}
			at, err := render.UpstreamAddress(u.Address, u.Protocol)
			a, port := at.Addr(), at.Port()
			// A zone could carry any text into the rendered file, and an upstream needs none.
			if err != nil || a.Zone() != "" {
				bad(up+"/address", msg.New(dnsUpstreamAddressInvalid))
			} else if port == pfblockerng.DNSPort && resolvedListens(a.Unmap()) {
				bad(up+"/address", msg.New(dnsUpstreamResolvedLoop))
			} else if s.serves(int(port)) && listensOn(d, a.Unmap()) {
				bad(up+"/address", msg.New(dnsUpstreamSelf))
			}
			if u.Protocol.Encrypted() && !searchDomain.MatchString(u.TLSName) {
				bad(up+"/tlsName", msg.New(dnsTlsNameRequired))
			}
		}
		// Encryption is set for all of pfB-DNS's upstreams, not for each.
		if j > 0 && u.Protocol != s.Upstreams[0].Protocol {
			bad("/dns/upstreams", msg.New(dnsUpstreamProtocolMixed))
		}
	}
	for j, id := range s.Segments {
		if slices.Contains(s.Segments[:j], id) {
			bad(fmt.Sprintf("/dns/segments/%d", j), msg.New(objectSegmentListedTwice))
		} else if _, ok := servedPrefix(d, id); !ok && !unbound(d, id) {
			if _, ok := servedV6(d, id); !ok {
				bad(fmt.Sprintf("/dns/segments/%d", j), msg.New(dnsSegmentInvalid))
			}
		}
	}
	// A name label (up to 63 characters) and a dot go in front of it, within DNS's 253.
	if s.LocalDomain != "" && (!searchDomain.MatchString(s.LocalDomain) || len(s.LocalDomain) > 253-64) {
		bad("/dns/localDomain", msg.New(dnsLocalDomainInvalid))
	}
	for j, name := range s.SearchDomains {
		if !searchDomain.MatchString(name) {
			bad(fmt.Sprintf("/dns/searchDomains/%d", j), msg.New(dnsSearchDomainInvalid))
		}
	}
	validateResolverVIP(d, bad)
	validateEncryptedDNS(d, bad)
	return out
}

// normalizeResolverVIP canonicalizes auto-managed Resolver VIP addresses and omits an empty ResolverVIP section.
func normalizeResolverVIP(d *declaration) {
	rv := d.DNS.ResolverVIP
	if rv == nil {
		return
	}
	if rv.IPv4 == nil && rv.IPv6 == nil && !rv.VIPOnly {
		d.DNS.ResolverVIP = nil
		return
	}
	for _, fam := range []struct {
		cfg  *resolverVIPFamily
		isV6 bool
	}{{rv.IPv4, false}, {rv.IPv6, true}} {
		if fam.cfg == nil {
			continue
		}
		if fam.cfg.Mode == resolverVIPModeAuto {
			if fam.cfg.Address == "" {
				if addr, ok := autoResolverVIPAddr(d, fam.isV6); ok {
					fam.cfg.Address = addr.String()
				}
			} else if a, err := netip.ParseAddr(fam.cfg.Address); err == nil {
				fam.cfg.Address = a.Unmap().String()
			}
		}
	}
}

// autoResolverVIPAddr picks the first deterministic non-conflicting private address for an auto-managed Resolver VIP.
func autoResolverVIPAddr(d *declaration, isV6 bool) (netip.Addr, bool) {
	var subnets []netip.Prefix
	addPrefix := func(raw string) {
		if p, err := netip.ParsePrefix(raw); err == nil && p.Bits() > 0 {
			subnets = append(subnets, p)
		}
	}
	for _, s := range d.Segments {
		subnets = append(subnets, staticPrefixes(s)...)
	}
	for _, wg := range d.VPN.WireGuard {
		for _, raw := range wg.Addresses {
			addPrefix(raw)
		}
	}
	for _, ov := range d.VPN.OpenVPN {
		addPrefix(ov.TunnelNetwork4)
		addPrefix(ov.TunnelNetwork6)
	}
	for _, rt := range d.Routes {
		if rt.Enabled {
			addPrefix(rt.Destination)
		}
	}
	conflicts := func(a netip.Addr) bool {
		if slices.ContainsFunc(subnets, func(p netip.Prefix) bool { return p.Contains(a) }) {
			return true
		}
		return holdsVirtual(d, a)
	}
	if !isV6 {
		for _, raw := range []string{"10.255.255.53", "172.31.255.53", "192.168.255.53"} {
			if a := netip.MustParseAddr(raw); !conflicts(a) {
				return a, true
			}
		}
		for host := 54; host <= 254; host++ {
			if a := netip.AddrFrom4([4]byte{10, 255, 255, byte(host)}); !conflicts(a) {
				return a, true
			}
		}
		return netip.Addr{}, false
	}
	for host := uint16(1); host <= 255; host++ {
		b := [16]byte{0xfd, 0x00, 0x00, 0x53, 0x00, 0x53}
		b[14], b[15] = byte(host>>8), byte(host)
		if a := netip.AddrFrom16(b); !conflicts(a) {
			return a, true
		}
	}
	return netip.Addr{}, false
}

func validateResolverVIP(d *declaration, bad func(string, *msg.Error)) {
	rv := d.DNS.ResolverVIP
	if rv == nil {
		return
	}
	if rv.VIPOnly && rv.IPv4 == nil && rv.IPv6 == nil {
		bad("/dns/resolverVip/vipOnly", msg.New(dnsResolverVipOnlyNeedsVip))
	}
	var subnets []netip.Prefix
	for _, s := range d.Segments {
		subnets = append(subnets, staticPrefixes(s)...)
	}
	checkFamily := func(path string, f *resolverVIPFamily, isV6 bool) {
		if f == nil {
			return
		}
		switch f.Mode {
		case resolverVIPModeAuto:
			if f.VirtualAddressID != "" {
				bad(path+"/virtualAddressId", msg.New(dnsResolverVipUnexpectedField))
			}
			if f.Address == "" {
				if _, ok := autoResolverVIPAddr(d, isV6); !ok {
					bad(path+"/address", msg.New(dnsResolverVipAddressInvalid))
				}
				return // normalizeDeclaration allocates a non-conflicting default
			}
			a, err := netip.ParseAddr(f.Address)
			if err != nil || a.Zone() != "" || a.Is4In6() || !validUnicast(a) || a.IsLinkLocalUnicast() {
				bad(path+"/address", msg.New(dnsResolverVipAddressInvalid))
				return
			}
			if a.Is6() != isV6 {
				bad(path+"/address", msg.New(dnsResolverVipFamilyMismatch))
				return
			}
			if slices.ContainsFunc(subnets, func(s netip.Prefix) bool { return s.Contains(a) }) {
				bad(path+"/address", msg.New(virtualAddressOnSubnet))
			} else if holdsVirtual(d, a) {
				bad(path+"/address", msg.New(virtualAddressTaken))
			}
		case resolverVIPModeVIP:
			if f.Address != "" {
				bad(path+"/address", msg.New(dnsResolverVipUnexpectedField))
			}
			if f.VirtualAddressID == "" {
				bad(path+"/virtualAddressId", msg.New(virtualDnsMissing))
				return
			}
			i := slices.IndexFunc(d.VirtualAddresses, func(v virtualAddress) bool { return v.ID == f.VirtualAddressID })
			switch {
			case i < 0:
				bad(path+"/virtualAddressId", msg.New(virtualDnsMissing))
			case d.VirtualAddresses[i].proxied():
				bad(path+"/virtualAddressId", msg.New(virtualDnsProxyArp))
			case !d.VirtualAddresses[i].held():
				bad(path+"/virtualAddressId", msg.New(virtualDnsProxyNdp))
			default:
				x, ok := vipPrefix(d.VirtualAddresses[i])
				if !ok || !x.IsSingleIP() {
					bad(path+"/virtualAddressId", msg.New(virtualDnsBlock))
				} else if x.Addr().Is6() != isV6 {
					bad(path+"/virtualAddressId", msg.New(dnsResolverVipFamilyMismatch))
				}
			}
		}
	}
	checkFamily("/dns/resolverVip/ipv4", rv.IPv4, false)
	checkFamily("/dns/resolverVip/ipv6", rv.IPv6, true)
}

// port is the one of DNS over HTTPS.
func (e *encryptedDNS) port() int { return cmp.Or(e.DoHPort, pfblockerng.DoHListenPort) }

// on is whether one of the protocols is.
func (e *encryptedDNS) on() bool { return e != nil && (e.DoT || e.DoH || e.DoQ) }

func validateEncryptedDNS(d *declaration, bad func(string, *msg.Error)) {
	e := d.DNS.Encrypted
	if e == nil {
		return
	}
	if e.Certificate != "" && !slices.ContainsFunc(d.PKI.Certificates, func(c pkiCertificate) bool { return c.ID == e.Certificate }) {
		bad("/dns/encrypted/certificate", msg.New(objectCertificateUnknown))
	}
	if !e.on() {
		if e.DNR {
			bad("/dns/encrypted/dnr", msg.New(dnsEncryptedDnrNoTransport))
		}
		return
	}
	if e.Certificate == "" {
		bad("/dns/encrypted/certificate", msg.New(dnsEncryptedNoCertificate))
	}
	if !searchDomain.MatchString(e.Name) {
		bad("/dns/encrypted/name", msg.New(dnsEncryptedName))
	}
	listeners := hostListeners(d)
	if d.unboundBehindPfB() {
		listeners = append(listeners, unboundListeners()...)
	}
	for _, own := range d.DNS.encryptedListeners(d) {
		if i := slices.IndexFunc(listeners, func(l hostListener) bool { return l.what != own.what && l.meets(own) }); i >= 0 {
			bad("/dns/encrypted/"+encryptedFields[own.what], portTaken(listeners[i], own.protocol))
		}
	}
}

// The encrypted listeners' names, as portTaken shows them, and the field that each one's port is a matter of.
const (
	dotListener = "DNS over TLS"
	dohListener = "DNS over HTTPS"
	doqListener = "DNS over QUIC"
)

var encryptedFields = map[string]string{dotListener: "dot", dohListener: "dohPort", doqListener: "doq"}

func odohRelay(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.User != nil || u.ForceQuery || u.RawQuery != "" || u.Fragment != "" {
		return false
	}
	hostname := u.Hostname()
	host := strings.TrimSuffix(hostname, ".")
	ip, _ := netip.ParseAddr(host)
	if !validHost(host) || ip.Is6() != strings.HasPrefix(u.Host, "[") || (ip.IsValid() && host != hostname) {
		return false
	}
	if port := u.Port(); port != "" {
		n, err := strconv.ParseUint(port, 10, 16)
		return err == nil && n != 0
	}
	return true
}

// serves is whether the DNS service answers on port, plain or encrypted.
func (s *dnsService) serves(port int) bool {
	e := s.Encrypted
	hasAutoVIP := s.ResolverVIP != nil && ((s.ResolverVIP.IPv4 != nil && s.ResolverVIP.IPv4.Mode == resolverVIPModeAuto) || (s.ResolverVIP.IPv6 != nil && s.ResolverVIP.IPv6.Mode == resolverVIPModeAuto))
	return port == pfblockerng.DNSPort || e != nil && ((e.DoT || e.DoQ) && port == pfblockerng.DNSTLSPort || e.DoH && (port == e.port() || hasAutoVIP && port == pfblockerng.DNSHTTPSPort))
}

// encryptedListeners are the ports of DNS over TLS, HTTPS and QUIC, on the addresses that the DNS service has.
func (s *dnsService) encryptedListeners(d *declaration) []hostListener {
	if s == nil || !s.Encrypted.on() {
		return nil
	}
	vipOnly := s.ResolverVIP != nil && s.ResolverVIP.VIPOnly
	addrs := []netip.Addr{netip.AddrFrom4([4]byte{127, 0, 0, 1}), netip.IPv6Loopback()} // where pfB-DNS always listens
	var autoVIPAddrs []netip.Addr
	if !vipOnly {
		for _, seg := range d.Segments {
			if slices.Contains(s.Segments, seg.ID) {
				for _, p := range staticPrefixes(seg) {
					addrs = append(addrs, p.Addr())
				}
			}
		}
		for _, v := range d.VirtualAddresses {
			if p, ok := vipPrefix(v); ok && slices.Contains(s.VirtualAddresses, v.ID) {
				addrs = append(addrs, p.Addr())
			}
		}
	}
	if rv := s.ResolverVIP; rv != nil {
		for _, fam := range []struct {
			cfg  *resolverVIPFamily
			isV6 bool
		}{{rv.IPv4, false}, {rv.IPv6, true}} {
			if fam.cfg == nil {
				continue
			}
			switch fam.cfg.Mode {
			case resolverVIPModeAuto:
				if a, err := netip.ParseAddr(fam.cfg.Address); err == nil {
					autoVIPAddrs = append(autoVIPAddrs, a)
				} else if fam.cfg.Address == "" {
					if a, ok := autoResolverVIPAddr(d, fam.isV6); ok {
						autoVIPAddrs = append(autoVIPAddrs, a)
					}
				}
			case resolverVIPModeVIP:
				if i := slices.IndexFunc(d.VirtualAddresses, func(v virtualAddress) bool { return v.ID == fam.cfg.VirtualAddressID }); i >= 0 {
					if p, ok := vipPrefix(d.VirtualAddresses[i]); ok && p.IsSingleIP() {
						addrs = append(addrs, p.Addr())
					}
				}
			}
		}
	}
	allAddrs := append(slices.Clone(addrs), autoVIPAddrs...)
	var out []hostListener
	if s.Encrypted.DoT {
		out = append(out, hostListener{protocol: "tcp", port: pfblockerng.DNSTLSPort, what: dotListener, addrs: allAddrs})
	}
	if s.Encrypted.DoH {
		out = append(out, hostListener{protocol: "tcp", port: s.Encrypted.port(), what: dohListener, addrs: addrs})
		if len(autoVIPAddrs) > 0 {
			out = append(out, hostListener{protocol: "tcp", port: pfblockerng.DNSHTTPSPort, what: dohListener, addrs: autoVIPAddrs})
		}
	}
	if s.Encrypted.DoQ {
		out = append(out, hostListener{protocol: "udp", port: pfblockerng.DNSTLSPort, what: doqListener, addrs: allAddrs})
	}
	return out
}

// EncryptedDNSUnusable is why the DNS service of value, a saved configuration as RealizationInput has it, cannot serve its
// certificate at now. An apply is refused for it, not a save: a certificate ends by itself, and may be replaced.
func EncryptedDNSUnusable(value []byte, now time.Time) []FieldError {
	var d declaration
	if json.Unmarshal(value, &d) != nil || d.DNS == nil || !d.DNS.Encrypted.on() {
		return nil
	}
	for _, c := range d.PKI.Certificates {
		if c.ID != d.DNS.Encrypted.Certificate {
			continue
		}
		if m := DNSCertificateUnusable(c.CertPEM, d.DNS.Encrypted.Name, now); m != nil {
			return []FieldError{fieldError("/dns/encrypted/certificate", m)}
		}
	}
	return nil // the renderer refuses a certificate that is not there
}

// DNSCertificateUnusable is why the DNS service cannot serve certPEM as name at now, nil when it can.
func DNSCertificateUnusable(certPEM, name string, now time.Time) *msg.Error {
	c := parseCertificatePEM(certPEM)
	switch {
	case c == nil || c.VerifyHostname(name) != nil:
		return msg.New(dnsCertificateOtherName).With(map[string]any{"name": name})
	case len(c.ExtKeyUsage) > 0 && !slices.Contains(c.ExtKeyUsage, x509.ExtKeyUsageServerAuth) && !slices.Contains(c.ExtKeyUsage, x509.ExtKeyUsageAny):
		return msg.New(dnsCertificateNotServer)
	case now.After(c.NotAfter):
		return msg.New(dnsCertificateEnded).With(map[string]any{"date": c.NotAfter.UTC().Format(time.DateOnly)})
	}
	return nil
}

// servedV6Static is a static IPv6 segment's first /64 that is not link-local: the subnet DHCPv6 serves.
func servedV6Static(d *declaration, id string) (netip.Prefix, bool) {
	i := slices.IndexFunc(d.Segments, func(s segment) bool { return s.ID == id })
	if i < 0 || d.Segments[i].Addressing.IPv6.Mode != render.IPv6Static {
		return netip.Prefix{}, false
	}
	for _, raw := range d.Segments[i].Addressing.IPv6.Addresses {
		if p, e := netip.ParsePrefix(raw); e == nil && p.Addr().Is6() && !p.Addr().IsLinkLocalUnicast() && p.Bits() == 64 {
			return p, true
		}
	}
	return netip.Prefix{}, false
}

// validateDHCP6 checks the DHCPv6 entries. Names are unique per family: one device may carry its name in both.
func validateDHCP6(d *declaration, bad func(string, *msg.Error)) {
	served := map[string]bool{}
	seen := map[string]bool{}
	names := map[string]bool{}
	var pools []netip.Prefix
	var own []netip.Prefix
	wanPools := map[string][]netip.Prefix{}
	for _, s := range d.Segments {
		for _, raw := range s.Addressing.IPv6.Addresses {
			if p, e := netip.ParsePrefix(raw); e == nil && !p.Addr().IsLinkLocalUnicast() {
				own = append(own, p)
			}
		}
	}
	for i, e := range d.DHCP6 {
		p := fmt.Sprintf("/dhcp6/%d", i)
		if seen[e.ID] {
			bad(p+"/id", msg.New(objectDuplicateId))
		}
		if invalidText(e.Name, true) {
			bad(p+"/name", msg.New(objectControlOrFormat))
		}
		if seen["name:"+e.Name] {
			bad(p+"/name", msg.New(objectNameExists))
		}
		seen[e.ID], seen["name:"+e.Name] = true, true
		wan, delegated := delegatedFrom(d, e.Segment)
		if !delegated && unbound(d, e.Segment) && delegatedForm(e) {
			// Where it is bound, the segment's prefix is delegated, by a request this node does not know: the entry is
			// judged under the widest one, by the checks that hold whatever it is.
			wan, delegated = segment{identity: identity{ID: e.Segment}, Addressing: addressing{IPv6: ipv6{RequestPrefixLength: new(0)}}}, true
		}
		if delegated {
			if served[e.Segment] {
				bad(p+"/segment", msg.New(dhcp6SegmentServed))
			}
			served[e.Segment] = true
			validateDelegatedDHCP6(d, wan, e, p, names, wanPools, bad)
			continue
		}
		subnet, ok := servedV6Static(d, e.Segment)
		switch {
		case !ok && !unbound(d, e.Segment):
			bad(p+"/segment", msg.New(dhcp6SegmentInvalid))
			continue
		case served[e.Segment]:
			bad(p+"/segment", msg.New(dhcp6SegmentServed))
		}
		served[e.Segment] = true
		// An unbound segment has no subnet on this node: what needs one is checked by the node that binds it.
		inSubnet := func(a netip.Addr) bool { return !ok || subnet.Contains(a) }
		mine := slices.DeleteFunc(slices.Clone(own), func(o netip.Prefix) bool { return !ok || !subnet.Contains(o.Addr()) })
		holdsOwn := func(first, last netip.Addr) bool {
			return slices.ContainsFunc(mine, func(o netip.Prefix) bool { return !o.Addr().Less(first) && !last.Less(o.Addr()) })
		}
		if e.LeaseTime != 0 && (e.LeaseTime < 300 || e.LeaseTime > 604800) {
			bad(p+"/leaseTime", msg.New(dhcpLeaseTimeRange))
		}
		var taken []addressRange
		for j, r := range e.Ranges {
			rp := fmt.Sprintf("%s/ranges/%d", p, j)
			first, e1 := netip.ParseAddr(r.First)
			last, e2 := netip.ParseAddr(r.Last)
			switch {
			case e1 != nil || e2 != nil || !first.Is6() || !last.Is6() || first.Is4In6() || last.Is4In6() || first.Zone() != "" || last.Zone() != "":
				bad(rp, msg.New(dhcp6RangeAddresses))
			case last.Less(first):
				bad(rp, msg.New(dhcpRangeReversed))
			case !inSubnet(first) || !inSubnet(last):
				bad(rp, outsideServed(r.First+"–"+r.Last, e.Name, subnet))
			case holdsOwn(first, last):
				bad(rp, msg.New(dhcpRangeHoldsOwn))
			case slices.ContainsFunc(taken, func(t addressRange) bool { return !last.Less(t.first) && !t.last.Less(first) }):
				bad(rp, msg.New(dhcpRangeOverlaps))
			default:
				taken = append(taken, addressRange{first, last})
			}
		}
		for j, raw := range e.DNSServers {
			if a, err := netip.ParseAddr(raw); err != nil || !a.Is6() || a.Is4In6() || a.Zone() != "" || a.IsLinkLocalUnicast() || !validUnicast(a) {
				bad(fmt.Sprintf("%s/dnsServers/%d", p, j), msg.New(dhcp6UnicastNotLinkLocal))
			}
		}
		validateDHCP6Options(e.DomainSearch, e.NTPServers, e.Options, p, bad)
		var pool netip.Prefix
		if pd := e.PrefixDelegation; pd != nil {
			pp := p + "/prefixDelegation"
			if pd.SubnetID != "" || pd.Length != 0 {
				bad(pp, msg.New(dhcp6PoolLiteralPrefix))
			}
			v, err := netip.ParsePrefix(pd.Prefix)
			switch {
			case err != nil || !v.Addr().Is6() || v.Addr().Is4In6() || v != v.Masked() || v.Addr().IsLinkLocalUnicast():
				bad(pp+"/prefix", msg.New(dhcp6PoolPrefixInvalid))
			case !(netip.MustParsePrefix("fc00::/7").Contains(v.Addr()) && v.Bits() >= 16 || netip.MustParsePrefix("2000::/3").Contains(v.Addr()) && v.Bits() >= 32):
				// The pool's unreachable route covers it all, so a wide or foreign pool blackholes real destinations.
				bad(pp+"/prefix", msg.New(dhcp6PoolPrefixScope))
			case slices.ContainsFunc(own, func(o netip.Prefix) bool { return o.Overlaps(v) }):
				bad(pp+"/prefix", msg.New(dhcp6PoolOverlapsSegment))
			case slices.ContainsFunc(d.VirtualAddresses, func(o virtualAddress) bool {
				x, ok := vipPrefix(o)
				return ok && o.held() && !x.IsSingleIP() && x.Overlaps(v)
			}):
				// The held block's local route would take the delegated prefixes' traffic. Blocks only, a new form: a
				// saved single address inside a pool must still load.
				bad(pp+"/prefix", msg.New(dhcp6PoolHoldsVirtual))
			case slices.ContainsFunc(pools, v.Overlaps):
				bad(pp+"/prefix", msg.New(dhcp6PoolOverlapsPool))
			default:
				pool = v
				pools = append(pools, v)
			}
			if pd.DelegatedLength < 48 || pd.DelegatedLength > 64 || pool.IsValid() && pd.DelegatedLength <= pool.Bits() {
				bad(pp+"/delegatedLength", msg.New(dhcp6DelegatedLengthRange))
			}
			if pd.ExcludedPrefix != "" {
				// Kea applies it at the same place in every delegated prefix, so it is written inside the first one.
				x, err := netip.ParsePrefix(pd.ExcludedPrefix)
				first := netip.PrefixFrom(pool.Addr(), pd.DelegatedLength)
				if err != nil || !pool.IsValid() || !first.Contains(x.Addr()) || x.Bits() <= pd.DelegatedLength || x != x.Masked() {
					bad(pp+"/excludedPrefix", msg.New(dhcp6ExcludedPrefixInvalid))
				}
			}
		}
		duids, addresses, prefixes := map[string]bool{}, map[netip.Addr]bool{}, map[netip.Prefix]bool{}
		for j, l := range e.StaticLeases {
			lp := fmt.Sprintf("%s/staticLeases/%d", p, j)
			duid := strings.ToLower(l.DUID)
			switch {
			case !validDUID(duid):
				bad(lp+"/duid", msg.New(dhcp6DuidInvalid))
			case duids[duid]:
				bad(lp+"/duid", msg.New(dhcp6DuidTaken))
			default:
				duids[duid] = true
				e.StaticLeases[j].DUID = duid
			}
			if l.PrefixID != "" {
				bad(lp+"/prefixId", msg.New(dhcp6LeasePrefixRequired))
			}
			if l.Address == "" && l.Prefix == "" {
				bad(lp, msg.New(dhcp6LeaseEmpty))
			}
			if l.Address != "" {
				a, err := netip.ParseAddr(l.Address)
				switch {
				case err != nil || !a.Is6() || a.Is4In6() || a.Zone() != "":
					bad(lp+"/address", msg.New(dhcp6LeaseAddressOutside))
				case !inSubnet(a):
					bad(lp+"/address", outsideServed(l.Address, e.Name, subnet))
				case holdsOwn(a, a):
					bad(lp+"/address", msg.New(dhcpLeaseIsOwn))
				case slices.ContainsFunc(taken, func(t addressRange) bool { return !a.Less(t.first) && !t.last.Less(a) }):
					bad(lp+"/address", msg.New(dhcp6LeaseInRange))
				case addresses[a]:
					bad(lp+"/address", msg.New(dhcpLeaseAddressTaken))
				default:
					addresses[a] = true
				}
			}
			if l.Prefix != "" {
				v, err := netip.ParsePrefix(l.Prefix)
				switch {
				case err != nil || !pool.IsValid() || !pool.Contains(v.Addr()) || v != v.Masked():
					bad(lp+"/prefix", msg.New(dhcp6LeasePrefixOutsidePool))
				case v.Bits() != e.PrefixDelegation.DelegatedLength:
					bad(lp+"/prefix", msg.New(dhcp6LeasePrefixLength))
				case prefixes[v]:
					bad(lp+"/prefix", msg.New(dhcp6LeasePrefixTaken))
				default:
					prefixes[v] = true
				}
			}
			if l.Hostname != "" && !dnsLabel.MatchString(l.Hostname) {
				bad(lp+"/hostname", msg.New(dhcpHostnameInvalid))
			} else if name := strings.ToLower(l.Hostname); name != "" && names[name] {
				bad(lp+"/hostname", msg.New(dhcp6HostnameTaken))
			} else {
				names[name] = true
			}
		}
	}
}

// resolvedListens says whether a is one of systemd-resolved's loopback listeners (stub 127.0.0.53, proxy
// 127.0.0.54). With dns declared resolved asks the DNS service, so an upstream there would loop.
func resolvedListens(a netip.Addr) bool {
	return a == netip.AddrFrom4([4]byte{127, 0, 0, 53}) || a == netip.AddrFrom4([4]byte{127, 0, 0, 54})
}

// listensOn says whether the DNS service listens on a: 127.0.0.1 or ::1 (the only loopback addresses
// it has), a Resolver VIP, or (unless vipOnly) a served segment's address or a virtual address it names.
func listensOn(d *declaration, a netip.Addr) bool {
	if a == netip.AddrFrom4([4]byte{127, 0, 0, 1}) || a == netip.IPv6Loopback() || a.IsUnspecified() {
		return true
	}
	if rv := d.DNS.ResolverVIP; rv != nil {
		for _, fam := range []struct {
			cfg  *resolverVIPFamily
			isV6 bool
		}{{rv.IPv4, false}, {rv.IPv6, true}} {
			if fam.cfg == nil {
				continue
			}
			switch fam.cfg.Mode {
			case resolverVIPModeAuto:
				if addr, err := netip.ParseAddr(fam.cfg.Address); err == nil && addr.Unmap() == a {
					return true
				} else if fam.cfg.Address == "" {
					if addr, ok := autoResolverVIPAddr(d, fam.isV6); ok && addr == a {
						return true
					}
				}
			case resolverVIPModeVIP:
				if slices.ContainsFunc(d.VirtualAddresses, func(v virtualAddress) bool {
					x, ok := vipPrefix(v)
					return v.ID == fam.cfg.VirtualAddressID && ok && x.IsSingleIP() && x.Addr() == a
				}) {
					return true
				}
			}
		}
		if rv.VIPOnly {
			return false
		}
	}
	for _, id := range d.DNS.Segments {
		for _, served := range []func(*declaration, string) (netip.Prefix, bool){servedPrefix, servedV6} {
			if p, ok := served(d, id); ok && p.Addr() == a {
				return true
			}
		}
	}
	return slices.ContainsFunc(d.DNS.VirtualAddresses, func(id string) bool {
		// Validation runs before normalization: a listener may still be written as a /32 or /128.
		return slices.ContainsFunc(d.VirtualAddresses, func(v virtualAddress) bool {
			x, ok := vipPrefix(v)
			return v.ID == id && ok && x.IsSingleIP() && x.Addr() == a
		})
	})
}

func validV4ServerAddr(a netip.Addr) bool {
	return a.Is4() && !a.IsUnspecified() && !a.IsLoopback() && !a.IsMulticast() && a != netip.AddrFrom4([4]byte{255, 255, 255, 255})
}

func printableASCII(s string) bool {
	for i := range len(s) {
		if s[i] < 0x20 || s[i] > 0x7e {
			return false
		}
	}
	return true
}

func validateDHCP6Options(domainSearch, ntpServers []string, options []dhcpOption, p string, bad func(string, *msg.Error)) {
	for j, name := range domainSearch {
		if !searchDomain.MatchString(name) {
			bad(fmt.Sprintf("%s/domainSearch/%d", p, j), msg.New(dnsSearchDomainInvalid))
		}
	}
	for j, raw := range ntpServers {
		if a, err := netip.ParseAddr(raw); err != nil || !a.Is6() || a.Is4In6() || a.Zone() != "" || a.IsLinkLocalUnicast() || !validUnicast(a) {
			bad(fmt.Sprintf("%s/ntpServers/%d", p, j), msg.New(dhcp6UnicastNotLinkLocal))
		}
	}
	validateDHCPOptions(options, true, p, bad)
}

var (
	reservedDHCP4Codes = []int{1, 3, 6, 15, 42, 50, 51, 52, 53, 54, 55, 56, 57, 58, 59, 61, 67, 81, 82, 119}
	reservedDHCP6Codes = []int{1, 2, 3, 4, 5, 6, 7, 8, 9, 11, 12, 13, 14, 18, 19, 20, 23, 24, 25, 26, 31, 37, 38, 39, 79}
)

var uintOptionBits = map[string]int{"uint8": 8, "uint16": 16, "uint32": 32}

func validateDHCPOptions(options []dhcpOption, v6 bool, p string, bad func(string, *msg.Error)) {
	seen := map[int]bool{}
	maxCode := 254
	reserved := reservedDHCP4Codes
	if v6 {
		maxCode = 65535
		reserved = reservedDHCP6Codes
	}
	for j, opt := range options {
		op := fmt.Sprintf("%s/options/%d", p, j)
		switch {
		case opt.Code < 1 || opt.Code > maxCode:
			bad(op+"/code", msg.New(dhcpOptionCodeRange).With(map[string]any{"max": maxCode}))
		case slices.Contains(reserved, opt.Code):
			bad(op+"/code", msg.New(dhcpOptionCodeReserved))
		case seen[opt.Code]:
			bad(op+"/code", msg.New(dhcpOptionCodeDuplicate))
		default:
			seen[opt.Code] = true
		}
		switch opt.Type {
		case "string":
			if opt.Data == "" || invalidText(opt.Data, true) || len(opt.Data) > 255 {
				bad(op+"/data", msg.New(dhcpOptionTextInvalid))
			}
		case "ip":
			parts := strings.Split(opt.Data, ",")
			maxAddrs := 63
			if v6 {
				maxAddrs = 15
			}
			ok := len(parts) > 0 && len(parts) <= maxAddrs
			for _, part := range parts {
				a, err := netip.ParseAddr(strings.TrimSpace(part))
				if err != nil || a.Zone() != "" || (!v6 && !a.Is4()) || (v6 && (!a.Is6() || a.Is4In6())) {
					ok = false
					break
				}
			}
			if !ok {
				if v6 {
					bad(op+"/data", msg.New(dhcpOptionIpv6ListInvalid))
				} else {
					bad(op+"/data", msg.New(dhcpOptionIpv4ListInvalid))
				}
			}
		case "uint8", "uint16", "uint32":
			bits := uintOptionBits[opt.Type]
			if _, err := strconv.ParseUint(opt.Data, 10, bits); err != nil {
				bad(op+"/data", msg.New(dhcpOptionIntegerRange).With(map[string]any{"max": uint64(1)<<bits - 1}))
			}
		case "boolean":
			if opt.Data != "true" && opt.Data != "false" {
				bad(op+"/data", msg.New(dhcpOptionBooleanInvalid))
			}
		case "hex":
			if !dhcpHexPlain.MatchString(opt.Data) && !dhcpHexColon.MatchString(opt.Data) {
				bad(op+"/data", msg.New(dhcpOptionHexInvalid))
			} else if clean := strings.ReplaceAll(opt.Data, ":", ""); len(clean)/2 > 255 {
				bad(op+"/data", msg.New(dhcpOptionHexTooLong))
			}
		}
	}
}

// subnetEdge says whether a, in own's IPv4 subnet, is its network or broadcast address, which are never a host's. A
// /31 or /32 has neither.
func subnetEdge(own netip.Prefix, a netip.Addr) bool {
	b, n := a.As4(), own.Masked().Addr().As4()
	host := binary.BigEndian.Uint32(b[:]) - binary.BigEndian.Uint32(n[:])
	return own.Bits() <= 30 && (host == 0 || host == 1<<(32-own.Bits())-1)
}
