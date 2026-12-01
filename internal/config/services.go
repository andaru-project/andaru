package config

import (
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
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
	if i < 0 || (d.Segments[i].Addressing.IPv6.Mode != "static" && d.Segments[i].Addressing.IPv6.Mode != "delegated") {
		return netip.Prefix{}, false
	}
	for _, raw := range slices.Sorted(slices.Values(d.Segments[i].Addressing.IPv6.Addresses)) {
		if p, e := netip.ParsePrefix(raw); e == nil && p.Addr().Is6() && !p.Addr().IsLinkLocalUnicast() {
			return p, true
		}
	}
	return netip.Prefix{}, false
}

// ownAddresses are a static segment's IPv4 addresses, none of which DHCP may hand out.
func ownAddresses(d *declaration, id string) []netip.Prefix {
	i := slices.IndexFunc(d.Segments, func(s segment) bool { return s.ID == id })
	if i < 0 || d.Segments[i].Addressing.IPv4.Mode != "static" {
		return nil
	}
	var out []netip.Prefix
	// In the order the saved declaration keeps them, which decides the served subnet.
	for _, raw := range slices.Sorted(slices.Values(d.Segments[i].Addressing.IPv4.Addresses)) {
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
	bad := func(path, key, msg string, params map[string]any) {
		add(FieldError{Path: path, Message: msg, Key: key, Params: params})
	}
	served := map[string]bool{}
	seen := map[string]bool{}
	// Static lease names share the local domain, so one name names one device across every segment.
	names := map[string]bool{}
	for i := range d.DHCP {
		e := &d.DHCP[i]
		p := fmt.Sprintf("/dhcp/%d", i)
		if seen[e.ID] {
			bad(p+"/id", "config.object.duplicateId", "Duplicate object identity.", nil)
		}
		if invalidText(e.Name, true) {
			bad(p+"/name", "config.object.controlOrFormat", "Control or format characters are not allowed.", nil)
		}
		if seen["name:"+e.Name] {
			bad(p+"/name", "config.object.nameExists", "Name already exists in this collection.", nil)
		}
		seen[e.ID], seen["name:"+e.Name] = true, true
		own, ok := servedPrefix(d, e.Segment)
		switch {
		case !ok:
			bad(p+"/segment", "config.dhcp.segmentInvalid", "Expected an existing segment with a static IPv4 address.", nil)
			continue
		case served[e.Segment]:
			bad(p+"/segment", "config.dhcp.segmentServed", "This segment is already served by another DHCP entry.", nil)
		}
		served[e.Segment] = true
		subnet := own.Masked()
		mine := ownAddresses(d, e.Segment)
		holdsOwn := func(first, last netip.Addr) bool {
			return slices.ContainsFunc(mine, func(p netip.Prefix) bool { return !p.Addr().Less(first) && !last.Less(p.Addr()) })
		}
		// The subnet's own network and broadcast addresses are never a host's.
		edge := func(a netip.Addr) bool {
			b, n := a.As4(), subnet.Addr().As4()
			host := binary.BigEndian.Uint32(b[:]) - binary.BigEndian.Uint32(n[:])
			return own.Bits() <= 30 && (host == 0 || host == 1<<(32-own.Bits())-1)
		}
		if e.LeaseTime != 0 && (e.LeaseTime < 300 || e.LeaseTime > 604800) {
			bad(p+"/leaseTime", "config.dhcp.leaseTimeRange", "Expected 300 to 604800 seconds.", nil)
		}
		var taken [][2]netip.Addr
		for j, r := range e.Ranges {
			rp := fmt.Sprintf("%s/ranges/%d", p, j)
			first, e1 := netip.ParseAddr(r.First)
			last, e2 := netip.ParseAddr(r.Last)
			switch {
			case e1 != nil || e2 != nil || !first.Is4() || !last.Is4():
				bad(rp, "config.dhcp.rangeAddresses", "Expected two IPv4 addresses.", nil)
			case last.Less(first):
				bad(rp, "config.dhcp.rangeReversed", "The first address comes after the last.", nil)
			case !subnet.Contains(first) || !subnet.Contains(last):
				bad(rp, "config.dhcp.rangeOutsideSubnet", "The range must lie inside the segment's subnet.", nil)
			case holdsOwn(first, last):
				bad(rp, "config.dhcp.rangeHoldsOwn", "The range holds one of the segment's own addresses.", nil)
			case edge(first) || edge(last):
				bad(rp, "config.dhcp.rangeHoldsNetwork", "The range holds the subnet's network or broadcast address.", nil)
			case slices.ContainsFunc(taken, func(t [2]netip.Addr) bool { return !last.Less(t[0]) && !t[1].Less(first) }):
				bad(rp, "config.dhcp.rangeOverlaps", "The range overlaps another range.", nil)
			default:
				taken = append(taken, [2]netip.Addr{first, last})
			}
		}
		for j, raw := range e.DNSServers {
			if a, err := netip.ParseAddr(raw); err != nil || !a.Is4() {
				bad(fmt.Sprintf("%s/dnsServers/%d", p, j), "config.dhcp.dnsServerInvalid", "Expected an IPv4 address.", nil)
			}
		}
		if e.Gateway != "" {
			a, err := netip.ParseAddr(e.Gateway)
			switch {
			case err != nil || !a.Is4() || !subnet.Contains(a) || edge(a):
				bad(p+"/gateway", "config.dhcp.gatewayInvalid", "Expected a host IPv4 address inside the segment's subnet.", nil)
			case slices.ContainsFunc(taken, func(t [2]netip.Addr) bool { return !a.Less(t[0]) && !t[1].Less(a) }):
				bad(p+"/gateway", "config.dhcp.gatewayInRange", "The gateway address is inside a dynamic range.", nil)
			}
		}
		if e.DomainName != "" && !searchDomain.MatchString(e.DomainName) {
			bad(p+"/domainName", "config.dhcp.domainNameInvalid", "Invalid domain name.", nil)
		}
		for j, name := range e.DomainSearch {
			if !searchDomain.MatchString(name) {
				bad(fmt.Sprintf("%s/domainSearch/%d", p, j), "config.dns.searchDomainInvalid", "Invalid search domain.", nil)
			}
		}
		for j, raw := range e.NTPServers {
			if a, err := netip.ParseAddr(raw); err != nil || !validV4ServerAddr(a) {
				bad(fmt.Sprintf("%s/ntpServers/%d", p, j), "config.dhcp.unicastIPv4", "Expected a unicast IPv4 address.", nil)
			}
		}
		if e.NextServer != "" {
			if a, err := netip.ParseAddr(e.NextServer); err != nil || !validV4ServerAddr(a) {
				bad(p+"/nextServer", "config.dhcp.unicastIPv4", "Expected a unicast IPv4 address.", nil)
			}
		}
		if e.BootFileName != "" && (len(e.BootFileName) > 127 || !printableASCII(e.BootFileName)) {
			bad(p+"/bootFileName", "config.dhcp.bootFileNameInvalid", "Expected up to 127 printable ASCII characters.", nil)
		}
		validateDHCPOptions(e.Options, false, p, bad)
		macs, addresses := map[string]bool{}, map[netip.Addr]bool{}
		for j, l := range e.StaticLeases {
			lp := fmt.Sprintf("%s/staticLeases/%d", p, j)
			if hw, err := net.ParseMAC(l.MAC); err != nil || len(hw) != 6 {
				bad(lp+"/mac", "config.dhcp.macInvalid", "Expected a MAC address.", nil)
			} else if macs[hw.String()] {
				bad(lp+"/mac", "config.dhcp.macTaken", "This MAC address already has a static lease.", nil)
			} else {
				macs[hw.String()] = true
				e.StaticLeases[j].MAC = hw.String()
			}
			a, err := netip.ParseAddr(l.Address)
			switch {
			case err != nil || !a.Is4() || !subnet.Contains(a):
				bad(lp+"/address", "config.dhcp.leaseAddressOutside", "Expected an IPv4 address inside the segment's subnet.", nil)
			case holdsOwn(a, a):
				bad(lp+"/address", "config.dhcp.leaseIsOwn", "This is one of the segment's own addresses.", nil)
			case edge(a):
				bad(lp+"/address", "config.dhcp.leaseIsNetwork", "This is the subnet's network or broadcast address.", nil)
			case addresses[a]:
				bad(lp+"/address", "config.dhcp.leaseAddressTaken", "This address already has a static lease.", nil)
			default:
				addresses[a] = true
			}
			if l.Hostname != "" && !dnsLabel.MatchString(l.Hostname) {
				bad(lp+"/hostname", "config.dhcp.hostnameInvalid", "Expected one name label: letters, digits and inner hyphens.", nil)
			} else if name := strings.ToLower(l.Hostname); name != "" && names[name] {
				bad(lp+"/hostname", "config.dhcp.hostnameTaken", "Another static lease already has this name.", nil)
			} else {
				names[name] = true
			}
		}
	}

	validateDHCP6(d, bad)
	validateVirtual(d, bad, add)
	validateChannels(d, bad)

	s := d.DNS
	if s == nil {
		return out
	}
	// The host's servers live in one place: the service's upstreams.
	for i, seg := range d.Segments {
		if seg.Addressing.DNS != nil {
			bad(fmt.Sprintf("/segments/%d/addressing/dns", i), "config.dns.segmentServersMove", "The DNS service is declared: move these servers to its upstreams.", nil)
		}
	}
	switch {
	case s.Mode == "forward" && len(s.Upstreams) == 0:
		bad("/dns/upstreams", "config.dns.forwardingNeedsUpstream", "Forwarding needs at least one upstream.", nil)
	case s.Mode == "recursive" && len(s.Upstreams) > 0:
		bad("/dns/upstreams", "config.dns.recursiveNoUpstream", "A recursive resolver asks no upstream.", nil)
	}
	for j, u := range s.Upstreams {
		up := fmt.Sprintf("/dns/upstreams/%d", j)
		a, err := netip.ParseAddr(u.Address)
		port := uint16(53)
		if u.Protocol == "dot" {
			port = 853 // Unbound's default for a TLS upstream
		}
		if err != nil {
			var ap netip.AddrPort
			ap, err = netip.ParseAddrPort(u.Address)
			a, port = ap.Addr(), ap.Port()
		}
		// A zone could carry any text into the rendered file, and an upstream needs none.
		if err != nil || a.Zone() != "" {
			bad(up+"/address", "config.dns.upstreamAddressInvalid", "Expected an IP address, optionally with a port.", nil)
		} else if port == 53 && resolvedListens(a.Unmap()) {
			bad(up+"/address", "config.dns.upstreamResolvedLoop", "systemd-resolved's stub listens on this address and, with dns declared, forwards to the DNS service; it would loop.", nil)
		} else if port == 53 && listensOn(d, a.Unmap()) {
			bad(up+"/address", "config.dns.upstreamSelf", "The DNS service itself listens on this address; it would ask itself.", nil)
		}
		if u.Protocol == "dot" && !searchDomain.MatchString(u.TLSName) {
			bad(up+"/tlsName", "config.dns.tlsNameRequired", "DNS over TLS needs the name the upstream's certificate carries.", nil)
		}
		// Encryption is set for the whole forward zone, not per upstream.
		if j > 0 && u.Protocol != s.Upstreams[0].Protocol {
			bad("/dns/upstreams", "config.dns.upstreamProtocolMixed", "All upstreams must use the same protocol.", nil)
		}
	}
	for j, id := range s.Segments {
		if slices.Contains(s.Segments[:j], id) {
			bad(fmt.Sprintf("/dns/segments/%d", j), "config.object.segmentListedTwice", "This segment is listed twice.", nil)
		} else if _, ok := servedPrefix(d, id); !ok {
			if _, ok := servedV6(d, id); !ok {
				bad(fmt.Sprintf("/dns/segments/%d", j), "config.dns.segmentInvalid", "Expected an existing segment with a static IPv4 or IPv6 address.", nil)
			}
		}
	}
	// A name label (up to 63 characters) and a dot go in front of it, within DNS's 253.
	if s.LocalDomain != "" && (!searchDomain.MatchString(s.LocalDomain) || len(s.LocalDomain) > 253-64) {
		bad("/dns/localDomain", "config.dns.localDomainInvalid", "Invalid domain name, or too long to hold a name in front of it (189 characters at most).", nil)
	}
	for j, name := range s.SearchDomains {
		if !searchDomain.MatchString(name) {
			bad(fmt.Sprintf("/dns/searchDomains/%d", j), "config.dns.searchDomainInvalid", "Invalid search domain.", nil)
		}
	}
	return out
}

// servedV6Static is a static IPv6 segment's first /64 that is not link-local: the subnet DHCPv6 serves.
func servedV6Static(d *declaration, id string) (netip.Prefix, bool) {
	i := slices.IndexFunc(d.Segments, func(s segment) bool { return s.ID == id })
	if i < 0 || d.Segments[i].Addressing.IPv6.Mode != "static" {
		return netip.Prefix{}, false
	}
	for _, raw := range slices.Sorted(slices.Values(d.Segments[i].Addressing.IPv6.Addresses)) {
		if p, e := netip.ParsePrefix(raw); e == nil && p.Addr().Is6() && !p.Addr().IsLinkLocalUnicast() && p.Bits() == 64 {
			return p, true
		}
	}
	return netip.Prefix{}, false
}

// validateDHCP6 checks the DHCPv6 entries. Names are unique per family: one device may carry its name in both.
func validateDHCP6(d *declaration, bad func(path, key, msg string, params map[string]any)) {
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
			bad(p+"/id", "config.object.duplicateId", "Duplicate object identity.", nil)
		}
		if invalidText(e.Name, true) {
			bad(p+"/name", "config.object.controlOrFormat", "Control or format characters are not allowed.", nil)
		}
		if seen["name:"+e.Name] {
			bad(p+"/name", "config.object.nameExists", "Name already exists in this collection.", nil)
		}
		seen[e.ID], seen["name:"+e.Name] = true, true
		if wan, ok := delegatedFrom(d, e.Segment); ok {
			if served[e.Segment] {
				bad(p+"/segment", "config.dhcp6.segmentServed", "This segment is already served by another DHCPv6 entry.", nil)
			}
			served[e.Segment] = true
			validateDelegatedDHCP6(d, wan, e, p, names, wanPools, bad)
			continue
		}
		subnet, ok := servedV6Static(d, e.Segment)
		switch {
		case !ok:
			bad(p+"/segment", "config.dhcp6.segmentInvalid", "Expected an existing segment with a static IPv6 /64.", nil)
			continue
		case served[e.Segment]:
			bad(p+"/segment", "config.dhcp6.segmentServed", "This segment is already served by another DHCPv6 entry.", nil)
		}
		served[e.Segment] = true
		mine := slices.DeleteFunc(slices.Clone(own), func(o netip.Prefix) bool { return !subnet.Contains(o.Addr()) })
		holdsOwn := func(first, last netip.Addr) bool {
			return slices.ContainsFunc(mine, func(o netip.Prefix) bool { return !o.Addr().Less(first) && !last.Less(o.Addr()) })
		}
		if e.LeaseTime != 0 && (e.LeaseTime < 300 || e.LeaseTime > 604800) {
			bad(p+"/leaseTime", "config.dhcp.leaseTimeRange", "Expected 300 to 604800 seconds.", nil)
		}
		var taken [][2]netip.Addr
		for j, r := range e.Ranges {
			rp := fmt.Sprintf("%s/ranges/%d", p, j)
			first, e1 := netip.ParseAddr(r.First)
			last, e2 := netip.ParseAddr(r.Last)
			switch {
			case e1 != nil || e2 != nil || !first.Is6() || !last.Is6() || first.Is4In6() || last.Is4In6() || first.Zone() != "" || last.Zone() != "":
				bad(rp, "config.dhcp6.rangeAddresses", "Expected two IPv6 addresses.", nil)
			case last.Less(first):
				bad(rp, "config.dhcp.rangeReversed", "The first address comes after the last.", nil)
			case !subnet.Contains(first) || !subnet.Contains(last):
				bad(rp, "config.dhcp6.rangeOutsideSubnet", "The range must lie inside the segment's /64.", nil)
			case holdsOwn(first, last):
				bad(rp, "config.dhcp.rangeHoldsOwn", "The range holds one of the segment's own addresses.", nil)
			case slices.ContainsFunc(taken, func(t [2]netip.Addr) bool { return !last.Less(t[0]) && !t[1].Less(first) }):
				bad(rp, "config.dhcp.rangeOverlaps", "The range overlaps another range.", nil)
			default:
				taken = append(taken, [2]netip.Addr{first, last})
			}
		}
		for j, raw := range e.DNSServers {
			if a, err := netip.ParseAddr(raw); err != nil || !a.Is6() || a.Is4In6() || a.Zone() != "" || a.IsLinkLocalUnicast() || !validUnicast(a) {
				bad(fmt.Sprintf("%s/dnsServers/%d", p, j), "config.dhcp6.unicastNotLinkLocal", "Expected a unicast IPv6 address that is not link-local.", nil)
			}
		}
		validateDHCP6Options(e.DomainSearch, e.NTPServers, e.Options, p, bad)
		var pool netip.Prefix
		if pd := e.PrefixDelegation; pd != nil {
			pp := p + "/prefixDelegation"
			if pd.SubnetID != "" || pd.Length != 0 {
				bad(pp, "config.dhcp6.poolLiteralPrefix", "A static segment's pool is a literal prefix: set prefix, not subnetId and length.", nil)
			}
			v, err := netip.ParsePrefix(pd.Prefix)
			switch {
			case err != nil || !v.Addr().Is6() || v.Addr().Is4In6() || v != v.Masked() || v.Addr().IsLinkLocalUnicast():
				bad(pp+"/prefix", "config.dhcp6.poolPrefixInvalid", "Expected an IPv6 prefix with its host bits zero.", nil)
			case !(netip.MustParsePrefix("fc00::/7").Contains(v.Addr()) && v.Bits() >= 16 || netip.MustParsePrefix("2000::/3").Contains(v.Addr()) && v.Bits() >= 32):
				// The pool's unreachable route covers it all, so a wide or foreign pool blackholes real destinations.
				bad(pp+"/prefix", "config.dhcp6.poolPrefixScope", "Expected a unique local prefix of /16 or longer, or a global unicast prefix of /32 or longer.", nil)
			case slices.ContainsFunc(own, func(o netip.Prefix) bool { return o.Overlaps(v) }):
				bad(pp+"/prefix", "config.dhcp6.poolOverlapsSegment", "The pool overlaps a segment's addresses.", nil)
			case slices.ContainsFunc(d.VirtualAddresses, func(o virtualAddress) bool { x, ok := vipPrefix(o); return ok && o.held() && !x.IsSingleIP() && x.Overlaps(v) }):
				// The held block's local route would take the delegated prefixes' traffic. Blocks only, a new form: a
				// saved single address inside a pool must still load.
				bad(pp+"/prefix", "config.dhcp6.poolHoldsVirtual", "The pool holds a virtual address.", nil)
			case slices.ContainsFunc(pools, v.Overlaps):
				bad(pp+"/prefix", "config.dhcp6.poolOverlapsPool", "The pool overlaps another DHCPv6 entry's pool.", nil)
			default:
				pool = v
				pools = append(pools, v)
			}
			if pd.DelegatedLength < 48 || pd.DelegatedLength > 64 || pool.IsValid() && pd.DelegatedLength <= pool.Bits() {
				bad(pp+"/delegatedLength", "config.dhcp6.delegatedLengthRange", "Expected 48 to 64, longer than the pool's prefix.", nil)
			}
			if pd.ExcludedPrefix != "" {
				// Kea applies it at the same place in every delegated prefix, so it is written inside the first one.
				x, err := netip.ParsePrefix(pd.ExcludedPrefix)
				first := netip.PrefixFrom(pool.Addr(), pd.DelegatedLength)
				if err != nil || !pool.IsValid() || !first.Contains(x.Addr()) || x.Bits() <= pd.DelegatedLength || x != x.Masked() {
					bad(pp+"/excludedPrefix", "config.dhcp6.excludedPrefixInvalid", "Expected a prefix inside the pool's first delegated prefix, longer than the delegated length.", nil)
				}
			}
		}
		duids, addresses, prefixes := map[string]bool{}, map[netip.Addr]bool{}, map[netip.Prefix]bool{}
		for j, l := range e.StaticLeases {
			lp := fmt.Sprintf("%s/staticLeases/%d", p, j)
			duid := strings.ToLower(l.DUID)
			switch {
			case !validDUID(duid):
				bad(lp+"/duid", "config.dhcp6.duidInvalid", "Expected a DUID of type 1 to 4 with the length its type needs (RFC 8415).", nil)
			case duids[duid]:
				bad(lp+"/duid", "config.dhcp6.duidTaken", "This DUID already has a static lease.", nil)
			default:
				duids[duid] = true
				e.StaticLeases[j].DUID = duid
			}
			if l.PrefixID != "" {
				bad(lp+"/prefixId", "config.dhcp6.leasePrefixRequired", "A static segment's static lease names its prefix: set prefix.", nil)
			}
			if l.Address == "" && l.Prefix == "" {
				bad(lp, "config.dhcp6.leaseEmpty", "Expected an address, a prefix or both.", nil)
			}
			if l.Address != "" {
				a, err := netip.ParseAddr(l.Address)
				switch {
				case err != nil || !a.Is6() || a.Is4In6() || a.Zone() != "" || !subnet.Contains(a):
					bad(lp+"/address", "config.dhcp6.leaseAddressOutside", "Expected an IPv6 address inside the segment's /64.", nil)
				case holdsOwn(a, a):
					bad(lp+"/address", "config.dhcp.leaseIsOwn", "This is one of the segment's own addresses.", nil)
				case slices.ContainsFunc(taken, func(t [2]netip.Addr) bool { return !a.Less(t[0]) && !t[1].Less(a) }):
					bad(lp+"/address", "config.dhcp6.leaseInRange", "This address is inside a range; reserve one outside them.", nil)
				case addresses[a]:
					bad(lp+"/address", "config.dhcp.leaseAddressTaken", "This address already has a static lease.", nil)
				default:
					addresses[a] = true
				}
			}
			if l.Prefix != "" {
				v, err := netip.ParsePrefix(l.Prefix)
				switch {
				case err != nil || !pool.IsValid() || !pool.Contains(v.Addr()) || v != v.Masked():
					bad(lp+"/prefix", "config.dhcp6.leasePrefixOutsidePool", "Expected a prefix inside the entry's delegation pool.", nil)
				case v.Bits() != e.PrefixDelegation.DelegatedLength:
					bad(lp+"/prefix", "config.dhcp6.leasePrefixLength", "Expected a prefix of the pool's delegated length.", nil)
				case prefixes[v]:
					bad(lp+"/prefix", "config.dhcp6.leasePrefixTaken", "This prefix already has a static lease.", nil)
				default:
					prefixes[v] = true
				}
			}
			if l.Hostname != "" && !dnsLabel.MatchString(l.Hostname) {
				bad(lp+"/hostname", "config.dhcp.hostnameInvalid", "Expected one name label: letters, digits and inner hyphens.", nil)
			} else if name := strings.ToLower(l.Hostname); name != "" && names[name] {
				bad(lp+"/hostname", "config.dhcp6.hostnameTaken", "Another DHCPv6 static lease already has this name.", nil)
			} else {
				names[name] = true
			}
		}
	}
}

// resolvedListens says whether a is one of systemd-resolved's loopback listeners (stub 127.0.0.53, proxy
// 127.0.0.54). With dns declared resolved forwards to Unbound, so an upstream there would loop.
func resolvedListens(a netip.Addr) bool {
	return a == netip.AddrFrom4([4]byte{127, 0, 0, 53}) || a == netip.AddrFrom4([4]byte{127, 0, 0, 54})
}

// listensOn says whether the DNS service listens on a, port 53: 127.0.0.1 or ::1 (the only loopback addresses
// Unbound binds), a served segment's address, or a virtual address it names.
func listensOn(d *declaration, a netip.Addr) bool {
	if a == netip.AddrFrom4([4]byte{127, 0, 0, 1}) || a == netip.IPv6Loopback() || a.IsUnspecified() {
		return true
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

func validateDHCP6Options(domainSearch, ntpServers []string, options []dhcpOption, p string, bad func(path, key, msg string, params map[string]any)) {
	for j, name := range domainSearch {
		if !searchDomain.MatchString(name) {
			bad(fmt.Sprintf("%s/domainSearch/%d", p, j), "config.dns.searchDomainInvalid", "Invalid search domain.", nil)
		}
	}
	for j, raw := range ntpServers {
		if a, err := netip.ParseAddr(raw); err != nil || !a.Is6() || a.Is4In6() || a.Zone() != "" || a.IsLinkLocalUnicast() || !validUnicast(a) {
			bad(fmt.Sprintf("%s/ntpServers/%d", p, j), "config.dhcp6.unicastNotLinkLocal", "Expected a unicast IPv6 address that is not link-local.", nil)
		}
	}
	validateDHCPOptions(options, true, p, bad)
}

var (
	reservedDHCP4Codes = []int{1, 3, 6, 15, 42, 50, 51, 52, 53, 54, 55, 56, 57, 58, 59, 61, 67, 81, 82, 119}
	reservedDHCP6Codes = []int{1, 2, 3, 4, 5, 6, 7, 8, 9, 11, 12, 13, 14, 18, 19, 20, 23, 24, 25, 26, 31, 37, 38, 39, 79}
)

var uintOptionBits = map[string]int{"uint8": 8, "uint16": 16, "uint32": 32}

func validateDHCPOptions(options []dhcpOption, v6 bool, p string, bad func(path, key, msg string, params map[string]any)) {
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
			bad(op+"/code", "config.dhcpOption.codeRange", fmt.Sprintf("Expected an option code between 1 and %d.", maxCode), map[string]any{"max": maxCode})
		case slices.Contains(reserved, opt.Code):
			bad(op+"/code", "config.dhcpOption.codeReserved", "This option code is managed by Andaru or reserved by the DHCP protocol.", nil)
		case seen[opt.Code]:
			bad(op+"/code", "config.dhcpOption.codeDuplicate", "This option code is already declared on this entry.", nil)
		default:
			seen[opt.Code] = true
		}
		switch opt.Type {
		case "string":
			if opt.Data == "" || invalidText(opt.Data, true) || len(opt.Data) > 255 {
				bad(op+"/data", "config.dhcpOption.textInvalid", "Expected text up to 255 bytes without control characters.", nil)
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
					bad(op+"/data", "config.dhcpOption.ipv6ListInvalid", "Expected one or more IPv6 addresses separated by commas (at most 15).", nil)
				} else {
					bad(op+"/data", "config.dhcpOption.ipv4ListInvalid", "Expected one or more IPv4 addresses separated by commas (at most 63).", nil)
				}
			}
		case "uint8", "uint16", "uint32":
			bits := uintOptionBits[opt.Type]
			if _, err := strconv.ParseUint(opt.Data, 10, bits); err != nil {
				bad(op+"/data", "config.dhcpOption.integerRange", fmt.Sprintf("Expected an integer from 0 to %d.", uint64(1)<<bits-1), map[string]any{"max": uint64(1)<<bits - 1})
			}
		case "boolean":
			if opt.Data != "true" && opt.Data != "false" {
				bad(op+"/data", "config.dhcpOption.booleanInvalid", "Expected true or false.", nil)
			}
		case "hex":
			if !dhcpHexPlain.MatchString(opt.Data) && !dhcpHexColon.MatchString(opt.Data) {
				bad(op+"/data", "config.dhcpOption.hexInvalid", "Expected an even number of hexadecimal digits, optionally separated by colons.", nil)
			} else if clean := strings.ReplaceAll(opt.Data, ":", ""); len(clean)/2 > 255 {
				bad(op+"/data", "config.dhcpOption.hexTooLong", "Expected at most 255 bytes of hexadecimal data.", nil)
			}
		}
	}
}
