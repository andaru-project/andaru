package config

import (
	"cmp"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"net"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"

	"github.com/andaru-project/andaru/internal/authz"
	"github.com/andaru-project/andaru/internal/msg"
)

// Message keys of the topology validation.
const (
	dnsSearchDomainDuplicate     msg.Key = "config.dns.searchDomainDuplicate"
	dnsServerDuplicate           msg.Key = "config.dns.serverDuplicate"
	dnsServerInvalid             msg.Key = "config.dns.serverInvalid"
	objectControlChars           msg.Key = "config.object.controlChars"
	rolesInvalid                 msg.Key = "config.roles.invalid"
	topologyAddressInvalid       msg.Key = "config.topology.addressInvalid"
	topologyAddressTaken         msg.Key = "config.topology.addressTaken"
	topologyDnsNeedsAddresses    msg.Key = "config.topology.dnsNeedsAddresses"
	topologyDnsOneSegment        msg.Key = "config.topology.dnsOneSegment"
	topologyDuidInvalid          msg.Key = "config.topology.duidInvalid"
	topologyForwardDelayRange    msg.Key = "config.topology.forwardDelayRange"
	topologyGatewayInvalid       msg.Key = "config.topology.gatewayInvalid"
	topologyGatewayOffSegment    msg.Key = "config.topology.gatewayOffSegment"
	topologyHashPolicyMode       msg.Key = "config.topology.hashPolicyMode"
	topologyIpv4ModeKind         msg.Key = "config.topology.ipv4ModeKind"
	topologyIpv6Mtu              msg.Key = "config.topology.ipv6Mtu"
	topologyLacpRateMode         msg.Key = "config.topology.lacpRateMode"
	topologyLinkCycle            msg.Key = "config.topology.linkCycle"
	topologyLinkHasSegment       msg.Key = "config.topology.linkHasSegment"
	topologyLinkMissing          msg.Key = "config.topology.linkMissing"
	topologyMacInvalid           msg.Key = "config.topology.macInvalid"
	topologyMacTaken             msg.Key = "config.topology.macTaken"
	topologyMacZero              msg.Key = "config.topology.macZero"
	topologyMaxAgeRange          msg.Key = "config.topology.maxAgeRange"
	topologyMemberInvalid        msg.Key = "config.topology.memberInvalid"
	topologyMemberOneMaster      msg.Key = "config.topology.memberOneMaster"
	topologyMtuExceedsParent     msg.Key = "config.topology.mtuExceedsParent"
	topologyNameIsVipDevice      msg.Key = "config.topology.nameIsVipDevice"
	topologyParentNotEthernet    msg.Key = "config.topology.parentNotEthernet"
	topologyParentUseMaster      msg.Key = "config.topology.parentUseMaster"
	topologyPref64Invalid        msg.Key = "config.topology.pref64Invalid"
	topologyPrefixSourceInvalid  msg.Key = "config.topology.prefixSourceInvalid"
	topologyRaDNSIPv6Only        msg.Key = "config.topology.raDNSIPv6Only"
	topologyRaLifetimesFromLease msg.Key = "config.topology.raLifetimesFromLease"
	topologyRaPreferredLifetime  msg.Key = "config.topology.raPreferredLifetime"
	topologyRaRequiresIPv6       msg.Key = "config.topology.raRequiresIPv6"
	topologyRaRouterLifetime     msg.Key = "config.topology.raRouterLifetime"
	topologySegmentUseMaster     msg.Key = "config.topology.segmentUseMaster"
	topologyStpRequired          msg.Key = "config.topology.stpRequired"
	topologySubnetIdInvalid      msg.Key = "config.topology.subnetIdInvalid"
	topologySubnetIdRange        msg.Key = "config.topology.subnetIdRange"
	topologySubnetIdTaken        msg.Key = "config.topology.subnetIdTaken"
	topologySubnetOverlaps       msg.Key = "config.topology.subnetOverlaps"
	topologyTooMany              msg.Key = "config.topology.tooMany"
	topologyVlanDuplicate        msg.Key = "config.topology.vlanDuplicate"
	topologyZoneMissing          msg.Key = "config.topology.zoneMissing"
)

// fieldMessage is m as the refusal of the field at path.
func fieldMessage(path string, m *msg.Error) FieldError {
	return FieldError{Path: path, Message: m.Log, Key: string(m.Key), Params: m.Params}
}

func validateRoles(d *declaration) []FieldError {
	if err := authz.ValidateRoles(d.Roles); err != nil {
		return []FieldError{fieldMessage("/roles", msg.New(rolesInvalid, "Invalid custom role declaration."))}
	}
	return nil
}

type locatedPrefix struct {
	prefix netip.Prefix
	owner  string
	path   string
}

func invalidText(s string, format bool) bool {
	for _, r := range s {
		if unicode.IsControl(r) || (format && unicode.Is(unicode.Cf, r)) {
			return true
		}
	}
	return false
}
func validateTopology(d *declaration) []FieldError {
	var out []FieldError
	bad := func(path string, m *msg.Error) {
		if len(out) < 100 {
			out = append(out, fieldMessage(path, m))
		}
	}
	if len(d.Links)+len(d.Segments)+len(d.Zones) > objectLimit {
		bad("", msg.New(topologyTooMany, "Too many network objects."))
		return out
	}
	ids := map[string]bool{}
	names := map[string]bool{}
	check := func(v identity, p string) {
		if ids[v.ID] {
			bad(p+"/id", msg.New(objectDuplicateId, "Duplicate object identity."))
		}
		ids[v.ID] = true
		if invalidText(v.Name, true) {
			bad(p+"/name", msg.New(objectControlOrFormat, "Control or format characters are not allowed."))
		}
		if names[v.Name] {
			bad(p+"/name", msg.New(objectNameExists, "Name already exists in this collection."))
		}
		names[v.Name] = true
	}
	links := make(map[string]*link, len(d.Links))
	indexes := map[string]int{}
	macs := map[string]bool{}
	vlans := map[string]bool{}
	slave := map[string]string{}
	for i := range d.Links {
		l := &d.Links[i]
		p := fmt.Sprintf("/links/%d", i)
		check(l.identity, p)
		if l.Name == vipDevice {
			bad(p+"/name", msg.New(topologyNameIsVipDevice, "This name is the virtual addresses' device."))
		}
		links[l.ID] = l
		indexes[l.ID] = i
		if l.Kind == "ethernet" {
			m, e := net.ParseMAC(l.PermanentMAC)
			if e != nil || len(m) != 6 {
				bad(p+"/permanentMac", msg.New(topologyMacInvalid, "Expected a six-byte unicast MAC."))
			} else {
				zero := true
				for _, b := range m {
					if b != 0 {
						zero = false
					}
				}
				if zero || m[0]&1 != 0 {
					bad(p+"/permanentMac", msg.New(topologyMacZero, "Expected a nonzero unicast MAC."))
				}
				l.PermanentMAC = m.String()
				if macs[l.PermanentMAC] {
					bad(p+"/permanentMac", msg.New(topologyMacTaken, "Permanent MAC is already assigned."))
				}
				macs[l.PermanentMAC] = true
			}
		}
		if l.Kind == "vlan" && l.VLANID != nil {
			key := l.Parent + ":" + strconv.Itoa(*l.VLANID)
			if vlans[key] {
				bad(p+"/vlanId", msg.New(topologyVlanDuplicate, "Duplicate VLAN parent and tag."))
			}
			vlans[key] = true
		}
		if l.Kind == "bridge" {
			if l.STP == nil || !*l.STP {
				if l.STPPriority != nil {
					bad(p+"/stpPriority", msg.New(topologyStpRequired, "Requires STP to be enabled."))
				}
				if l.ForwardDelay != nil {
					bad(p+"/forwardDelay", msg.New(topologyStpRequired, "Requires STP to be enabled."))
				}
				if l.HelloTime != nil {
					bad(p+"/helloTime", msg.New(topologyStpRequired, "Requires STP to be enabled."))
				}
				if l.MaxAge != nil {
					bad(p+"/maxAge", msg.New(topologyStpRequired, "Requires STP to be enabled."))
				}
			} else if l.ForwardDelay != nil || l.HelloTime != nil || l.MaxAge != nil {
				hello := cmp.Or(ptrValue(l.HelloTime), 2)
				fwd := cmp.Or(ptrValue(l.ForwardDelay), 15)
				maxAge := cmp.Or(ptrValue(l.MaxAge), 20)
				if maxAge < 2*(hello+1) {
					bad(p+"/maxAge", msg.New(topologyMaxAgeRange, "Max age must be at least 2 × (hello time + 1) seconds."))
				}
				if 2*(fwd-1) < maxAge {
					bad(p+"/forwardDelay", msg.New(topologyForwardDelayRange, "Forward delay must satisfy 2 × (forward delay − 1) ≥ max age."))
				}
			}
		}
		if l.Kind == "bond" {
			if l.LACPRate != "" && l.Mode != "802.3ad" {
				bad(p+"/lacpRate", msg.New(topologyLacpRateMode, "LACP transmit rate requires 802.3ad bond mode."))
			}
			if l.TransmitHashPolicy != "" && !slices.Contains([]string{"balance-xor", "802.3ad"}, l.Mode) {
				bad(p+"/transmitHashPolicy", msg.New(topologyHashPolicyMode, "Transmit hash policy requires balance-xor or 802.3ad mode."))
			}
		}
		if invalidText(l.Username, false) {
			bad(p+"/username", msg.New(objectControlChars, "Control characters are not allowed."))
		}
		for _, m := range linkMembers(*l) {
			if _, ok := slave[m]; ok {
				bad(p+"/members", msg.New(topologyMemberOneMaster, "A member can have only one master."))
			}
			slave[m] = l.ID
		}
	}
	edge := map[string][]string{}
	for i := range d.Links {
		l := &d.Links[i]
		p := fmt.Sprintf("/links/%d", i)
		if l.Parent != "" {
			parent, ok := links[l.Parent]
			if !ok || parent.Kind == "pppoe" {
				bad(p+"/parent", msg.New(topologyParentNotEthernet, "Parent must refer to an Ethernet-like link."))
			} else {
				overhead := 0
				if l.Kind == "pppoe" {
					overhead = 8
				}
				if l.MTU > parent.MTU-overhead {
					bad(p+"/mtu", msg.New(topologyMtuExceedsParent, "MTU exceeds the parent payload."))
				}
			}
			if _, ok := slave[l.Parent]; ok {
				bad(p+"/parent", msg.New(topologyParentUseMaster, "Use the member's bridge or bond master."))
			}
			edge[l.ID] = append(edge[l.ID], l.Parent)
		}
		for j, m := range linkMembers(*l) {
			target, ok := links[m]
			if !ok || target.Kind == "pppoe" || target.Kind == "bridge" || (l.Kind == "bond" && target.Kind != "ethernet") {
				bad(fmt.Sprintf("%s/members/%d", p, j), msg.New(topologyMemberInvalid, "Invalid member link kind or reference."))
			}
			edge[l.ID] = append(edge[l.ID], m)
		}
	}
	colors := map[string]uint8{}
	var visit func(string) bool
	visit = func(id string) bool {
		if colors[id] == 1 {
			return false
		}
		if colors[id] == 2 {
			return true
		}
		colors[id] = 1
		for _, next := range edge[id] {
			if !visit(next) {
				return false
			}
		}
		colors[id] = 2
		return true
	}
	for _, l := range d.Links {
		if !visit(l.ID) {
			bad(fmt.Sprintf("/links/%d", indexes[l.ID]), msg.New(topologyLinkCycle, "Link dependencies contain a cycle."))
			break
		}
	}
	names = map[string]bool{}
	zones := map[string]bool{}
	for i, z := range d.Zones {
		check(z.identity, fmt.Sprintf("/zones/%d", i))
		zones[z.ID] = true
	}
	names = map[string]bool{}
	segments := map[string]*segment{}
	usedLinks := map[string]bool{}
	for i := range d.Segments {
		s := &d.Segments[i]
		check(s.identity, fmt.Sprintf("/segments/%d", i))
		segments[s.ID] = s
	}
	var ranges []locatedPrefix
	hosts := map[string]bool{}
	prefixes := map[string][]netip.Prefix{}
	delegations := map[string]bool{}
	firstDNS := ""
	for i := range d.Segments {
		s := &d.Segments[i]
		p := fmt.Sprintf("/segments/%d", i)
		l, ok := links[s.Link]
		if !ok {
			bad(p+"/link", msg.New(topologyLinkMissing, "Link reference does not exist."))
		} else {
			if usedLinks[s.Link] {
				bad(p+"/link", msg.New(topologyLinkHasSegment, "Link already has a segment."))
			}
			usedLinks[s.Link] = true
			if _, ok := slave[s.Link]; ok {
				bad(p+"/link", msg.New(topologySegmentUseMaster, "Use the member's master link."))
			}
			if s.Addressing.IPv6.Mode != "none" && l.MTU < 1280 {
				bad(p+"/addressing/ipv6", msg.New(topologyIpv6Mtu, "IPv6 requires MTU at least 1280."))
			}
			if (s.Addressing.IPv4.Mode == "ppp" && l.Kind != "pppoe") || (l.Kind == "pppoe" && s.Addressing.IPv4.Mode != "ppp" && s.Addressing.IPv4.Mode != "none") {
				bad(p+"/addressing/ipv4/mode", msg.New(topologyIpv4ModeKind, "IPv4 mode does not match link kind."))
			}
		}
		if !zones[s.Zone] {
			bad(p+"/zone", msg.New(topologyZoneMissing, "Zone reference does not exist."))
		}
		a6 := &s.Addressing.IPv6
		if a6.DUID != "" && !validDUID(a6.DUID) {
			bad(p+"/addressing/ipv6/duid", msg.New(topologyDuidInvalid, "Expected a DUID of type 1 to 4 with the length its type needs (RFC 8415); a UUID (type 4) is 16 bytes."))
		}
		if ra := a6.RA; ra != nil {
			path := p + "/addressing/ipv6/ra"
			if ra.mode() != "disabled" && a6.Mode == "none" {
				bad(path, msg.New(topologyRaRequiresIPv6, "Router advertisements require IPv6."))
			}
			if l := ra.RouterLifetime; l != nil && *l != 0 && (*l < 4 || *l > 9000) {
				bad(path+"/routerLifetime", msg.New(topologyRaRouterLifetime, "Expected 0, or 4 to 9000 seconds."))
			}
			if a6.Mode == "delegated" {
				// networkd has no setting for them: the upstream lease decides.
				for field, set := range map[string]bool{"validLifetime": ra.ValidLifetime != nil, "preferredLifetime": ra.PreferredLifetime != nil} {
					if set {
						bad(path+"/"+field, msg.New(topologyRaLifetimesFromLease, "The upstream lease sets a delegated prefix's lifetimes."))
					}
				}
			} else if (ra.PreferredLifetime != nil || ra.ValidLifetime != nil) && cmp.Or(ptrValue(ra.PreferredLifetime), 14400) > cmp.Or(ptrValue(ra.ValidLifetime), 86400) {
				// networkd ignores the whole prefix otherwise, defaults included.
				bad(path+"/preferredLifetime", msg.New(topologyRaPreferredLifetime, "The preferred lifetime cannot exceed the valid lifetime."))
			}
			if ra.PREF64 != "" {
				prefix, e := netip.ParsePrefix(ra.PREF64)
				if e != nil || !prefix.Addr().Is6() || prefix.Addr().Is4In6() || prefix.Addr().Zone() != "" || prefix != prefix.Masked() || !slices.Contains([]int{32, 40, 48, 56, 64, 96}, prefix.Bits()) {
					bad(path+"/pref64", msg.New(topologyPref64Invalid, "Expected an IPv6 prefix of length 32, 40, 48, 56, 64 or 96."))
				}
			}
			if ra.DNS != nil {
				validateDNSList(path+"/dns", ra.DNS, bad)
				for j, raw := range ra.DNS.Servers {
					if a, e := netip.ParseAddr(raw); e == nil && a.Is4() {
						bad(fmt.Sprintf("%s/dns/servers/%d", path, j), msg.New(topologyRaDNSIPv6Only, "Router advertisements carry IPv6 DNS servers only."))
					}
				}
			}
		}
		if a6.Mode == "delegated" {
			source, ok := segments[a6.From]
			if !ok || source.ID == s.ID || source.Addressing.IPv6.Mode != "dhcp6" {
				bad(p+"/addressing/ipv6/from", msg.New(topologyPrefixSourceInvalid, "Prefix source must be another DHCPv6 segment."))
			}
			n, e := strconv.ParseUint(a6.SubnetID, 16, 16)
			if e != nil {
				bad(p+"/addressing/ipv6/subnetId", msg.New(topologySubnetIdInvalid, "Invalid hexadecimal subnet ID."))
			} else if bits, ok := subnetBits(source); ok && bits < 16 && n>>bits != 0 {
				// pfSense's rule: the requested length bounds the IDs. Without a request the delegated length decides at run time.
				bad(p+"/addressing/ipv6/subnetId", msg.New(topologySubnetIdRange, fmt.Sprintf("Expected 0 to %x for a /%d request.", uint64(1)<<bits-1, 64-bits)).With(map[string]any{"max": fmt.Sprintf("%x", uint64(1)<<bits-1), "request": 64 - bits}))
			} else {
				a6.SubnetID = strconv.FormatUint(n, 16)
				key := a6.From + ":" + a6.SubnetID
				if delegations[key] {
					bad(p+"/addressing/ipv6/subnetId", msg.New(topologySubnetIdTaken, "Delegated subnet is already assigned."))
				}
				delegations[key] = true
			}
		}
		if dns := s.Addressing.DNS; dns != nil {
			path := p + "/addressing/dns"
			if s.Addressing.IPv4.Mode == "none" && a6.Mode == "none" {
				bad(path, msg.New(topologyDnsNeedsAddresses, "A segment without addresses cannot reach DNS servers."))
			}
			// systemd-resolved asks every link that has servers, so two segments would split the host's lookups.
			// Both declarers are named: a batch may have edited either one.
			if firstDNS != "" {
				bad(path, msg.New(topologyDnsOneSegment, "Only one segment may declare DNS servers."))
				bad(firstDNS, msg.New(topologyDnsOneSegment, "Only one segment may declare DNS servers."))
			} else {
				firstDNS = path
			}
			validateDNSList(path, dns, bad)
		}
		for family, addresses := range map[int][]string{4: s.Addressing.IPv4.Addresses, 6: a6.Addresses} {
			for j, raw := range addresses {
				path := fmt.Sprintf("%s/addressing/ipv%d/addresses/%d", p, family, j)
				prefix, e := netip.ParsePrefix(raw)
				if e != nil || prefix.Addr().Is4In6() || prefix.Addr().Zone() != "" || (family == 4) != prefix.Addr().Is4() || !validLocal(prefix) {
					bad(path, msg.New(topologyAddressInvalid, "Invalid host address or prefix."))
					continue
				}
				addr := prefix.Addr()
				key := hostKey(addr, s.ID)
				if hosts[key] {
					bad(path, msg.New(topologyAddressTaken, "Local address is already assigned."))
				}
				hosts[key] = true
				addresses[j] = prefix.String()
				prefixes[s.ID] = append(prefixes[s.ID], prefix)
				if !addr.Is6() || !addr.IsLinkLocalUnicast() {
					ranges = append(ranges, locatedPrefix{prefix.Masked(), s.ID, path})
				}
			}
		}
	}
	slices.SortFunc(ranges, func(a, b locatedPrefix) int {
		if n := a.prefix.Addr().Compare(b.prefix.Addr()); n != 0 {
			return n
		}
		return a.prefix.Bits() - b.prefix.Bits()
	})
	var previous *locatedPrefix
	for i := range ranges {
		v := &ranges[i]
		if previous != nil && previous.prefix.Contains(v.prefix.Addr()) {
			if previous.owner != v.owner {
				bad(v.path, msg.New(topologySubnetOverlaps, "Static subnet overlaps another segment."))
			}
			continue
		}
		previous = v
	}
	for i, s := range d.Segments {
		for family, raw := range map[int]string{4: s.Addressing.IPv4.Gateway, 6: s.Addressing.IPv6.Gateway} {
			if raw == "" {
				continue
			}
			path := fmt.Sprintf("/segments/%d/addressing/ipv%d/gateway", i, family)
			a, e := netip.ParseAddr(raw)
			if e != nil || (family == 4) != a.Is4() || a.Is4In6() || a.Zone() != "" || !validUnicast(a) || hosts[hostKey(a, s.ID)] {
				bad(path, msg.New(topologyGatewayInvalid, "Invalid or locally assigned gateway."))
				continue
			}
			onLink := a.Is6() && a.IsLinkLocalUnicast()
			for _, p := range prefixes[s.ID] {
				if p.Contains(a) && validLocal(netip.PrefixFrom(a, p.Bits())) {
					onLink = true
				}
			}
			if !onLink {
				bad(path, msg.New(topologyGatewayOffSegment, "Gateway is not on this segment."))
			}
		}
	}
	return out
}
func hostKey(a netip.Addr, owner string) string {
	if a.Is6() && a.IsLinkLocalUnicast() {
		return owner + ":" + a.String()
	}
	return a.String()
}

var searchDomain = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$`)

func validUnicast(a netip.Addr) bool {
	return a.IsValid() && !a.IsUnspecified() && !a.IsLoopback() && !a.IsMulticast() && !(a.Is4() && a.As4() == [4]byte{255, 255, 255, 255})
}
func validLocal(p netip.Prefix) bool {
	a := p.Addr()
	if !validUnicast(a) {
		return false
	}
	if a.Is4() && p.Bits() <= 30 {
		if a == p.Masked().Addr() {
			return false
		}
		b := p.Masked().Addr().As4()
		for bit := p.Bits(); bit < 32; bit++ {
			b[bit/8] |= 1 << uint(7-bit%8)
		}
		if a == netip.AddrFrom4(b) {
			return false
		}
	}
	return true
}
func escapePointer(s string) string {
	return strings.ReplaceAll(strings.ReplaceAll(s, "~", "~0"), "/", "~1")
}

// validateDNSList checks a list of DNS servers and search domains, normalising the addresses.
func validateDNSList(path string, dns *dns, bad func(string, *msg.Error)) {
	seen := map[netip.Addr]bool{}
	for j, raw := range dns.Servers {
		a, e := netip.ParseAddr(raw)
		switch {
		case e != nil || a.Zone() != "" || a.Is4In6() || !validUnicast(a) || a.IsLinkLocalUnicast():
			bad(fmt.Sprintf("%s/servers/%d", path, j), msg.New(dnsServerInvalid, "Invalid DNS server address."))
		case seen[a]:
			bad(fmt.Sprintf("%s/servers/%d", path, j), msg.New(dnsServerDuplicate, "DNS server is listed twice."))
		default:
			seen[a] = true
			dns.Servers[j] = a.String()
		}
	}
	for j, name := range dns.SearchDomains {
		// The pattern admits no whitespace, so a name can never start a new line in a rendered file.
		if !searchDomain.MatchString(name) {
			bad(fmt.Sprintf("%s/searchDomains/%d", path, j), msg.New(dnsSearchDomainInvalid, "Invalid search domain."))
		} else if slices.Contains(dns.SearchDomains[:j], name) {
			bad(fmt.Sprintf("%s/searchDomains/%d", path, j), msg.New(dnsSearchDomainDuplicate, "Search domain is listed twice."))
		}
	}
}

func ptrValue(p *int) int {
	if p == nil {
		return 0
	}
	return *p
}

// validDUID checks a DHCPv6 DUID's type and the length its type needs (RFC 8415 section 11).
func validDUID(s string) bool {
	raw, e := hex.DecodeString(strings.ReplaceAll(s, ":", ""))
	if e != nil || len(raw) < 3 {
		return false
	}
	n := len(raw) - 2
	switch binary.BigEndian.Uint16(raw) {
	case 1: // hardware type, time, link-layer address
		return n >= 7
	case 2: // enterprise number, identifier
		return n >= 5
	case 3: // hardware type, link-layer address
		return n >= 3
	case 4:
		return n == 16
	}
	return false
}
