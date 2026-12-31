package config

import (
	"cmp"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"github.com/andaru-project/andaru/internal/msg"
	"github.com/andaru-project/andaru/internal/render"
)

// Message keys of NAT.
const (
	fieldNegatedDynamic            msg.Key = "config.field.negatedDynamic"
	fieldPortRangeExpected         msg.Key = "config.field.portRangeExpected"
	fieldZoneMissing               msg.Key = "config.field.zoneMissing"
	natAliasIpv4Expected           msg.Key = "config.nat.aliasIpv4Expected"
	natAliasIpv6Expected           msg.Key = "config.nat.aliasIpv6Expected"
	natExclusionNoDestination      msg.Key = "config.nat.exclusionNoDestination"
	natExclusionNoExternal         msg.Key = "config.nat.exclusionNoExternal"
	natExclusionNoReflection       msg.Key = "config.nat.exclusionNoReflection"
	natExclusionNoTarget           msg.Key = "config.nat.exclusionNoTarget"
	natInternalLengthMismatch      msg.Key = "config.nat.internalLengthMismatch"
	natIpv4TargetExpected          msg.Key = "config.nat.ipv4TargetExpected"
	natIpv6NoReflection            msg.Key = "config.nat.ipv6NoReflection"
	natIpv6TargetExpected          msg.Key = "config.nat.ipv6TargetExpected"
	natIpv6TargetNotHeld           msg.Key = "config.nat.ipv6TargetNotHeld"
	natLeftOutDestinationsRequired msg.Key = "config.nat.leftOutDestinationsRequired"
	natLiteralIpv4Expected         msg.Key = "config.nat.literalIpv4Expected"
	natLiteralIpv6Expected         msg.Key = "config.nat.literalIpv6Expected"
	natLoopbackTarget              msg.Key = "config.nat.loopbackTarget"
	natNegatedNoReflection         msg.Key = "config.nat.negatedNoReflection"
	natOneToOneLeftOutLimit        msg.Key = "config.nat.oneToOneLeftOutLimit"
	natOneToOneOverlap             msg.Key = "config.nat.oneToOneOverlap"
	natOneToOnePrefixExpected      msg.Key = "config.nat.oneToOnePrefixExpected"
	natPortForwardLeftOutLimit     msg.Key = "config.nat.portForwardLeftOutLimit"
	natPortForwardOverlap          msg.Key = "config.nat.portForwardOverlap"
	natProxied                     msg.Key = "config.nat.proxied"
	natRangeHoldsFirewallAddress   msg.Key = "config.nat.rangeHoldsFirewallAddress"
	natRangeHoldsGateway           msg.Key = "config.nat.rangeHoldsGateway"
	natRangeHoldsManagement        msg.Key = "config.nat.rangeHoldsManagement"
	natRangeHoldsVirtualAddress    msg.Key = "config.nat.rangeHoldsVirtualAddress"
	natShiftPastEnd                msg.Key = "config.nat.shiftPastEnd"
	natShiftTooManyEntries         msg.Key = "config.nat.shiftTooManyEntries"
	natTargetLinkDisabled          msg.Key = "config.nat.targetLinkDisabled"
	natTargetRequired              msg.Key = "config.nat.targetRequired"
	natUnicastTargetExpected       msg.Key = "config.nat.unicastTargetExpected"
	natZoneRequired                msg.Key = "config.nat.zoneRequired"
)

// maxNATMapEntries caps the map entries shifted port ranges render, which grow with ports, zones and sources.
const maxNATMapEntries = 65536

// validateNAT checks the port forwards and 1:1 entries against the zones, address objects and the
// firewall's own static addresses, with pfSense's rules.
func validateNAT(d *declaration) []FieldError {
	var out []FieldError
	proxies := proxied(d)
	bad := func(path string, m *msg.Error) {
		if len(out) < 100 {
			out = append(out, fieldError(path, m))
		}
	}
	zones := map[string]bool{}
	for _, z := range d.Zones {
		zones[z.ID] = true
	}
	addresses := map[string]address{}
	for _, a := range d.Aliases.Addresses {
		addresses[a.ID] = a
	}
	refFamily := func(path, id string, six bool) {
		if _, ok := addresses[id]; ok {
			if six && !addressMatchesFamily(addresses, id, true, false) {
				bad(path, msg.New(natAliasIpv6Expected))
			} else if !six && !addressMatchesFamily(addresses, id, false, false) {
				bad(path, msg.New(natAliasIpv4Expected))
			}
		} else if lit, ok := parseAddressLiteral(id); ok {
			if six && lit.family != 6 {
				bad(path, msg.New(natLiteralIpv6Expected))
			} else if !six && lit.family != 4 {
				bad(path, msg.New(natLiteralIpv4Expected))
			}
		} else {
			bad(path, msg.New(fieldAddressExpected))
		}
	}
	ref := func(path, id string) { refFamily(path, id, false) }
	leftOut := func(path, id string) {
		if a, ok := addresses[id]; ok && a.dynamic() {
			bad(path, msg.New(fieldNegatedDynamic))
		}
	}
	unique := func(prefix string, i int, v identity, seen map[string]bool) {
		if seen[v.ID] {
			bad(fmt.Sprintf("%s/%d/id", prefix, i), msg.New(fieldIDDuplicate))
		}
		if invalidText(v.Name, true) {
			bad(fmt.Sprintf("%s/%d/name", prefix, i), msg.New(fieldControlCharacters))
		}
		if seen["name:"+v.Name] {
			bad(fmt.Sprintf("%s/%d/name", prefix, i), msg.New(fieldNameTaken))
		}
		seen[v.ID], seen["name:"+v.Name] = true, true
	}

	type span struct{ first, last int }
	spans := make([]span, len(d.NAT.PortForwards))
	budget := maxNATMapEntries
	seen := map[string]bool{}
	for i, f := range d.NAT.PortForwards {
		p := fmt.Sprintf("/nat/portForwards/%d", i)
		unique("/nat/portForwards", i, f.identity, seen)
		if len(f.IngressZones) == 0 {
			bad(p+"/ingressZones", msg.New(natZoneRequired))
		}
		for j, z := range f.IngressZones {
			if !zones[z] {
				bad(fmt.Sprintf("%s/ingressZones/%d", p, j), msg.New(fieldZoneMissing))
			}
		}
		six := f.Family == "ipv6"
		// The left-out sources share one nft line, as a negated rule side does. An empty negation has always meant
		// any source, and saved forwards hold it, so it stays.
		if f.FromNegated && len(f.From) > maxLeftOut {
			bad(p+"/from", msg.New(natPortForwardLeftOutLimit).With(map[string]any{"count": maxLeftOut}))
		}
		for j, a := range f.From {
			refFamily(fmt.Sprintf("%s/from/%d", p, j), a, six)
			if f.FromNegated {
				leftOut(fmt.Sprintf("%s/from/%d", p, j), a)
			}
		}
		if f.To.Address != "" {
			refFamily(p+"/to/address", f.To.Address, six)
			if f.ToNegated {
				leftOut(p+"/to/address", f.To.Address)
			}
		}
		if f.ToNegated && f.Reflection {
			bad(p+"/reflection", msg.New(natNegatedNoReflection))
		} else if six && f.Reflection {
			bad(p+"/reflection", msg.New(natIpv6NoReflection))
		}
		first, last, ok := portSpan(f.Ports)
		if !ok {
			bad(p+"/ports", msg.New(fieldPortRangeExpected))
		} else if l, taken := managementTaken(d, f); taken {
			bad(p+"/ports", portTaken(l, "tcp"))
		}
		spans[i] = span{first, last}
		switch {
		case f.NoRedirect && (f.Target != nil || f.TargetPort != nil):
			bad(p+"/target", msg.New(natExclusionNoTarget))
		case !f.NoRedirect && f.Target == nil:
			bad(p+"/target", msg.New(natTargetRequired))
		case f.Target != nil && !f.Target.Self && six:
			a, e := netip.ParseAddr(f.Target.Address)
			switch {
			case e != nil || !a.Is6() || a.Is4In6():
				bad(p+"/target/address", msg.New(natIpv6TargetNotHeld))
			case disabledHolder(d, a) != "":
				bad(p+"/target/address", msg.New(natTargetLinkDisabled).With(map[string]any{"link": disabledHolder(d, a)}))
			case !firewallHolds(d, a):
				// The firewall's addresses from DHCPv6 or a delegated prefix are not known here; self reaches them.
				bad(p+"/target/address", msg.New(natIpv6TargetExpected))
			}
		case f.Target != nil && !f.Target.Self:
			a, e := netip.ParseAddr(f.Target.Address)
			switch {
			case e != nil || !a.Is4():
				bad(p+"/target/address", msg.New(natIpv4TargetExpected))
			case a.IsLoopback():
				// Linux drops a connection translated to 127.0.0.0/8 from another interface unless route_localnet is set.
				bad(p+"/target/address", msg.New(natLoopbackTarget))
			case !validUnicast(a):
				bad(p+"/target/address", msg.New(natUnicastTargetExpected))
			case slices.ContainsFunc(proxies, func(x netip.Prefix) bool { return x.Contains(a) }):
				bad(p+"/target/address", msg.New(natProxied))
			}
		}
		if f.TargetPort != nil && ok && *f.TargetPort+last-first > 65535 {
			bad(p+"/targetPort", msg.New(natShiftPastEnd))
		}
		// A shifted range renders one map entry per port, zone and source; the whole configuration has a budget.
		if f.Enabled && f.TargetPort != nil && ok && *f.TargetPort != first && last != first {
			sources := 1
			if !f.FromNegated {
				sources = max(1, len(f.From))
			}
			lines := len(f.IngressZones) * sources
			if f.Reflection {
				lines += sources // the reflection copy, once for internal clients
			}
			if budget -= (last - first + 1) * lines; budget < 0 {
				bad(p+"/targetPort", msg.New(natShiftTooManyEntries).With(map[string]any{"count": maxNATMapEntries}))
				budget = maxNATMapEntries // report once per crossing forward, not for every one after it
			}
		}
	}
	// pfSense refuses two forwards that would catch the same connections: same source, destination, an
	// ingress zone, a protocol and overlapping ports. Forwards differing in any of those are ordered. Validation
	// runs on every read, so the forwards are bucketed by those keys and each bucket swept in port order.
	type entry struct{ index, first, last int }
	buckets := map[string][]entry{}
	for i, f := range d.NAT.PortForwards {
		if !f.Enabled || f.NoRedirect || spans[i].first == 0 {
			continue
		}
		canonicalFrom := make([]string, len(f.From))
		for k, v := range f.From {
			canonicalFrom[k] = canonicalAddressRef(v)
		}
		slices.Sort(canonicalFrom)
		from := strings.Join(slices.Compact(canonicalFrom), ",")
		protocols := []string{f.Protocol}
		if f.Protocol == "tcp-udp" {
			protocols = []string{"tcp", "udp"}
		}
		toAddr := canonicalAddressRef(f.To.Address)
		for _, zone := range slices.Compact(slices.Sorted(slices.Values(f.IngressZones))) {
			for _, protocol := range protocols {
				key := fmt.Sprintf("%s|%t|%s|%t|%t|%s|%s|%s", cmp.Or(f.Family, "ipv4"), f.FromNegated, from, f.ToNegated, f.To.Self, toAddr, zone, protocol)
				buckets[key] = append(buckets[key], entry{i, spans[i].first, spans[i].last})
			}
		}
	}
	overlapping := map[int]int{}
	for _, list := range buckets {
		slices.SortFunc(list, func(a, b entry) int { return a.first - b.first })
		reach := list[0]
		for _, e := range list[1:] {
			if e.first <= reach.last {
				later, other := max(e.index, reach.index), min(e.index, reach.index)
				if prev, seen := overlapping[later]; !seen || other < prev {
					overlapping[later] = other
				}
			}
			if e.last > reach.last {
				reach = e
			}
		}
	}
	for _, j := range slices.Sorted(maps.Keys(overlapping)) {
		bad(fmt.Sprintf("/nat/portForwards/%d/ports", j), msg.New(natPortForwardOverlap).With(map[string]any{"name": d.NAT.PortForwards[overlapping[j]].Name}))
	}

	// own holds the firewall's static IPv4 addresses; primary is each segment's first, which the firewall's own
	// traffic and the outbound masquerade use. 1:1 may take over an extra address, pfSense's IP alias, but never these.
	// The masquerade uses another one when the gateway is in another subnet: an apply refuses that (render's checkExternal).
	var own, primary []netip.Addr
	for _, s := range d.Segments {
		if s.Addressing.IPv4.Mode != render.IPv4Static {
			continue
		}
		for j, raw := range s.Addressing.IPv4.Addresses {
			if p, e := netip.ParsePrefix(raw); e == nil {
				own = append(own, p.Addr())
				if j == 0 {
					primary = append(primary, p.Addr())
				}
			}
		}
	}
	// A virtual address or block is the firewall's own, held for its services: 1:1 NAT takes it over in neither
	// direction.
	var virtual []netip.Prefix
	for _, v := range d.VirtualAddresses {
		if x, ok := vipPrefix(v); ok && x.Addr().Is4() && v.held() {
			virtual = append(virtual, x)
		}
	}
	overlapsVirtual := func(p netip.Prefix) bool { return slices.ContainsFunc(virtual, p.Overlaps) }
	holdsOwn := func(p netip.Prefix) bool { return slices.ContainsFunc(own, p.Contains) || overlapsVirtual(p) }
	holdsPrimary := func(p netip.Prefix) bool { return slices.ContainsFunc(primary, p.Contains) }
	// A 1:1 entry on a management zone, or a reflected one, catches new connections to its external range before the
	// anti-lockout rule does, as a forward does (managementTaken): it may take no management or recovery address.
	var managed []netip.Addr
	if m := d.Management; m != nil {
		for _, s := range d.Segments {
			if managedSegment(m, s) {
				for _, p := range staticPrefixes(s) {
					managed = append(managed, p.Addr())
				}
			}
		}
		// The web interface and SSH also answer on a WireGuard interface's own addresses in a management zone.
		for _, w := range d.VPN.WireGuard {
			if w.Enabled && managementZone(d, w.Zone) {
				for _, raw := range w.Addresses {
					if p, err := netip.ParsePrefix(raw); err == nil && p.Addr().Is4() {
						managed = append(managed, p.Addr())
					}
				}
			}
		}
	}
	holdsManaged := func(p netip.Prefix) bool { return slices.ContainsFunc(managed, p.Contains) }
	externals := make([]netip.Prefix, len(d.NAT.OneToOne))
	seen = map[string]bool{}
	for i, o := range d.NAT.OneToOne {
		p := fmt.Sprintf("/nat/oneToOne/%d", i)
		unique("/nat/oneToOne", i, o.identity, seen)
		if !zones[o.Zone] {
			bad(p+"/zone", msg.New(fieldZoneMissing))
		} else if o.Enabled && !o.NoBinat && policyIPsecZone(d, o.Zone) {
			bad(p+"/zone", msg.New(natPolicyOneToOne))
		}
		for j, a := range o.Destination {
			ref(fmt.Sprintf("%s/destination/%d", p, j), a)
			if o.DestinationNegated {
				leftOut(fmt.Sprintf("%s/destination/%d", p, j), a)
			}
		}
		if o.DestinationNegated {
			if len(o.Destination) == 0 && !o.NoBinat {
				bad(p+"/destinationNegated", msg.New(natLeftOutDestinationsRequired))
			}
			// The left-out destinations share one nft rule, as a negated rule side does.
			if len(o.Destination) > maxLeftOut {
				bad(p+"/destination", msg.New(natOneToOneLeftOutLimit).With(map[string]any{"count": maxLeftOut}))
			}
		}
		internal, ok := prefix4(o.Internal)
		if !ok {
			bad(p+"/internal", msg.New(natOneToOnePrefixExpected))
		} else if holdsOwn(internal) {
			bad(p+"/internal", msg.New(natRangeHoldsFirewallAddress))
		} else if slices.ContainsFunc(proxies, internal.Overlaps) {
			bad(p+"/internal", msg.New(natProxied))
		}
		if o.NoBinat {
			if o.External != "" {
				bad(p+"/external", msg.New(natExclusionNoExternal))
			}
			// It is matched on its internal hosts and zone alone; anything else would be silently ignored.
			if len(o.Destination) > 0 || o.DestinationNegated {
				bad(p+"/destination", msg.New(natExclusionNoDestination))
			}
			if o.Reflection {
				bad(p+"/reflection", msg.New(natExclusionNoReflection))
			}
			continue
		}
		external, extOK := prefix4(o.External)
		switch {
		case !extOK:
			bad(p+"/external", msg.New(natOneToOnePrefixExpected))
		case overlapsVirtual(external):
			bad(p+"/external", msg.New(natRangeHoldsVirtualAddress))
		case holdsPrimary(external):
			bad(p+"/external", msg.New(natRangeHoldsGateway))
		case o.Enabled && (o.Reflection || managementZone(d, o.Zone)) && holdsManaged(external):
			bad(p+"/external", msg.New(natRangeHoldsManagement))
		case ok && external.Bits() != internal.Bits():
			bad(p+"/internal", msg.New(natInternalLengthMismatch))
		}
		if !extOK || !o.Enabled {
			continue
		}
		externals[i] = external
		for k, other := range externals[:i] {
			if other.IsValid() && other.Overlaps(external) {
				bad(p+"/external", msg.New(natOneToOneOverlap).With(map[string]any{"name": d.NAT.OneToOne[k].Name}))
				break
			}
		}
	}
	return out
}

// managementTaken is the management listener (SSH, the web interface) whose TCP port the enabled forward f diverts,
// and whether it diverts one. Destination NAT runs before the input chain, so a forward on a management zone
// (the management segment's, a recovery segment's, or one of management.zones) whose destination can be the
// firewall takes the port from the anti-lockout rule.
func managementTaken(d *declaration, f portForward) (hostListener, bool) {
	first, last, ok := portSpan(f.Ports)
	if d.Management == nil || !f.Enabled || f.NoRedirect || f.Protocol == "udp" || !ok {
		return hostListener{}, false
	}
	m := d.Management
	// management.zones' addresses are learnt at runtime; the management and recovery segments' IPv4 ones are static.
	runtime := slices.ContainsFunc(f.IngressZones, func(z string) bool { return slices.Contains(m.Zones, z) })
	on := slices.ContainsFunc(f.IngressZones, func(z string) bool { return managementZone(d, z) })
	// Only a single IPv4 address that is none of the firewall's static ones (a segment's, a WireGuard interface's, a held
	// virtual address) is clearly another host's; an uplink's address from DHCP or PPP is left out, as the management
	// segment's own address stays reachable.
	// This firewall (negated too: fib's local is the incoming interface's), a negated address, an alias, a network, a
	// range and an IPv6 address (SLAAC, delegated and link-local ones are learnt at runtime) can all be the firewall's.
	a, err := netip.ParseAddr(f.To.Address)
	reaches := on && (f.ToNegated || runtime || err != nil || !a.Is4() || newListenIndex(d).own[a] || firewallHolds(d, a))
	// A reflected forward catches connections on the internal segments too, the management segment among them, to its
	// destination: an alias, or a literal holding a management or recovery address. With self, render keeps the
	// internal segments' own addresses out.
	if lit, ok := parseAddressLiteral(f.To.Address); f.Reflection && !f.To.Self && !reaches {
		reaches = !ok || slices.ContainsFunc(d.Segments, func(s segment) bool {
			return managedSegment(m, s) && slices.ContainsFunc(staticPrefixes(s), func(p netip.Prefix) bool {
				a := p.Addr()
				switch lit.kind {
				case "network":
					return lit.prefix.Contains(a)
				case "range":
					return lit.first.Compare(a) <= 0 && a.Compare(lit.last) <= 0
				}
				return lit.canonical == a.String()
			})
		})
	}
	if !reaches {
		return hostListener{}, false
	}
	for _, l := range hostListeners(d) {
		if (l.what == sshListener || l.what == webListener) && first <= l.port && l.port <= last {
			return l, true
		}
	}
	return hostListener{}, false
}

// managedSegment reports whether s is the management segment or a recovery segment.
func managedSegment(m *management, s segment) bool {
	return s.ID == m.Segment || slices.Contains(m.RecoverySegments, s.ID)
}

// managementZone reports whether z is a management zone: the management segment's, a recovery segment's or one of
// management.zones.
func managementZone(d *declaration, z string) bool {
	m := d.Management
	return m != nil && (slices.Contains(m.Zones, z) || slices.ContainsFunc(d.Segments, func(s segment) bool { return managedSegment(m, s) && s.Zone == z }))
}

// portSpan parses "port" or "first-last" within 1-65535.
func portSpan(s string) (int, int, bool) {
	lo, hi, isRange := strings.Cut(s, "-")
	if !isRange {
		hi = lo
	}
	a, e1 := strconv.Atoi(lo)
	b, e2 := strconv.Atoi(hi)
	if e1 != nil || e2 != nil || a < 1 || b > 65535 || a > b || strconv.Itoa(a) != lo || strconv.Itoa(b) != hi {
		return 0, 0, false
	}
	return a, b, true
}

// prefix4 parses an IPv4 address (as a /32) or an IPv4 prefix with its host bits zero.
func prefix4(s string) (netip.Prefix, bool) {
	if a, e := netip.ParseAddr(s); e == nil {
		return netip.PrefixFrom(a, 32), a.Is4()
	}
	p, e := netip.ParsePrefix(s)
	return p, e == nil && p.Addr().Is4() && p == p.Masked()
}
