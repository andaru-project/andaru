package config

import (
	"fmt"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"unicode"
)

// maxRuleLines caps the nft lines one rule renders to.
const maxRuleLines = 4096

// maxLeftOut caps the aliases left out on one nft line, where each is one match whatever it holds. The kernel caps a
// rule's expression bytes: it refused the heaviest line a port forward renders at 49 aliases (6.12, amd64, measured
// 2026-11-22), and 40 leaves room for other kernels and one more match. A group is one alias.
// TestLeftOutCapLoads (render, integration) loads that line at this cap: change both together.
const maxLeftOut = 40

// What a rule that can never match is told. A legacy rule split by upgradeLegacy may be such a rule.
const (
	neverAddresses = "The source and destination addresses are of different families, so this rule can never match."
	neverPorts     = "No port alias is of the family of the rule's addresses, so this rule can never match."
)

// ICMP types a port alias may name; nft knows them by these names.
var icmpTypes = map[string][]string{
	"icmp":   {"echo-request", "echo-reply", "destination-unreachable", "time-exceeded", "parameter-problem", "timestamp-request", "timestamp-reply"},
	"icmpv6": {"echo-request", "echo-reply", "destination-unreachable", "packet-too-big", "time-exceeded", "parameter-problem"},
}

// negatedDynamic refuses a URL or host-name alias on a side that leaves it out: its set is empty until its list is
// fetched, and leaving out an empty set lets every address through.
const negatedDynamic = "An alias fed from a URL or from host names cannot be left out yet: until its list is fetched it is empty, and leaving it out would let every address through."

// validatePolicy checks the aliases, the rules and the management section against each other and the topology.
// It reports limit errors at most.
func validatePolicy(d *declaration, limit int) []FieldError {
	var out []FieldError
	bad := func(path, key, msg string, params map[string]any) {
		if len(out) < limit {
			out = append(out, FieldError{Path: path, Message: msg, Key: key, Params: params})
		}
	}
	unique := func(prefix string, i int, v identity, seen map[string]bool) {
		if seen[v.ID] {
			bad(fmt.Sprintf("%s/%d/id", prefix, i), "config.field.idDuplicate", "Duplicate object identity.", nil)
		}
		if invalidText(v.Name, true) {
			bad(fmt.Sprintf("%s/%d/name", prefix, i), "config.field.controlCharacters", "Control or format characters are not allowed.", nil)
		}
		if seen["name:"+v.Name] {
			bad(fmt.Sprintf("%s/%d/name", prefix, i), "config.field.nameTaken", "Name already exists in this collection.", nil)
		}
		seen[v.ID], seen["name:"+v.Name] = true, true
	}

	addresses := map[string]*address{}
	seen := map[string]bool{}
	for i := range d.Aliases.Addresses {
		a := &d.Aliases.Addresses[i]
		unique("/aliases/addresses", i, a.identity, seen)
		addresses[a.ID] = a
	}
	// families says which address families an address object holds: 4, 6 or both for a group.
	families := map[string]map[int]bool{}
	for i := range d.Aliases.Addresses {
		a := &d.Aliases.Addresses[i]
		p := fmt.Sprintf("/aliases/addresses/%d", i)
		f := map[int]bool{}
		fields := map[string]bool{"address": a.Address != "", "prefix": a.Prefix != "", "first": a.First != "" || a.Last != "", "members": a.Members != nil,
			"url": a.URL != "", "names": a.Names != nil, "refreshSeconds": a.RefreshSeconds != 0}
		want := map[string][]string{"host": {"address"}, "network": {"prefix"}, "range": {"first"}, "group": {"members"},
			"url": {"url", "refreshSeconds"}, "hostnames": {"names", "refreshSeconds"}}[a.Kind]
		for field, set := range fields {
			if set && !slices.Contains(want, field) {
				bad(p+"/"+field, "config.policy.addressFieldUnused", "Not used by this kind of address.", nil)
			}
		}
		switch a.Kind {
		case "host":
			v, e := netip.ParseAddr(a.Address)
			if e != nil || v.Zone() != "" || v.Is4In6() || !v.IsValid() {
				bad(p+"/address", "config.policy.hostExpected", "Expected one IPv4 or IPv6 address.", nil)
			} else {
				f[familyOf(v)] = true
			}
		case "network":
			v, e := netip.ParsePrefix(a.Prefix)
			if e != nil || v.Addr().Is4In6() || v != v.Masked() {
				bad(p+"/prefix", "config.policy.networkExpected", "Expected a network prefix with its host bits zero.", nil)
			} else {
				f[familyOf(v.Addr())] = true
			}
		case "range":
			first, e1 := netip.ParseAddr(a.First)
			last, e2 := netip.ParseAddr(a.Last)
			switch {
			case e1 != nil || first.Zone() != "":
				bad(p+"/first", "config.policy.addressExpected", "Expected an IPv4 or IPv6 address.", nil)
			case e2 != nil || last.Zone() != "" || first.Is4() != last.Is4() || last.Less(first):
				bad(p+"/last", "config.policy.rangeEndInvalid", "Expected an address of the same family, not before the first.", nil)
			default:
				f[familyOf(first)] = true
			}
		case "group":
			if len(a.Members) == 0 {
				bad(p+"/members", "config.policy.groupEmpty", "A group needs at least one member.", nil)
			}
			for j, m := range a.Members {
				if member, ok := addresses[m]; ok {
					if member.Kind == "group" {
						bad(fmt.Sprintf("%s/members/%d", p, j), "config.policy.addressMemberInvalid", "Members must be existing address aliases that are not groups.", nil)
					} else if member.dynamic() {
						bad(fmt.Sprintf("%s/members/%d", p, j), "config.policy.dynamicMember", "An alias fed from a URL or from host names cannot be a group's member yet.", nil)
					}
				} else if _, ok := parseAddressLiteral(m); !ok {
					bad(fmt.Sprintf("%s/members/%d", p, j), "config.policy.addressMemberOrLiteralInvalid", "Members must be existing non-group address aliases or literal IP addresses, network prefixes, or ranges.", nil)
				}
			}
		case "url":
			if !aliasURL(a.URL) {
				bad(p+"/url", "config.policy.urlInvalid", "Expected an https or http URL with a host, a valid port if any, no user name or password, and no spaces or invisible characters.", nil)
			}
		case "hostnames":
			for j, name := range a.Names {
				lower := strings.ToLower(name)
				labels := strings.Split(lower, ".")
				// A resolver reads a name whose last label is a number, such as 127.1 or 0x7f.1, as an address.
				last := labels[len(labels)-1]
				_, numeric := strconv.ParseUint(last, 10, 64)
				if hex, ok := strings.CutPrefix(last, "0x"); ok {
					_, numeric = strconv.ParseUint(hex, 16, 64)
				}
				if _, e := netip.ParseAddr(name); e == nil || !searchDomain.MatchString(lower) || numeric == nil {
					bad(fmt.Sprintf("%s/names/%d", p, j), "config.policy.hostNameExpected", "Expected a host name, such as vpn.example.com, not an address.", nil)
				} else if slices.ContainsFunc(a.Names[:j], func(n string) bool { return strings.EqualFold(n, name) }) {
					bad(fmt.Sprintf("%s/names/%d", p, j), "config.policy.hostNameDuplicate", "Host name is listed twice.", nil)
				}
			}
		}
		if a.dynamic() {
			if a.RefreshSeconds < 60 || a.RefreshSeconds > 86400 {
				bad(p+"/refreshSeconds", "config.policy.refreshInvalid", "Expected a refresh interval from 60 to 86400 seconds.", nil)
			}
			if a.Kind == "hostnames" && len(a.Names) == 0 {
				bad(p+"/names", "config.policy.hostNamesRequired", "Expected at least one host name.", nil)
			}
			// Its members are known only once fetched or resolved.
			f[4], f[6] = true, true
		}
		families[a.ID] = f
	}
	for _, a := range d.Aliases.Addresses {
		if a.Kind == "group" {
			for _, m := range a.Members {
				if fams, ok := families[m]; ok {
					for family := range fams {
						families[a.ID][family] = true
					}
				} else if lit, ok := parseAddressLiteral(m); ok {
					families[a.ID][lit.family] = true
				}
			}
		}
	}

	services := map[string]*portAlias{}
	seen = map[string]bool{}
	for i := range d.Aliases.Ports {
		s := &d.Aliases.Ports[i]
		unique("/aliases/ports", i, s.identity, seen)
		services[s.ID] = s
	}
	for i := range d.Aliases.Ports {
		s := &d.Aliases.Ports[i]
		p := fmt.Sprintf("/aliases/ports/%d", i)
		ports, types, members := s.Protocol == "tcp" || s.Protocol == "udp", icmpTypes[s.Protocol] != nil, s.Protocol == "group"
		if !ports && s.Ports != nil {
			bad(p+"/ports", "config.policy.portsOnlyTcpUdp", "Only tcp and udp port aliases have ports.", nil)
		}
		if !types && s.Types != nil {
			bad(p+"/types", "config.policy.typesOnlyIcmp", "Only icmp and icmpv6 port aliases have types.", nil)
		}
		if !members && s.Members != nil {
			bad(p+"/members", "config.policy.membersOnlyGroups", "Only groups have members.", nil)
		}
		if ports && len(s.Ports) == 0 {
			bad(p+"/ports", "config.policy.portsRequired", "A tcp or udp port alias needs at least one port.", nil)
		}
		for j, raw := range s.Ports {
			lo, hi, isRange := strings.Cut(raw, "-")
			if !isRange {
				hi = lo
			}
			a, e1 := strconv.Atoi(lo)
			b, e2 := strconv.Atoi(hi)
			if e1 != nil || e2 != nil || a < 1 || b > 65535 || a > b || strconv.Itoa(a) != lo || strconv.Itoa(b) != hi {
				bad(fmt.Sprintf("%s/ports/%d", p, j), "config.field.portRangeExpected", "Expected a port or a first-last range within 1-65535.", nil)
			}
		}
		for j, t := range s.Types {
			if !slices.Contains(icmpTypes[s.Protocol], t) {
				bad(fmt.Sprintf("%s/types/%d", p, j), "config.policy.icmpTypeUnknown", "Unknown "+s.Protocol+" type.", map[string]any{"protocol": s.Protocol})
			}
		}
		if members && len(s.Members) == 0 {
			bad(p+"/members", "config.policy.groupEmpty", "A group needs at least one member.", nil)
		}
		for j, m := range s.Members {
			if member, ok := services[m]; ok {
				if member.Protocol == "group" {
					bad(fmt.Sprintf("%s/members/%d", p, j), "config.policy.portMemberInvalid", "Members must be existing port aliases that are not groups.", nil)
				}
			} else if _, _, ok := parsePortLiteral(m); !ok {
				bad(fmt.Sprintf("%s/members/%d", p, j), "config.policy.portMemberOrLiteralInvalid", "Members must be existing non-group port aliases or literal ports (such as tcp/443, udp/53, or icmp/echo-request).", nil)
			}
		}
	}

	zones := map[string]bool{}
	for _, z := range d.Zones {
		zones[z.ID] = true
	}
	ruleIDs := map[string]bool{}
	for i, r := range d.Rules {
		p := fmt.Sprintf("/rules/%d", i)
		// A rule's name says what it is for and need not be the only one: its place in the list tells rules apart.
		if ruleIDs[r.ID] {
			bad(p+"/id", "config.field.idDuplicate", "Duplicate object identity.", nil)
		}
		ruleIDs[r.ID] = true
		if invalidText(r.Name, true) {
			bad(p+"/name", "config.field.controlCharacters", "Control or format characters are not allowed.", nil)
		}
		if !slices.Contains([]string{"accept", "drop", "reject"}, r.Action) {
			bad(p+"/action", "config.policy.actionInvalid", "Expected accept, drop or reject.", nil)
		}
		// side checks one side and returns the families its addresses hold; none means it matches both.
		side := func(field string, s ruleSide) map[int]bool {
			for j, ref := range s.Zones {
				if ref != firewallZone && !zones[ref] {
					bad(fmt.Sprintf("%s/%s/zones/%d", p, field, j), "config.field.zoneMissing", "Expected an existing zone.", nil)
				}
			}
			f := map[int]bool{}
			for j, ref := range s.Addresses {
				if addresses[ref] != nil {
					for family := range families[ref] {
						f[family] = true
					}
				} else if lit, ok := parseAddressLiteral(ref); ok {
					f[lit.family] = true
				} else {
					bad(fmt.Sprintf("%s/%s/addresses/%d", p, field, j), "config.field.addressExpected", "Expected an existing address alias or a literal IP address, network prefix, or range.", nil)
				}
			}
			if s.Not {
				if len(s.Addresses) == 0 {
					bad(fmt.Sprintf("%s/%s/not", p, field), "config.policy.leftOutRequired", "Name the addresses to leave out.", nil)
				}
				for j, ref := range s.Addresses {
					if a := addresses[ref]; a != nil && a.dynamic() {
						bad(fmt.Sprintf("%s/%s/addresses/%d", p, field, j), "config.field.negatedDynamic", negatedDynamic, nil)
					}
				}
				if len(s.Addresses) > maxLeftOut {
					bad(fmt.Sprintf("%s/%s/addresses", p, field), "config.policy.sideLeftOutLimit", fmt.Sprintf("A side leaves out at most %d aliases. Put more of them in a group.", maxLeftOut), map[string]any{"count": maxLeftOut})
				}
				// Every address but the named ones: either family can match.
				return map[int]bool{}
			}
			return f
		}
		from, to := side("from", r.From), side("to", r.To)
		if j := slices.Index(r.From.Zones, firewallZone); j >= 0 {
			bad(fmt.Sprintf("%s/from/zones/%d", p, j), "config.policy.firewallSource", "The firewall is a destination only: there are no rules yet for what the firewall itself sends.", nil)
		}
		if r.From.Not && r.To.Not && len(r.From.Addresses) <= maxLeftOut && len(r.To.Addresses) <= maxLeftOut && len(r.From.Addresses)+len(r.To.Addresses) > maxLeftOut {
			bad(p+"/to/addresses", "config.policy.ruleLeftOutLimit", fmt.Sprintf("A rule leaves out at most %d aliases on its two sides together. Put more of them in a group.", maxLeftOut), map[string]any{"count": maxLeftOut})
		}
		if r.toFirewall() && len(r.To.Zones) > 1 {
			bad(p+"/to/zones", "config.policy.firewallWithZones", "The firewall stands alone as a destination. Reaching it and other zones takes two rules.", nil)
		}
		if len(from) > 0 && len(to) > 0 && !(from[4] && to[4]) && !(from[6] && to[6]) {
			bad(p+"/to/addresses", "config.policy.neverAddresses", neverAddresses, nil)
		}
		// The families a port alias or literal can match: icmp only IPv4, icmpv6 only IPv6, ports both.
		offered, leaves := map[int]bool{}, 0
		recordProtocol := func(proto string) {
			switch proto {
			case "icmp":
				offered[4] = true
				leaves++
			case "icmpv6":
				offered[6] = true
				leaves++
			case "tcp", "udp":
				offered[4], offered[6] = true, true
				leaves++
			}
		}
		recordLeaf := func(ref string) bool {
			if s := services[ref]; s != nil {
				recordProtocol(s.Protocol)
				return true
			}
			if proto, _, ok := parsePortLiteral(ref); ok {
				recordProtocol(proto)
				return true
			}
			return false
		}
		for j, ref := range r.Ports {
			if s := services[ref]; s != nil && s.Protocol == "group" {
				for _, m := range s.Members {
					recordLeaf(m)
				}
				continue
			}
			if !recordLeaf(ref) {
				bad(fmt.Sprintf("%s/ports/%d", p, j), "config.policy.portExpected", "Expected an existing port alias or a literal port (such as tcp/443, udp/53, or icmp/echo-request).", nil)
			}
		}
		meets := func(f int) bool { return (len(from) == 0 || from[f]) && (len(to) == 0 || to[f]) && offered[f] }
		if len(offered) > 0 && !meets(4) && !meets(6) {
			bad(p+"/ports", "config.policy.neverPorts", neverPorts, nil)
		}
		// Each zone x address x port alias combination of the two sides is one nft line; a runaway rule would
		// exhaust the host's filter. Times two: an alias holding both families renders one line per family.
		// A negated side is one line whatever it names.
		lines := func(s ruleSide) int {
			if s.Not {
				return max(1, len(s.Zones))
			}
			return max(1, len(s.Zones)) * max(1, len(s.Addresses))
		}
		if 2*lines(r.From)*lines(r.To)*max(1, leaves) > maxRuleLines {
			bad(p, "config.policy.ruleTooLarge", "This rule expands to too many filter lines. Use address groups or fewer port aliases.", nil)
		}
	}

	if m := d.Management; m != nil {
		if !slices.ContainsFunc(d.Segments, func(s segment) bool { return s.ID == m.Segment }) {
			bad("/management/segment", "config.policy.segmentMissing", "Expected an existing segment.", nil)
		}
		for j, ref := range m.AllowedSources {
			if a := addresses[ref]; a != nil {
				if a.dynamic() {
					bad(fmt.Sprintf("/management/allowedSources/%d", j), "config.policy.dynamicManagementSource", "An alias fed from a URL or from host names cannot be a management source yet.", nil)
				}
			} else if _, ok := parseAddressLiteral(ref); !ok {
				bad(fmt.Sprintf("/management/allowedSources/%d", j), "config.field.addressExpected", "Expected an existing address alias or a literal IP address, network prefix, or range.", nil)
			}
		}
	}
	if mode := d.NAT.Outbound.Mode; mode != "" && mode != "none" && mode != "automatic" {
		bad("/nat/outbound/mode", "config.policy.managementRuleInvalid", "Expected none or automatic.", nil)
	}
	return out
}

// aliasURL reports whether s is a URL an alias may be fed from: https or http, a host, a port in range when one is
// given, no credentials, and nothing a reader cannot see.
func aliasURL(s string) bool {
	u, e := url.Parse(s)
	if e != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Hostname() == "" || u.User != nil ||
		invalidText(s, true) || strings.ContainsFunc(s, unicode.IsSpace) {
		return false
	}
	if u.Port() == "" {
		return true
	}
	port, e := strconv.Atoi(u.Port())
	return e == nil && port >= 1 && port <= 65535
}

func familyOf(a netip.Addr) int {
	if a.Is4() {
		return 4
	}
	return 6
}

type addressLiteral struct {
	kind      string
	family    int
	canonical string
	prefix    netip.Prefix
	first     netip.Addr
	last      netip.Addr
}

// parseAddressLiteral parses an inline literal address (host IP, masked CIDR prefix, or same-family first-last range)
// using the exact rules applied to address aliases.
func parseAddressLiteral(s string) (addressLiteral, bool) {
	if s == "" {
		return addressLiteral{}, false
	}
	if strings.Contains(s, "/") {
		p, e := netip.ParsePrefix(s)
		if e != nil || p.Addr().Is4In6() || p.Addr().Zone() != "" || p != p.Masked() {
			return addressLiteral{}, false
		}
		return addressLiteral{kind: "network", family: familyOf(p.Addr()), canonical: p.String(), prefix: p}, true
	}
	if lo, hi, isRange := strings.Cut(s, "-"); isRange {
		first, e1 := netip.ParseAddr(lo)
		last, e2 := netip.ParseAddr(hi)
		if e1 != nil || e2 != nil || first.Zone() != "" || last.Zone() != "" ||
			first.Is4In6() || last.Is4In6() || first.Is4() != last.Is4() || last.Less(first) {
			return addressLiteral{}, false
		}
		return addressLiteral{kind: "range", family: familyOf(first), canonical: first.String() + "-" + last.String(), first: first, last: last}, true
	}
	a, e := netip.ParseAddr(s)
	if e != nil || a.Zone() != "" || a.Is4In6() {
		return addressLiteral{}, false
	}
	return addressLiteral{kind: "host", family: familyOf(a), canonical: a.String()}, true
}

// parsePortLiteral parses and canonicalizes an inline literal port or ICMP match:
// "tcp/<ports>", "udp/<ports>", "icmp", "icmp/<types>", "icmpv6", or "icmpv6/<types>".
// Equal-bound port ranges collapse (443-443 -> 443) and duplicate items are removed.
func parsePortLiteral(s string) (protocol, canonical string, ok bool) {
	if s == "icmp" || s == "icmpv6" {
		return s, s, true
	}
	proto, rest, cut := strings.Cut(s, "/")
	if !cut || rest == "" {
		return "", "", false
	}
	switch proto {
	case "tcp", "udp":
		parts := strings.Split(rest, ",")
		if len(parts) > 64 {
			return "", "", false
		}
		out := make([]string, 0, len(parts))
		for _, part := range parts {
			lo, hi, valid := portSpan(part)
			if !valid {
				return "", "", false
			}
			item := strconv.Itoa(lo)
			if hi != lo {
				item += "-" + strconv.Itoa(hi)
			}
			if !slices.Contains(out, item) {
				out = append(out, item)
			}
		}
		return proto, proto + "/" + strings.Join(out, ","), true
	case "icmp", "icmpv6":
		parts := strings.Split(rest, ",")
		if len(parts) > 32 {
			return "", "", false
		}
		out := make([]string, 0, len(parts))
		for _, part := range parts {
			if !slices.Contains(icmpTypes[proto], part) {
				return "", "", false
			}
			if !slices.Contains(out, part) {
				out = append(out, part)
			}
		}
		return proto, proto + "/" + strings.Join(out, ","), true
	default:
		return "", "", false
	}
}

func canonicalAddressRef(s string) string {
	if lit, ok := parseAddressLiteral(s); ok {
		return lit.canonical
	}
	return s
}

func canonicalPortRef(s string) string {
	if _, canon, ok := parsePortLiteral(s); ok {
		return canon
	}
	return s
}
