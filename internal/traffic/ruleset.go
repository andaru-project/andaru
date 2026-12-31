package traffic

import (
	"context"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"github.com/pfBlockerNG/pfBlockerNG/go/fwsim"

	"github.com/andaru-project/andaru/internal/delegation"
	"github.com/andaru-project/andaru/internal/pfblockerng"
)

// Internal set names evaluated by simEnv.Holds.
const (
	setPrefixPfb  = "pfb:"
	setSysLocal   = "sys:local"
	setSysBcast   = "sys:bcast_mcast"
	setSysInt4    = "sys:internal_4"
	setSysVirtual = "sys:virtual_4"
)

// Internal why codes returned by simEnv / fwsim.
const (
	whyCoreUnavailable = "core_unavailable"
	whySavedDiffers    = "saved_differs"
	whyUpdatePending   = "update_pending"
	whyNotApplied      = "not_applied"
	whyUnreadable      = "unreadable"
	whySetsUnknown     = "sets_unknown"
	whyRedirectDynamic = "redirect_dynamic"
)

// ruleMeta describes how a fwsim Rule.ID or Route.ID renders as structured codes/refs.
type ruleMeta struct {
	code         string
	params       map[string]any
	ref          *ObjectRef
	zone         *ZoneBadge
	isFirewall   bool
	logged       bool
	verdictCode  string
	verdictKey   string
	verdictParam map[string]any
	noRedirect   bool
	toSelf       bool
	reflected    bool
	pfFamily     uint8
	pfOrigPort   uint16
	pfNewPort    uint16
	pfbTable     string
	pfbListName  string
	pfbDirection string // "inbound" or "outbound"
	pfbAction    string // "deny" or "permit"
	proxyArp     bool
	proxyArpName string
	proxyArpAddr string
	outSegName   string
	outSegID     string
	connected    bool
	defaultRoute bool
	hairpin      bool
	masquerade   bool
	oneToOne     bool
	noMgmt       bool
}

type localOwner struct {
	ref       ObjectRef
	segmentID string
	isVirtual bool
	linkLocal bool
}

type segmentPrefix struct {
	segment    savedSegment
	prefix     netip.Prefix
	staticIPv4 bool
}

type proxyArpRoute struct {
	vip    virtualAddress
	prefix netip.Prefix
}

type proxyNdpRoute struct {
	vip         virtualAddress
	ip          netip.Addr
	hostSegment savedSegment
}

type simContext struct {
	ctx        context.Context
	mode       Mode
	d          *declaration
	in         Input
	targetPfb  *pfblockerng.Settings
	pfbSets    []pfbSetSpec
	pfbByID    map[string]map[uint8]string // listID or combined:<class> -> family -> tableName
	pfbByTable map[string]pfbSetSpec

	linksByID    map[string]savedLink
	segmentsByID map[string]savedSegment
	zonesByID    map[string]savedZone
	addrsByID    map[string]addressAlias
	portsByID    map[string]portAlias
	derivedNames map[string]string

	ingressSegment    savedSegment
	ingressLink       *savedLink
	ingressUsable     bool
	ingressIsInternal bool
	hasManagement     bool
	reflectionEnabled bool

	usablePrefixes []segmentPrefix
	enabledNetList []netip.Prefix
	localOwners    []struct {
		ip    netip.Addr
		owner localOwner
	}
	localVirtuals []struct {
		prefix netip.Prefix
		owner  localOwner
	}
	internalOwn4   map[netip.Addr]bool
	proxyArpRoutes []proxyArpRoute
	proxyNdpRoutes []proxyNdpRoute
	usedLiveDyn    bool

	unchangedTables map[string]bool
	coreUpdateDone  bool
	coreUpdateState pfblockerng.UpdateState
	coreUpdateErr   error
	listedCache     map[netip.Addr]pfblockerng.ListedAddress
	listedErr       error
	matchedPfb      map[string]matchedSetInfo // table+"|"+addr -> info

	warnings []Note
	meta     map[string]ruleMeta
}

type matchedSetInfo struct {
	set     pfblockerng.ListedSet
	country string
	asn     string
}

func newSimContext(ctx context.Context, mode Mode, d *declaration, in Input, targetPfb, livePfb *pfblockerng.Settings, ingressSegmentID string, preListed []pfblockerng.ListedAddress) *simContext {
	sc := &simContext{
		ctx:             ctx,
		mode:            mode,
		d:               d,
		in:              in,
		targetPfb:       targetPfb,
		pfbSets:         pfbSetsOf(targetPfb),
		pfbByID:         map[string]map[uint8]string{},
		pfbByTable:      map[string]pfbSetSpec{},
		linksByID:       make(map[string]savedLink, len(d.Links)),
		segmentsByID:    make(map[string]savedSegment, len(d.Segments)),
		zonesByID:       make(map[string]savedZone, len(d.Zones)),
		addrsByID:       make(map[string]addressAlias, len(d.Aliases.Addresses)),
		portsByID:       make(map[string]portAlias, len(d.Aliases.Ports)),
		derivedNames:    kernelNamesForLinks(d.Links),
		internalOwn4:    map[netip.Addr]bool{},
		unchangedTables: unchangedPfbTables(mode, targetPfb, livePfb),
		listedCache:     map[netip.Addr]pfblockerng.ListedAddress{},
		matchedPfb:      map[string]matchedSetInfo{},
		meta:            map[string]ruleMeta{},
	}
	for _, s := range sc.pfbSets {
		if sc.pfbByID[s.ID] == nil {
			sc.pfbByID[s.ID] = map[uint8]string{}
		}
		sc.pfbByID[s.ID][s.Family] = s.Table
		sc.pfbByTable[s.Table] = s
	}
	for _, la := range preListed {
		sc.listedCache[la.Address.Unmap()] = la
	}
	for _, l := range d.Links {
		sc.linksByID[l.ID] = l
	}
	for _, s := range d.Segments {
		sc.segmentsByID[s.ID] = s
	}
	for _, z := range d.Zones {
		sc.zonesByID[z.ID] = z
	}
	for _, a := range d.Aliases.Addresses {
		sc.addrsByID[a.ID] = a
	}
	for _, p := range d.Aliases.Ports {
		sc.portsByID[p.ID] = p
	}

	sc.ingressSegment = sc.segmentsByID[ingressSegmentID]
	if l, ok := sc.linksByID[sc.ingressSegment.Link]; ok {
		sc.ingressLink = &l
	}
	sc.ingressUsable = isLinkUsable(sc.ingressSegment.Link, sc.linksByID, map[string]bool{})
	sc.ingressIsInternal = sc.ingressUsable && !isUplink(sc.ingressSegment, sc.linksByID)

	if d.Management != nil && d.Management.Segment != "" {
		if ms, ok := sc.segmentsByID[d.Management.Segment]; ok && isLinkUsable(ms.Link, sc.linksByID, map[string]bool{}) {
			sc.hasManagement = true
		}
	}

	sc.collectTopology()
	sc.reflectionEnabled = sc.computeReflectionEnabled()
	return sc
}

func (sc *simContext) addWarning(code string, params map[string]any) {
	for _, existing := range sc.warnings {
		if existing.Code == code && len(existing.Params) == len(params) {
			same := true
			for k, v := range params {
				if existing.Params[k] != v {
					same = false
					break
				}
			}
			if same {
				return
			}
		}
	}
	sc.warnings = append(sc.warnings, Note{Code: code, Params: params})
}

func (sc *simContext) collectTopology() {
	for _, seg := range sc.d.Segments {
		if !isLinkUsable(seg.Link, sc.linksByID, map[string]bool{}) {
			continue
		}
		l := sc.linksByID[seg.Link]
		segUplink := isUplink(seg, sc.linksByID)

		if seg.Addressing.IPv4.Mode == "static" {
			for _, raw := range seg.Addressing.IPv4.Addresses {
				p, ok := parsePrefix(raw)
				if !ok || !p.Addr().Is4() {
					continue
				}
				sc.usablePrefixes = append(sc.usablePrefixes, segmentPrefix{segment: seg, prefix: p, staticIPv4: true})
				sc.localOwners = append(sc.localOwners, struct {
					ip    netip.Addr
					owner localOwner
				}{
					ip: p.Addr(),
					owner: localOwner{
						ref:       ObjectRef{Collection: "segments", ID: seg.ID, Name: seg.Name},
						segmentID: seg.ID,
					},
				})
				if !segUplink {
					sc.internalOwn4[p.Addr()] = true
				}
			}
		}
		if seg.Addressing.IPv6.Mode == "static" || seg.Addressing.IPv6.Mode == "delegated" {
			for _, raw := range seg.Addressing.IPv6.Addresses {
				p, ok := parsePrefix(raw)
				if !ok || !p.Addr().Is6() {
					continue
				}
				ll := isLinkLocalIPv6(p.Addr())
				if !ll {
					sc.usablePrefixes = append(sc.usablePrefixes, segmentPrefix{segment: seg, prefix: p})
				}
				sc.localOwners = append(sc.localOwners, struct {
					ip    netip.Addr
					owner localOwner
				}{
					ip: p.Addr(),
					owner: localOwner{
						ref:       ObjectRef{Collection: "segments", ID: seg.ID, Name: seg.Name},
						segmentID: seg.ID,
						linkLocal: ll,
					},
				})
			}
		}

		// Merge live dynamic addresses (and ingress IPv6 link-local for DHCPv6/NDP/MLD).
		live := findLiveLink(&l, sc.derivedNames, sc.in.LiveLinks)
		if live == nil {
			continue
		}
		dynV4 := seg.Addressing.IPv4.Mode == "dhcp" || l.Kind == "pppoe"
		dynV6 := seg.Addressing.IPv6.Mode == "slaac" || seg.Addressing.IPv6.Mode == "dhcp6" || seg.Addressing.IPv6.Mode == "delegated"
		for _, a := range live.Addresses {
			isLL := a.Scope == "link"
			if isLL {
				if seg.ID != sc.ingressSegment.ID || a.Family != "ipv6" {
					continue
				}
			} else if a.Family == "ipv4" {
				if !dynV4 {
					continue
				}
			} else {
				if !dynV6 {
					continue
				}
			}
			addr, ok := parsePlainAddr(a.Address)
			if !ok {
				continue
			}
			p := netip.PrefixFrom(addr, a.PrefixLength)
			if !p.IsValid() {
				continue
			}
			if !isLL {
				sc.usedLiveDyn = true
				dup := slices.ContainsFunc(sc.usablePrefixes, func(e segmentPrefix) bool {
					return e.segment.ID == seg.ID && e.prefix == p
				})
				if !dup {
					sc.usablePrefixes = append(sc.usablePrefixes, segmentPrefix{segment: seg, prefix: p})
				}
			}
			dupOwner := false
			for _, o := range sc.localOwners {
				if o.ip == addr && (!isLL || o.owner.segmentID == seg.ID) {
					dupOwner = true
					break
				}
			}
			if !dupOwner {
				sc.localOwners = append(sc.localOwners, struct {
					ip    netip.Addr
					owner localOwner
				}{
					ip: addr,
					owner: localOwner{
						ref:       ObjectRef{Collection: "segments", ID: seg.ID, Name: seg.Name, Kind: "interfaceLive"},
						segmentID: seg.ID,
						linkLocal: isLL,
					},
				})
			}
		}
	}

	sc.enabledNetList = make([]netip.Prefix, len(sc.usablePrefixes))
	for i, e := range sc.usablePrefixes {
		sc.enabledNetList[i] = e.prefix
	}

	for _, vip := range sc.d.VirtualAddresses {
		if vip.Kind == "proxyNdp" {
			ip, ok := parsePlainAddr(vip.Address)
			hostSeg, hasHost := sc.segmentsByID[vip.HostSegment]
			if ok && ip.Is6() && hasHost && isLinkUsable(hostSeg.Link, sc.linksByID, map[string]bool{}) {
				sc.proxyNdpRoutes = append(sc.proxyNdpRoutes, proxyNdpRoute{vip: vip, ip: ip, hostSegment: hostSeg})
			}
			continue
		}
		p, ok := parsePrefix(vip.Address)
		if !ok {
			continue
		}
		if vip.Kind == "proxyArp" {
			if p.Addr().Is4() {
				sc.proxyArpRoutes = append(sc.proxyArpRoutes, proxyArpRoute{vip: vip, prefix: p})
			}
			continue
		}
		sc.localVirtuals = append(sc.localVirtuals, struct {
			prefix netip.Prefix
			owner  localOwner
		}{
			prefix: p,
			owner: localOwner{
				ref:       ObjectRef{Collection: "virtualAddresses", ID: vip.ID, Name: vip.Name},
				isVirtual: true,
			},
		})
	}
}

func (sc *simContext) findLocalOwner(ip netip.Addr) *localOwner {
	for i := range sc.localOwners {
		o := &sc.localOwners[i]
		if o.ip == ip && (!o.owner.linkLocal || o.owner.segmentID == sc.ingressSegment.ID) {
			return &o.owner
		}
	}
	for i := range sc.localVirtuals {
		v := &sc.localVirtuals[i]
		if v.prefix.Contains(ip) {
			return &v.owner
		}
	}
	return nil
}

func (sc *simContext) isVirtual4(ip netip.Addr) bool {
	if !ip.Is4() {
		return false
	}
	for _, v := range sc.localVirtuals {
		if v.prefix.Addr().Is4() && v.prefix.Contains(ip) {
			return true
		}
	}
	return false
}

func (sc *simContext) isInternalOwn4(ip netip.Addr) bool {
	return ip.Is4() && (sc.internalOwn4[ip] || sc.isVirtual4(ip))
}

func (sc *simContext) hasVirtual4() bool {
	for _, v := range sc.localVirtuals {
		if v.prefix.Addr().Is4() {
			return true
		}
	}
	return false
}

func (sc *simContext) ingressPrimary(fam uint8) (netip.Addr, bool) {
	for _, o := range sc.localOwners {
		if o.owner.segmentID == sc.ingressSegment.ID && !o.owner.isVirtual && !o.owner.linkLocal && addrFamily(o.ip) == fam {
			return o.ip, true
		}
	}
	return netip.Addr{}, false
}

func (sc *simContext) computeReflectionEnabled() bool {
	if !sc.hasManagement {
		return false
	}
	for _, pf := range sc.d.NAT.PortForwards {
		if !pf.Enabled || pf.NoRedirect {
			continue
		}
		if pf.Reflection {
			return true
		}
		if pf.ToNegated {
			six := pf.Family == "ipv6"
			var targetIP netip.Addr
			var hasTarget bool
			if pf.Target != nil && pf.Target.Address != "" {
				targetIP, hasTarget = parsePlainAddr(pf.Target.Address)
			}
			local := six || (pf.Target != nil && pf.Target.Self) || (hasTarget && sc.findLocalOwner(targetIP) != nil)
			if !local {
				return true
			}
		}
	}
	excluded := map[string][]netip.Prefix{}
	for _, o := range sc.d.NAT.OneToOne {
		if !o.Enabled {
			continue
		}
		internal, ok := parsePrefix(o.Internal)
		if !ok || !internal.Addr().Is4() {
			continue
		}
		if o.NoBinat {
			excluded[o.Zone] = append(excluded[o.Zone], internal)
			continue
		}
		wholeExcluded := false
		for _, x := range excluded[o.Zone] {
			if x.Bits() <= internal.Bits() && x.Contains(internal.Masked().Addr()) {
				wholeExcluded = true
				break
			}
		}
		if !wholeExcluded && o.Reflection {
			return true
		}
	}
	return false
}

func (sc *simContext) zoneSegmentIDs(zones []string) []string {
	var out []string
	for _, seg := range sc.d.Segments {
		if !isLinkUsable(seg.Link, sc.linksByID, map[string]bool{}) {
			continue
		}
		if slices.Contains(zones, seg.Zone) {
			out = append(out, seg.ID)
		}
	}
	return out
}

func (sc *simContext) internalSegmentIDs() []string {
	var out []string
	for _, seg := range sc.d.Segments {
		if isLinkUsable(seg.Link, sc.linksByID, map[string]bool{}) && !isUplink(seg, sc.linksByID) {
			out = append(out, seg.ID)
		}
	}
	return out
}

func (sc *simContext) allUplinkSegmentIDs() []string {
	var out []string
	for _, seg := range sc.d.Segments {
		if isLinkUsable(seg.Link, sc.linksByID, map[string]bool{}) && (isUplink(seg, sc.linksByID) || isIPv6Uplink(seg)) {
			out = append(out, seg.ID)
		}
	}
	return out
}

func (sc *simContext) ipv4UplinkSegmentIDs() []string {
	var out []string
	for _, seg := range sc.d.Segments {
		if isLinkUsable(seg.Link, sc.linksByID, map[string]bool{}) && isUplink(seg, sc.linksByID) {
			out = append(out, seg.ID)
		}
	}
	return out
}

func (sc *simContext) zoneBadge(zoneID string) *ZoneBadge {
	if z, ok := sc.zonesByID[zoneID]; ok {
		return &ZoneBadge{ID: z.ID, Name: z.Name, Color: z.Color}
	}
	return nil
}

// resolveAddressRef expands an address alias ID, pfBlockerNG list ID, or inline literal into fwsim.Addrs for fam.
func (sc *simContext) resolveAddressRef(ref string, fam uint8, seen map[string]bool) []fwsim.Addr {
	if seen[ref] {
		return nil
	}
	seen[ref] = true
	if tbl := sc.pfbByID[ref][fam]; tbl != "" {
		return []fwsim.Addr{{Set: setPrefixPfb + tbl}}
	}
	if a, ok := sc.addrsByID[ref]; ok {
		switch a.Kind {
		case "host":
			if ip, ok := parsePlainAddr(a.Address); ok && addrFamily(ip) == fam {
				return []fwsim.Addr{{First: ip, Last: ip}}
			}
		case "network":
			if p, ok := parsePrefix(a.Prefix); ok && addrFamily(p.Addr()) == fam {
				m := p.Masked()
				return []fwsim.Addr{{First: m.Addr(), Last: lastAddr(m)}}
			}
		case "range":
			lo, ok1 := parsePlainAddr(a.First)
			hi, ok2 := parsePlainAddr(a.Last)
			if ok1 && ok2 && addrFamily(lo) == fam && addrFamily(hi) == fam && !hi.Less(lo) {
				return []fwsim.Addr{{First: lo, Last: hi}}
			}
		case "group":
			var out []fwsim.Addr
			for _, m := range a.Members {
				out = append(out, sc.resolveAddressRef(m, fam, seen)...)
			}
			return out
		}
		return nil
	}
	if lit, lfam, ok := parseAddressLiteral(ref); ok && lfam == fam {
		return []fwsim.Addr{lit}
	}
	return nil
}

// addrConds converts a list of address refs + negation into fwsim.Addrs conditions for fam.
// Returns (conds, possible): if possible is false, the condition can never match for fam.
func (sc *simContext) addrConds(refs []string, negated bool, fam uint8) ([]fwsim.Addrs, bool) {
	if len(refs) == 0 {
		return nil, true
	}
	var all []fwsim.Addr
	for _, ref := range refs {
		all = append(all, sc.resolveAddressRef(ref, fam, map[string]bool{})...)
	}
	if len(all) == 0 {
		if negated {
			// Negating addresses of the other family matches all addresses of this family.
			return nil, true
		}
		return nil, false
	}
	return []fwsim.Addrs{{Not: negated, Any: all}}, true
}

type portBucket struct {
	proto     uint8
	ports     []fwsim.Ports
	icmpTypes []uint8
	anyICMP   bool
	isTCP     bool
}

func (sc *simContext) expandPortRefs(refs []string) []portBucket {
	var tcpPorts, udpPorts []fwsim.Ports
	var icmpV4, icmpV6 []uint8
	var anyV4, anyV6 bool
	var hasTCP, hasUDP, hasV4, hasV6 bool

	var visit func(ref string, seen map[string]bool)
	visit = func(ref string, seen map[string]bool) {
		if seen[ref] {
			return
		}
		seen[ref] = true
		pa, ok := sc.portsByID[ref]
		if !ok {
			pa, ok = parsePortLiteral(ref)
			if !ok {
				return
			}
		}
		switch pa.Protocol {
		case "group":
			for _, m := range pa.Members {
				visit(m, seen)
			}
		case "tcp":
			hasTCP = true
			for _, raw := range pa.Ports {
				if sp, ok := parsePortSpan(raw); ok {
					tcpPorts = append(tcpPorts, sp)
				}
			}
		case "udp":
			hasUDP = true
			for _, raw := range pa.Ports {
				if sp, ok := parsePortSpan(raw); ok {
					udpPorts = append(udpPorts, sp)
				}
			}
		case "icmp":
			hasV4 = true
			if len(pa.Types) == 0 {
				anyV4 = true
			} else {
				for _, t := range pa.Types {
					icmpV4 = append(icmpV4, icmpCode(ProtoICMP, t))
				}
			}
		case "icmpv6":
			hasV6 = true
			if len(pa.Types) == 0 {
				anyV6 = true
			} else {
				for _, t := range pa.Types {
					icmpV6 = append(icmpV6, icmpCode(ProtoICMPv6, t))
				}
			}
		}
	}
	for _, ref := range refs {
		visit(ref, map[string]bool{})
	}
	var out []portBucket
	if hasTCP && len(tcpPorts) > 0 {
		out = append(out, portBucket{proto: ipProtoTCP, ports: tcpPorts, isTCP: true})
	}
	if hasUDP && len(udpPorts) > 0 {
		out = append(out, portBucket{proto: ipProtoUDP, ports: udpPorts})
	}
	if hasV4 && (anyV4 || len(icmpV4) > 0) {
		b := portBucket{proto: ipProtoICMP, anyICMP: anyV4}
		if !anyV4 {
			b.icmpTypes = icmpV4
		}
		out = append(out, b)
	}
	if hasV6 && (anyV6 || len(icmpV6) > 0) {
		b := portBucket{proto: ipProtoICMPv6, anyICMP: anyV6}
		if !anyV6 {
			b.icmpTypes = icmpV6
		}
		out = append(out, b)
	}
	return out
}

func (sc *simContext) buildRuleset(fam uint8) *fwsim.Ruleset {
	rs := &fwsim.Ruleset{}
	if !sc.hasManagement {
		sc.meta["fixed:no-mgmt-input"] = ruleMeta{
			code:   "filter.noManagementInput",
			ref:    &ObjectRef{Collection: "management", Kind: "noManagement"},
			noMgmt: true,
		}
		sc.meta["fixed:no-mgmt-forward"] = ruleMeta{
			code:   "filter.noManagementForward",
			ref:    &ObjectRef{Collection: "management", Kind: "noManagement"},
			noMgmt: true,
		}
		rs.Local = []fwsim.List{{Kind: fwsim.Filter, Default: fwsim.Pass, DefaultID: "fixed:no-mgmt-input"}}
		rs.Forward = []fwsim.List{{Kind: fwsim.Filter, Default: fwsim.Drop, DefaultID: "fixed:no-mgmt-forward"}}
		return rs
	}

	ingressRules, boundInput, boundForward := sc.buildIngressAndBound(fam)
	if len(ingressRules) > 0 {
		rs.Ingress = []fwsim.List{{Kind: fwsim.Translation, Rules: ingressRules}}
	}

	sc.meta["policy:input"] = ruleMeta{
		code:   "filter.defaultPolicy",
		params: map[string]any{"chain": string(ChainInput)},
		ref:    &ObjectRef{Collection: "policy", ID: "input", Kind: "defaultPolicy"},
	}
	sc.meta["policy:forward"] = ruleMeta{
		code:   "filter.defaultPolicy",
		params: map[string]any{"chain": string(ChainForward)},
		ref:    &ObjectRef{Collection: "policy", ID: "forward", Kind: "defaultPolicy"},
	}

	rs.Local = []fwsim.List{{
		Kind:      fwsim.Filter,
		Rules:     sc.buildLocalRules(fam, boundInput),
		Default:   fwsim.Drop,
		DefaultID: "policy:input",
	}}
	rs.Forward = []fwsim.List{{
		Kind:      fwsim.Filter,
		Rules:     sc.buildForwardRules(fam, boundForward),
		Default:   fwsim.Drop,
		DefaultID: "policy:forward",
	}}

	if egressRules := sc.buildEgressRules(fam); len(egressRules) > 0 {
		rs.Egress = []fwsim.List{{Kind: fwsim.Translation, Rules: egressRules}}
	}
	return rs
}

func (sc *simContext) buildIngressAndBound(fam uint8) (ingress, boundInput, boundForward []fwsim.Rule) {
	internalSegs := sc.internalSegmentIDs()
	hasV4Virt := sc.hasVirtual4()

	for i, pf := range sc.d.NAT.PortForwards {
		if !pf.Enabled {
			continue
		}
		pfFam := uint8(4)
		if pf.Family == "ipv6" {
			pfFam = 6
		}
		if pfFam != fam {
			continue
		}
		span, ok := parsePortSpan(pf.Ports)
		if !ok {
			continue
		}
		var protos []uint8
		switch pf.Protocol {
		case "tcp":
			protos = []uint8{ipProtoTCP}
		case "udp":
			protos = []uint8{ipProtoUDP}
		case "tcp-udp":
			protos = []uint8{ipProtoTCP, ipProtoUDP}
		default:
			continue
		}
		srcConds, srcPossible := sc.addrConds(pf.From, pf.FromNegated, fam)
		if !srcPossible {
			continue
		}

		dstConds := func(reflection bool) ([]fwsim.Addrs, bool) {
			if pf.ToNegated {
				conds := []fwsim.Addrs{{Not: true, Any: []fwsim.Addr{{Set: setSysBcast}}}}
				if pf.To.Self {
					conds = append(conds, fwsim.Addrs{Not: true, Any: []fwsim.Addr{{Set: setSysLocal}}})
				} else {
					addrs := sc.resolveAddressRef(pf.To.Address, fam, map[string]bool{})
					if len(addrs) > 0 {
						conds = append(conds, fwsim.Addrs{Not: true, Any: addrs})
					}
				}
				return conds, true
			}
			if reflection {
				if pf.To.Self {
					return []fwsim.Addrs{
						{Any: []fwsim.Addr{{Set: setSysLocal}}},
						{Not: true, Any: []fwsim.Addr{{Set: setSysInt4}}},
					}, true
				}
				addrs := sc.resolveAddressRef(pf.To.Address, fam, map[string]bool{})
				if len(addrs) == 0 {
					return nil, false
				}
				conds := []fwsim.Addrs{{Any: addrs}}
				if hasV4Virt {
					conds = append(conds, fwsim.Addrs{Not: true, Any: []fwsim.Addr{{Set: setSysVirtual}}})
				}
				return conds, true
			}
			if pf.To.Self {
				return []fwsim.Addrs{{Any: []fwsim.Addr{{Set: setSysLocal}}}}, true
			}
			addrs := sc.resolveAddressRef(pf.To.Address, fam, map[string]bool{})
			if len(addrs) == 0 {
				return nil, false
			}
			return []fwsim.Addrs{{Any: addrs}}, true
		}

		pfRef := &ObjectRef{Collection: "nat.portForwards", ID: pf.ID, Name: pf.Name, Number: i + 1}
		normalSegs := sc.zoneSegmentIDs(pf.IngressZones)

		if pf.NoRedirect {
			dConds, ok := dstConds(false)
			if !ok {
				continue
			}
			id := "pf-noredir:" + pf.ID
			sc.meta[id] = ruleMeta{
				code:       "prerouting.noRedirect",
				params:     map[string]any{"name": pf.Name},
				ref:        pfRef,
				noRedirect: true,
			}
			ingress = append(ingress, fwsim.Rule{
				ID: id,
				Match: fwsim.Match{
					Family:  fam,
					In:      []fwsim.Names{{Any: normalSegs}},
					Proto:   protos,
					Src:     srcConds,
					Dst:     dConds,
					DstPort: []fwsim.Ports{span},
				},
				Action: fwsim.None,
				Final:  true,
			})
			continue
		}

		if pf.Target == nil {
			continue
		}
		tFirst := span.First
		if pf.TargetPort != nil {
			tFirst = uint16(*pf.TargetPort)
		}
		tLast := tFirst + (span.Last - span.First)
		var rewrite *fwsim.Rewrite
		var dropNoAddr bool
		var isLocalTarget bool
		var targetIP netip.Addr
		var dynamicSelf bool

		if pf.Target.Self {
			isLocalTarget = true
			if primary, hasPrimary := sc.ingressPrimary(fam); hasPrimary {
				bits := 32
				if fam == 6 {
					bits = 128
				}
				rewrite = &fwsim.Rewrite{
					To:       []netip.Prefix{netip.PrefixFrom(primary, bits)},
					Port:     fwsim.Ports{First: tFirst, Last: tLast},
					PortFrom: span.First,
				}
			} else {
				famMode := sc.ingressSegment.Addressing.IPv4.Mode
				if fam == 6 {
					famMode = sc.ingressSegment.Addressing.IPv6.Mode
				}
				if famMode == "none" {
					dropNoAddr = true
				} else {
					dynamicSelf = true
				}
			}
		} else {
			var valid bool
			targetIP, valid = parsePlainAddr(pf.Target.Address)
			if !valid || addrFamily(targetIP) != fam {
				continue
			}
			bits := 32
			if fam == 6 {
				bits = 128
			}
			isLocalTarget = fam == 6 || sc.findLocalOwner(targetIP) != nil
			rewrite = &fwsim.Rewrite{
				To:       []netip.Prefix{netip.PrefixFrom(targetIP, bits)},
				Port:     fwsim.Ports{First: tFirst, Last: tLast},
				PortFrom: span.First,
			}
		}

		tag := ""
		if pf.FilterRule == "auto" {
			tag = "pf:" + pf.ID
		}

		addPF := func(reflection bool, inSegs []string) {
			dConds, ok := dstConds(reflection)
			if !ok {
				return
			}
			id := "pf:" + pf.ID
			if reflection {
				id = "pf-reflect:" + pf.ID
			}
			meta := ruleMeta{
				ref:       pfRef,
				toSelf:    pf.Target.Self,
				reflected: reflection,
				pfFamily:  fam,
			}
			rule := fwsim.Rule{
				ID: id,
				Match: fwsim.Match{
					Family:  fam,
					In:      []fwsim.Names{{Any: inSegs}},
					Proto:   protos,
					Src:     srcConds,
					Dst:     dConds,
					DstPort: []fwsim.Ports{span},
				},
				Final: true,
			}
			switch {
			case dropNoAddr:
				famName := "IPv4"
				if fam == 6 {
					famName = "IPv6"
				}
				meta.code = "prerouting.redirectDropped"
				meta.params = map[string]any{"name": pf.Name, "segment": sc.ingressSegment.Name, "family": famName}
				meta.verdictCode = "verdict.redirectDropped"
				meta.verdictParam = map[string]any{"segment": sc.ingressSegment.Name, "family": famName}
				rule.Action = fwsim.Drop
			case dynamicSelf:
				famName := "IPv4"
				if fam == 6 {
					famName = "IPv6"
				}
				meta.code = "prerouting.redirectDynamic"
				meta.params = map[string]any{"name": pf.Name, "segment": sc.ingressSegment.Name, "family": famName}
				rule.Action = fwsim.None
				rule.Unknown = whyRedirectDynamic
			default:
				rule.Action = fwsim.None
				rule.Translate = rewrite
				if !reflection {
					rule.SetTag = tag
				}
			}
			sc.meta[id] = meta
			ingress = append(ingress, rule)
		}

		addPF(false, normalSegs)
		if pf.Reflection && fam == 4 {
			addPF(true, internalSegs)
		}

		// Bound port-forward auto filter rule (nft.go:140-143, nat.go:153-168).
		if pf.FilterRule == "auto" && !dropNoAddr && !dynamicSelf {
			autoID := "pf-auto:" + pf.ID
			sc.meta[autoID] = ruleMeta{
				code:   "filter.portForwardAuto",
				params: map[string]any{"name": pf.Name},
				ref:    &ObjectRef{Collection: "nat.portForwards", ID: pf.ID, Name: pf.Name, Number: i + 1, Kind: "portForwardAuto"},
			}
			m := fwsim.Match{
				Family:  fam,
				In:      []fwsim.Names{{Any: normalSegs}},
				Tag:     []fwsim.Names{{Any: []string{tag}}},
				Proto:   protos,
				Src:     srcConds,
				DstPort: []fwsim.Ports{{First: tFirst, Last: tLast}},
			}
			if !isLocalTarget {
				m.Dst = []fwsim.Addrs{{Any: []fwsim.Addr{{First: targetIP, Last: targetIP}}}}
			}
			autoRule := fwsim.Rule{ID: autoID, Match: m, Action: fwsim.Pass, Final: true}
			if isLocalTarget {
				boundInput = append(boundInput, autoRule)
			} else {
				boundForward = append(boundForward, autoRule)
			}
		}
	}

	// 1:1 NAT inbound DNAT (IPv4 only), in the same Ingress Translation list after port forwards.
	if fam == 4 {
		excludedByZone := map[string][]netip.Prefix{}
		for i, o := range sc.d.NAT.OneToOne {
			if !o.Enabled {
				continue
			}
			internal, ok1 := parsePrefix(o.Internal)
			if !ok1 || !internal.Addr().Is4() {
				continue
			}
			if o.NoBinat {
				excludedByZone[o.Zone] = append(excludedByZone[o.Zone], internal)
				continue
			}
			external, ok2 := parsePrefix(o.External)
			if !ok2 || !external.Addr().Is4() || external.Bits() != internal.Bits() {
				continue
			}
			srcConds, srcPossible := sc.addrConds(o.Destination, o.DestinationNegated, 4)
			if !srcPossible {
				continue
			}
			// Compute excluded external ranges corresponding to earlier noBinat prefixes overlapping internal.
			var excludedExt []fwsim.Addr
			wholeExcluded := false
			for _, x := range excludedByZone[o.Zone] {
				if x.Bits() <= internal.Bits() && x.Contains(internal.Masked().Addr()) {
					wholeExcluded = true
					break
				}
				if internal.Contains(x.Masked().Addr()) {
					// Map x (inside internal) into external space.
					mappedStart := mapPrefixAddr(external, x.Masked().Addr())
					mappedEnd := mapPrefixAddr(external, lastAddr(x))
					excludedExt = append(excludedExt, fwsim.Addr{First: mappedStart, Last: mappedEnd})
				}
			}
			if wholeExcluded {
				continue
			}
			dstConds := []fwsim.Addrs{{Any: []fwsim.Addr{{First: external.Masked().Addr(), Last: lastAddr(external)}}}}
			if len(excludedExt) > 0 {
				dstConds = append(dstConds, fwsim.Addrs{Not: true, Any: excludedExt})
			}
			ref := &ObjectRef{Collection: "nat.oneToOne", ID: o.ID, Name: o.Name, Number: i + 1}
			addOTO := func(reflection bool, inSegs []string) {
				id := "oto-in:" + o.ID
				if reflection {
					id = "oto-in-reflect:" + o.ID
				}
				sc.meta[id] = ruleMeta{
					ref:       ref,
					reflected: reflection,
					oneToOne:  true,
				}
				ingress = append(ingress, fwsim.Rule{
					ID: id,
					Match: fwsim.Match{
						Family: 4,
						In:     []fwsim.Names{{Any: inSegs}},
						Src:    srcConds,
						Dst:    dstConds,
					},
					Action:    fwsim.None,
					Final:     true,
					Translate: &fwsim.Rewrite{To: []netip.Prefix{internal.Masked()}, KeepHost: true},
				})
			}
			addOTO(false, sc.zoneSegmentIDs([]string{o.Zone}))
			if o.Reflection {
				addOTO(true, internalSegs)
			}
		}
	}

	return ingress, boundInput, boundForward
}

func mapPrefixAddr(to netip.Prefix, a netip.Addr) netip.Addr {
	n := to.Masked().Addr().As4()
	h := a.As4()
	for i := to.Bits(); i < 32; i++ {
		mask := byte(0x80) >> (i % 8)
		n[i/8] = n[i/8]&^mask | h[i/8]&mask
	}
	return netip.AddrFrom4(n)
}

func (sc *simContext) buildLocalRules(fam uint8, boundInput []fwsim.Rule) []fwsim.Rule {
	var rules []fwsim.Rule
	fixedRef := &ObjectRef{Collection: "fixed", ID: "firewall"}
	fe80 := fwsim.Addr{First: netip.MustParseAddr("fe80::"), Last: netip.MustParseAddr("febf:ffff:ffff:ffff:ffff:ffff:ffff:ffff")}

	// 1. Fixed input rules (before pfBlockerNG lists, matching nft.go:432).
	if fam == 6 {
		sc.meta["fixed:ndp"] = ruleMeta{code: "filter.ndp", ref: fixedRef}
		rules = append(rules, fwsim.Rule{
			ID:     "fixed:ndp",
			Match:  fwsim.Match{Family: 6, Proto: []uint8{ipProtoICMPv6}, ICMPType: ndpTypeCodes},
			Action: fwsim.Pass,
			Final:  true,
		})
		sc.meta["fixed:dhcp6-client"] = ruleMeta{code: "filter.dhcp6Client", ref: fixedRef}
		rules = append(rules, fwsim.Rule{
			ID: "fixed:dhcp6-client",
			Match: fwsim.Match{
				Family:  6,
				Proto:   []uint8{ipProtoUDP},
				Src:     []fwsim.Addrs{{Any: []fwsim.Addr{fe80}}},
				SrcPort: []fwsim.Ports{{First: 547, Last: 547}},
				DstPort: []fwsim.Ports{{First: 546, Last: 546}},
			},
			Action: fwsim.Pass,
			Final:  true,
		})
		sc.meta["fixed:mld"] = ruleMeta{code: "filter.mld", ref: fixedRef}
		rules = append(rules, fwsim.Rule{
			ID: "fixed:mld",
			Match: fwsim.Match{
				Family:   6,
				Proto:    []uint8{ipProtoICMPv6},
				Src:      []fwsim.Addrs{{Any: []fwsim.Addr{fe80}}},
				ICMPType: mldTypeCodes,
			},
			Action: fwsim.Pass,
			Final:  true,
		})
	}

	// DHCPv4 server per eligible segment.
	if fam == 4 {
		for _, e := range sc.d.DHCP {
			seg, ok := sc.segmentsByID[e.Segment]
			if !ok || !isLinkUsable(seg.Link, sc.linksByID, map[string]bool{}) {
				continue
			}
			if seg.Addressing.IPv4.Mode != "static" || len(seg.Addressing.IPv4.Addresses) == 0 {
				continue
			}
			id := "fixed:dhcp4:" + seg.ID
			sc.meta[id] = ruleMeta{
				code:   "filter.dhcp4",
				params: map[string]any{"segment": seg.Name},
				ref:    &ObjectRef{Collection: "dhcp", ID: e.ID, Name: seg.Name, Kind: "dhcp4"},
			}
			rules = append(rules, fwsim.Rule{
				ID: id,
				Match: fwsim.Match{
					Family:  4,
					In:      []fwsim.Names{{Any: []string{seg.ID}}},
					Proto:   []uint8{ipProtoUDP},
					SrcPort: []fwsim.Ports{{First: 68, Last: 68}},
					DstPort: []fwsim.Ports{{First: 67, Last: 67}},
				},
				Action: fwsim.Pass,
				Final:  true,
			})
		}
	}

	// DHCPv6 server per eligible segment.
	if fam == 6 {
		for _, e := range sc.d.DHCP6 {
			seg, ok := sc.segmentsByID[e.Segment]
			if !ok || !isLinkUsable(seg.Link, sc.linksByID, map[string]bool{}) {
				continue
			}
			hasStatic64 := false
			if seg.Addressing.IPv6.Mode == "static" {
				for _, raw := range seg.Addressing.IPv6.Addresses {
					if p, ok := parsePrefix(raw); ok && p.Addr().Is6() && p.Bits() == 64 && !isLinkLocalIPv6(p.Addr()) {
						hasStatic64 = true
						break
					}
				}
			}
			hasDelegated := false
			if seg.Addressing.IPv6.Mode == "delegated" && seg.Addressing.IPv6.From != "" {
				if srcSeg, ok := sc.segmentsByID[seg.Addressing.IPv6.From]; ok && isLinkUsable(srcSeg.Link, sc.linksByID, map[string]bool{}) {
					hasDelegated = true
				}
			}
			if !hasStatic64 && !hasDelegated {
				continue
			}
			id := "fixed:dhcp6:" + seg.ID
			sc.meta[id] = ruleMeta{
				code:   "filter.dhcp6",
				params: map[string]any{"segment": seg.Name},
				ref:    &ObjectRef{Collection: "dhcp6", ID: e.ID, Name: seg.Name, Kind: "dhcp6"},
			}
			rules = append(rules, fwsim.Rule{
				ID: id,
				Match: fwsim.Match{
					Family:  6,
					In:      []fwsim.Names{{Any: []string{seg.ID}}},
					Proto:   []uint8{ipProtoUDP},
					Src:     []fwsim.Addrs{{Any: []fwsim.Addr{fe80}}},
					SrcPort: []fwsim.Ports{{First: 546, Last: 546}},
					DstPort: []fwsim.Ports{{First: 547, Last: 547}},
				},
				Action: fwsim.Pass,
				Final:  true,
			})
		}
	}

	// Management access (SSH and web 8443), matching nft.go:340-430.
	rules = append(rules, sc.buildManagementRules(fam)...)

	// 2. pfBlockerNG listsBefore (inbound deny only in input chain — permit is never emitted in input per nft.go:436).
	listsBefore, listsAfter := sc.buildPfbRules(fam, true, false, false)
	rules = append(rules, listsBefore...)

	// 3. Bound port-forward auto filter rules for local targets.
	rules = append(rules, boundInput...)

	// 4. User rules targeting firewallZone.
	rules = append(rules, sc.buildUserRules(fam, true)...)

	// 5. pfBlockerNG listsAfter.
	rules = append(rules, listsAfter...)

	return rules
}

func (sc *simContext) buildManagementRules(fam uint8) []fwsim.Rule {
	mgmt := sc.d.Management
	if mgmt == nil {
		return nil
	}
	mgmtSeg, ok := sc.segmentsByID[mgmt.Segment]
	if !ok {
		return nil
	}
	mgmtRef := &ObjectRef{Collection: "management", ID: mgmtSeg.ID, Name: mgmtSeg.Name}

	var sshPort uint16
	if mgmt.SSH != nil && mgmt.SSH.Enabled && mgmt.SSH.Port > 0 && mgmt.SSH.Port <= 65535 {
		sshPort = uint16(mgmt.SSH.Port)
	}
	var webAddrs []netip.Addr
	if mgmtSeg.Addressing.IPv4.Mode == "static" {
		for _, raw := range mgmtSeg.Addressing.IPv4.Addresses {
			if p, ok := parsePrefix(raw); ok && p.Addr().Is4() {
				webAddrs = append(webAddrs, p.Addr())
			}
		}
	}
	var recoveryAddrs []netip.Addr
	if len(mgmt.AllowedSources) > 0 {
		for _, id := range mgmt.RecoverySegments {
			s, ok := sc.segmentsByID[id]
			if !ok || !isLinkUsable(s.Link, sc.linksByID, map[string]bool{}) {
				continue
			}
			all := append(slices.Clone(s.Addressing.IPv4.Addresses), s.Addressing.IPv6.Addresses...)
			for _, raw := range all {
				if p, ok := parsePrefix(raw); ok && !(p.Addr().Is6() && isLinkLocalIPv6(p.Addr())) {
					recoveryAddrs = append(recoveryAddrs, p.Addr())
					break
				}
			}
		}
	}
	var zoneListenerAddrs []netip.Addr
	mgmtInSegs := []string{mgmtSeg.ID}
	if len(mgmt.Zones) > 0 {
		for _, segID := range sc.zoneSegmentIDs(mgmt.Zones) {
			if !slices.Contains(mgmtInSegs, segID) {
				mgmtInSegs = append(mgmtInSegs, segID)
			}
			for _, o := range sc.localOwners {
				if o.owner.segmentID == segID && !o.owner.isVirtual && !o.owner.linkLocal {
					zoneListenerAddrs = append(zoneListenerAddrs, o.ip)
				}
			}
		}
	}

	listeners := append(append(slices.Clone(webAddrs), recoveryAddrs...), zoneListenerAddrs...)
	var listenerRanges []fwsim.Addr
	for _, a := range listeners {
		if addrFamily(a) == fam {
			listenerRanges = append(listenerRanges, fwsim.Addr{First: a, Last: a})
		}
	}

	var allowPorts []fwsim.Ports
	if sshPort != 0 {
		allowPorts = append(allowPorts, fwsim.Ports{First: sshPort, Last: sshPort})
	}
	if len(webAddrs) > 0 {
		allowPorts = append(allowPorts, fwsim.Ports{First: webInterfacePort, Last: webInterfacePort})
	}

	var rules []fwsim.Rule
	allowID := "fixed:mgmt-allow:" + mgmtSeg.ID
	denyID := "fixed:mgmt-deny:" + mgmtSeg.ID
	sc.meta[allowID] = ruleMeta{code: "filter.management", params: map[string]any{"segment": mgmtSeg.Name}, ref: mgmtRef}
	sc.meta[denyID] = ruleMeta{code: "filter.managementRefused", params: map[string]any{"segment": mgmtSeg.Name}, ref: mgmtRef}

	if len(mgmt.AllowedSources) == 0 {
		if len(allowPorts) > 0 {
			rules = append(rules, fwsim.Rule{
				ID: allowID,
				Match: fwsim.Match{
					Family:  fam,
					In:      []fwsim.Names{{Any: mgmtInSegs}},
					Proto:   []uint8{ipProtoTCP},
					DstPort: allowPorts,
				},
				Action: fwsim.Pass,
				Final:  true,
			})
		}
		return rules
	}

	allowedConds, hasAllowedForFam := sc.addrConds(mgmt.AllowedSources, false, fam)
	if hasAllowedForFam && len(allowPorts) > 0 {
		rules = append(rules, fwsim.Rule{
			ID: allowID,
			Match: fwsim.Match{
				Family:  fam,
				In:      []fwsim.Names{{Any: mgmtInSegs}},
				Proto:   []uint8{ipProtoTCP},
				Src:     allowedConds,
				DstPort: allowPorts,
			},
			Action: fwsim.Pass,
			Final:  true,
		})
	}

	// Outside allowed sources: drop SSH on any address, and drop 8443 to management/recovery/zone listeners.
	var outsideSrc []fwsim.Addrs
	if hasAllowedForFam {
		outsideSrc = []fwsim.Addrs{{Not: true, Any: allowedConds[0].Any}}
	}
	if sshPort != 0 {
		rules = append(rules, fwsim.Rule{
			ID: denyID,
			Match: fwsim.Match{
				Family:  fam,
				Proto:   []uint8{ipProtoTCP},
				Src:     outsideSrc,
				DstPort: []fwsim.Ports{{First: sshPort, Last: sshPort}},
			},
			Action: fwsim.Drop,
			Final:  true,
		})
	}
	if len(listenerRanges) > 0 {
		rules = append(rules, fwsim.Rule{
			ID: denyID,
			Match: fwsim.Match{
				Family:  fam,
				Proto:   []uint8{ipProtoTCP},
				Src:     outsideSrc,
				Dst:     []fwsim.Addrs{{Any: listenerRanges}},
				DstPort: []fwsim.Ports{{First: webInterfacePort, Last: webInterfacePort}},
			},
			Action: fwsim.Drop,
			Final:  true,
		})
	}
	return rules
}

func (sc *simContext) buildForwardRules(fam uint8, boundForward []fwsim.Rule) []fwsim.Rule {
	var rules []fwsim.Rule
	listsBefore, listsAfter := sc.buildPfbRules(fam, true, true, true)
	rules = append(rules, listsBefore...)
	rules = append(rules, boundForward...)
	rules = append(rules, sc.buildUserRules(fam, false)...)
	rules = append(rules, listsAfter...)
	return rules
}

func (sc *simContext) buildPfbRules(fam uint8, inbound, outbound, allowPermit bool) (before, after []fwsim.Rule) {
	if sc.targetPfb == nil || len(sc.pfbSets) == 0 {
		return nil, nil
	}
	uplinks := sc.allUplinkSegmentIDs()
	var permitRules, denyRules []fwsim.Rule

	for _, s := range sc.pfbSets {
		if s.Family != fam {
			continue
		}
		if s.Action != "deny" && !(s.Action == "permit" && allowPermit) {
			// Match lists never decide a verdict; alias lists are evaluated via user rules.
			continue
		}
		sides := []struct {
			on        bool
			rule      *pfblockerng.ListRule
			direction string
		}{
			{inbound, s.Inbound, "inbound"},
			{outbound, s.Outbound, "outbound"},
		}
		for _, side := range sides {
			if !side.on || side.rule == nil {
				continue
			}
			segs := uplinks
			if len(side.rule.Zones) > 0 {
				segs = sc.zoneSegmentIDs(side.rule.Zones)
			}
			otherConds, otherOK := sc.addrConds(side.rule.Addresses, side.rule.Not, fam)
			if !otherOK {
				continue
			}
			setCond := []fwsim.Addrs{{Any: []fwsim.Addr{{Set: setPrefixPfb + s.Table}}}}

			action := fwsim.Pass
			reset := false
			if s.Action == "deny" {
				if side.direction == "inbound" {
					action = fwsim.Drop
				} else {
					action = fwsim.Reject
					reset = true // fwsim sets Step.Reset only for TCP, matching lists.go block_reset/block_reject
				}
			}

			id := "pfb:" + s.ID + ":" + side.direction
			sc.meta[id] = ruleMeta{
				ref:          &ObjectRef{Collection: "pfblockerng.ipLists", ID: s.ID, Name: s.Name},
				pfbTable:     s.Table,
				pfbListName:  s.Name,
				pfbDirection: side.direction,
				pfbAction:    s.Action,
			}

			baseMatch := fwsim.Match{Family: fam}
			if side.direction == "inbound" {
				baseMatch.In = []fwsim.Names{{Any: segs}}
				baseMatch.Src = setCond
				baseMatch.Dst = otherConds
			} else {
				baseMatch.Out = []fwsim.Names{{Any: segs}}
				baseMatch.Dst = setCond
				baseMatch.Src = otherConds
			}

			emit := func(r fwsim.Rule) {
				if s.Action == "permit" {
					permitRules = append(permitRules, r)
				} else {
					denyRules = append(denyRules, r)
				}
			}

			if len(side.rule.Ports) == 0 {
				emit(fwsim.Rule{ID: id, Match: baseMatch, Action: action, Final: true, Reset: reset})
				continue
			}
			for _, b := range sc.expandPortRefs(side.rule.Ports) {
				if (b.proto == ipProtoICMP && fam != 4) || (b.proto == ipProtoICMPv6 && fam != 6) {
					continue
				}
				m := baseMatch
				m.Proto = []uint8{b.proto}
				m.DstPort = b.ports
				m.ICMPType = b.icmpTypes
				emit(fwsim.Rule{ID: id, Match: m, Action: action, Final: true, Reset: reset && b.isTCP})
			}
		}
	}

	switch sc.targetPfb.IPSettings.Place {
	case "ownBeforeDeny":
		return permitRules, denyRules
	case "ownFirst":
		return nil, append(permitRules, denyRules...)
	default: // listsFirst
		return append(permitRules, denyRules...), nil
	}
}

func (sc *simContext) buildUserRules(fam uint8, isInput bool) []fwsim.Rule {
	var out []fwsim.Rule
	for i, r := range sc.d.Rules {
		if !r.Enabled {
			continue
		}
		ruleInput := slices.Contains(r.To.Zones, firewallZone)
		if ruleInput != isInput {
			continue
		}
		var action fwsim.Action
		switch r.Action {
		case "accept":
			action = fwsim.Pass
		case "drop":
			action = fwsim.Drop
		case "reject":
			action = fwsim.Reject
		default:
			continue
		}

		srcConds, srcOK := sc.addrConds(r.From.Addresses, r.From.Not, fam)
		if !srcOK {
			continue
		}
		dstConds, dstOK := sc.addrConds(r.To.Addresses, r.To.Not, fam)
		if !dstOK {
			continue
		}

		baseMatch := fwsim.Match{
			Family: fam,
			Src:    srcConds,
			Dst:    dstConds,
		}
		if len(r.From.Zones) > 0 {
			baseMatch.In = []fwsim.Names{{Any: sc.zoneSegmentIDs(r.From.Zones)}}
		}
		if !isInput && len(r.To.Zones) > 0 {
			baseMatch.Out = []fwsim.Names{{Any: sc.zoneSegmentIDs(r.To.Zones)}}
		}

		id := "rule:" + r.ID
		sc.meta[id] = ruleMeta{
			params: map[string]any{"number": i + 1, "name": r.Name},
			ref:    &ObjectRef{Collection: "rules", ID: r.ID, Name: r.Name, Number: i + 1},
			logged: r.Log,
		}

		if len(r.Ports) == 0 {
			// nft.go:383 emits `reject with tcp reset` ONLY when a TCP port alias matched, never when ports is empty.
			out = append(out, fwsim.Rule{ID: id, Match: baseMatch, Action: action, Final: true, Reset: false})
			continue
		}
		for _, b := range sc.expandPortRefs(r.Ports) {
			if (b.proto == ipProtoICMP && fam != 4) || (b.proto == ipProtoICMPv6 && fam != 6) {
				continue
			}
			m := baseMatch
			m.Proto = []uint8{b.proto}
			m.DstPort = b.ports
			m.ICMPType = b.icmpTypes
			out = append(out, fwsim.Rule{
				ID:     id,
				Match:  m,
				Action: action,
				Final:  true,
				Reset:  action == fwsim.Reject && b.isTCP,
			})
		}
	}
	return out
}

func (sc *simContext) buildEgressRules(fam uint8) []fwsim.Rule {
	if fam != 4 {
		return nil
	}
	var out []fwsim.Rule

	// 1. 1:1 NAT outbound SNAT (matching internal/render/nat.go:258-326).
	excludedByZone := map[string][]netip.Prefix{}
	for i, o := range sc.d.NAT.OneToOne {
		if !o.Enabled {
			continue
		}
		internal, ok1 := parsePrefix(o.Internal)
		if !ok1 || !internal.Addr().Is4() {
			continue
		}
		if o.NoBinat {
			excludedByZone[o.Zone] = append(excludedByZone[o.Zone], internal)
			continue
		}
		external, ok2 := parsePrefix(o.External)
		if !ok2 || !external.Addr().Is4() || external.Bits() != internal.Bits() {
			continue
		}
		dstConds, dstOK := sc.addrConds(o.Destination, o.DestinationNegated, 4)
		if !dstOK {
			continue
		}
		var excludedInt []fwsim.Addr
		wholeExcluded := false
		for _, x := range excludedByZone[o.Zone] {
			if x.Bits() <= internal.Bits() && x.Contains(internal.Masked().Addr()) {
				wholeExcluded = true
				break
			}
			if internal.Contains(x.Masked().Addr()) {
				excludedInt = append(excludedInt, fwsim.Addr{First: x.Masked().Addr(), Last: lastAddr(x)})
			}
		}
		if wholeExcluded {
			continue
		}
		srcConds := []fwsim.Addrs{{Any: []fwsim.Addr{{First: internal.Masked().Addr(), Last: lastAddr(internal)}}}}
		if len(excludedInt) > 0 {
			srcConds = append(srcConds, fwsim.Addrs{Not: true, Any: excludedInt})
		}
		id := "oto-out:" + o.ID
		sc.meta[id] = ruleMeta{
			ref:      &ObjectRef{Collection: "nat.oneToOne", ID: o.ID, Name: o.Name, Number: i + 1},
			oneToOne: true,
		}
		out = append(out, fwsim.Rule{
			ID: id,
			Match: fwsim.Match{
				Family: 4,
				Out:    []fwsim.Names{{Any: sc.zoneSegmentIDs([]string{o.Zone})}},
				Src:    srcConds,
				Dst:    dstConds,
			},
			Action:    fwsim.None,
			Final:     true,
			Translate: &fwsim.Rewrite{To: []netip.Prefix{external.Masked()}, KeepHost: true},
		})
	}

	// 2. Hairpin NAT reflection masquerade (nft.go:124-131).
	if sc.reflectionEnabled {
		for _, e := range sc.usablePrefixes {
			if !e.staticIPv4 || isUplink(e.segment, sc.linksByID) {
				continue
			}
			id := "hairpin:" + e.segment.ID + ":" + e.prefix.Masked().String()
			sc.meta[id] = ruleMeta{
				ref:        &ObjectRef{Collection: "nat.reflection"},
				hairpin:    true,
				outSegName: e.segment.Name,
				outSegID:   e.segment.ID,
			}
			m := e.prefix.Masked()
			out = append(out, fwsim.Rule{
				ID: id,
				Match: fwsim.Match{
					Family: 4,
					Out:    []fwsim.Names{{Any: []string{e.segment.ID}}},
					DNAT:   true,
					Src:    []fwsim.Addrs{{Any: []fwsim.Addr{{First: m.Addr(), Last: lastAddr(m)}}}},
				},
				Action:    fwsim.None,
				Final:     true,
				Translate: &fwsim.Rewrite{Masquerade: true},
			})
		}
	}

	// 3. Outbound automatic masquerade (nft.go:582).
	if sc.d.NAT.Outbound.Mode == "automatic" {
		uplinks := sc.ipv4UplinkSegmentIDs()
		for _, segID := range uplinks {
			seg := sc.segmentsByID[segID]
			id := "masquerade:" + segID
			sc.meta[id] = ruleMeta{
				ref:        &ObjectRef{Collection: "nat.outbound"},
				masquerade: true,
				outSegName: seg.Name,
				outSegID:   seg.ID,
			}
			out = append(out, fwsim.Rule{
				ID: id,
				Match: fwsim.Match{
					Family: 4,
					Out:    []fwsim.Names{{Any: []string{segID}}},
				},
				Action:    fwsim.None,
				Final:     true,
				Translate: &fwsim.Rewrite{Masquerade: true},
			})
		}
	}

	return out
}

// Holds implements fwsim.Env.
func (sc *simContext) Holds(set string, a netip.Addr, _ string) fwsim.Holding {
	switch set {
	case setSysLocal:
		if sc.findLocalOwner(a) != nil {
			return fwsim.Holding{Is: fwsim.Yes}
		}
		return fwsim.Holding{Is: fwsim.No}
	case setSysBcast:
		if isBroadcastOrMulticast(a, sc.enabledNetList) {
			return fwsim.Holding{Is: fwsim.Yes}
		}
		return fwsim.Holding{Is: fwsim.No}
	case setSysInt4:
		if sc.isInternalOwn4(a) {
			return fwsim.Holding{Is: fwsim.Yes}
		}
		return fwsim.Holding{Is: fwsim.No}
	case setSysVirtual:
		if sc.isVirtual4(a) {
			return fwsim.Holding{Is: fwsim.Yes}
		}
		return fwsim.Holding{Is: fwsim.No}
	}

	if table, ok := strings.CutPrefix(set, setPrefixPfb); ok {
		return sc.holdsPfb(table, a)
	}
	return fwsim.Holding{Is: fwsim.Maybe, Why: whySetsUnknown}
}

func (sc *simContext) holdsPfb(table string, a netip.Addr) fwsim.Holding {
	// Saved mode: only query Core for sets that exist unchanged in both saved and live.
	if !sc.unchangedTables[table] {
		return fwsim.Holding{Is: fwsim.Maybe, Why: whySavedDiffers}
	}
	if sc.in.Core == nil {
		return fwsim.Holding{Is: fwsim.Maybe, Why: whyCoreUnavailable}
	}
	if !sc.coreUpdateDone {
		sc.coreUpdateDone = true
		sc.coreUpdateState, sc.coreUpdateErr = sc.in.Core.Update(sc.ctx)
	}
	if sc.coreUpdateErr != nil {
		return fwsim.Holding{Is: fwsim.Maybe, Why: whyCoreUnavailable}
	}
	if sc.coreUpdateState.PendingApply {
		return fwsim.Holding{Is: fwsim.Maybe, Why: whyUpdatePending}
	}

	unmapped := a.Unmap()
	listed, ok := sc.listedCache[unmapped]
	if !ok {
		if sc.listedErr != nil {
			return fwsim.Holding{Is: fwsim.Maybe, Why: whyCoreUnavailable}
		}
		res, err := sc.in.Core.LookupListed(sc.ctx, []netip.Addr{unmapped})
		if err != nil || len(res) != 1 {
			sc.listedErr = err
			return fwsim.Holding{Is: fwsim.Maybe, Why: whyCoreUnavailable}
		}
		listed = res[0]
		sc.listedCache[unmapped] = listed
	}
	if listed.SetsUnknown {
		return fwsim.Holding{Is: fwsim.Maybe, Why: whySetsUnknown}
	}
	for _, s := range listed.Sets {
		if s.Table != table {
			continue
		}
		if s.Pending {
			return fwsim.Holding{Is: fwsim.Maybe, Why: whyUpdatePending}
		}
		switch s.State {
		case pfblockerng.SetHeld:
			var entry netip.Prefix
			if p, ok := parsePrefix(s.Entry); ok {
				entry = p
			}
			sc.matchedPfb[table+"|"+unmapped.String()] = matchedSetInfo{
				set:     s,
				country: listed.Country,
				asn:     listed.ASN,
			}
			return fwsim.Holding{Is: fwsim.Yes, Entry: entry}
		case pfblockerng.SetUnlocked, pfblockerng.SetExempt:
			return fwsim.Holding{Is: fwsim.No}
		default:
			switch s.Reason {
			case pfblockerng.SetReasonNotApplied:
				return fwsim.Holding{Is: fwsim.Maybe, Why: whyNotApplied}
			case pfblockerng.SetReasonUnreadable:
				return fwsim.Holding{Is: fwsim.Maybe, Why: whyUnreadable}
			default:
				return fwsim.Holding{Is: fwsim.Maybe, Why: whySetsUnknown}
			}
		}
	}
	return fwsim.Holding{Is: fwsim.No}
}

// Route implements fwsim.Env.
func (sc *simContext) Route(p fwsim.Packet) []fwsim.Route {
	dst := p.Dst.Addr
	src := p.Src.Addr

	// 1. Local owner, ingress broadcast, or link-local multicast -> input chain.
	isIngressBcast := false
	if dst.Is4() {
		if dst == netip.AddrFrom4([4]byte{255, 255, 255, 255}) {
			isIngressBcast = true
		} else {
			for _, e := range sc.usablePrefixes {
				if e.segment.ID == sc.ingressSegment.ID {
					if bcast, ok := subnetBroadcast(e.prefix); ok && dst == bcast {
						isIngressBcast = true
						break
					}
				}
			}
		}
	}
	isLocalMcast := isLinkLocalMulticast(dst)
	owner := sc.findLocalOwner(dst)

	if owner != nil || isIngressBcast || isLocalMcast {
		id := "route:local"
		if owner != nil {
			ref := owner.ref
			sc.meta[id] = ruleMeta{
				code:       "routing.local",
				ref:        &ref,
				isFirewall: true,
			}
		} else if isIngressBcast {
			sc.meta[id] = ruleMeta{
				code:       "routing.broadcast",
				params:     map[string]any{"segment": sc.ingressSegment.Name},
				ref:        &ObjectRef{Collection: "segments", ID: sc.ingressSegment.ID, Name: sc.ingressSegment.Name},
				isFirewall: true,
			}
		} else {
			sc.meta[id] = ruleMeta{
				code:       "routing.multicast",
				params:     map[string]any{"segment": sc.ingressSegment.Name},
				ref:        &ObjectRef{Collection: "segments", ID: sc.ingressSegment.ID, Name: sc.ingressSegment.Name},
				isFirewall: true,
			}
		}
		return []fwsim.Route{{ID: id, Kind: fwsim.RouteLocal}}
	}

	// 2. Best connected segment prefix (LPM).
	var bestConnected *segmentPrefix
	for i := range sc.usablePrefixes {
		e := &sc.usablePrefixes[i]
		if !e.prefix.Contains(dst) {
			continue
		}
		if bestConnected == nil || e.prefix.Bits() > bestConnected.prefix.Bits() {
			bestConnected = e
		}
	}

	// 3. IPv4 Proxy ARP (beating or tying connected prefix).
	if dst.Is4() {
		var bestProxyArp *proxyArpRoute
		for i := range sc.proxyArpRoutes {
			e := &sc.proxyArpRoutes[i]
			if !e.prefix.Contains(dst) {
				continue
			}
			if bestProxyArp == nil || e.prefix.Bits() > bestProxyArp.prefix.Bits() {
				bestProxyArp = e
			}
		}
		connBits := -1
		if bestConnected != nil {
			connBits = bestConnected.prefix.Bits()
		}
		if bestProxyArp != nil && bestProxyArp.prefix.Bits() >= connBits {
			id := "route:proxy-arp:" + bestProxyArp.vip.ID
			sc.meta[id] = ruleMeta{
				ref:          &ObjectRef{Collection: "virtualAddresses", ID: bestProxyArp.vip.ID, Name: bestProxyArp.vip.Name},
				proxyArp:     true,
				proxyArpName: bestProxyArp.vip.Name,
				proxyArpAddr: bestProxyArp.vip.Address,
			}
			return []fwsim.Route{{ID: id, Kind: fwsim.RouteNone}}
		}
	}

	// 4. IPv6: WAN held prefix unreachable, DHCPv6 PD pools (static + dynamic), active PD leases.
	type pdLeaseMatch struct {
		segment  savedSegment
		prefix   netip.Prefix
		hostname string
	}
	type unreachableMatch struct {
		segment savedSegment
		ref     ObjectRef
		prefix  netip.Prefix
		isDHCP6 bool
	}
	var bestDelegated *pdLeaseMatch
	var bestUnreachable *unreachableMatch
	hasUnresolvedDynPool := false

	if dst.Is6() {
		if sc.in.LivePrefixes != nil {
			for _, seg := range sc.d.Segments {
				if !isLinkUsable(seg.Link, sc.linksByID, map[string]bool{}) {
					continue
				}
				if seg.Addressing.IPv6.Mode != "dhcp6" && seg.Addressing.IPv6.RequestPrefixLength == nil {
					continue
				}
				iface := sc.segmentIfaceName(seg)
				held := sc.wanHeldPrefix(iface)
				if held.IsValid() && held.Contains(dst) && (bestUnreachable == nil || held.Bits() > bestUnreachable.prefix.Bits()) {
					bestUnreachable = &unreachableMatch{
						segment: seg,
						ref:     ObjectRef{Collection: "segments", ID: seg.ID, Name: seg.Name, Kind: "delegatedPrefix"},
						prefix:  held,
					}
				}
			}
		}

		type poolSpec struct {
			name    string
			pool    netip.Prefix
			dynamic bool
		}
		dhcp6BySeg := map[string][]poolSpec{}
		for _, e := range sc.d.DHCP6 {
			if e.PrefixDelegation == nil {
				continue
			}
			seg, ok := sc.segmentsByID[e.Segment]
			if !ok || !isLinkUsable(seg.Link, sc.linksByID, map[string]bool{}) {
				continue
			}
			if e.PrefixDelegation.Prefix != "" {
				if pool, ok := parsePrefix(e.PrefixDelegation.Prefix); ok && pool.Addr().Is6() {
					if pool.Contains(dst) && (bestUnreachable == nil || pool.Bits() > bestUnreachable.prefix.Bits()) {
						bestUnreachable = &unreachableMatch{
							segment: seg,
							ref:     ObjectRef{Collection: "dhcp6", ID: e.ID, Name: e.Name, Kind: "dhcp6Pool"},
							prefix:  pool,
							isDHCP6: true,
						}
					}
					dhcp6BySeg[e.Segment] = append(dhcp6BySeg[e.Segment], poolSpec{name: e.Name, pool: pool})
				}
				continue
			}
			dhcp6BySeg[e.Segment] = append(dhcp6BySeg[e.Segment], poolSpec{name: e.Name, dynamic: true})
			var base netip.Prefix
			if seg.Addressing.IPv6.Mode == "delegated" && seg.Addressing.IPv6.From != "" {
				if wanSeg, ok := sc.segmentsByID[seg.Addressing.IPv6.From]; ok {
					base = sc.wanHeldPrefix(sc.segmentIfaceName(wanSeg))
				}
			}
			rawSubID := strings.TrimSpace(e.PrefixDelegation.SubnetID)
			subID, err := strconv.ParseUint(rawSubID, 16, 64)
			if !base.IsValid() || rawSubID == "" || err != nil || e.PrefixDelegation.Length == nil {
				hasUnresolvedDynPool = true
				continue
			}
			if pool, ok := delegation.Place(base, subID, *e.PrefixDelegation.Length); ok {
				if pool.Contains(dst) && (bestUnreachable == nil || pool.Bits() > bestUnreachable.prefix.Bits()) {
					bestUnreachable = &unreachableMatch{
						segment: seg,
						ref:     ObjectRef{Collection: "dhcp6", ID: e.ID, Name: e.Name, Kind: "dhcp6Pool"},
						prefix:  pool,
						isDHCP6: true,
					}
				}
			}
		}

		for _, lease := range sc.in.LiveLeases6 {
			if lease.Type != "prefix" || lease.State != "active" {
				continue
			}
			seg, ok := sc.segmentsByID[lease.Segment]
			pools := dhcp6BySeg[lease.Segment]
			if !ok || len(pools) == 0 {
				continue
			}
			lp, ok := parsePrefix(lease.Address)
			if !ok || !lp.Addr().Is6() || !lp.Contains(dst) {
				continue
			}
			served := false
			for _, ps := range pools {
				if ps.dynamic || !ps.pool.IsValid() || (lp.Bits() >= ps.pool.Bits() && ps.pool.Contains(lp.Masked().Addr())) {
					served = true
					break
				}
			}
			if !served {
				continue
			}
			if bestDelegated == nil || lp.Bits() > bestDelegated.prefix.Bits() {
				bestDelegated = &pdLeaseMatch{segment: seg, prefix: lp, hostname: lease.Hostname}
			}
		}
	}

	linkLocalCross := func(targetSeg savedSegment) []fwsim.Route {
		id := "route:link-local:" + targetSeg.ID
		sc.meta[id] = ruleMeta{
			code:        "routing.linkLocal",
			params:      map[string]any{"from": sc.ingressSegment.Name, "to": targetSeg.Name},
			ref:         &ObjectRef{Collection: "routing"},
			verdictCode: "verdict.linkLocal",
		}
		return []fwsim.Route{{ID: id, Kind: fwsim.RouteNone}}
	}

	// 5. Proxy NDP /128 beats any shorter connected/delegated/unreachable prefix.
	if dst.Is6() {
		for _, r := range sc.proxyNdpRoutes {
			if r.ip != dst {
				continue
			}
			if (isLinkLocalIPv6(src) || isLinkLocalIPv6(dst)) && r.hostSegment.ID != sc.ingressSegment.ID {
				return linkLocalCross(r.hostSegment)
			}
			id := "route:proxy-ndp:" + r.vip.ID
			ez := sc.zoneBadge(r.hostSegment.Zone)
			zName := r.hostSegment.Zone
			if ez != nil {
				zName = ez.Name
			}
			sc.meta[id] = ruleMeta{
				code:       "routing.proxyNdp",
				params:     map[string]any{"address": dst.String(), "segment": r.hostSegment.Name, "zone": zName},
				ref:        &ObjectRef{Collection: "virtualAddresses", ID: r.vip.ID, Name: r.vip.Name},
				zone:       ez,
				outSegName: r.hostSegment.Name,
				outSegID:   r.hostSegment.ID,
			}
			return []fwsim.Route{{ID: id, Kind: fwsim.RouteForward, Out: r.hostSegment.ID}}
		}
	}

	delegatedBeatsConnected := bestDelegated != nil && (bestConnected == nil || bestDelegated.prefix.Bits() > bestConnected.prefix.Bits())
	unreachableWins := bestUnreachable != nil &&
		(bestConnected == nil || bestUnreachable.prefix.Bits() > bestConnected.prefix.Bits()) &&
		(bestDelegated == nil || bestUnreachable.prefix.Bits() > bestDelegated.prefix.Bits())

	// 6. Unreachable pool / WAN delegated prefix.
	if unreachableWins {
		if !sc.in.Leases6Available && bestUnreachable.isDHCP6 {
			sc.addWarning("warning.leasesUnavailable", map[string]any{
				"address": dst.String(),
				"prefix":  bestUnreachable.prefix.String(),
			})
		}
		id := "route:unreachable:" + bestUnreachable.prefix.String()
		ref := bestUnreachable.ref
		sc.meta[id] = ruleMeta{
			code:         "routing.unreachable",
			params:       map[string]any{"prefix": bestUnreachable.prefix.String(), "segment": bestUnreachable.segment.Name},
			ref:          &ref,
			verdictCode:  "verdict.unreachable",
			verdictParam: map[string]any{"prefix": bestUnreachable.prefix.String()},
		}
		return []fwsim.Route{{ID: id, Kind: fwsim.RouteNone}}
	}

	// 7. Active DHCPv6 PD lease.
	if delegatedBeatsConnected {
		if (isLinkLocalIPv6(src) || isLinkLocalIPv6(dst)) && bestDelegated.segment.ID != sc.ingressSegment.ID {
			return linkLocalCross(bestDelegated.segment)
		}
		sc.addWarning("warning.delegatedInferred", map[string]any{"prefix": bestDelegated.prefix.String()})
		id := "route:pd-lease:" + bestDelegated.prefix.String()
		ez := sc.zoneBadge(bestDelegated.segment.Zone)
		zName := bestDelegated.segment.Zone
		if ez != nil {
			zName = ez.Name
		}
		code := "routing.delegated"
		params := map[string]any{
			"prefix":  bestDelegated.prefix.String(),
			"segment": bestDelegated.segment.Name,
			"zone":    zName,
		}
		if bestDelegated.hostname != "" {
			code = "routing.delegatedHost"
			params["hostname"] = bestDelegated.hostname
		}
		sc.meta[id] = ruleMeta{
			code:       code,
			params:     params,
			ref:        &ObjectRef{Collection: "dhcp6", ID: bestDelegated.segment.ID, Name: bestDelegated.segment.Name, Kind: "pdLease"},
			zone:       ez,
			outSegName: bestDelegated.segment.Name,
			outSegID:   bestDelegated.segment.ID,
		}
		return []fwsim.Route{{ID: id, Kind: fwsim.RouteForward, Out: bestDelegated.segment.ID}}
	}

	// 8. Connected subnet route.
	if bestConnected != nil {
		if (isLinkLocalIPv6(src) || isLinkLocalIPv6(dst)) && bestConnected.segment.ID != sc.ingressSegment.ID {
			return linkLocalCross(bestConnected.segment)
		}
		id := "route:connected:" + bestConnected.segment.ID
		ez := sc.zoneBadge(bestConnected.segment.Zone)
		zName := bestConnected.segment.Zone
		if ez != nil {
			zName = ez.Name
		}
		sc.meta[id] = ruleMeta{
			code:       "routing.connected",
			params:     map[string]any{"prefix": bestConnected.prefix.String(), "segment": bestConnected.segment.Name, "zone": zName},
			ref:        &ObjectRef{Collection: "segments", ID: bestConnected.segment.ID, Name: bestConnected.segment.Name},
			zone:       ez,
			outSegName: bestConnected.segment.Name,
			outSegID:   bestConnected.segment.ID,
			connected:  true,
		}
		var source netip.Addr
		if bestConnected.prefix.Addr().Is4() {
			source = bestConnected.prefix.Addr()
		}
		return []fwsim.Route{{ID: id, Kind: fwsim.RouteForward, Out: bestConnected.segment.ID, Source: source}}
	}

	// 9. Link-local IPv6 never uses default route.
	if isLinkLocalIPv6(src) || isLinkLocalIPv6(dst) {
		id := "route:link-local:default"
		sc.meta[id] = ruleMeta{
			code:        "routing.linkLocalDefault",
			ref:         &ObjectRef{Collection: "routing"},
			verdictCode: "verdict.linkLocal",
		}
		return []fwsim.Route{{ID: id, Kind: fwsim.RouteNone}}
	}

	// 10. Default uplink route.
	var uplinks []savedSegment
	for _, seg := range sc.d.Segments {
		if !isLinkUsable(seg.Link, sc.linksByID, map[string]bool{}) {
			continue
		}
		if dst.Is4() {
			if isIPv4DefaultRoute(seg, sc.linksByID) {
				uplinks = append(uplinks, seg)
			}
		} else {
			if isIPv6Uplink(seg) {
				uplinks = append(uplinks, seg)
			}
		}
	}
	if len(uplinks) == 0 {
		id := "route:none"
		sc.meta[id] = ruleMeta{
			code:        "routing.noRoute",
			params:      map[string]any{"family": int(addrFamily(dst)), "address": dst.String()},
			ref:         &ObjectRef{Collection: "routing"},
			verdictCode: "verdict.noRoute",
		}
		return []fwsim.Route{{ID: id, Kind: fwsim.RouteNone}}
	}

	egress := uplinks[0]
	gw := egress.Addressing.IPv4.Gateway
	if dst.Is6() {
		gw = egress.Addressing.IPv6.Gateway
	}
	if gw == "" {
		hasLive := false
		for _, o := range sc.localOwners {
			if o.owner.segmentID == egress.ID && !o.owner.linkLocal && addrFamily(o.ip) == addrFamily(dst) {
				hasLive = true
				break
			}
		}
		if !hasLive {
			sc.addWarning("warning.dynamicUplink", map[string]any{"segment": egress.Name, "family": int(addrFamily(dst))})
		}
	}
	if len(uplinks) > 1 {
		names := make([]string, len(uplinks))
		for i, u := range uplinks {
			names[i] = u.Name
		}
		sc.addWarning("warning.multipleUplinks", map[string]any{
			"family":  int(addrFamily(dst)),
			"uplinks": strings.Join(names, ", "),
			"segment": egress.Name,
		})
	}
	if hasUnresolvedDynPool {
		sc.addWarning("warning.poolsUnavailable", nil)
	}

	ez := sc.zoneBadge(egress.Zone)
	zName := egress.Zone
	if ez != nil {
		zName = ez.Name
	}
	code := "routing.default"
	params := map[string]any{"segment": egress.Name, "zone": zName}
	if gw != "" {
		code = "routing.defaultGateway"
		params["gateway"] = gw
	}
	id := "route:default:" + egress.ID
	sc.meta[id] = ruleMeta{
		code:         code,
		params:       params,
		ref:          &ObjectRef{Collection: "segments", ID: egress.ID, Name: egress.Name},
		zone:         ez,
		outSegName:   egress.Name,
		outSegID:     egress.ID,
		defaultRoute: true,
	}
	var source netip.Addr
	if dst.Is4() {
		source = sc.egressIPv4Source(egress)
	}
	return []fwsim.Route{{ID: id, Kind: fwsim.RouteForward, Out: egress.ID, Source: source}}
}

func (sc *simContext) egressIPv4Source(egress savedSegment) netip.Addr {
	if gw, ok := parsePlainAddr(egress.Addressing.IPv4.Gateway); ok && gw.Is4() {
		var best *netip.Prefix
		for i := range sc.usablePrefixes {
			e := &sc.usablePrefixes[i]
			if e.segment.ID != egress.ID || !e.prefix.Addr().Is4() || !e.prefix.Contains(gw) {
				continue
			}
			if best == nil || e.prefix.Bits() > best.Bits() {
				p := e.prefix
				best = &p
			}
		}
		if best != nil {
			return best.Addr()
		}
	}
	for _, o := range sc.localOwners {
		if o.owner.segmentID == egress.ID && !o.owner.isVirtual && !o.owner.linkLocal && o.ip.Is4() {
			return o.ip
		}
	}
	return netip.Addr{}
}

func (sc *simContext) segmentIfaceName(seg savedSegment) string {
	l, ok := sc.linksByID[seg.Link]
	if !ok {
		return ""
	}
	if live := findLiveLink(&l, sc.derivedNames, sc.in.LiveLinks); live != nil {
		return live.Name
	}
	return sc.derivedNames[l.ID]
}

func (sc *simContext) wanHeldPrefix(iface string) netip.Prefix {
	if iface == "" || sc.in.LivePrefixes == nil {
		return netip.Prefix{}
	}
	for _, w := range sc.in.LivePrefixes.WANs {
		if w.Interface == iface && w.Current != nil && w.Current.Prefix != "" {
			if p, ok := parsePrefix(w.Current.Prefix); ok && p.Addr().Is6() {
				return p
			}
		}
	}
	return netip.Prefix{}
}
