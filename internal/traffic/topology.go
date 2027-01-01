package traffic

import (
	"context"
	"maps"
	"net/netip"
	"slices"
	"strings"

	"github.com/pfBlockerNG/pfBlockerNG/go/fwsim"

	"github.com/andaru-project/andaru/internal/pfblockerng"
	"github.com/andaru-project/andaru/internal/render"
)

// Internal set names evaluated by simContext.Holds.
const (
	setPrefixPfb   = "pfb:"
	setPrefixAlias = "alias:"
	setSysLocal    = "sys:local"
	setSysBcast    = "sys:bcast_mcast"
	setSysInt4     = "sys:internal_4"
	setSysVirtual  = "sys:virtual_4"
)

// Internal why codes returned by simContext / fwsim.
const (
	whyCoreUnavailable = "core_unavailable"
	whySavedDiffers    = "saved_differs"
	whyUpdatePending   = "update_pending"
	whyNotApplied      = "not_applied"
	whyUnreadable      = "unreadable"
	whySetsUnknown     = "sets_unknown"
	whyRedirectDynamic = "redirect_dynamic"
	whyDynamicAlias    = "dynamic_alias"
	whyVPN             = "vpn"
)

// ruleMeta describes how a fwsim Rule.ID or Route.ID renders as structured codes/refs.
type ruleMeta struct {
	code           string
	params         map[string]any
	ref            *ObjectRef
	zone           *ZoneBadge
	isFirewall     bool
	logged         bool
	verdictCode    string
	verdictParam   map[string]any
	noRedirect     bool
	toSelf         bool
	reflected      bool
	pfbTable       string
	pfbListName    string
	pfbDirection   string // "inbound" or "outbound"
	pfbAction      render.ListAction
	proxyArp       bool
	proxyArpName   string
	proxyArpAddr   string
	outSegName     string
	hairpin        bool
	masquerade     bool
	oneToOne       bool
	noMgmt         bool
	ruleIndex      int
	scheduleName   string
	afterUserRules bool
}

type scheduleEval struct {
	active bool
	name   string
	tzErr  bool
}

type skippedScheduledRule struct {
	index    int
	fam      uint8
	schedule string
	tzErr    bool
	isInput  bool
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

type matchedSetInfo struct {
	set     pfblockerng.ListedSet
	country string
}

type addrCacheKey struct {
	ref string
	fam uint8
}

// coreCache is shared across targets of a multi-IP domain simulation so Core.Update
// and LookupListed results are not queried repeatedly for the same request.
type coreCache struct {
	updateDone  bool
	updateState pfblockerng.UpdateState
	updateErr   error
	listed      map[netip.Addr]pfblockerng.ListedAddress
	listedErr   error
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

	scheduleCache    map[string]scheduleEval
	skippedScheduled []skippedScheduledRule

	linksByID    map[string]savedLink
	usableLinks  map[string]bool
	segmentsByID map[string]savedSegment
	zonesByID    map[string]savedZone
	addrsByID    map[string]addressAlias
	portsByID    map[string]portAlias
	derivedNames map[string]string

	ingressSegment    savedSegment
	ingressLink       *savedLink
	ingressUsable     bool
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

	unchangedTables   map[string]bool
	core              *coreCache
	matchedPfb        map[string]matchedSetInfo // table+"|"+addr -> info
	resolvedAddrCache map[addrCacheKey][]fwsim.Addr

	warnings []Note
	meta     map[string]ruleMeta
}

func newSimContext(ctx context.Context, mode Mode, d *declaration, in Input, targetPfb, livePfb *pfblockerng.Settings, ingressSegmentID string, sharedCore *coreCache) *simContext {
	if sharedCore == nil {
		sharedCore = &coreCache{listed: map[netip.Addr]pfblockerng.ListedAddress{}}
	}
	pfbSets := pfbSetsOf(targetPfb)
	var unchanged map[string]bool
	if mode == ModeLive {
		unchanged = make(map[string]bool, len(pfbSets))
		for _, s := range pfbSets {
			unchanged[s.Table] = true
		}
	} else {
		unchanged = targetPfb.UnchangedTables(livePfb)
	}

	sc := &simContext{
		ctx:             ctx,
		mode:            mode,
		d:               d,
		in:              in,
		targetPfb:       targetPfb,
		pfbSets:         pfbSets,
		pfbByID:         map[string]map[uint8]string{},
		pfbByTable:      map[string]pfbSetSpec{},
		linksByID:       make(map[string]savedLink, len(d.Links)),
		usableLinks:     make(map[string]bool, len(d.Links)),
		segmentsByID:    make(map[string]savedSegment, len(d.Segments)),
		zonesByID:       make(map[string]savedZone, len(d.Zones)),
		addrsByID:       make(map[string]addressAlias, len(d.Aliases.Addresses)),
		portsByID:       make(map[string]portAlias, len(d.Aliases.Ports)),
		derivedNames:    kernelNamesForLinks(d.Links),
		internalOwn4:    map[netip.Addr]bool{},
		unchangedTables: unchanged,
		core:            sharedCore,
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
	for _, l := range d.Links {
		sc.linksByID[l.ID] = l
	}
	for _, l := range d.Links {
		sc.usableLinks[l.ID] = isLinkUsable(l.ID, sc.linksByID, map[string]bool{})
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
	sc.ingressUsable = sc.usableLinks[sc.ingressSegment.Link]

	if d.Management != nil && d.Management.Segment != "" {
		if ms, ok := sc.segmentsByID[d.Management.Segment]; ok && sc.usableLinks[ms.Link] {
			sc.hasManagement = true
		}
	}

	sc.collectTopology()
	sc.reflectionEnabled = sc.computeReflectionEnabled()
	return sc
}

func (sc *simContext) addWarning(code string, params map[string]any) {
	for _, existing := range sc.warnings {
		if existing.Code == code && maps.Equal(existing.Params, params) {
			return
		}
	}
	sc.warnings = append(sc.warnings, Note{Code: code, Params: params})
}

func (sc *simContext) collectTopology() {
	for _, seg := range sc.d.Segments {
		if !sc.usableLinks[seg.Link] {
			continue
		}
		l := sc.linksByID[seg.Link]
		segUplink := isUplink(seg, sc.linksByID)

		if seg.Addressing.IPv4.Mode == render.IPv4Static {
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
		if seg.Addressing.IPv6.Mode == render.IPv6Static || seg.Addressing.IPv6.Mode == render.IPv6Delegated {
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
		dynV4 := seg.Addressing.IPv4.Mode == render.IPv4DHCP || l.Kind == render.LinkPPPoE
		dynV6 := seg.Addressing.IPv6.Mode == render.IPv6SLAAC || seg.Addressing.IPv6.Mode == render.IPv6DHCP6 || seg.Addressing.IPv6.Mode == render.IPv6Delegated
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
			} else if !dynV6 {
				continue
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
			if ok && ip.Is6() && hasHost && sc.usableLinks[hostSeg.Link] {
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

func (sc *simContext) segmentIDs(pred func(savedSegment) bool) []string {
	var out []string
	for _, seg := range sc.d.Segments {
		if sc.usableLinks[seg.Link] && pred(seg) {
			out = append(out, seg.ID)
		}
	}
	return out
}

func (sc *simContext) zoneSegmentIDs(zones []string) []string {
	return sc.segmentIDs(func(seg savedSegment) bool { return slices.Contains(zones, seg.Zone) })
}

func (sc *simContext) internalSegmentIDs() []string {
	return sc.segmentIDs(func(seg savedSegment) bool { return !isUplink(seg, sc.linksByID) })
}

func (sc *simContext) allUplinkSegmentIDs() []string {
	return sc.segmentIDs(func(seg savedSegment) bool { return isUplink(seg, sc.linksByID) || isIPv6Uplink(seg) })
}

func (sc *simContext) zoneBadge(zoneID string) (*ZoneBadge, string) {
	if z, ok := sc.zonesByID[zoneID]; ok {
		return &ZoneBadge{ID: z.ID, Name: z.Name, Color: z.Color}, z.Name
	}
	return nil, zoneID
}

// resolveAddressRef expands an address alias ID, pfBlockerNG list ID, or inline literal into fwsim.Addrs for fam.
func (sc *simContext) resolveAddressRef(ref string, fam uint8, seen map[string]bool) []fwsim.Addr {
	if seen[ref] {
		return nil
	}
	topLevel := len(seen) == 0
	if topLevel && sc.resolvedAddrCache != nil {
		if cached, ok := sc.resolvedAddrCache[addrCacheKey{ref: ref, fam: fam}]; ok {
			return cached
		}
	}
	seen[ref] = true
	var res []fwsim.Addr
	if tbl := sc.pfbByID[ref][fam]; tbl != "" {
		res = []fwsim.Addr{{Set: setPrefixPfb + tbl}}
	} else if a, ok := sc.addrsByID[ref]; ok {
		switch a.Kind {
		case "host":
			if ip, ok := parsePlainAddr(a.Address); ok && addrFamily(ip) == fam {
				res = []fwsim.Addr{{First: ip, Last: ip}}
			}
		case "network":
			if p, ok := parsePrefix(a.Prefix); ok && addrFamily(p.Addr()) == fam {
				m := p.Masked()
				res = []fwsim.Addr{{First: m.Addr(), Last: lastAddr(m)}}
			}
		case "range":
			lo, ok1 := parsePlainAddr(a.First)
			hi, ok2 := parsePlainAddr(a.Last)
			if ok1 && ok2 && addrFamily(lo) == fam && addrFamily(hi) == fam && !hi.Less(lo) {
				res = []fwsim.Addr{{First: lo, Last: hi}}
			}
		case "url", "hostnames":
			// Dynamic alias membership is fetched at runtime; return an explicit set so fwsim yields Maybe
			// rather than silently skipping the rule (which could falsely answer "accept").
			res = []fwsim.Addr{{Set: setPrefixAlias + a.ID}}
		case "group":
			for _, m := range a.Members {
				res = append(res, sc.resolveAddressRef(m, fam, seen)...)
			}
		}
	} else if lit, lfam, ok := parseAddressLiteral(ref); ok && lfam == fam {
		res = []fwsim.Addr{lit}
	}
	if topLevel {
		if sc.resolvedAddrCache == nil {
			sc.resolvedAddrCache = map[addrCacheKey][]fwsim.Addr{}
		}
		sc.resolvedAddrCache[addrCacheKey{ref: ref, fam: fam}] = slices.Clip(res)
	}
	return res
}

// addrConds converts a list of address refs + negation into fwsim.Addrs conditions for fam.
// Returns (conds, possible): if possible is false, the condition can never match for fam.
func (sc *simContext) addrConds(refs []string, negated bool, fam uint8) ([]fwsim.Addrs, bool) {
	if len(refs) == 0 {
		return nil, true
	}
	var all []fwsim.Addr
	if len(refs) == 1 {
		all = sc.resolveAddressRef(refs[0], fam, map[string]bool{})
	} else {
		for _, ref := range refs {
			all = append(all, sc.resolveAddressRef(ref, fam, map[string]bool{})...)
		}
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
		b := portBucket{proto: ipProtoICMP}
		if !anyV4 {
			b.icmpTypes = icmpV4
		}
		out = append(out, b)
	}
	if hasV6 && (anyV6 || len(icmpV6) > 0) {
		b := portBucket{proto: ipProtoICMPv6}
		if !anyV6 {
			b.icmpTypes = icmpV6
		}
		out = append(out, b)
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

	if _, ok := strings.CutPrefix(set, setPrefixAlias); ok {
		return fwsim.Holding{Is: fwsim.Maybe, Why: whyDynamicAlias}
	}
	if table, ok := strings.CutPrefix(set, setPrefixPfb); ok {
		return sc.holdsPfb(table, a)
	}
	return fwsim.Holding{Is: fwsim.Maybe, Why: whySetsUnknown}
}

func (sc *simContext) holdsPfb(table string, a netip.Addr) fwsim.Holding {
	if held, ok := sc.in.held[table]; ok && a.Unmap() == sc.in.heldAddr {
		if held {
			return fwsim.Holding{Is: fwsim.Yes}
		}
		return fwsim.Holding{Is: fwsim.No}
	}
	// Saved mode: only query Core for sets that exist unchanged in both saved and live.
	if !sc.unchangedTables[table] {
		return fwsim.Holding{Is: fwsim.Maybe, Why: whySavedDiffers}
	}
	if sc.in.PfbWaiting {
		return fwsim.Holding{Is: fwsim.Maybe, Why: whyUpdatePending}
	}
	if sc.in.Core == nil {
		return fwsim.Holding{Is: fwsim.Maybe, Why: whyCoreUnavailable}
	}
	if !sc.core.updateDone {
		sc.core.updateDone = true
		sc.core.updateState, sc.core.updateErr = sc.in.Core.Update(sc.ctx)
	}
	if sc.core.updateErr != nil {
		return fwsim.Holding{Is: fwsim.Maybe, Why: whyCoreUnavailable}
	}
	// What an Update still has to do says nothing of CrowdSec's sets: their server fills them.
	byUpdate := sc.pfbByTable[table].ID != pfblockerng.CrowdSecID
	if byUpdate && sc.core.updateState.PendingApply {
		return fwsim.Holding{Is: fwsim.Maybe, Why: whyUpdatePending}
	}

	unmapped := a.Unmap()
	listed, ok := sc.core.listed[unmapped]
	if !ok {
		if sc.core.listedErr != nil {
			return fwsim.Holding{Is: fwsim.Maybe, Why: whyCoreUnavailable}
		}
		res, err := sc.in.Core.LookupListed(sc.ctx, []netip.Addr{unmapped})
		if err != nil || len(res) != 1 {
			sc.core.listedErr = err
			return fwsim.Holding{Is: fwsim.Maybe, Why: whyCoreUnavailable}
		}
		listed = res[0]
		sc.core.listed[unmapped] = listed
	}
	if byUpdate && listed.SetsUnknown {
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
