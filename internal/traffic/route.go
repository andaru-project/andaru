package traffic

import (
	"cmp"
	"net/netip"
	"strconv"
	"strings"

	"github.com/pfBlockerNG/pfBlockerNG/go/fwsim"

	"github.com/andaru-project/andaru/internal/delegation"
	"github.com/andaru-project/andaru/internal/render"
)

// Route implements fwsim.Env.
func (sc *simContext) Route(p fwsim.Packet) []fwsim.Route {
	dst := p.Dst.Addr
	src := p.Src.Addr
	if sc.findLocalOwner(src) != nil {
		sc.addWarning("warning.sourceIsFirewall", map[string]any{"address": src.String()})
	}

	if sc.fromVPN(src, dst) {
		return vpnRoute()
	}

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

	if owner != nil && sc.vpnListens(p) {
		return vpnRoute()
	}
	if owner != nil || isIngressBcast || isLocalMcast {
		id := "route:local"
		switch {
		case owner != nil:
			ref := owner.ref
			sc.meta[id] = ruleMeta{
				code:       "routing.local",
				params:     map[string]any{"owner": cmp.Or(ref.Name, dst.String())},
				ref:        &ref,
				isFirewall: true,
			}
		case isIngressBcast:
			sc.meta[id] = ruleMeta{
				code:       "routing.broadcast",
				params:     map[string]any{"segment": sc.ingressSegment.Name},
				ref:        &ObjectRef{Collection: "segments", ID: sc.ingressSegment.ID, Name: sc.ingressSegment.Name},
				isFirewall: true,
			}
		default:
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

	// 3. Best enabled segment-targeted static route (LPM, lowest effective metric on tie).
	type staticRouteMatch struct {
		route   staticRoute
		prefix  netip.Prefix
		segment savedSegment
		metric  uint32
	}
	var bestStatic *staticRouteMatch
	for _, r := range sc.d.Routes {
		if !r.Enabled || r.Target.Kind != "segment" {
			continue
		}
		seg, ok := sc.segmentsByID[r.Target.ID]
		if !ok || !sc.usableLinks[seg.Link] {
			continue
		}
		px, ok := parsePrefix(r.Destination)
		if !ok || px.Addr().Is4() != dst.Is4() || !px.Contains(dst) {
			continue
		}
		m := effectiveRouteMetric(dst, r.Metric)
		if bestStatic == nil || px.Bits() > bestStatic.prefix.Bits() || (px.Bits() == bestStatic.prefix.Bits() && m < bestStatic.metric) {
			bestStatic = &staticRouteMatch{route: r, prefix: px.Masked(), segment: seg, metric: m}
		}
	}

	vpnBits := longest(sc.vpnNetworks(false), dst)

	// 4. IPv4 Proxy ARP (beating or tying connected and static route prefixes).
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
		staticBits := -1
		if bestStatic != nil {
			staticBits = bestStatic.prefix.Bits()
		}
		if bestProxyArp != nil && bestProxyArp.prefix.Bits() >= max(connBits, staticBits) && bestProxyArp.prefix.Bits() > vpnBits {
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

	// 5. IPv6: WAN held prefix unreachable, DHCPv6 PD pools (static + dynamic), active PD leases.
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
				if !sc.usableLinks[seg.Link] {
					continue
				}
				if seg.Addressing.IPv6.Mode != render.IPv6DHCP6 && seg.Addressing.IPv6.RequestPrefixLength == nil {
					continue
				}
				held := sc.wanHeldPrefix(sc.segmentIfaceName(seg))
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
			pool    netip.Prefix
			dynamic bool
		}
		dhcp6BySeg := map[string][]poolSpec{}
		for _, e := range sc.d.DHCP6 {
			if e.PrefixDelegation == nil {
				continue
			}
			seg, ok := sc.segmentsByID[e.Segment]
			if !ok || !sc.usableLinks[seg.Link] {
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
					dhcp6BySeg[e.Segment] = append(dhcp6BySeg[e.Segment], poolSpec{pool: pool})
				}
				continue
			}
			dhcp6BySeg[e.Segment] = append(dhcp6BySeg[e.Segment], poolSpec{dynamic: true})
			var base netip.Prefix
			if seg.Addressing.IPv6.Mode == render.IPv6Delegated && seg.Addressing.IPv6.From != "" {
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

	// 6. Proxy NDP /128 beats any shorter connected/delegated/unreachable/static prefix, and ties a /128 static
	// route at default IPv6 metric (1024), while a /128 static route with a lower metric wins.
	if dst.Is6() && vpnBits < 128 && (bestStatic == nil || bestStatic.prefix.Bits() < 128 || bestStatic.metric >= 1024) {
		for _, r := range sc.proxyNdpRoutes {
			if r.ip != dst {
				continue
			}
			if (isLinkLocalIPv6(src) || isLinkLocalIPv6(dst)) && r.hostSegment.ID != sc.ingressSegment.ID {
				return linkLocalCross(r.hostSegment)
			}
			id := "route:proxy-ndp:" + r.vip.ID
			ez, zName := sc.zoneBadge(r.hostSegment.Zone)
			sc.meta[id] = ruleMeta{
				code:       "routing.proxyNdp",
				params:     map[string]any{"address": dst.String(), "segment": r.hostSegment.Name, "zone": zName},
				ref:        &ObjectRef{Collection: "virtualAddresses", ID: r.vip.ID, Name: r.vip.Name},
				zone:       ez,
				outSegName: r.hostSegment.Name,
			}
			return []fwsim.Route{{ID: id, Kind: fwsim.RouteForward, Out: r.hostSegment.ID}}
		}
	}

	// A VPN connection wins like a static route does (step 7). A tie with another route is unknown too.
	vpnWins := vpnBits >= 0 &&
		(bestStatic == nil || vpnBits >= bestStatic.prefix.Bits()) &&
		(bestConnected == nil || vpnBits >= bestConnected.prefix.Bits()) &&
		(bestDelegated == nil || vpnBits >= bestDelegated.prefix.Bits()) &&
		(bestUnreachable == nil || vpnBits >= bestUnreachable.prefix.Bits())
	if (vpnWins || sc.vpnPolicy(src, dst)) && !isLinkLocalIPv6(src) && !isLinkLocalIPv6(dst) {
		return vpnRoute()
	}

	// Collect default uplinks ahead of step 7 so a /0 static route compares metrics with them.
	var uplinks []savedSegment
	bestUplinkIdx := -1
	var bestUplinkMetric uint32
	for _, seg := range sc.d.Segments {
		if !sc.usableLinks[seg.Link] {
			continue
		}
		if dst.Is4() {
			if !isIPv4DefaultRoute(seg, sc.linksByID) {
				continue
			}
		} else if !isIPv6Uplink(seg) {
			continue
		}
		m := uplinkDefaultMetric(seg, dst, sc.linksByID)
		if bestUplinkIdx < 0 || m < bestUplinkMetric {
			bestUplinkIdx = len(uplinks)
			bestUplinkMetric = m
		}
		uplinks = append(uplinks, seg)
	}

	// 7. Static route wins over connected/delegated/unreachable when strictly more specific, or when none matched
	// (for a /0 static default route, only when its effective metric is at least as good as the best uplink default).
	staticWins := bestStatic != nil &&
		(bestConnected == nil || bestStatic.prefix.Bits() > bestConnected.prefix.Bits()) &&
		(bestDelegated == nil || bestStatic.prefix.Bits() > bestDelegated.prefix.Bits()) &&
		(bestUnreachable == nil || bestStatic.prefix.Bits() > bestUnreachable.prefix.Bits())
	if staticWins && bestStatic.prefix.Bits() == 0 && len(uplinks) > 0 && bestStatic.metric > bestUplinkMetric {
		staticWins = false
	}
	if staticWins {
		if isLinkLocalIPv6(src) || isLinkLocalIPv6(dst) {
			if bestStatic.prefix.Bits() == 0 {
				id := "route:link-local:default"
				sc.meta[id] = ruleMeta{
					code:        "routing.linkLocalDefault",
					ref:         &ObjectRef{Collection: "routing"},
					verdictCode: "verdict.linkLocal",
				}
				return []fwsim.Route{{ID: id, Kind: fwsim.RouteNone}}
			}
			if bestStatic.segment.ID != sc.ingressSegment.ID {
				return linkLocalCross(bestStatic.segment)
			}
		}
		id := "route:static:" + bestStatic.route.ID
		ez, zName := sc.zoneBadge(bestStatic.segment.Zone)
		code := "routing.static"
		params := map[string]any{
			"prefix":  bestStatic.prefix.String(),
			"segment": bestStatic.segment.Name,
			"zone":    zName,
		}
		if bestStatic.route.Gateway != "" {
			code = "routing.staticGateway"
			params["gateway"] = bestStatic.route.Gateway
		}
		sc.meta[id] = ruleMeta{
			code:       code,
			params:     params,
			ref:        &ObjectRef{Collection: "routes", ID: bestStatic.route.ID, Name: bestStatic.prefix.String()},
			zone:       ez,
			outSegName: bestStatic.segment.Name,
		}
		var source netip.Addr
		if dst.Is4() {
			source = sc.egressIPv4SourceFor(bestStatic.segment, bestStatic.route.Gateway)
		}
		return []fwsim.Route{{ID: id, Kind: fwsim.RouteForward, Out: bestStatic.segment.ID, Source: source}}
	}

	delegatedBeatsConnected := bestDelegated != nil && (bestConnected == nil || bestDelegated.prefix.Bits() > bestConnected.prefix.Bits())
	unreachableWins := bestUnreachable != nil &&
		(bestConnected == nil || bestUnreachable.prefix.Bits() > bestConnected.prefix.Bits()) &&
		(bestDelegated == nil || bestUnreachable.prefix.Bits() > bestDelegated.prefix.Bits())

	// 8. Unreachable pool / WAN delegated prefix.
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
			code: "routing.unreachable",
			params: map[string]any{
				"prefix":  bestUnreachable.prefix.String(),
				"label":   cmp.Or(bestUnreachable.ref.Name, bestUnreachable.segment.Name),
				"segment": bestUnreachable.segment.Name,
			},
			ref:          &ref,
			verdictCode:  "verdict.unreachable",
			verdictParam: map[string]any{"prefix": bestUnreachable.prefix.String()},
		}
		return []fwsim.Route{{ID: id, Kind: fwsim.RouteNone}}
	}

	// 9. Active DHCPv6 PD lease.
	if delegatedBeatsConnected {
		if (isLinkLocalIPv6(src) || isLinkLocalIPv6(dst)) && bestDelegated.segment.ID != sc.ingressSegment.ID {
			return linkLocalCross(bestDelegated.segment)
		}
		sc.addWarning("warning.delegatedInferred", map[string]any{"prefix": bestDelegated.prefix.String()})
		id := "route:pd-lease:" + bestDelegated.prefix.String()
		ez, zName := sc.zoneBadge(bestDelegated.segment.Zone)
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
		}
		return []fwsim.Route{{ID: id, Kind: fwsim.RouteForward, Out: bestDelegated.segment.ID}}
	}

	// 10. Connected subnet route.
	if bestConnected != nil {
		if (isLinkLocalIPv6(src) || isLinkLocalIPv6(dst)) && bestConnected.segment.ID != sc.ingressSegment.ID {
			return linkLocalCross(bestConnected.segment)
		}
		id := "route:connected:" + bestConnected.segment.ID
		ez, zName := sc.zoneBadge(bestConnected.segment.Zone)
		sc.meta[id] = ruleMeta{
			code:       "routing.connected",
			params:     map[string]any{"prefix": bestConnected.prefix.String(), "segment": bestConnected.segment.Name, "zone": zName},
			ref:        &ObjectRef{Collection: "segments", ID: bestConnected.segment.ID, Name: bestConnected.segment.Name},
			zone:       ez,
			outSegName: bestConnected.segment.Name,
		}
		var source netip.Addr
		if bestConnected.prefix.Addr().Is4() {
			source = bestConnected.prefix.Addr()
		}
		return []fwsim.Route{{ID: id, Kind: fwsim.RouteForward, Out: bestConnected.segment.ID, Source: source}}
	}

	// 11. Link-local IPv6 never uses default route.
	if isLinkLocalIPv6(src) || isLinkLocalIPv6(dst) {
		id := "route:link-local:default"
		sc.meta[id] = ruleMeta{
			code:        "routing.linkLocalDefault",
			ref:         &ObjectRef{Collection: "routing"},
			verdictCode: "verdict.linkLocal",
		}
		return []fwsim.Route{{ID: id, Kind: fwsim.RouteNone}}
	}

	// 12. Default uplink route.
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

	egress := uplinks[bestUplinkIdx]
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

	ez, zName := sc.zoneBadge(egress.Zone)
	code := "routing.default"
	params := map[string]any{"segment": egress.Name, "zone": zName}
	if gw != "" {
		code = "routing.defaultGateway"
		params["gateway"] = gw
	}
	id := "route:default:" + egress.ID
	sc.meta[id] = ruleMeta{
		code:       code,
		params:     params,
		ref:        &ObjectRef{Collection: "segments", ID: egress.ID, Name: egress.Name},
		zone:       ez,
		outSegName: egress.Name,
	}
	var source netip.Addr
	if dst.Is4() {
		source = sc.egressIPv4SourceFor(egress, egress.Addressing.IPv4.Gateway)
	}
	return []fwsim.Route{{ID: id, Kind: fwsim.RouteForward, Out: egress.ID, Source: source}}
}

func effectiveRouteMetric(dst netip.Addr, metric uint32) uint32 {
	// The kernel assigns metric 1024 to IPv6 routes rendered without Metric=.
	if dst.Is6() && metric == 0 {
		return 1024
	}
	return metric
}

func uplinkDefaultMetric(seg savedSegment, dst netip.Addr, links map[string]savedLink) uint32 {
	if dst.Is6() {
		// Both static IPv6 Gateway= (without Metric=) and RA/DHCPv6 defaults use metric 1024.
		return 1024
	}
	if seg.Addressing.IPv4.Gateway != "" {
		return 0
	}
	if l, ok := links[seg.Link]; ok && l.Kind == render.LinkPPPoE {
		return 0
	}
	// DHCPv4 default routes rendered by systemd-networkd use metric 1024.
	return 1024
}

func (sc *simContext) egressIPv4SourceFor(egress savedSegment, gateway string) netip.Addr {
	if gw, ok := parsePlainAddr(gateway); ok && gw.Is4() {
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
