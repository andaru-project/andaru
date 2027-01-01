package traffic

import (
	"net/netip"

	"github.com/pfBlockerNG/pfBlockerNG/go/fwsim"

	"github.com/andaru-project/andaru/internal/render"
)

type resolvedOneToOne struct {
	index       int
	rule        oneToOne
	internal    netip.Prefix
	external    netip.Prefix
	excludedInt []fwsim.Addr
	excludedExt []fwsim.Addr
}

// activeOneToOne collects enabled non-noBinat IPv4 1:1 NAT rules with earlier noBinat exclusions applied.
func (sc *simContext) activeOneToOne() []resolvedOneToOne {
	excludedByZone := map[string][]netip.Prefix{}
	var out []resolvedOneToOne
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
		var exclInt, exclExt []fwsim.Addr
		wholeExcluded := false
		for _, x := range excludedByZone[o.Zone] {
			if x.Bits() <= internal.Bits() && x.Contains(internal.Masked().Addr()) {
				wholeExcluded = true
				break
			}
			if internal.Contains(x.Masked().Addr()) {
				exclInt = append(exclInt, fwsim.Addr{First: x.Masked().Addr(), Last: lastAddr(x)})
				exclExt = append(exclExt, fwsim.Addr{
					First: mapPrefixAddr(external, x.Masked().Addr()),
					Last:  mapPrefixAddr(external, lastAddr(x)),
				})
			}
		}
		if wholeExcluded {
			continue
		}
		out = append(out, resolvedOneToOne{
			index:       i,
			rule:        o,
			internal:    internal,
			external:    external,
			excludedInt: exclInt,
			excludedExt: exclExt,
		})
	}
	return out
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
	for _, o := range sc.activeOneToOne() {
		if o.rule.Reflection {
			return true
		}
	}
	return false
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
		tFirstInt := int(span.First)
		if pf.TargetPort != nil {
			tFirstInt = *pf.TargetPort
		}
		tLastInt := tFirstInt + int(span.Last-span.First)
		if tFirstInt < 1 || tLastInt > 65535 {
			continue
		}
		tFirst, tLast := uint16(tFirstInt), uint16(tLastInt)

		var rewrite *fwsim.Rewrite
		var dropNoAddr bool
		var isLocalTarget bool
		var targetIP netip.Addr
		var dynamicSelf bool

		if pf.Target.Self {
			isLocalTarget = true
			if primary, hasPrimary := sc.ingressPrimary(fam); hasPrimary {
				rewrite = &fwsim.Rewrite{
					To:       []netip.Prefix{netip.PrefixFrom(primary, primary.BitLen())},
					Port:     fwsim.Ports{First: tFirst, Last: tLast},
					PortFrom: span.First,
				}
			} else {
				noAddr := (fam == 4 && sc.ingressSegment.Addressing.IPv4.Mode == render.IPv4None) ||
					(fam == 6 && sc.ingressSegment.Addressing.IPv6.Mode == render.IPv6None)
				if noAddr {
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
			isLocalTarget = fam == 6 || sc.findLocalOwner(targetIP) != nil
			rewrite = &fwsim.Rewrite{
				To:       []netip.Prefix{netip.PrefixFrom(targetIP, targetIP.BitLen())},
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
			famName := "IPv4"
			if fam == 6 {
				famName = "IPv6"
			}
			switch {
			case dropNoAddr:
				meta.code = "prerouting.redirectDropped"
				meta.params = map[string]any{"name": pf.Name, "segment": sc.ingressSegment.Name, "family": famName}
				meta.verdictCode = "verdict.redirectDropped"
				meta.verdictParam = map[string]any{"segment": sc.ingressSegment.Name, "family": famName}
				rule.Action = fwsim.Drop
			case dynamicSelf:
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
		for _, o := range sc.activeOneToOne() {
			srcConds, srcPossible := sc.addrConds(o.rule.Destination, o.rule.DestinationNegated, 4)
			if !srcPossible {
				continue
			}
			dstConds := []fwsim.Addrs{{Any: []fwsim.Addr{{First: o.external.Masked().Addr(), Last: lastAddr(o.external)}}}}
			if len(o.excludedExt) > 0 {
				dstConds = append(dstConds, fwsim.Addrs{Not: true, Any: o.excludedExt})
			}
			ref := &ObjectRef{Collection: "nat.oneToOne", ID: o.rule.ID, Name: o.rule.Name, Number: o.index + 1}
			addOTO := func(reflection bool, inSegs []string) {
				id := "oto-in:" + o.rule.ID
				if reflection {
					id = "oto-in-reflect:" + o.rule.ID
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
					Translate: &fwsim.Rewrite{To: []netip.Prefix{o.internal.Masked()}, KeepHost: true},
				})
			}
			addOTO(false, sc.zoneSegmentIDs([]string{o.rule.Zone}))
			if o.rule.Reflection {
				addOTO(true, internalSegs)
			}
		}
	}

	return ingress, boundInput, boundForward
}

func (sc *simContext) buildEgressRules(fam uint8) []fwsim.Rule {
	if fam != 4 {
		return nil
	}
	var out []fwsim.Rule

	// 1. 1:1 NAT outbound SNAT (matching internal/render/nat.go:258-326).
	for _, o := range sc.activeOneToOne() {
		dstConds, dstOK := sc.addrConds(o.rule.Destination, o.rule.DestinationNegated, 4)
		if !dstOK {
			continue
		}
		srcConds := []fwsim.Addrs{{Any: []fwsim.Addr{{First: o.internal.Masked().Addr(), Last: lastAddr(o.internal)}}}}
		if len(o.excludedInt) > 0 {
			srcConds = append(srcConds, fwsim.Addrs{Not: true, Any: o.excludedInt})
		}
		id := "oto-out:" + o.rule.ID
		sc.meta[id] = ruleMeta{
			ref:      &ObjectRef{Collection: "nat.oneToOne", ID: o.rule.ID, Name: o.rule.Name, Number: o.index + 1},
			oneToOne: true,
		}
		out = append(out, fwsim.Rule{
			ID: id,
			Match: fwsim.Match{
				Family: 4,
				Out:    []fwsim.Names{{Any: sc.zoneSegmentIDs([]string{o.rule.Zone})}},
				Src:    srcConds,
				Dst:    dstConds,
			},
			Action:    fwsim.None,
			Final:     true,
			Translate: &fwsim.Rewrite{To: []netip.Prefix{o.external.Masked()}, KeepHost: true},
		})
	}

	// 2. Hairpin NAT reflection masquerade (nft.go:124-131).
	if sc.reflectionEnabled {
		for _, e := range sc.usablePrefixes {
			if !e.staticIPv4 || isUplink(e.segment, sc.linksByID[e.segment.Link]) {
				continue
			}
			id := "hairpin:" + e.segment.ID + ":" + e.prefix.Masked().String()
			sc.meta[id] = ruleMeta{
				ref:        &ObjectRef{Collection: "nat.reflection"},
				hairpin:    true,
				outSegName: e.segment.Name,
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

	// 3. Outbound automatic masquerade (nft.go:177-182,582 uses @uplinks which includes IPv4 and IPv6 uplinks).
	if sc.d.NAT.Outbound.Mode == "automatic" {
		for _, segID := range sc.allUplinkSegmentIDs() {
			seg := sc.segmentsByID[segID]
			id := "masquerade:" + segID
			sc.meta[id] = ruleMeta{
				ref:        &ObjectRef{Collection: "nat.outbound"},
				masquerade: true,
				outSegName: seg.Name,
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

func mapPrefixAddr(to netip.Prefix, a netip.Addr) netip.Addr {
	n := to.Masked().Addr().As4()
	h := a.As4()
	for i := to.Bits(); i < 32; i++ {
		mask := byte(0x80) >> (i % 8)
		n[i/8] = n[i/8]&^mask | h[i/8]&mask
	}
	return netip.AddrFrom4(n)
}
