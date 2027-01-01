package traffic

import (
	"cmp"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"github.com/pfBlockerNG/pfBlockerNG/go/fwsim"

	"github.com/andaru-project/andaru/internal/config"
	"github.com/andaru-project/andaru/internal/generation"
	"github.com/andaru-project/andaru/internal/pfblockerng"
	"github.com/andaru-project/andaru/internal/render"
)

func (sc *simContext) defaultPolicyLogged() bool {
	return sc.d.Logs != nil && sc.d.Logs.Firewall != nil && sc.d.Logs.Firewall.DefaultPolicy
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

	defaultLog := sc.defaultPolicyLogged()
	sc.meta["policy:input"] = ruleMeta{
		code:           "filter.defaultPolicy",
		params:         map[string]any{"chain": string(ChainInput)},
		ref:            &ObjectRef{Collection: refDefaultPolicy, ID: "input", Kind: "defaultPolicy"},
		logged:         defaultLog,
		afterUserRules: true,
	}
	sc.meta["policy:forward"] = ruleMeta{
		code:           "filter.defaultPolicy",
		params:         map[string]any{"chain": string(ChainForward)},
		ref:            &ObjectRef{Collection: refDefaultPolicy, ID: "forward", Kind: "defaultPolicy"},
		logged:         defaultLog,
		afterUserRules: true,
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
			if !ok || !sc.usableLinks[seg.Link] {
				continue
			}
			if seg.Addressing.IPv4.Mode != render.IPv4Static || len(seg.Addressing.IPv4.Addresses) == 0 {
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
			if !ok || !sc.usableLinks[seg.Link] {
				continue
			}
			hasStatic64 := false
			if seg.Addressing.IPv6.Mode == render.IPv6Static {
				for _, raw := range seg.Addressing.IPv6.Addresses {
					if p, ok := parsePrefix(raw); ok && p.Addr().Is6() && p.Bits() == 64 && !isLinkLocalIPv6(p.Addr()) {
						hasStatic64 = true
						break
					}
				}
			}
			hasDelegated := false
			if seg.Addressing.IPv6.Mode == render.IPv6Delegated && seg.Addressing.IPv6.From != "" {
				if srcSeg, ok := sc.segmentsByID[seg.Addressing.IPv6.From]; ok && sc.usableLinks[srcSeg.Link] {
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
	sc.markAfterUserRules(listsAfter)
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
	if mgmtSeg.Addressing.IPv4.Mode == render.IPv4Static {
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
			if !ok || !sc.usableLinks[s.Link] {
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
			// nft.go:380 only adds management zone listeners when the web interface listens on static management addresses.
			if len(webAddrs) > 0 {
				for _, o := range sc.localOwners {
					if o.owner.segmentID == segID && !o.owner.isVirtual && !o.owner.linkLocal {
						zoneListenerAddrs = append(zoneListenerAddrs, o.ip)
					}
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
	sc.markAfterUserRules(listsAfter)
	rules = append(rules, listsAfter...)
	return rules
}

func (sc *simContext) markAfterUserRules(rules []fwsim.Rule) {
	for _, r := range rules {
		if m, ok := sc.meta[r.ID]; ok {
			m.afterUserRules = true
			sc.meta[r.ID] = m
		}
	}
}

// expandMatchByPorts expands baseMatch into one rule per protocol bucket of portRefs.
// When portRefs is empty, a single rule with emptyPortReset is emitted.
func (sc *simContext) expandMatchByPorts(id string, fam uint8, baseMatch fwsim.Match, action fwsim.Action, portRefs []string, emptyPortReset, tcpPortReset bool) []fwsim.Rule {
	if len(portRefs) == 0 {
		return []fwsim.Rule{{ID: id, Match: baseMatch, Action: action, Final: true, Reset: emptyPortReset}}
	}
	var out []fwsim.Rule
	for _, b := range sc.expandPortRefs(portRefs) {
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
			Reset:  tcpPortReset && b.isTCP,
		})
	}
	return out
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
		if s.Action != render.ListDeny && !(s.Action == render.ListPermit && allowPermit) {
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
			if s.Action == render.ListDeny {
				if side.direction == "inbound" {
					action = fwsim.Drop
				} else {
					action = fwsim.Reject
					reset = true // fwsim sets Step.Reset only for TCP, matching lists.go block_reset/block_reject
				}
			}

			id := "pfb:" + s.ID + ":" + side.direction
			collection := ReferenceCollection(config.CollectionPfBlockerNGIPLists)
			kind := ""
			if s.ID == pfblockerng.CrowdSecID {
				collection = refCrowdSec
			} else if s.Family == 6 {
				kind = "ipv6"
			} else {
				kind = "ipv4"
			}
			sc.meta[id] = ruleMeta{
				ref:          &ObjectRef{Collection: collection, ID: s.ID, Name: s.Name, Kind: kind},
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

			expanded := sc.expandMatchByPorts(id, fam, baseMatch, action, side.rule.Ports, reset, reset)
			if s.Action == render.ListPermit {
				permitRules = append(permitRules, expanded...)
			} else {
				denyRules = append(denyRules, expanded...)
			}
		}
	}

	switch render.ListPlace(sc.targetPfb.IPSettings.Place) {
	case render.ListsOwnBeforeDeny:
		return permitRules, denyRules
	case render.ListsOwnFirst:
		return nil, append(permitRules, denyRules...)
	default: // ListsFirst
		return append(permitRules, denyRules...), nil
	}
}

// scheduleState reports whether a rule's Schedule ("" for none) applies now, its display name,
// and whether the configured time zone failed to load. Results are cached per schedule ID.
func (sc *simContext) scheduleState(id string) scheduleEval {
	if id == "" {
		return scheduleEval{active: true}
	}
	if sc.scheduleCache == nil {
		sc.scheduleCache = make(map[string]scheduleEval)
	}
	if cached, ok := sc.scheduleCache[id]; ok {
		return cached
	}
	res := scheduleEval{active: false, name: id}
	for _, s := range sc.d.Schedules {
		if s.ID != id {
			continue
		}
		var ranges []string
		for _, r := range s.Ranges {
			days := ""
			for _, day := range r.Weekdays {
				days += strconv.Itoa(day)
			}
			ranges = append(ranges, days+"@"+r.Start+"-"+r.End)
		}
		// Without a time zone that reads, the filter does not apply the rule either.
		ok, err := generation.ScheduleActive(strings.Join(ranges, " "), cmp.Or(sc.d.Clock.TimeZone, "UTC"), sc.in.Now)
		res = scheduleEval{active: ok, name: cmp.Or(s.Name, s.ID), tzErr: err != nil}
		break
	}
	sc.scheduleCache[id] = res
	return res
}

func (sc *simContext) userRuleMatch(r firewallRule, fam uint8, isInput bool) (fwsim.Match, bool) {
	srcConds, srcOK := sc.addrConds(r.From.Addresses, r.From.Not, fam)
	if !srcOK {
		return fwsim.Match{}, false
	}
	dstConds, dstOK := sc.addrConds(r.To.Addresses, r.To.Not, fam)
	if !dstOK {
		return fwsim.Match{}, false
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
	return baseMatch, true
}

func (sc *simContext) buildUserRules(fam uint8, isInput bool) []fwsim.Rule {
	var out []fwsim.Rule
	for i, r := range sc.d.Rules {
		if !r.Enabled {
			continue
		}
		if slices.Contains(r.To.Zones, firewallZone) != isInput {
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

		sched := sc.scheduleState(r.Schedule)
		if !sched.active {
			sc.skippedScheduled = append(sc.skippedScheduled, skippedScheduledRule{
				index:    i,
				fam:      fam,
				schedule: sched.name,
				tzErr:    sched.tzErr,
				isInput:  isInput,
			})
			continue
		}

		baseMatch, ok := sc.userRuleMatch(r, fam, isInput)
		if !ok {
			continue
		}

		id := "rule:" + r.ID
		sc.meta[id] = ruleMeta{
			params:       map[string]any{"number": i + 1, "name": r.Name},
			ref:          &ObjectRef{Collection: ReferenceCollection(config.CollectionRules), ID: r.ID, Name: r.Name, Number: i + 1},
			logged:       r.Log,
			ruleIndex:    i,
			scheduleName: sched.name,
		}

		// nft.go:383 emits `reject with tcp reset` ONLY when a TCP port alias matched, never when ports is empty.
		out = append(out, sc.expandMatchByPorts(id, fam, baseMatch, action, r.Ports, false, action == fwsim.Reject)...)
	}
	return out
}
