package traffic

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"github.com/pfBlockerNG/pfBlockerNG/go/fwsim"

	"github.com/andaru-project/andaru/internal/pfblockerng"
)

// maxDomainTargets caps how many resolved IP addresses from one domain are simulated through fwsim.
const maxDomainTargets = 16

// Simulate evaluates req against in.Declaration using fwsim and Core's set/DNS lookups.
func Simulate(ctx context.Context, in Input, req Request) (Response, error) {
	mode := cmp.Or(req.Mode, ModeSaved)
	var d declaration
	if err := json.Unmarshal(in.Declaration, &d); err != nil {
		return Response{}, fmt.Errorf("decode declaration: %w", err)
	}
	src, targetKind, dst, target, issues := validateRequest(req, &d)
	if len(issues) > 0 {
		return Response{}, &ValidationError{Issues: issues}
	}

	targetPfb, err := pfblockerng.Read(in.Declaration)
	if err != nil {
		return Response{}, err
	}
	var livePfb *pfblockerng.Settings
	if mode == ModeLive {
		livePfb = targetPfb
	} else if len(in.LiveDeclaration) > 0 {
		livePfb, err = pfblockerng.Read(in.LiveDeclaration)
		if err != nil {
			return Response{}, err
		}
	}

	if targetKind == TargetAddress {
		trace, err := simulateAddress(ctx, mode, &d, in, targetPfb, livePfb, req, src, dst, nil)
		if err != nil {
			return Response{}, err
		}
		return Response{
			Mode:          mode,
			TargetKind:    TargetAddress,
			Target:        target,
			Verdict:       trace.Verdict,
			VerdictCode:   trace.VerdictCode,
			Chain:         trace.Chain,
			OriginalTuple: trace.OriginalTuple,
			FinalTuple:    trace.FinalTuple,
			FinalNote:     trace.FinalNote,
			DecidedBy:     trace.DecidedBy,
			Warnings:      trace.Warnings,
			Steps:         trace.Steps,
		}, nil
	}

	return simulateDomain(ctx, mode, &d, in, targetPfb, livePfb, req, src, target)
}

func simulateDomain(ctx context.Context, mode Mode, d *declaration, in Input, targetPfb, livePfb *pfblockerng.Settings, req Request, src netip.Addr, target string) (Response, error) {
	qtype := "A"
	if src.Is6() {
		qtype = "AAAA"
	}

	if in.Core == nil {
		return domainCoreUnavailable(mode, target), nil
	}
	dnsRes, err := in.Core.SimulateDNS(ctx, pfblockerng.DNSSimulateRequest{
		Target:          target,
		Client:          src,
		Qtype:           qtype,
		Transport:       "UDP",
		ResolveUpstream: req.ResolveUpstream,
	})
	if err != nil {
		return domainCoreUnavailable(mode, target), nil
	}

	var dnsSteps []Step
	dnsUnknown := false
	for _, s := range dnsRes.Steps {
		if s.Status == pfblockerng.DNSUnknown {
			dnsUnknown = true
		}
		dnsSteps = append(dnsSteps, Step{
			ID:     s.ID,
			Stage:  StageDNS,
			Status: mapDNSStatus(s.Status),
			Code:   s.Code,
			Params: s.Params,
		})
	}

	// Filter resolved addresses to the source IP family and deduplicate.
	var addrs []netip.Addr
	for _, a := range dnsRes.Addresses {
		if a.Is4() == src.Is4() && !slices.Contains(addrs, a) {
			addrs = append(addrs, a)
			if len(addrs) == maxDomainTargets {
				break
			}
		}
	}

	resp := Response{
		Mode:       mode,
		TargetKind: TargetDomain,
		Target:     cmp.Or(dnsRes.Target, target),
		Chain:      ChainNone,
		Warnings:   []Note{},
		Steps:      dnsSteps,
	}

	// No resolved addresses of this family.
	if len(addrs) == 0 {
		switch {
		case dnsRes.Blocked:
			resp.Verdict = VerdictDrop
			resp.VerdictCode = "label.dnsBlocked"
			resp.Steps = append(resp.Steps, Step{
				ID:     "verdict",
				Stage:  StageVerdict,
				Status: StatusBlocked,
				Code:   "verdict.dnsBlocked",
				Params: map[string]any{"target": resp.Target},
			})
		case !dnsRes.AddressesKnown || dnsUnknown:
			resp.Verdict = VerdictUnknown
			resp.VerdictCode = "label.unknown"
			code := "verdict.dnsUnknown"
			if !req.ResolveUpstream {
				code = "verdict.dnsNotResolved"
			}
			resp.Steps = append(resp.Steps, Step{
				ID:     "verdict",
				Stage:  StageVerdict,
				Status: StatusUnknown,
				Code:   code,
				Params: map[string]any{"target": resp.Target},
			})
		default:
			resp.Verdict = VerdictNoRoute
			resp.VerdictCode = "label.dnsNoAddress"
			resp.Steps = append(resp.Steps, Step{
				ID:     "verdict",
				Stage:  StageVerdict,
				Status: StatusDrop,
				Code:   "verdict.dnsNoAddress",
				Params: map[string]any{"target": resp.Target, "qtype": qtype},
			})
		}
		return resp, nil
	}

	// Simulate each resolved address through fwsim.
	traces := make([]TargetTrace, 0, len(addrs))
	for _, addr := range addrs {
		tr, err := simulateAddress(ctx, mode, d, in, targetPfb, livePfb, req, src, addr, dnsRes.Listed)
		if err != nil {
			return Response{}, err
		}
		traces = append(traces, tr)
	}

	// Pick the representative trace (worst severity: unknown > blocked/rejected/no_route > accept) for the primary diagram.
	primary := traces[0]
	for _, tr := range traces[1:] {
		if verdictSeverity(tr.Verdict) > verdictSeverity(primary.Verdict) {
			primary = tr
		}
	}

	resp.Chain = primary.Chain
	resp.OriginalTuple = primary.OriginalTuple
	resp.FinalTuple = primary.FinalTuple
	resp.FinalNote = primary.FinalNote
	resp.DecidedBy = primary.DecidedBy
	resp.Warnings = primary.Warnings
	resp.Steps = append(resp.Steps, primary.Steps...)
	if len(traces) > 1 {
		resp.Targets = traces
	}

	switch {
	case dnsRes.Blocked:
		resp.Verdict = VerdictDrop
		resp.VerdictCode = "label.dnsBlocked"
	case dnsUnknown || slices.ContainsFunc(traces, func(t TargetTrace) bool { return t.Verdict == VerdictUnknown }):
		resp.Verdict = VerdictUnknown
		resp.VerdictCode = "label.unknown"
	case len(traces) == 1:
		resp.Verdict = primary.Verdict
		resp.VerdictCode = primary.VerdictCode
	default:
		allAccept := !slices.ContainsFunc(traces, func(t TargetTrace) bool { return t.Verdict != VerdictAccept })
		allSame := !slices.ContainsFunc(traces, func(t TargetTrace) bool { return t.Verdict != traces[0].Verdict })
		switch {
		case allAccept:
			resp.Verdict = VerdictAccept
			resp.VerdictCode = "label.allowed"
		case allSame:
			resp.Verdict = traces[0].Verdict
			resp.VerdictCode = traces[0].VerdictCode
		default:
			resp.Verdict = VerdictDrop
			resp.VerdictCode = "label.someBlocked"
		}
	}
	return resp, nil
}

func domainCoreUnavailable(mode Mode, target string) Response {
	return Response{
		Mode:        mode,
		TargetKind:  TargetDomain,
		Target:      target,
		Verdict:     VerdictUnknown,
		VerdictCode: "label.unknown",
		Chain:       ChainNone,
		Warnings:    []Note{},
		Steps: []Step{
			{
				ID:     pfblockerng.DNSStepAnswer,
				Stage:  StageDNS,
				Status: StatusUnknown,
				Code:   "dns.coreUnavailable",
				Params: map[string]any{"target": target},
			},
			{
				ID:     "verdict",
				Stage:  StageVerdict,
				Status: StatusUnknown,
				Code:   "verdict.coreUnavailable",
			},
		},
	}
}

func verdictSeverity(v Verdict) int {
	switch v {
	case VerdictUnknown:
		return 4
	case VerdictDrop, VerdictReject:
		return 3
	case VerdictNoRoute:
		return 2
	default:
		return 1
	}
}

func mapDNSStatus(s pfblockerng.DNSStepStatus) StepStatus {
	switch s {
	case pfblockerng.DNSPass:
		return StatusPass
	case pfblockerng.DNSAlert:
		return StatusAlert
	case pfblockerng.DNSBlocked:
		return StatusBlocked
	case pfblockerng.DNSSkipped:
		return StatusSkipped
	case pfblockerng.DNSError:
		return StatusError
	default:
		return StatusUnknown
	}
}

func simulateAddress(ctx context.Context, mode Mode, d *declaration, in Input, targetPfb, livePfb *pfblockerng.Settings, req Request, src, origDst netip.Addr, preListed []pfblockerng.ListedAddress) (TargetTrace, error) {
	sc := newSimContext(ctx, mode, d, in, targetPfb, livePfb, req.IngressSegmentID, preListed)

	var srcPort, dstPort uint16
	if req.Protocol == ProtoTCP || req.Protocol == ProtoUDP {
		if req.SrcPort != nil {
			srcPort = uint16(*req.SrcPort)
		}
		if req.DstPort != nil {
			dstPort = uint16(*req.DstPort)
		}
	}
	icmpTypeNorm := strings.ToLower(strings.TrimSpace(req.ICMPType))
	origTuple := formatTuple(req.Protocol, src, srcPort, origDst, dstPort, icmpTypeNorm)

	if !sc.ingressUsable {
		name := sc.ingressSegment.Name
		if sc.ingressLink != nil && sc.ingressLink.Name != "" {
			name = sc.ingressLink.Name
		}
		sc.addWarning("warning.ingressDisabled", map[string]any{"name": name})
	}
	if !sc.hasManagement {
		sc.addWarning("warning.noManagement", nil)
	}
	if in.LiveStatusVersionMismatch {
		sc.addWarning("warning.liveChanged", nil)
	}
	if sc.usedLiveDyn && in.SavedDiffersFromLive {
		sc.addWarning("warning.liveDynamic", nil)
	}

	ingressRef := &ObjectRef{Collection: "segments", ID: sc.ingressSegment.ID, Name: sc.ingressSegment.Name}
	ingressZone := sc.zoneBadge(sc.ingressSegment.Zone)
	zName := sc.ingressSegment.Zone
	if ingressZone != nil {
		zName = ingressZone.Name
	}
	ingressStep := Step{
		ID:     "ingress",
		Stage:  StageIngress,
		Status: StatusPass,
		Code:   "ingress.enters",
		Params: map[string]any{"segment": sc.ingressSegment.Name, "zone": zName},
		Ref:    ingressRef,
		Zone:   ingressZone,
		Tuple:  origTuple,
	}
	if sc.ingressLink != nil && sc.ingressLink.Name != "" && sc.ingressLink.Name != sc.ingressSegment.Name {
		ingressStep.Code = "ingress.entersVia"
		ingressStep.Params["link"] = sc.ingressLink.Name
	}

	if !sc.ingressUsable {
		ingressStep.Status = StatusDrop
		verdictStep := Step{
			ID:     "verdict",
			Stage:  StageVerdict,
			Status: StatusDrop,
			Code:   "verdict.ingressDisabled",
			Params: map[string]any{"name": sc.ingressSegment.Name},
			Ref:    ingressRef,
			Tuple:  origTuple,
		}
		return TargetTrace{
			Address:       origDst.String(),
			Verdict:       VerdictDrop,
			VerdictCode:   "label.interfaceDisabled",
			Chain:         ChainNone,
			OriginalTuple: origTuple,
			FinalTuple:    origTuple,
			DecidedBy:     ingressRef,
			Warnings:      nonNilNotes(sc.warnings),
			Steps:         []Step{ingressStep, verdictStep},
		}, nil
	}

	fam := addrFamily(src)
	pkt := fwsim.Packet{
		In:    sc.ingressSegment.ID,
		Proto: protoNumber(req.Protocol),
		Src:   fwsim.Endpoint{Addr: src},
		Dst:   fwsim.Endpoint{Addr: origDst},
	}
	if req.Protocol == ProtoTCP || req.Protocol == ProtoUDP {
		if srcPort != 0 {
			pkt.Src.Port = fwsim.Ports{First: srcPort, Last: srcPort}
		}
		pkt.Dst.Port = fwsim.Ports{First: dstPort, Last: dstPort}
	} else {
		pkt.ICMPType = icmpCode(req.Protocol, icmpTypeNorm)
	}

	rs := sc.buildRuleset(fam)
	simRes, err := fwsim.Simulate(rs, sc, pkt)
	if err != nil {
		return TargetTrace{}, fmt.Errorf("fwsim.Simulate: %w", err)
	}

	return sc.translateResult(req, src, srcPort, origDst, dstPort, icmpTypeNorm, origTuple, ingressStep, simRes), nil
}

func (sc *simContext) translateResult(
	req Request,
	origSrc netip.Addr, origSrcPort uint16,
	origDst netip.Addr, origDstPort uint16,
	icmpTypeNorm, origTuple string,
	ingressStep Step,
	res fwsim.Result,
) TargetTrace {
	steps := []Step{ingressStep}
	var (
		hasPrerouting bool
		didDNAT       bool
		chain         = ChainNone
		egressSegName string
		finalDst      = origDst
		finalDstPort  = origDstPort
		finalSrc      = origSrc
		finalNote     *Note
		decidedBy     *ObjectRef
		filterLogged  bool
		filterReset   bool
		routeStopped  bool
		stopMeta      ruleMeta
		unknownWhy    string
		unknownMeta   ruleMeta
		unknownSets   []fwsim.InSet
	)

	for _, s := range res.Steps {
		meta := sc.meta[s.Rule]
		switch s.Point {
		case fwsim.Ingress:
			if s.Rule == "" && s.Why == "" {
				continue
			}
			hasPrerouting = true
			if s.Why != "" {
				unknownWhy = s.Why
				unknownMeta = meta
				unknownSets = s.Sets
				decidedBy = meta.ref
				steps = append(steps, sc.unknownStep("prerouting", StagePrerouting, s.Why, meta, s.Sets))
				break
			}
			if s.Action == fwsim.Drop {
				decidedBy = meta.ref
				stopMeta = meta
				steps = append(steps, Step{
					ID:     "prerouting",
					Stage:  StagePrerouting,
					Status: StatusDrop,
					Code:   meta.code,
					Params: meta.params,
					Ref:    meta.ref,
				})
				break
			}
			if meta.noRedirect {
				steps = append(steps, Step{
					ID:     "prerouting",
					Stage:  StagePrerouting,
					Status: StatusPass,
					Code:   meta.code,
					Params: meta.params,
					Ref:    meta.ref,
				})
				break
			}
			// Translation occurred.
			didDNAT = true
			if s.After.Dst.Addr.IsValid() {
				finalDst = s.After.Dst.Addr
			}
			if s.After.Dst.Port.First != 0 {
				finalDstPort = s.After.Dst.Port.First
			}
			switch {
			case meta.oneToOne:
				code := "prerouting.oneToOne"
				if meta.reflected {
					code = "prerouting.oneToOneReflect"
				}
				steps = append(steps, Step{
					ID:     "prerouting",
					Stage:  StagePrerouting,
					Status: StatusTransform,
					Code:   code,
					Params: map[string]any{"address": finalDst.String()},
					Ref:    meta.ref,
					Tuple:  fmt.Sprintf("%s → %s", origDst.String(), finalDst.String()),
				})
			case meta.toSelf:
				code := "prerouting.redirect"
				if meta.reflected {
					code = "prerouting.reflectRedirect"
				}
				if finalDstPort != origDstPort {
					code += "Port"
				}
				steps = append(steps, Step{
					ID:     "prerouting",
					Stage:  StagePrerouting,
					Status: StatusTransform,
					Code:   code,
					Params: map[string]any{"address": finalDst.String(), "port": int(finalDstPort)},
					Ref:    meta.ref,
					Tuple:  fmt.Sprintf("%s → %s", formatEndpoint(origDst, origDstPort), formatEndpoint(finalDst, finalDstPort)),
				})
			default:
				code := "prerouting.translated"
				if meta.reflected {
					code = "prerouting.reflectTranslated"
				}
				steps = append(steps, Step{
					ID:     "prerouting",
					Stage:  StagePrerouting,
					Status: StatusTransform,
					Code:   code,
					Params: map[string]any{"endpoint": formatEndpoint(finalDst, finalDstPort)},
					Ref:    meta.ref,
					Tuple:  fmt.Sprintf("%s → %s", formatEndpoint(origDst, origDstPort), formatEndpoint(finalDst, finalDstPort)),
				})
			}

		case fwsim.Routing:
			if !hasPrerouting {
				hasPrerouting = true
				code := "prerouting.none"
				if !sc.hasManagement {
					code = "prerouting.skipped"
				}
				steps = append(steps, Step{
					ID:     "prerouting",
					Stage:  StagePrerouting,
					Status: StatusInfo,
					Code:   code,
				})
			}
			if s.Why != "" {
				unknownWhy = s.Why
				unknownMeta = meta
				decidedBy = meta.ref
				steps = append(steps, sc.unknownStep("routing", StageRouting, s.Why, meta, s.Sets))
				break
			}
			if len(s.Routes) > 0 && s.Routes[0].Kind == fwsim.RouteNone {
				routeStopped = true
				stopMeta = meta
				decidedBy = meta.ref
				code := meta.code
				params := meta.params
				if meta.proxyArp {
					code = "routing.proxyArp"
					stopMeta.verdictCode = "verdict.proxyArp"
					if didDNAT {
						code = "routing.proxyArpTranslated"
						stopMeta.verdictCode = "verdict.proxyArpTranslated"
					}
					params = map[string]any{
						"address": finalDst.String(),
						"name":    meta.proxyArpName,
						"entry":   meta.proxyArpAddr,
					}
				}
				steps = append(steps, Step{
					ID:     "routing",
					Stage:  StageRouting,
					Status: StatusDrop,
					Code:   code,
					Params: params,
					Ref:    meta.ref,
				})
				break
			}
			if len(s.Routes) > 0 && s.Routes[0].Kind == fwsim.RouteLocal {
				chain = ChainInput
			} else {
				chain = ChainForward
				egressSegName = meta.outSegName
			}
			steps = append(steps, Step{
				ID:         "routing",
				Stage:      StageRouting,
				Status:     StatusPass,
				Code:       meta.code,
				Params:     meta.params,
				Ref:        meta.ref,
				Zone:       meta.zone,
				IsFirewall: meta.isFirewall,
				NoteCode:   "routing.chain",
				NoteParams: map[string]any{"chain": string(chain)},
			})

		case fwsim.Local, fwsim.Forward:
			if s.Why != "" {
				unknownWhy = s.Why
				unknownMeta = meta
				unknownSets = s.Sets
				decidedBy = meta.ref
				steps = append(steps, sc.unknownStep("filter", StageFilter, s.Why, meta, s.Sets))
				break
			}
			decidedBy = meta.ref
			filterLogged = meta.logged
			filterReset = s.Reset
			steps = append(steps, sc.filterStep(s, meta, finalDstPort, icmpTypeNorm))

		case fwsim.Egress:
			if s.Rule == "" {
				// No SNAT/masquerade matched; emit info step for accepted forward traffic.
				steps = append(steps, Step{
					ID:     "postrouting",
					Stage:  StagePostrouting,
					Status: StatusInfo,
					Code:   "postrouting.none",
				})
				continue
			}
			if s.Why != "" {
				unknownWhy = s.Why
				unknownMeta = meta
				decidedBy = meta.ref
				steps = append(steps, sc.unknownStep("postrouting", StagePostrouting, s.Why, meta, s.Sets))
				break
			}
			if s.After.Src.Addr.IsValid() {
				finalSrc = s.After.Src.Addr
			}
			switch {
			case meta.oneToOne:
				steps = append(steps, Step{
					ID:     "postrouting",
					Stage:  StagePostrouting,
					Status: StatusTransform,
					Code:   "postrouting.oneToOne",
					Params: map[string]any{"address": finalSrc.String()},
					Ref:    meta.ref,
					Tuple:  fmt.Sprintf("%s → %s", origSrc.String(), finalSrc.String()),
				})
			case meta.hairpin:
				steps = append(steps, Step{
					ID:     "postrouting",
					Stage:  StagePostrouting,
					Status: StatusTransform,
					Code:   "postrouting.hairpin",
					Params: map[string]any{"address": finalSrc.String(), "segment": meta.outSegName},
					Ref:    meta.ref,
					Tuple:  fmt.Sprintf("%s → %s", origSrc.String(), finalSrc.String()),
				})
			case meta.masquerade:
				if slices.Contains(s.Assumes, fwsim.AssumesSource) || !s.After.Src.Addr.IsValid() {
					finalNote = &Note{Code: "postrouting.note", Params: map[string]any{"segment": meta.outSegName}}
					steps = append(steps, Step{
						ID:         "postrouting",
						Stage:      StagePostrouting,
						Status:     StatusTransform,
						Code:       "postrouting.outboundDynamic",
						Params:     map[string]any{"segment": meta.outSegName},
						Ref:        meta.ref,
						NoteCode:   "postrouting.outboundDynamicDetail",
						NoteParams: map[string]any{"src": origSrc.String(), "segment": meta.outSegName},
					})
				} else {
					steps = append(steps, Step{
						ID:     "postrouting",
						Stage:  StagePostrouting,
						Status: StatusTransform,
						Code:   "postrouting.outbound",
						Params: map[string]any{"address": finalSrc.String(), "segment": meta.outSegName},
						Ref:    meta.ref,
						Tuple:  fmt.Sprintf("%s → %s", origSrc.String(), finalSrc.String()),
					})
				}
			}
		}
	}

	// If forward passed and there were no Egress rules at all (e.g. IPv6 or manual outbound NAT), emit postrouting.none.
	if chain == ChainForward && res.Verdict == fwsim.Passed && sc.hasManagement {
		hasPost := slices.ContainsFunc(steps, func(st Step) bool { return st.Stage == StagePostrouting })
		if !hasPost {
			steps = append(steps, Step{
				ID:     "postrouting",
				Stage:  StagePostrouting,
				Status: StatusInfo,
				Code:   "postrouting.none",
			})
		}
	}

	finalTuple := formatTuple(req.Protocol, finalSrc, origSrcPort, finalDst, finalDstPort, icmpTypeNorm)

	var (
		verdict     Verdict
		verdictCode string
		vStepStatus StepStatus
		vStepCode   string
		vStepParams map[string]any
	)

	switch res.Verdict {
	case fwsim.VerdictUnknown:
		verdict = VerdictUnknown
		verdictCode = "label.unknown"
		vStepStatus = StatusUnknown
		vStepCode, vStepParams = sc.unknownVerdict(unknownWhy, unknownMeta, unknownSets)
	case fwsim.NoRoute:
		verdict = VerdictNoRoute
		verdictCode = "label.noRoute"
		vStepStatus = StatusDrop
		vStepCode = cmp.Or(stopMeta.verdictCode, "verdict.noRoute")
		vStepParams = stopMeta.verdictParam
	case fwsim.Passed:
		verdict = VerdictAccept
		verdictCode = "label.allowed"
		vStepStatus = StatusAccept
		if chain == ChainInput {
			vStepCode = "verdict.delivered"
		} else {
			vStepCode = "verdict.forwarded"
			vStepParams = map[string]any{"segment": egressSegName}
		}
		if filterLogged {
			vStepCode += "Logged"
		}
	case fwsim.Rejected:
		verdict = VerdictReject
		vStepStatus = StatusReject
		if filterReset {
			verdictCode = "label.rejectedRst"
			vStepCode = "verdict.rejectedRst"
		} else {
			verdictCode = "label.rejected"
			vStepCode = "verdict.rejected"
		}
		if filterLogged {
			vStepCode += "Logged"
		}
	default: // Blocked
		verdict = VerdictDrop
		verdictCode = "label.dropped"
		vStepStatus = StatusDrop
		if !routeStopped && stopMeta.verdictCode != "" {
			vStepCode = stopMeta.verdictCode
			vStepParams = stopMeta.verdictParam
		} else {
			vStepCode = "verdict.dropped"
			if filterLogged {
				vStepCode = "verdict.droppedLogged"
			}
		}
	}

	steps = append(steps, Step{
		ID:     "verdict",
		Stage:  StageVerdict,
		Status: vStepStatus,
		Code:   vStepCode,
		Params: vStepParams,
		Ref:    decidedBy,
		Tuple:  finalTuple,
	})

	return TargetTrace{
		Address:       origDst.String(),
		Verdict:       verdict,
		VerdictCode:   verdictCode,
		Chain:         chain,
		OriginalTuple: origTuple,
		FinalTuple:    finalTuple,
		FinalNote:     finalNote,
		DecidedBy:     decidedBy,
		Warnings:      nonNilNotes(sc.warnings),
		Steps:         steps,
	}
}

func (sc *simContext) filterStep(s fwsim.Step, meta ruleMeta, dstPort uint16, icmpType string) Step {
	status := StatusDrop
	switch s.Action {
	case fwsim.Pass:
		status = StatusAccept
		if meta.noMgmt {
			status = StatusWarn
		}
	case fwsim.Reject:
		status = StatusReject
	}

	// pfBlockerNG list rule decision.
	if meta.pfbTable != "" {
		code := "filter.pfbDenyInbound"
		switch {
		case meta.pfbAction == "permit":
			code = "filter.pfbPermit"
		case meta.pfbDirection == "outbound" && s.Reset:
			code = "filter.pfbDenyOutboundRst"
		case meta.pfbDirection == "outbound":
			code = "filter.pfbDenyOutbound"
		}
		params := map[string]any{
			"name":      meta.pfbListName,
			"table":     meta.pfbTable,
			"direction": meta.pfbDirection,
		}
		sc.attachPfbSetParams(params, s.Sets)
		return Step{
			ID:     "filter",
			Stage:  StageFilter,
			Status: status,
			Code:   code,
			Params: params,
			Ref:    meta.ref,
		}
	}

	// User firewall rule decision.
	if strings.HasPrefix(s.Rule, "rule:") {
		actionCode := "drop"
		switch {
		case s.Action == fwsim.Pass:
			actionCode = "accept"
		case s.Action == fwsim.Reject && s.Reset:
			actionCode = "rejectRst"
		case s.Action == fwsim.Reject:
			actionCode = "reject"
		}
		code := "filter.rule"
		if meta.logged {
			code = "filter.ruleLogged"
		}
		params := map[string]any{
			"number": meta.params["number"],
			"name":   meta.params["name"],
			"action": actionCode,
		}
		sc.attachPfbSetParams(params, s.Sets)
		return Step{
			ID:     "filter",
			Stage:  StageFilter,
			Status: status,
			Code:   code,
			Params: params,
			Ref:    meta.ref,
		}
	}

	// Fixed / management / auto port-forward / default policy rules.
	params := cloneParams(meta.params)
	switch s.Rule {
	case "fixed:ndp", "fixed:mld":
		params["type"] = icmpType
	default:
		if strings.HasPrefix(s.Rule, "fixed:mgmt-") {
			params["port"] = int(dstPort)
		}
	}
	return Step{
		ID:     "filter",
		Stage:  StageFilter,
		Status: status,
		Code:   meta.code,
		Params: params,
		Ref:    meta.ref,
	}
}

func (sc *simContext) attachPfbSetParams(params map[string]any, sets []fwsim.InSet) {
	for _, is := range sets {
		if is.Is != fwsim.Yes {
			continue
		}
		table, ok := strings.CutPrefix(is.Set, setPrefixPfb)
		if !ok {
			continue
		}
		info, ok := sc.matchedPfb[table+"|"+is.Addr.Unmap().String()]
		if !ok {
			continue
		}
		if info.set.Entry != "" {
			params["entry"] = info.set.Entry
		}
		if len(info.set.Feeds) > 0 {
			feeds := make([]string, len(info.set.Feeds))
			for i, f := range info.set.Feeds {
				feeds[i] = f.Feed
			}
			params["feeds"] = strings.Join(feeds, ", ")
		}
		if info.country != "" {
			params["country"] = info.country
		}
		break
	}
}

func (sc *simContext) unknownStep(id string, stage StepStage, why string, meta ruleMeta, sets []fwsim.InSet) Step {
	params := cloneParams(meta.params)
	for _, is := range sets {
		if is.Is != fwsim.Maybe {
			continue
		}
		if table, ok := strings.CutPrefix(is.Set, setPrefixPfb); ok {
			params["table"] = table
			if spec, exists := sc.pfbByTable[table]; exists {
				params["list"] = spec.Name
			}
			break
		}
	}
	if meta.pfbListName != "" {
		params["list"] = meta.pfbListName
	}
	code := "unknown.generic"
	switch why {
	case whyCoreUnavailable:
		code = "unknown.coreUnavailable"
	case whySavedDiffers:
		code = "unknown.savedDiffers"
	case whyUpdatePending:
		code = "unknown.updatePending"
	case whyNotApplied:
		code = "unknown.notApplied"
	case whyUnreadable:
		code = "unknown.unreadable"
	case whySetsUnknown:
		code = "unknown.setsUnknown"
	case whyRedirectDynamic:
		code = "unknown.redirectDynamic"
	case fwsim.WhySourcePort:
		code = "unknown.sourcePort"
	case fwsim.WhyPort:
		code = "unknown.port"
	case fwsim.WhyAddress:
		code = "unknown.address"
	}
	return Step{
		ID:     id,
		Stage:  stage,
		Status: StatusUnknown,
		Code:   code,
		Params: params,
		Ref:    meta.ref,
	}
}

func (sc *simContext) unknownVerdict(why string, meta ruleMeta, sets []fwsim.InSet) (string, map[string]any) {
	st := sc.unknownStep("verdict", StageVerdict, why, meta, sets)
	return "verdict." + st.Code, st.Params
}

func cloneParams(src map[string]any) map[string]any {
	if len(src) == 0 {
		return map[string]any{}
	}
	out := make(map[string]any, len(src))
	for k, v := range src {
		out[k] = v
	}
	return out
}

func nonNilNotes(in []Note) []Note {
	if in == nil {
		return []Note{}
	}
	return in
}
