package traffic

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"reflect"
	"slices"
	"strings"

	"github.com/pfBlockerNG/pfBlockerNG/go/fwsim"

	"github.com/andaru-project/andaru/internal/pfblockerng"
	"github.com/andaru-project/andaru/internal/render"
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
	if mode == ModeSaved && !in.PfbWaiting && livePfb != nil {
		sets := pfbSetsOf(targetPfb)
		if reflect.DeepEqual(targetPfb, livePfb) {
			// With the same pfBlockerNG configuration the saved simulation can use the current firewall sets.
			in.unchangedTables = make(map[string]bool, len(sets))
			for _, set := range sets {
				in.unchangedTables[set.Table] = true
			}
		} else if len(sets) > 0 && in.ComparePfbSets != nil {
			in.unchangedTables = in.ComparePfbSets(ctx, targetPfb, livePfb)
		}
	}

	c := changer{ctx: ctx, mode: mode, d: &d, in: in, targetPfb: targetPfb, livePfb: livePfb, req: req, src: src}
	if targetKind == TargetAddress {
		trace, err := simulateAddress(ctx, mode, &d, in, targetPfb, req, src, dst, nil)
		if err != nil {
			return Response{}, err
		}
		changes, err := c.ofAddress(trace, nil)
		if err != nil {
			return Response{}, err
		}
		return Response{
			Changes:       changes,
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

	return simulateDomain(ctx, mode, &d, in, targetPfb, req, src, target, c)
}

func simulateDomain(ctx context.Context, mode Mode, d *declaration, in Input, targetPfb *pfblockerng.Settings, req Request, src netip.Addr, target string, c changer) (Response, error) {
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
		if errors.Is(err, pfblockerng.InvalidArgument) {
			return Response{}, &ValidationError{Issues: []ValidationIssue{{Field: "destination", Code: ValidationDestination}}}
		}
		return domainCoreUnavailable(mode, target), nil
	}

	var dnsSteps []Step
	dnsUnknown := false
	resolveOff := false
	for _, s := range dnsRes.Steps {
		if s.Status == pfblockerng.DNSUnknown {
			dnsUnknown = true
		}
		if s.Code == "dns.resolution.resolveOff" {
			resolveOff = true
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
	truncated := false
	for _, a := range dnsRes.Addresses {
		if a.Is4() != src.Is4() || slices.Contains(addrs, a) {
			continue
		}
		if len(addrs) == maxDomainTargets {
			truncated = true
			break
		}
		addrs = append(addrs, a)
	}

	resp := Response{
		Mode:       mode,
		TargetKind: TargetDomain,
		Target:     cmp.Or(dnsRes.Target, target),
		Chain:      ChainNone,
		Warnings:   []Note{},
		Steps:      dnsSteps,
	}
	if mode == ModeSaved && in.SavedDiffersFromLive {
		resp.Warnings = append(resp.Warnings, Note{Code: "warning.liveDns"})
	}

	// No resolved addresses of this family.
	if len(addrs) == 0 {
		switch {
		case dnsRes.Blocked:
			resp.Verdict = VerdictDrop
			resp.VerdictCode = "label.dnsBlocked"
			resp.DecidedBy = &ObjectRef{Collection: "dns"}
			resp.Steps = append(resp.Steps, Step{
				ID:     "verdict",
				Stage:  StageVerdict,
				Status: StatusBlocked,
				Code:   "verdict.dnsBlocked",
				Params: map[string]any{"target": resp.Target},
				Ref:    resp.DecidedBy,
			})
		case !dnsRes.AddressesKnown || dnsUnknown:
			resp.Verdict = VerdictUnknown
			resp.VerdictCode = "label.unknown"
			code := "verdict.dnsUnknown"
			if resolveOff && !slices.ContainsFunc(dnsSteps, func(s Step) bool { return s.Status == StatusUnknown && s.ID != pfblockerng.DNSStepAnswer }) {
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
		if dnsRes.Blocked {
			resp.Changes, err = c.ofDomain(resp.Verdict, dnsRes, nil)
		}
		return resp, err
	}

	// Share Core Update + LookupListed cache across resolved targets.
	sharedCore := &coreCache{listed: make(map[netip.Addr]pfblockerng.ListedAddress, len(dnsRes.Listed))}
	for _, la := range dnsRes.Listed {
		sharedCore.listed[la.Address.Unmap()] = la
	}

	traces := make([]TargetTrace, 0, len(addrs))
	for _, addr := range addrs {
		tr, err := simulateAddress(ctx, mode, d, in, targetPfb, req, src, addr, sharedCore)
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
	for _, w := range primary.Warnings {
		if !slices.ContainsFunc(resp.Warnings, func(e Note) bool { return e.Code == w.Code && maps.Equal(e.Params, w.Params) }) {
			resp.Warnings = append(resp.Warnings, w)
		}
	}
	if truncated {
		resp.Warnings = append(resp.Warnings, Note{Code: "warning.targetsTruncated", Params: map[string]any{"limit": maxDomainTargets}})
	}
	resp.Steps = append(resp.Steps, primary.Steps...)
	if len(traces) > 1 {
		resp.Targets = traces
	}

	switch {
	case dnsRes.Blocked:
		resp.Verdict = VerdictDrop
		resp.VerdictCode = "label.dnsBlocked"
		resp.DecidedBy = &ObjectRef{Collection: "dns"}
		// Replace the appended firewall verdict step so the trace does not contradict the DNS block.
		dnsVerdict := Step{
			ID:     "verdict",
			Stage:  StageVerdict,
			Status: StatusBlocked,
			Code:   "verdict.dnsBlocked",
			Params: map[string]any{"target": resp.Target},
			Ref:    resp.DecidedBy,
		}
		replaceVerdictStep(&resp, dnsVerdict)
	case dnsUnknown || slices.ContainsFunc(traces, func(t TargetTrace) bool { return t.Verdict == VerdictUnknown }):
		resp.Verdict = VerdictUnknown
		resp.VerdictCode = "label.unknown"
		if primary.Verdict != VerdictUnknown {
			resp.DecidedBy = nil
			replaceVerdictStep(&resp, Step{
				ID:     "verdict",
				Stage:  StageVerdict,
				Status: StatusUnknown,
				Code:   "verdict.dnsUnknown",
				Params: map[string]any{"target": resp.Target},
			})
		}
	case len(traces) == 1:
		if truncated && primary.Verdict == VerdictAccept {
			resp.Verdict = VerdictUnknown
			resp.VerdictCode = "label.unknown"
			resp.DecidedBy = nil
			replaceVerdictStep(&resp, Step{
				ID:     "verdict",
				Stage:  StageVerdict,
				Status: StatusUnknown,
				Code:   "verdict.targetsTruncated",
				Params: map[string]any{"limit": maxDomainTargets},
			})
		} else {
			resp.Verdict = primary.Verdict
			resp.VerdictCode = primary.VerdictCode
		}
	default:
		allAccept := !slices.ContainsFunc(traces, func(t TargetTrace) bool { return t.Verdict != VerdictAccept })
		anyAccept := slices.ContainsFunc(traces, func(t TargetTrace) bool { return t.Verdict == VerdictAccept })
		allSame := !slices.ContainsFunc(traces, func(t TargetTrace) bool { return t.Verdict != traces[0].Verdict })
		switch {
		case truncated && (allAccept || !anyAccept):
			resp.Verdict = VerdictUnknown
			resp.VerdictCode = "label.unknown"
			resp.DecidedBy = nil
			replaceVerdictStep(&resp, Step{
				ID:     "verdict",
				Stage:  StageVerdict,
				Status: StatusUnknown,
				Code:   "verdict.targetsTruncated",
				Params: map[string]any{"limit": maxDomainTargets},
			})
		case allAccept:
			resp.Verdict = VerdictAccept
			resp.VerdictCode = "label.allowed"
		case allSame:
			resp.Verdict = traces[0].Verdict
			resp.VerdictCode = traces[0].VerdictCode
		case anyAccept:
			resp.Verdict = VerdictDrop
			resp.VerdictCode = "label.someBlocked"
		default:
			resp.Verdict = VerdictDrop
			resp.VerdictCode = "label.dropped"
		}
	}
	resp.Changes, err = c.ofDomain(resp.Verdict, dnsRes, traces)
	return resp, err
}

func replaceVerdictStep(resp *Response, step Step) {
	if n := len(resp.Steps); n > 0 && resp.Steps[n-1].Stage == StageVerdict {
		resp.Steps[n-1] = step
		return
	}
	resp.Steps = append(resp.Steps, step)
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

func simulateAddress(ctx context.Context, mode Mode, d *declaration, in Input, targetPfb *pfblockerng.Settings, req Request, src, origDst netip.Addr, sharedCore *coreCache) (TargetTrace, error) {
	sc := newSimContext(ctx, mode, d, in, targetPfb, req.IngressSegmentID, sharedCore)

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
	if mode == ModeSaved && sc.usedLiveDyn && in.SavedDiffersFromLive {
		sc.addWarning("warning.liveDynamic", nil)
	}

	ingressRef := &ObjectRef{Collection: "segments", ID: sc.ingressSegment.ID, Name: sc.ingressSegment.Name}
	ingressZone, zName := sc.zoneBadge(sc.ingressSegment.Zone)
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

	tb := traceBuilder{
		sc:           sc,
		rs:           rs,
		pkt:          pkt,
		req:          req,
		origSrc:      src,
		origSrcPort:  srcPort,
		origDst:      origDst,
		origDstPort:  dstPort,
		icmpTypeNorm: icmpTypeNorm,
		origTuple:    origTuple,
		chain:        ChainNone,
		finalSrc:     src,
		finalDst:     origDst,
		finalDstPort: dstPort,
		steps:        []Step{ingressStep},
	}
	return tb.build(simRes), nil
}

type traceBuilder struct {
	sc           *simContext
	rs           *fwsim.Ruleset
	pkt          fwsim.Packet
	req          Request
	origSrc      netip.Addr
	origSrcPort  uint16
	origDst      netip.Addr
	origDstPort  uint16
	icmpTypeNorm string
	origTuple    string

	steps         []Step
	hasPrerouting bool
	didDNAT       bool
	chain         Chain
	egressSegName string
	finalSrc      netip.Addr
	finalDst      netip.Addr
	finalDstPort  uint16
	finalNote     *Note
	decidedBy     *ObjectRef
	filterLogged  bool
	filterReset   bool
	routeStopped  bool
	stopMeta      ruleMeta
	unknownWhy    string
	unknownMeta   ruleMeta
	unknownSets   []fwsim.InSet
}

func (tb *traceBuilder) build(res fwsim.Result) TargetTrace {
	for _, s := range res.Steps {
		meta := tb.sc.meta[s.Rule]
		switch s.Point {
		case fwsim.Ingress:
			tb.handleIngress(s, meta)
		case fwsim.Routing:
			tb.handleRouting(s, meta)
		case fwsim.Local, fwsim.Forward:
			tb.handleFilter(s, meta)
		case fwsim.Egress:
			tb.handleEgress(s, meta)
		}
	}

	// If forward passed and there were no Egress rules at all (e.g. IPv6 or manual outbound NAT), emit postrouting.none.
	if tb.chain == ChainForward && res.Verdict == fwsim.Passed && tb.sc.hasManagement {
		if !slices.ContainsFunc(tb.steps, func(st Step) bool { return st.Stage == StagePostrouting }) {
			tb.steps = append(tb.steps, Step{ID: "postrouting", Stage: StagePostrouting, Status: StatusInfo, Code: "postrouting.none"})
		}
	}

	finalTuple := formatTuple(tb.req.Protocol, tb.finalSrc, tb.origSrcPort, tb.finalDst, tb.finalDstPort, tb.icmpTypeNorm)
	verdict, verdictCode, vStep := tb.buildVerdict(res.Verdict, finalTuple)
	tb.steps = append(tb.steps, vStep)

	return TargetTrace{
		Address:       tb.origDst.String(),
		Verdict:       verdict,
		VerdictCode:   verdictCode,
		Chain:         tb.chain,
		OriginalTuple: tb.origTuple,
		FinalTuple:    finalTuple,
		FinalNote:     tb.finalNote,
		DecidedBy:     tb.decidedBy,
		Warnings:      nonNilNotes(tb.sc.warnings),
		Steps:         tb.steps,
	}
}

func (tb *traceBuilder) recordUnknown(id string, stage StepStage, s fwsim.Step, meta ruleMeta) {
	tb.unknownWhy = s.Why
	tb.unknownMeta = meta
	tb.unknownSets = s.Sets
	tb.decidedBy = meta.ref
	tb.steps = append(tb.steps, tb.sc.unknownStep(id, stage, s.Why, meta, s.Sets))
}

func (tb *traceBuilder) handleIngress(s fwsim.Step, meta ruleMeta) {
	if s.Rule == "" && s.Why == "" {
		return
	}
	tb.hasPrerouting = true
	if s.Why != "" {
		tb.recordUnknown("prerouting", StagePrerouting, s, meta)
		return
	}
	if s.Action == fwsim.Drop {
		tb.decidedBy = meta.ref
		tb.stopMeta = meta
		tb.steps = append(tb.steps, Step{ID: "prerouting", Stage: StagePrerouting, Status: StatusDrop, Code: meta.code, Params: meta.params, Ref: meta.ref})
		return
	}
	if meta.noRedirect {
		tb.steps = append(tb.steps, Step{ID: "prerouting", Stage: StagePrerouting, Status: StatusPass, Code: meta.code, Params: meta.params, Ref: meta.ref})
		return
	}
	tb.didDNAT = true
	if s.After.Dst.Addr.IsValid() {
		tb.finalDst = s.After.Dst.Addr
	}
	if s.After.Dst.Port.First != 0 {
		tb.finalDstPort = s.After.Dst.Port.First
	}
	switch {
	case meta.oneToOne:
		code := "prerouting.oneToOne"
		if meta.reflected {
			code = "prerouting.oneToOneReflect"
		}
		tb.steps = append(tb.steps, Step{
			ID:     "prerouting",
			Stage:  StagePrerouting,
			Status: StatusTransform,
			Code:   code,
			Params: map[string]any{"address": tb.finalDst.String()},
			Ref:    meta.ref,
			Tuple:  fmt.Sprintf("%s → %s", tb.origDst.String(), tb.finalDst.String()),
		})
	case meta.toSelf:
		code := "prerouting.redirect"
		if meta.reflected {
			code = "prerouting.reflectRedirect"
		}
		if tb.finalDstPort != tb.origDstPort {
			code += "Port"
		}
		tb.steps = append(tb.steps, Step{
			ID:     "prerouting",
			Stage:  StagePrerouting,
			Status: StatusTransform,
			Code:   code,
			Params: map[string]any{"address": tb.finalDst.String(), "port": int(tb.finalDstPort)},
			Ref:    meta.ref,
			Tuple:  fmt.Sprintf("%s → %s", formatEndpoint(tb.origDst, tb.origDstPort), formatEndpoint(tb.finalDst, tb.finalDstPort)),
		})
	default:
		code := "prerouting.translated"
		if meta.reflected {
			code = "prerouting.reflectTranslated"
		}
		tb.steps = append(tb.steps, Step{
			ID:     "prerouting",
			Stage:  StagePrerouting,
			Status: StatusTransform,
			Code:   code,
			Params: map[string]any{"endpoint": formatEndpoint(tb.finalDst, tb.finalDstPort)},
			Ref:    meta.ref,
			Tuple:  fmt.Sprintf("%s → %s", formatEndpoint(tb.origDst, tb.origDstPort), formatEndpoint(tb.finalDst, tb.finalDstPort)),
		})
	}
}

func (tb *traceBuilder) handleRouting(s fwsim.Step, meta ruleMeta) {
	if !tb.hasPrerouting {
		tb.hasPrerouting = true
		code := "prerouting.none"
		if !tb.sc.hasManagement {
			code = "prerouting.skipped"
		}
		tb.steps = append(tb.steps, Step{ID: "prerouting", Stage: StagePrerouting, Status: StatusInfo, Code: code})
	}
	if s.Why != "" {
		tb.recordUnknown("routing", StageRouting, s, meta)
		return
	}
	if len(s.Routes) > 0 && s.Routes[0].Kind == fwsim.RouteNone {
		tb.routeStopped = true
		tb.stopMeta = meta
		tb.decidedBy = meta.ref
		code := meta.code
		params := meta.params
		if meta.proxyArp {
			code = "routing.proxyArp"
			tb.stopMeta.verdictCode = "verdict.proxyArp"
			if tb.didDNAT {
				code = "routing.proxyArpTranslated"
				tb.stopMeta.verdictCode = "verdict.proxyArpTranslated"
			}
			params = map[string]any{"address": tb.finalDst.String(), "name": meta.proxyArpName, "entry": meta.proxyArpAddr}
		}
		tb.steps = append(tb.steps, Step{ID: "routing", Stage: StageRouting, Status: StatusDrop, Code: code, Params: params, Ref: meta.ref})
		return
	}
	if len(s.Routes) > 0 && s.Routes[0].Kind == fwsim.RouteLocal {
		tb.chain = ChainInput
	} else {
		tb.chain = ChainForward
		tb.egressSegName = meta.outSegName
	}
	tb.steps = append(tb.steps, Step{
		ID:         "routing",
		Stage:      StageRouting,
		Status:     StatusPass,
		Code:       meta.code,
		Params:     meta.params,
		Ref:        meta.ref,
		Zone:       meta.zone,
		IsFirewall: meta.isFirewall,
		NoteCode:   "routing.chain",
		NoteParams: map[string]any{"chain": string(tb.chain)},
	})
}

func (tb *traceBuilder) handleFilter(s fwsim.Step, meta ruleMeta) {
	tb.noteSkippedSchedules(s, meta)
	if s.Why != "" {
		tb.recordUnknown("filter", StageFilter, s, meta)
		return
	}
	if meta.scheduleName != "" {
		tb.sc.warnings = append(tb.sc.warnings, Note{
			Code: "warning.scheduleActive",
			Params: map[string]any{
				"number":   meta.params["number"],
				"name":     meta.params["name"],
				"schedule": meta.scheduleName,
			},
		})
	}
	tb.decidedBy = meta.ref
	tb.filterLogged = meta.logged
	tb.filterReset = s.Reset
	tb.steps = append(tb.steps, tb.sc.filterStep(s, meta, tb.finalDstPort, tb.icmpTypeNorm))
}

// noteSkippedSchedules emits warnings for enabled rules before the deciding filter rule that
// would have matched this packet except that their Schedule is inactive or its time zone failed to load.
func (tb *traceBuilder) noteSkippedSchedules(s fwsim.Step, meta ruleMeta) {
	if len(tb.sc.skippedScheduled) == 0 {
		return
	}
	limit := -1
	switch {
	case strings.HasPrefix(s.Rule, "rule:"):
		limit = meta.ruleIndex
	case meta.afterUserRules:
		limit = len(tb.sc.d.Rules)
	}
	if limit <= 0 {
		return
	}
	isInput := tb.chain == ChainInput
	zone := cmp.Or(tb.sc.d.Clock.TimeZone, "UTC")
	for _, sk := range tb.sc.skippedScheduled {
		if sk.isInput != isInput || sk.index >= limit {
			continue
		}
		r := tb.sc.d.Rules[sk.index]
		baseMatch, ok := tb.sc.userRuleMatch(r, sk.fam, isInput)
		if !ok {
			continue
		}
		probeRules := tb.sc.expandMatchByPorts("sched-probe:"+r.ID, sk.fam, baseMatch, fwsim.Pass, r.Ports, false, false)
		if len(probeRules) == 0 {
			continue
		}
		probeRS := &fwsim.Ruleset{Ingress: tb.rs.Ingress}
		list := []fwsim.List{{Kind: fwsim.Filter, Rules: probeRules, Default: fwsim.Drop, DefaultID: "sched-miss"}}
		if isInput {
			probeRS.Local = list
		} else {
			probeRS.Forward = list
		}
		probeRes, err := fwsim.Simulate(probeRS, tb.sc, tb.pkt)
		if err != nil || probeRes.Verdict != fwsim.Passed {
			continue
		}
		if sk.tzErr {
			tb.sc.warnings = append(tb.sc.warnings, Note{
				Code: "warning.scheduleUnknown",
				Params: map[string]any{
					"number":   sk.index + 1,
					"name":     r.Name,
					"schedule": sk.schedule,
					"zone":     zone,
				},
			})
		} else {
			tb.sc.warnings = append(tb.sc.warnings, Note{
				Code: "warning.scheduleOver",
				Params: map[string]any{
					"number":   sk.index + 1,
					"name":     r.Name,
					"schedule": sk.schedule,
				},
			})
		}
	}
}

func (tb *traceBuilder) handleEgress(s fwsim.Step, meta ruleMeta) {
	if s.Rule == "" {
		tb.steps = append(tb.steps, Step{ID: "postrouting", Stage: StagePostrouting, Status: StatusInfo, Code: "postrouting.none"})
		return
	}
	if s.Why != "" {
		tb.recordUnknown("postrouting", StagePostrouting, s, meta)
		return
	}
	if s.After.Src.Addr.IsValid() {
		tb.finalSrc = s.After.Src.Addr
	}
	switch {
	case meta.oneToOne:
		tb.steps = append(tb.steps, Step{
			ID:     "postrouting",
			Stage:  StagePostrouting,
			Status: StatusTransform,
			Code:   "postrouting.oneToOne",
			Params: map[string]any{"address": tb.finalSrc.String()},
			Ref:    meta.ref,
			Tuple:  fmt.Sprintf("%s → %s", tb.origSrc.String(), tb.finalSrc.String()),
		})
	case meta.hairpin:
		tb.steps = append(tb.steps, Step{
			ID:     "postrouting",
			Stage:  StagePostrouting,
			Status: StatusTransform,
			Code:   "postrouting.hairpin",
			Params: map[string]any{"address": tb.finalSrc.String(), "segment": meta.outSegName},
			Ref:    meta.ref,
			Tuple:  fmt.Sprintf("%s → %s", tb.origSrc.String(), tb.finalSrc.String()),
		})
	case meta.masquerade:
		if slices.Contains(s.Assumes, fwsim.AssumesSource) || !s.After.Src.Addr.IsValid() {
			tb.finalNote = &Note{Code: "postrouting.note", Params: map[string]any{"segment": meta.outSegName}}
			tb.steps = append(tb.steps, Step{
				ID:         "postrouting",
				Stage:      StagePostrouting,
				Status:     StatusTransform,
				Code:       "postrouting.outboundDynamic",
				Params:     map[string]any{"segment": meta.outSegName},
				Ref:        meta.ref,
				NoteCode:   "postrouting.outboundDynamicDetail",
				NoteParams: map[string]any{"src": tb.origSrc.String(), "segment": meta.outSegName},
			})
		} else {
			tb.steps = append(tb.steps, Step{
				ID:     "postrouting",
				Stage:  StagePostrouting,
				Status: StatusTransform,
				Code:   "postrouting.outbound",
				Params: map[string]any{"address": tb.finalSrc.String(), "segment": meta.outSegName},
				Ref:    meta.ref,
				Tuple:  fmt.Sprintf("%s → %s", tb.origSrc.String(), tb.finalSrc.String()),
			})
		}
	}
}

func (tb *traceBuilder) buildVerdict(v fwsim.Verdict, finalTuple string) (Verdict, string, Step) {
	var (
		verdict     Verdict
		verdictCode string
		vStepStatus StepStatus
		vStepCode   string
		vStepParams map[string]any
	)
	switch v {
	case fwsim.VerdictUnknown:
		verdict = VerdictUnknown
		verdictCode = "label.unknown"
		vStepStatus = StatusUnknown
		vStepCode, vStepParams = tb.sc.unknownVerdict(tb.unknownWhy, tb.unknownMeta, tb.unknownSets)
	case fwsim.NoRoute:
		verdict = VerdictNoRoute
		verdictCode = "label.noRoute"
		vStepStatus = StatusDrop
		vStepCode = cmp.Or(tb.stopMeta.verdictCode, "verdict.noRoute")
		vStepParams = tb.stopMeta.verdictParam
	case fwsim.Passed:
		verdict = VerdictAccept
		verdictCode = "label.allowed"
		vStepStatus = StatusAccept
		if tb.chain == ChainInput {
			vStepCode = "verdict.delivered"
		} else {
			vStepCode = "verdict.forwarded"
			vStepParams = map[string]any{"segment": tb.egressSegName}
		}
		if tb.filterLogged {
			vStepCode += "Logged"
		}
	case fwsim.Rejected:
		verdict = VerdictReject
		vStepStatus = StatusReject
		if tb.filterReset {
			verdictCode = "label.rejectedRst"
			vStepCode = "verdict.rejectedRst"
		} else {
			verdictCode = "label.rejected"
			vStepCode = "verdict.rejected"
		}
		if tb.filterLogged {
			vStepCode += "Logged"
		}
	default: // Blocked
		verdict = VerdictDrop
		verdictCode = "label.dropped"
		vStepStatus = StatusDrop
		if !tb.routeStopped && tb.stopMeta.verdictCode != "" {
			vStepCode = tb.stopMeta.verdictCode
			vStepParams = tb.stopMeta.verdictParam
		} else {
			vStepCode = "verdict.dropped"
			if tb.filterLogged {
				vStepCode = "verdict.droppedLogged"
			}
		}
	}
	return verdict, verdictCode, Step{
		ID:     "verdict",
		Stage:  StageVerdict,
		Status: vStepStatus,
		Code:   vStepCode,
		Params: vStepParams,
		Ref:    tb.decidedBy,
		Tuple:  finalTuple,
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
		code := "filter.pfbDeny"
		if meta.ref.ID == pfblockerng.CrowdSecID {
			code = "filter.crowdsec"
		}
		switch {
		case meta.pfbAction == render.ListPermit:
			code = "filter.pfbPermit"
		case meta.pfbDirection == "outbound" && s.Reset:
			code += "OutboundRst"
		case meta.pfbDirection == "outbound":
			code += "Outbound"
		default:
			code += "Inbound"
		}
		params := map[string]any{
			"name":      meta.pfbListName,
			"table":     meta.pfbTable,
			"direction": meta.pfbDirection,
		}
		sc.attachPfbSetParams(params, s.Sets)
		return Step{ID: "filter", Stage: StageFilter, Status: status, Code: code, Params: params, Ref: meta.ref}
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
		return Step{ID: "filter", Stage: StageFilter, Status: status, Code: code, Params: params, Ref: meta.ref}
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
	return Step{ID: "filter", Stage: StageFilter, Status: status, Code: meta.code, Params: params, Ref: meta.ref}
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
		if aliasID, ok := strings.CutPrefix(is.Set, setPrefixAlias); ok {
			if a, exists := sc.addrsByID[aliasID]; exists {
				params["alias"] = a.Name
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
	case whyDynamicAlias:
		code = "unknown.dynamicAlias"
	case whyVPN:
		code = "unknown.vpn"
	case fwsim.WhySourcePort:
		code = "unknown.sourcePort"
	case fwsim.WhyPort:
		code = "unknown.port"
	case fwsim.WhyAddress:
		code = "unknown.address"
	}
	return Step{ID: id, Stage: stage, Status: StatusUnknown, Code: code, Params: params, Ref: meta.ref}
}

func (sc *simContext) unknownVerdict(why string, meta ruleMeta, sets []fwsim.InSet) (string, map[string]any) {
	st := sc.unknownStep("verdict", StageVerdict, why, meta, sets)
	return "verdict." + st.Code, st.Params
}

func cloneParams(src map[string]any) map[string]any {
	if len(src) == 0 {
		return map[string]any{}
	}
	return maps.Clone(src)
}

func nonNilNotes(in []Note) []Note {
	if in == nil {
		return []Note{}
	}
	return in
}
