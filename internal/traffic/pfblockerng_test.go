package traffic_test

import (
	"context"
	"errors"
	"net/netip"
	"testing"

	"github.com/andaru-project/andaru/internal/pfblockerng"
	"github.com/andaru-project/andaru/internal/traffic"
)

type fakeCore struct {
	updateState pfblockerng.UpdateState
	updateErr   error
	listed      map[netip.Addr]pfblockerng.ListedAddress
	listedErr   error
	dnsResult   pfblockerng.DNSSimulateResult
	dnsErr      error
	dnsCalls    []pfblockerng.DNSSimulateRequest
	lookupCalls int
}

func (f *fakeCore) Update(context.Context) (pfblockerng.UpdateState, error) {
	return f.updateState, f.updateErr
}

func (f *fakeCore) LookupListed(_ context.Context, addrs []netip.Addr) ([]pfblockerng.ListedAddress, error) {
	f.lookupCalls++
	if f.listedErr != nil {
		return nil, f.listedErr
	}
	out := make([]pfblockerng.ListedAddress, len(addrs))
	for i, a := range addrs {
		if la, ok := f.listed[a.Unmap()]; ok {
			out[i] = la
		} else {
			out[i] = pfblockerng.ListedAddress{Address: a.Unmap()}
		}
	}
	return out, nil
}

func (f *fakeCore) SimulateDNS(_ context.Context, req pfblockerng.DNSSimulateRequest) (pfblockerng.DNSSimulateResult, error) {
	f.dnsCalls = append(f.dnsCalls, req)
	if f.dnsErr != nil {
		return pfblockerng.DNSSimulateResult{}, f.dnsErr
	}
	return f.dnsResult, nil
}

func pfbConfig(place string, lists []any, combined ...string) map[string]any {
	cfg := baseConfig()
	cfg["pfblockerng"] = map[string]any{
		"ipFeeds": []any{
			map[string]any{"id": "fed_1", "name": "BadFeed", "family": "ipv4", "kind": "custom", "state": "enabled", "text": "1.2.3.4"},
		},
		"ipLists": lists,
		"ipSettings": map[string]any{
			"place":          place,
			"combined":       combined,
			"reservedFilter": true,
			"cidrLimitV4":    8,
			"cidrLimitV6":    32,
		},
	}
	return cfg
}

func TestPfBlockerNGListsAndPlacement(t *testing.T) {
	denyOut := map[string]any{
		"id": "ipl_bad", "name": "BadIPs", "enabled": true, "family": "ipv4", "action": "deny",
		"inbound":  map[string]any{},
		"outbound": map[string]any{},
		"entries":  []any{map[string]any{"kind": "feed", "ref": "fed_1", "enabled": true}},
	}
	permitBoth := map[string]any{
		"id": "ipl_good", "name": "Trusted", "enabled": true, "family": "ipv4", "action": "permit",
		"inbound":  map[string]any{},
		"outbound": map[string]any{},
		"entries":  []any{map[string]any{"kind": "feed", "ref": "fed_1", "enabled": true}},
	}
	cfg := pfbConfig("listsFirst", []any{denyOut, permitBoth})

	badIP := netip.MustParseAddr("1.1.1.1")
	core := &fakeCore{listed: map[netip.Addr]pfblockerng.ListedAddress{
		badIP: {
			Address: badIP, Country: "US",
			Sets: []pfblockerng.ListedSet{{
				Table: "pfB_BadIPs_v4", Class: "deny", State: pfblockerng.SetHeld,
				Entry: "1.1.1.0/24", Feeds: []pfblockerng.ListedFeed{{Feed: "BadFeed", Kind: pfblockerng.FeedKindFeed}},
			}},
		},
	}}

	// 1. Outbound TCP denied by pfBlockerNG list -> reject with TCP RST, attributed to list and feed.
	rTCP := sim(t, cfg, traffic.Request{Mode: traffic.ModeLive, IngressSegmentID: "seg_lan", Protocol: traffic.ProtoTCP, SrcIP: "192.168.1.50", Destination: "1.1.1.1", DstPort: intPtr(443)},
		func(in *traffic.Input) { in.Core = core },
	)
	if rTCP.Verdict != traffic.VerdictReject || rTCP.VerdictCode != "label.rejectedRst" || rTCP.DecidedBy == nil || rTCP.DecidedBy.Collection != "pfblockerng.ipLists" || rTCP.DecidedBy.ID != "ipl_bad" {
		t.Fatalf("pfb outbound tcp: %+v", rTCP)
	}
	fs := findStep(rTCP, traffic.StageFilter)
	if fs.Code != "filter.pfbDenyOutboundRst" || fs.Params["entry"] != "1.1.1.0/24" || fs.Params["feeds"] != "BadFeed" || fs.Params["country"] != "US" {
		t.Fatalf("pfb filter step: %+v", fs)
	}

	// 2. Outbound UDP denied by pfBlockerNG list -> plain reject (no TCP RST).
	rUDP := sim(t, cfg, traffic.Request{Mode: traffic.ModeLive, IngressSegmentID: "seg_lan", Protocol: traffic.ProtoUDP, SrcIP: "192.168.1.50", Destination: "1.1.1.1", DstPort: intPtr(53)},
		func(in *traffic.Input) { in.Core = core },
	)
	if rUDP.Verdict != traffic.VerdictReject || rUDP.VerdictCode != "label.rejected" || findStep(rUDP, traffic.StageFilter).Code != "filter.pfbDenyOutbound" {
		t.Fatalf("pfb outbound udp: %+v", rUDP)
	}

	// 3. Inbound WAN packet from badIP -> dropped by inbound deny before port forward auto rule!
	rIn := sim(t, cfg, traffic.Request{Mode: traffic.ModeLive, IngressSegmentID: "seg_wan", Protocol: traffic.ProtoTCP, SrcIP: "1.1.1.1", Destination: "203.0.113.2", DstPort: intPtr(443)},
		func(in *traffic.Input) { in.Core = core },
	)
	if rIn.Verdict != traffic.VerdictDrop || rIn.DecidedBy == nil || rIn.DecidedBy.ID != "ipl_bad" || findStep(rIn, traffic.StageFilter).Code != "filter.pfbDenyInbound" {
		t.Fatalf("pfb inbound drop: %+v", rIn)
	}

	// 4. Permit beats Deny in listsFirst for Forward, but NEVER permits Local (input chain, nft.go:436)!
	goodIP := netip.MustParseAddr("198.51.100.77")
	core.listed[goodIP] = pfblockerng.ListedAddress{
		Address: goodIP,
		Sets: []pfblockerng.ListedSet{
			{Table: "pfB_BadIPs_v4", Class: "deny", State: pfblockerng.SetHeld, Entry: "198.51.100.77/32"},
			{Table: "pfB_Trusted_v4", Class: "permit", State: pfblockerng.SetHeld, Entry: "198.51.100.77/32"},
		},
	}
	rPermitFwd := sim(t, cfg, traffic.Request{Mode: traffic.ModeLive, IngressSegmentID: "seg_lan", Protocol: traffic.ProtoTCP, SrcIP: "192.168.1.50", Destination: "198.51.100.77", DstPort: intPtr(443)},
		func(in *traffic.Input) { in.Core = core },
	)
	if rPermitFwd.Verdict != traffic.VerdictAccept || rPermitFwd.DecidedBy.ID != "ipl_good" {
		t.Fatalf("permit beats deny on forward: %+v", rPermitFwd)
	}
	rInputNoPermit := sim(t, cfg, traffic.Request{Mode: traffic.ModeLive, IngressSegmentID: "seg_wan", Protocol: traffic.ProtoTCP, SrcIP: "198.51.100.77", Destination: "203.0.113.2", DstPort: intPtr(9999)},
		func(in *traffic.Input) { in.Core = core },
	)
	if rInputNoPermit.Chain != traffic.ChainInput || rInputNoPermit.Verdict != traffic.VerdictDrop || rInputNoPermit.DecidedBy.ID != "ipl_bad" {
		t.Fatalf("inbound permit must never apply in input chain: %+v", rInputNoPermit)
	}

	// 5. ownFirst: user rule allows LAN->WAN HTTPS before pfBlockerNG deny, even if Core is completely down!
	ownFirst := pfbConfig("ownFirst", []any{denyOut})
	rOwn := sim(t, ownFirst, traffic.Request{Mode: traffic.ModeLive, IngressSegmentID: "seg_lan", Protocol: traffic.ProtoTCP, SrcIP: "192.168.1.50", Destination: "1.1.1.1", DstPort: intPtr(443)},
		func(in *traffic.Input) { in.Core = nil },
	)
	if rOwn.Verdict != traffic.VerdictAccept || rOwn.DecidedBy.ID != "rul_lan_out" {
		t.Fatalf("ownFirst should allow before list even with Core down: %+v", rOwn)
	}

	// 6. Unlocked or exempt means the set does NOT hold the address -> falls through to user rule!
	for _, st := range []pfblockerng.SetState{pfblockerng.SetUnlocked, pfblockerng.SetExempt} {
		c2 := &fakeCore{listed: map[netip.Addr]pfblockerng.ListedAddress{
			badIP: {Address: badIP, Sets: []pfblockerng.ListedSet{{Table: "pfB_BadIPs_v4", Class: "deny", State: st}}},
		}}
		r := sim(t, cfg, traffic.Request{Mode: traffic.ModeLive, IngressSegmentID: "seg_lan", Protocol: traffic.ProtoTCP, SrcIP: "192.168.1.50", Destination: "1.1.1.1", DstPort: intPtr(443)},
			func(in *traffic.Input) { in.Core = c2 },
		)
		if r.Verdict != traffic.VerdictAccept || r.DecidedBy.ID != "rul_lan_out" {
			t.Fatalf("state %s should not block: %+v", st, r)
		}
	}
}

func TestPfBlockerNGNarrowedAndAliasLists(t *testing.T) {
	// Narrowed Deny list only blocks HTTPS (svc_https) from non-admin sources.
	narrowed := map[string]any{
		"id": "ipl_narrow", "name": "Narrow", "enabled": true, "family": "ipv4", "action": "deny",
		"outbound": map[string]any{
			"zones":     []string{"zon_wan"},
			"addresses": []string{"adr_admin"},
			"not":       true,
			"ports":     []string{"svc_https"},
		},
		"entries": []any{map[string]any{"kind": "feed", "ref": "fed_1", "enabled": true}},
	}
	cfg := pfbConfig("listsFirst", []any{narrowed})
	dst := netip.MustParseAddr("1.1.1.1")
	core := &fakeCore{listed: map[netip.Addr]pfblockerng.ListedAddress{
		dst: {Address: dst, Sets: []pfblockerng.ListedSet{{Table: "pfB_Narrow_v4", Class: "deny", State: pfblockerng.SetHeld, Entry: "1.1.1.1/32"}}},
	}}

	// Non-admin on port 443 -> blocked by narrowed list.
	r1 := sim(t, cfg, traffic.Request{Mode: traffic.ModeLive, IngressSegmentID: "seg_lan", Protocol: traffic.ProtoTCP, SrcIP: "192.168.1.50", Destination: "1.1.1.1", DstPort: intPtr(443)},
		func(in *traffic.Input) { in.Core = core },
	)
	if r1.Verdict != traffic.VerdictReject || r1.DecidedBy.ID != "ipl_narrow" {
		t.Fatalf("non-admin narrowed hit: %+v", r1)
	}
	// Admin (excluded by not:true) on port 443 -> bypasses narrowed list, allowed by user rule!
	r2 := sim(t, cfg, traffic.Request{Mode: traffic.ModeLive, IngressSegmentID: "seg_lan", Protocol: traffic.ProtoTCP, SrcIP: "192.168.1.10", Destination: "1.1.1.1", DstPort: intPtr(443)},
		func(in *traffic.Input) { in.Core = core },
	)
	if r2.Verdict != traffic.VerdictAccept || r2.DecidedBy.ID != "rul_lan_out" {
		t.Fatalf("admin excluded from narrowed list: %+v", r2)
	}

	// Alias list + combined:deny referenced directly in a user rule.
	aliasList := map[string]any{
		"id": "ipl_alias", "name": "CustomBlock", "enabled": true, "family": "ipv4", "action": "alias", "contents": "deny",
		"entries": []any{map[string]any{"kind": "feed", "ref": "fed_1", "enabled": true}},
	}
	cfgAlias := pfbConfig("listsFirst", []any{aliasList}, "deny")
	cfgAlias["rules"] = append([]any{map[string]any{
		"id": "rul_use_combined", "name": "Drop combined deny", "enabled": true, "action": "drop",
		"from":  map[string]any{"zones": []string{"zon_lan"}, "addresses": []string{}},
		"to":    map[string]any{"zones": []string{"zon_wan"}, "addresses": []string{"combined:deny"}},
		"ports": []string{}, "log": false,
	}}, cfgAlias["rules"].([]any)...)
	coreComb := &fakeCore{listed: map[netip.Addr]pfblockerng.ListedAddress{
		dst: {Address: dst, Sets: []pfblockerng.ListedSet{{Table: "pfB_Deny_Aggregated_v4", Class: "deny", State: pfblockerng.SetHeld, Entry: "1.1.1.1/32"}}},
	}}
	rComb := sim(t, cfgAlias, traffic.Request{Mode: traffic.ModeLive, IngressSegmentID: "seg_lan", Protocol: traffic.ProtoTCP, SrcIP: "192.168.1.50", Destination: "1.1.1.1", DstPort: intPtr(443)},
		func(in *traffic.Input) { in.Core = coreComb },
	)
	if rComb.Verdict != traffic.VerdictDrop || rComb.DecidedBy.ID != "rul_use_combined" {
		t.Fatalf("combined deny in user rule: %+v", rComb)
	}
}

func TestPfBlockerNGUnknownNeverSaysNotBlocked(t *testing.T) {
	denyOut := map[string]any{
		"id": "ipl_bad", "name": "BadIPs", "enabled": true, "family": "ipv4", "action": "deny",
		"outbound": map[string]any{},
		"entries":  []any{map[string]any{"kind": "feed", "ref": "fed_1", "enabled": true}},
	}
	cfg := pfbConfig("listsFirst", []any{denyOut})
	reqLive := traffic.Request{Mode: traffic.ModeLive, IngressSegmentID: "seg_lan", Protocol: traffic.ProtoTCP, SrcIP: "192.168.1.50", Destination: "1.1.1.1", DstPort: intPtr(443)}
	reqSaved := traffic.Request{Mode: traffic.ModeSaved, IngressSegmentID: "seg_lan", Protocol: traffic.ProtoTCP, SrcIP: "192.168.1.50", Destination: "1.1.1.1", DstPort: intPtr(443)}
	dst := netip.MustParseAddr("1.1.1.1")

	cases := []struct {
		name     string
		req      traffic.Request
		setup    func(*traffic.Input)
		wantCode string
	}{
		{
			name:     "Core nil",
			req:      reqLive,
			setup:    func(in *traffic.Input) { in.Core = nil },
			wantCode: "unknown.coreUnavailable",
		},
		{
			name:     "Core Update error",
			req:      reqLive,
			setup:    func(in *traffic.Input) { in.Core = &fakeCore{updateErr: errors.New("dial unix: refused")} },
			wantCode: "unknown.coreUnavailable",
		},
		{
			name:     "Core LookupListed error",
			req:      reqLive,
			setup:    func(in *traffic.Input) { in.Core = &fakeCore{listedErr: errors.New("timeout")} },
			wantCode: "unknown.coreUnavailable",
		},
		{
			name:     "Core PendingApply",
			req:      reqLive,
			setup:    func(in *traffic.Input) { in.Core = &fakeCore{updateState: pfblockerng.UpdateState{PendingApply: true}} },
			wantCode: "unknown.updatePending",
		},
		{
			name: "Core sets unknown",
			req:  reqLive,
			setup: func(in *traffic.Input) {
				in.Core = &fakeCore{listed: map[netip.Addr]pfblockerng.ListedAddress{dst: {Address: dst, SetsUnknown: true}}}
			},
			wantCode: "unknown.setsUnknown",
		},
		{
			name: "Set pending",
			req:  reqLive,
			setup: func(in *traffic.Input) {
				in.Core = &fakeCore{listed: map[netip.Addr]pfblockerng.ListedAddress{
					dst: {Address: dst, Sets: []pfblockerng.ListedSet{{Table: "pfB_BadIPs_v4", State: pfblockerng.SetHeld, Pending: true}}},
				}}
			},
			wantCode: "unknown.updatePending",
		},
		{
			name: "Set not_applied",
			req:  reqLive,
			setup: func(in *traffic.Input) {
				in.Core = &fakeCore{listed: map[netip.Addr]pfblockerng.ListedAddress{
					dst: {Address: dst, Sets: []pfblockerng.ListedSet{{Table: "pfB_BadIPs_v4", State: pfblockerng.SetUnknown, Reason: pfblockerng.SetReasonNotApplied}}},
				}}
			},
			wantCode: "unknown.notApplied",
		},
		{
			name: "Saved mode with no live declaration",
			req:  reqSaved,
			setup: func(in *traffic.Input) {
				in.Core = &fakeCore{}
				in.LiveDeclaration = nil
			},
			wantCode: "unknown.savedDiffers",
		},
		{
			name: "Saved mode where list changed from live",
			req:  reqSaved,
			setup: func(in *traffic.Input) {
				in.Core = &fakeCore{}
				liveCfg := pfbConfig("listsFirst", []any{map[string]any{
					"id": "ipl_bad", "name": "BadIPs", "enabled": true, "family": "ipv4", "action": "deny",
					"outbound": map[string]any{},
					"entries":  []any{}, // different entries from saved!
				}})
				in.LiveDeclaration = mustJSON(t, liveCfg)
			},
			wantCode: "unknown.savedDiffers",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := sim(t, cfg, tc.req, tc.setup)
			if r.Verdict != traffic.VerdictUnknown || r.VerdictCode != "label.unknown" {
				t.Fatalf("must be unknown, never allowed: verdict=%s code=%s", r.Verdict, r.VerdictCode)
			}
			fs := findStep(r, traffic.StageFilter)
			if fs == nil || fs.Status != traffic.StatusUnknown || fs.Code != tc.wantCode {
				t.Fatalf("filter step = %+v, want code %s", fs, tc.wantCode)
			}
		})
	}

	// Saved mode where pfBlockerNG list is UNCHANGED between saved and live -> uses Core and gets exact answer!
	rSame := sim(t, cfg, reqSaved, func(in *traffic.Input) {
		in.Core = &fakeCore{listed: map[netip.Addr]pfblockerng.ListedAddress{dst: {Address: dst}}}
		in.LiveDeclaration = mustJSON(t, cfg)
	})
	if rSame.Verdict != traffic.VerdictAccept || rSame.DecidedBy.ID != "rul_lan_out" {
		t.Fatalf("unchanged saved list should evaluate via Core: %+v", rSame)
	}
}

func TestDomainSimulationAndDNSSteps(t *testing.T) {
	cfg := baseConfig()

	// 1. Core unreachable for domain -> unknown, never not blocked.
	rDown := sim(t, cfg, traffic.Request{
		IngressSegmentID: "seg_lan", Protocol: traffic.ProtoTCP,
		SrcIP: "192.168.1.50", Destination: "ads.example", DstPort: intPtr(443), ResolveUpstream: true,
	}, func(in *traffic.Input) { in.Core = &fakeCore{dnsErr: errors.New("socket down")} })
	if rDown.Verdict != traffic.VerdictUnknown || rDown.TargetKind != traffic.TargetDomain || findStep(rDown, traffic.StageDNS).Code != "dns.coreUnavailable" {
		t.Fatalf("domain core down: %+v", rDown)
	}

	// 2. Allowed domain resolving to 1.1.1.1 -> DNS steps + firewall accept + masquerade.
	core := &fakeCore{
		dnsResult: pfblockerng.DNSSimulateResult{
			Target: "example.com", Qtype: "A", AddressesKnown: true,
			Addresses: []netip.Addr{netip.MustParseAddr("1.1.1.1")},
			Steps: []pfblockerng.DNSStep{
				{ID: pfblockerng.DNSStepAccess, Status: pfblockerng.DNSPass, Code: "dns.access.allowed"},
				{ID: pfblockerng.DNSStepAnswer, Status: pfblockerng.DNSPass, Code: "dns.answer.answered", Params: map[string]any{"rcode": "NOERROR"}},
			},
		},
	}
	rOK := sim(t, cfg, traffic.Request{
		IngressSegmentID: "seg_lan", Protocol: traffic.ProtoTCP,
		SrcIP: "192.168.1.50", Destination: "https://example.com/page", DstPort: intPtr(443), ResolveUpstream: true,
	}, func(in *traffic.Input) { in.Core = core })
	if rOK.Verdict != traffic.VerdictAccept || rOK.Target != "example.com" || rOK.FinalTuple != "TCP 203.0.113.2 → 1.1.1.1:443" {
		t.Fatalf("domain allowed: %+v", rOK)
	}
	if len(core.dnsCalls) != 1 || core.dnsCalls[0].Qtype != "A" || !core.dnsCalls[0].ResolveUpstream {
		t.Fatalf("dns call params: %+v", core.dnsCalls)
	}

	// 3. Domain blocked by DNSBL -> VerdictDrop + label.dnsBlocked even if withheld IP would pass firewall.
	coreBlocked := &fakeCore{
		dnsResult: pfblockerng.DNSSimulateResult{
			Target: "ads.example", Qtype: "A", Blocked: true, AddressesKnown: true,
			Addresses: []netip.Addr{netip.MustParseAddr("1.1.1.1")},
			Steps: []pfblockerng.DNSStep{
				{ID: pfblockerng.DNSStepLayers, Status: pfblockerng.DNSBlocked, Code: "dns.layers.block", Params: map[string]any{"policy": "baseline", "rule": "ads.example"}},
				{ID: pfblockerng.DNSStepAnswer, Status: pfblockerng.DNSBlocked, Code: "dns.answer.blocked"},
			},
		},
	}
	rBlk := sim(t, cfg, traffic.Request{
		IngressSegmentID: "seg_lan", Protocol: traffic.ProtoTCP,
		SrcIP: "192.168.1.50", Destination: "ads.example", DstPort: intPtr(443), ResolveUpstream: true,
	}, func(in *traffic.Input) { in.Core = coreBlocked })
	if rBlk.Verdict != traffic.VerdictDrop || rBlk.VerdictCode != "label.dnsBlocked" {
		t.Fatalf("domain blocked: %+v", rBlk)
	}

	// 4. resolveUpstream=false -> unknown (not_resolved).
	coreNoResolve := &fakeCore{
		dnsResult: pfblockerng.DNSSimulateResult{
			Target: "example.com", Qtype: "A", AddressesKnown: false,
			Steps: []pfblockerng.DNSStep{
				{ID: pfblockerng.DNSStepResolution, Status: pfblockerng.DNSSkipped, Code: "dns.resolution.resolveOff"},
				{ID: pfblockerng.DNSStepAnswer, Status: pfblockerng.DNSUnknown, Code: "dns.answer.unknown"},
			},
		},
	}
	rNoRes := sim(t, cfg, traffic.Request{
		IngressSegmentID: "seg_lan", Protocol: traffic.ProtoTCP,
		SrcIP: "192.168.1.50", Destination: "example.com", DstPort: intPtr(443), ResolveUpstream: false,
	}, func(in *traffic.Input) { in.Core = coreNoResolve })
	if rNoRes.Verdict != traffic.VerdictUnknown || findStep(rNoRes, traffic.StageVerdict).Code != "verdict.dnsNotResolved" {
		t.Fatalf("domain resolveOff: %+v", rNoRes)
	}

	// 5. Multiple resolved IPs: one allowed (1.1.1.1), one rejected (198.51.100.25) -> label.someBlocked with Targets.
	coreMulti := &fakeCore{
		dnsResult: pfblockerng.DNSSimulateResult{
			Target: "dual.example", Qtype: "A", AddressesKnown: true,
			Addresses: []netip.Addr{netip.MustParseAddr("1.1.1.1"), netip.MustParseAddr("198.51.100.25")},
			Steps:     []pfblockerng.DNSStep{{ID: pfblockerng.DNSStepAnswer, Status: pfblockerng.DNSPass, Code: "dns.answer.answered"}},
		},
	}
	rMulti := sim(t, cfg, traffic.Request{
		IngressSegmentID: "seg_lan", Protocol: traffic.ProtoTCP,
		SrcIP: "192.168.1.50", Destination: "dual.example", DstPort: intPtr(443), ResolveUpstream: true,
	}, func(in *traffic.Input) { in.Core = coreMulti })
	if rMulti.Verdict != traffic.VerdictDrop || rMulti.VerdictCode != "label.someBlocked" || len(rMulti.Targets) != 2 {
		t.Fatalf("domain multi: verdict=%s code=%s targets=%d", rMulti.Verdict, rMulti.VerdictCode, len(rMulti.Targets))
	}

	// 6. IPv6 source automatically requests AAAA.
	core6 := &fakeCore{
		dnsResult: pfblockerng.DNSSimulateResult{
			Target: "v6.example", Qtype: "AAAA", AddressesKnown: true,
			Steps: []pfblockerng.DNSStep{{ID: pfblockerng.DNSStepAnswer, Status: pfblockerng.DNSPass, Code: "dns.answer.nodata"}},
		},
	}
	r6 := sim(t, cfg, traffic.Request{
		IngressSegmentID: "seg_lan", Protocol: traffic.ProtoTCP,
		SrcIP: "fd00:1::50", Destination: "v6.example", DstPort: intPtr(443), ResolveUpstream: true,
	}, func(in *traffic.Input) { in.Core = core6 })
	if core6.dnsCalls[0].Qtype != "AAAA" || r6.Verdict != traffic.VerdictNoRoute || r6.VerdictCode != "label.dnsNoAddress" {
		t.Fatalf("domain v6 nodata: call=%+v res=%+v", core6.dnsCalls[0], r6)
	}

	// 7. Domain allowed by DNS, resolving to IP blocked by pfBlockerNG IP list (uses preListed from SimulateTraffic).
	denyOut := map[string]any{
		"id": "ipl_bad", "name": "BadIPs", "enabled": true, "family": "ipv4", "action": "deny",
		"outbound": map[string]any{},
		"entries":  []any{map[string]any{"kind": "feed", "ref": "fed_1", "enabled": true}},
	}
	cfgPfb := pfbConfig("listsFirst", []any{denyOut})
	ip := netip.MustParseAddr("1.1.1.1")
	coreDomIP := &fakeCore{
		dnsResult: pfblockerng.DNSSimulateResult{
			Target: "badhost.example", Qtype: "A", AddressesKnown: true,
			Addresses: []netip.Addr{ip},
			Listed: []pfblockerng.ListedAddress{{
				Address: ip,
				Sets:    []pfblockerng.ListedSet{{Table: "pfB_BadIPs_v4", Class: "deny", State: pfblockerng.SetHeld, Entry: "1.1.1.1/32"}},
			}},
			Steps: []pfblockerng.DNSStep{{ID: pfblockerng.DNSStepAnswer, Status: pfblockerng.DNSPass, Code: "dns.answer.answered"}},
		},
	}
	rDomIP := sim(t, cfgPfb, traffic.Request{
		Mode: traffic.ModeLive, IngressSegmentID: "seg_lan", Protocol: traffic.ProtoTCP,
		SrcIP: "192.168.1.50", Destination: "badhost.example", DstPort: intPtr(443), ResolveUpstream: true,
	}, func(in *traffic.Input) { in.Core = coreDomIP })
	if rDomIP.Verdict != traffic.VerdictReject || rDomIP.DecidedBy == nil || rDomIP.DecidedBy.ID != "ipl_bad" || coreDomIP.lookupCalls != 0 {
		t.Fatalf("domain -> pfb IP block: %+v lookupCalls=%d", rDomIP, coreDomIP.lookupCalls)
	}
}

func TestExtraSimulatorEdgeCases(t *testing.T) {
	// 1. Dynamic target.self redirect with no observed live address -> unknown.redirectDynamic (never silent drop/pass).
	dynRedir := baseConfig()
	dynRedir["segments"].([]any)[2].(map[string]any)["addressing"] = map[string]any{"ipv4": map[string]any{"mode": "dhcp"}, "ipv6": map[string]any{"mode": "none"}}
	dynRedir["nat"].(map[string]any)["portForwards"] = []any{map[string]any{
		"id": "pfw_dyn_self", "name": "Dyn DNS redirect", "enabled": true, "ingressZones": []string{"zon_dmz"},
		"protocol": "udp", "from": []string{}, "to": map[string]any{"self": true}, "toNegated": true,
		"ports": "53", "target": map[string]any{"self": true}, "filterRule": "auto",
	}}
	if r := sim(t, dynRedir, traffic.Request{IngressSegmentID: "seg_dmz", Protocol: traffic.ProtoUDP, SrcIP: "10.20.0.10", Destination: "8.8.8.8", DstPort: intPtr(53)}); r.Verdict != traffic.VerdictUnknown || findStep(r, traffic.StagePrerouting).Code != "unknown.redirectDynamic" {
		t.Fatalf("dynamic target.self redirect: %+v", r)
	}

	// 2. Saved mode: editing earlier non-narrowed Deny list invalidates later non-narrowed Deny list too (dedup order).
	listA := map[string]any{"id": "ipl_a", "name": "ListA", "enabled": true, "family": "ipv4", "action": "deny", "outbound": map[string]any{}, "entries": []any{map[string]any{"kind": "feed", "ref": "fed_1", "enabled": true}}}
	listB := map[string]any{"id": "ipl_b", "name": "ListB", "enabled": true, "family": "ipv4", "action": "deny", "outbound": map[string]any{}, "entries": []any{map[string]any{"kind": "feed", "ref": "fed_1", "enabled": true}}}
	savedTwo := pfbConfig("listsFirst", []any{listA, listB})
	liveTwo := pfbConfig("listsFirst", []any{
		map[string]any{"id": "ipl_a", "name": "ListA", "enabled": true, "family": "ipv4", "action": "deny", "outbound": map[string]any{}, "entries": []any{}}, // ListA changed!
		listB,
	})
	if r := sim(t, savedTwo, traffic.Request{Mode: traffic.ModeSaved, IngressSegmentID: "seg_lan", Protocol: traffic.ProtoTCP, SrcIP: "192.168.1.50", Destination: "1.1.1.1", DstPort: intPtr(443)},
		func(in *traffic.Input) { in.Core = &fakeCore{}; in.LiveDeclaration = mustJSON(t, liveTwo) },
	); r.Verdict != traffic.VerdictUnknown || findStep(r, traffic.StageFilter).Code != "unknown.savedDiffers" {
		t.Fatalf("dedup order invalidation: %+v", r)
	}

	// 3. Negated pfBlockerNG alias list in user rule when Core is down -> VerdictUnknown.
	aliasList := map[string]any{"id": "ipl_alias", "name": "CustomBlock", "enabled": true, "family": "ipv4", "action": "alias", "contents": "deny", "entries": []any{map[string]any{"kind": "feed", "ref": "fed_1", "enabled": true}}}
	cfgNeg := pfbConfig("listsFirst", []any{aliasList})
	cfgNeg["rules"] = []any{map[string]any{
		"id": "rul_not_pfb", "name": "Allow except alias", "enabled": true, "action": "accept",
		"from":  map[string]any{"zones": []string{"zon_lan"}, "addresses": []string{}},
		"to":    map[string]any{"zones": []string{"zon_wan"}, "addresses": []string{"ipl_alias"}, "not": true},
		"ports": []string{}, "log": false,
	}}
	if r := sim(t, cfgNeg, traffic.Request{Mode: traffic.ModeLive, IngressSegmentID: "seg_lan", Protocol: traffic.ProtoTCP, SrcIP: "192.168.1.50", Destination: "1.1.1.1", DstPort: intPtr(443)},
		func(in *traffic.Input) { in.Core = nil },
	); r.Verdict != traffic.VerdictUnknown || findStep(r, traffic.StageFilter).Code != "unknown.coreUnavailable" {
		t.Fatalf("negated pfb alias with core down: %+v", r)
	}

	// 4. UDP to port 67 on DHCPv4 segment without srcPort -> unknown.sourcePort (honest fwsim Maybe).
	if r := sim(t, baseConfig(), traffic.Request{IngressSegmentID: "seg_lan", Protocol: traffic.ProtoUDP, SrcIP: "192.168.1.50", Destination: "255.255.255.255", DstPort: intPtr(67)}); r.Verdict != traffic.VerdictUnknown || findStep(r, traffic.StageFilter).Code != "unknown.sourcePort" {
		t.Fatalf("missing srcPort on DHCPv4: %+v", r)
	}

	// 5. Port forward port-range shift (8000-8010 -> 9000 shifts 8003 -> 9003).
	rangeCfg := baseConfig()
	rangeCfg["nat"].(map[string]any)["portForwards"] = []any{map[string]any{
		"id": "pfw_rng", "name": "Range shift", "enabled": true, "ingressZones": []string{"zon_wan"},
		"protocol": "tcp", "from": []string{}, "to": map[string]any{"self": true},
		"ports": "8000-8010", "target": map[string]any{"address": "10.20.0.15"}, "targetPort": 9000, "filterRule": "auto",
	}}
	if r := sim(t, rangeCfg, traffic.Request{IngressSegmentID: "seg_wan", Protocol: traffic.ProtoTCP, SrcIP: "198.51.100.9", Destination: "203.0.113.2", DstPort: intPtr(8003)}); r.Verdict != traffic.VerdictAccept || r.FinalTuple != "TCP 198.51.100.9 → 10.20.0.15:9003" {
		t.Fatalf("port range shift: %+v", r)
	}
}
