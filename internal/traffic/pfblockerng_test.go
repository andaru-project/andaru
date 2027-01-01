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
	changes     []pfblockerng.Change
	changesErr  error
}

func unchanged(names ...string) func(context.Context, *pfblockerng.Settings, *pfblockerng.Settings) map[string]bool {
	return func(context.Context, *pfblockerng.Settings, *pfblockerng.Settings) map[string]bool {
		sets := make(map[string]bool, len(names))
		for _, name := range names {
			sets[name] = true
		}
		return sets
	}
}

func (f *fakeCore) AddressChanges(context.Context, netip.Addr, netip.Addr) ([]pfblockerng.Change, error) {
	return f.changes, f.changesErr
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
				Table: "pfB_BadIPs_v4", State: pfblockerng.SetHeld,
				Entry: "1.1.1.0/24", Feeds: []pfblockerng.ListedFeed{{Feed: "BadFeed"}},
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
			{Table: "pfB_BadIPs_v4", State: pfblockerng.SetHeld, Entry: "198.51.100.77/32"},
			{Table: "pfB_Trusted_v4", State: pfblockerng.SetHeld, Entry: "198.51.100.77/32"},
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
			badIP: {Address: badIP, Sets: []pfblockerng.ListedSet{{Table: "pfB_BadIPs_v4", State: st}}},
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
		dst: {Address: dst, Sets: []pfblockerng.ListedSet{{Table: "pfB_Narrow_v4", State: pfblockerng.SetHeld, Entry: "1.1.1.1/32"}}},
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
		dst: {Address: dst, Sets: []pfblockerng.ListedSet{{Table: "pfB_Deny_Aggregated_v4", State: pfblockerng.SetHeld, Entry: "1.1.1.1/32"}}},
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
		in.ComparePfbSets = unchanged("pfB_BadIPs_v4")
	})
	if rSame.Verdict != traffic.VerdictAccept || rSame.DecidedBy.ID != "rul_lan_out" {
		t.Fatalf("unchanged saved list should evaluate via Core: %+v", rSame)
	}
	other := pfbConfig("ownFirst", []any{denyOut})
	// The firewall order can change without altering a table's contents. Use only Core's verdict for that table.
	rCompared := sim(t, cfg, reqSaved, func(in *traffic.Input) {
		in.Core = &fakeCore{listed: map[netip.Addr]pfblockerng.ListedAddress{dst: {Address: dst}}}
		in.LiveDeclaration = mustJSON(t, other)
		in.ComparePfbSets = unchanged("pfB_BadIPs_v4")
	})
	if rCompared.Verdict != traffic.VerdictAccept || rCompared.DecidedBy.ID != "rul_lan_out" {
		t.Fatalf("table confirmed by Core should evaluate: %+v", rCompared)
	}
	withoutProof := sim(t, cfg, reqSaved, func(in *traffic.Input) {
		in.Core = &fakeCore{listed: map[netip.Addr]pfblockerng.ListedAddress{dst: {Address: dst}}}
		in.LiveDeclaration = in.Declaration
		in.ComparePfbSets = unchanged()
	})
	if withoutProof.Verdict != traffic.VerdictUnknown {
		t.Fatalf("the same declarations must still have verified applied inputs: %+v", withoutProof)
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
				Sets:    []pfblockerng.ListedSet{{Table: "pfB_BadIPs_v4", State: pfblockerng.SetHeld, Entry: "1.1.1.1/32"}},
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

	// 2. Saved mode: editing earlier non-narrowed Deny list (inbound only) invalidates later non-narrowed Deny list (outbound) too (dedup order).
	listA := map[string]any{"id": "ipl_a", "name": "ListA", "enabled": true, "family": "ipv4", "action": "deny", "inbound": map[string]any{}, "entries": []any{map[string]any{"kind": "feed", "ref": "fed_1", "enabled": true}}}
	listB := map[string]any{"id": "ipl_b", "name": "ListB", "enabled": true, "family": "ipv4", "action": "deny", "outbound": map[string]any{}, "entries": []any{map[string]any{"kind": "feed", "ref": "fed_1", "enabled": true}}}
	savedTwo := pfbConfig("listsFirst", []any{listA, listB})
	liveTwo := pfbConfig("listsFirst", []any{
		map[string]any{"id": "ipl_a", "name": "ListA", "enabled": true, "family": "ipv4", "action": "deny", "inbound": map[string]any{}, "entries": []any{}}, // ListA changed!
		listB,
	})
	if r := sim(t, savedTwo, traffic.Request{Mode: traffic.ModeSaved, IngressSegmentID: "seg_lan", Protocol: traffic.ProtoTCP, SrcIP: "192.168.1.50", Destination: "1.1.1.1", DstPort: intPtr(443)},
		func(in *traffic.Input) { in.Core = &fakeCore{}; in.LiveDeclaration = mustJSON(t, liveTwo) },
	); r.Verdict != traffic.VerdictUnknown || findStep(r, traffic.StageFilter).Code != "unknown.savedDiffers" || r.DecidedBy == nil || r.DecidedBy.ID != "ipl_b" {
		t.Fatalf("dedup order invalidation must stop on ipl_b: %+v", r)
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

	// 6. Dynamic address aliases (url and hostnames) must yield VerdictUnknown (unknown.dynamicAlias), never silently skip.
	for _, kind := range []string{"url", "hostnames"} {
		dynAliasCfg := baseConfig()
		dynAliasCfg["aliases"] = map[string]any{
			"addresses": []any{map[string]any{"id": "adr_dyn", "name": "DynFeed", "kind": kind}},
			"ports":     []any{},
		}
		dynAliasCfg["rules"] = []any{
			map[string]any{
				"id": "rul_dyn_drop", "name": "Drop dynamic", "enabled": true, "action": "drop",
				"from":  map[string]any{"zones": []string{"zon_lan"}, "addresses": []string{}},
				"to":    map[string]any{"zones": []string{"zon_wan"}, "addresses": []string{"adr_dyn"}},
				"ports": []string{}, "log": false,
			},
			map[string]any{
				"id": "rul_allow", "name": "Allow all", "enabled": true, "action": "accept",
				"from":  map[string]any{"zones": []string{"zon_lan"}, "addresses": []string{}},
				"to":    map[string]any{"zones": []string{"zon_wan"}, "addresses": []string{}},
				"ports": []string{}, "log": false,
			},
		}
		r := sim(t, dynAliasCfg, traffic.Request{IngressSegmentID: "seg_lan", Protocol: traffic.ProtoTCP, SrcIP: "192.168.1.50", Destination: "1.1.1.1", DstPort: intPtr(443)})
		if r.Verdict != traffic.VerdictUnknown || findStep(r, traffic.StageFilter).Code != "unknown.dynamicAlias" {
			t.Fatalf("dynamic alias %s must yield unknown.dynamicAlias, got: %+v", kind, r)
		}
	}

	// 7. DNS-blocked domain with withheld IP that firewall would allow: final verdict step & decidedBy must reflect DNS block.
	coreBlockedWithheld := &fakeCore{
		dnsResult: pfblockerng.DNSSimulateResult{
			Target: "ads.example", Qtype: "A", Blocked: true, AddressesKnown: true,
			Addresses: []netip.Addr{netip.MustParseAddr("1.1.1.1")},
			Steps: []pfblockerng.DNSStep{
				{ID: pfblockerng.DNSStepLayers, Status: pfblockerng.DNSBlocked, Code: "dns.layers.block"},
				{ID: pfblockerng.DNSStepAnswer, Status: pfblockerng.DNSBlocked, Code: "dns.answer.blocked"},
			},
		},
	}
	rBlk := sim(t, baseConfig(), traffic.Request{
		IngressSegmentID: "seg_lan", Protocol: traffic.ProtoTCP, SrcIP: "192.168.1.50", Destination: "ads.example", DstPort: intPtr(443), ResolveUpstream: true,
	}, func(in *traffic.Input) { in.Core = coreBlockedWithheld })
	lastStep := rBlk.Steps[len(rBlk.Steps)-1]
	if rBlk.Verdict != traffic.VerdictDrop || rBlk.VerdictCode != "label.dnsBlocked" ||
		rBlk.DecidedBy == nil || rBlk.DecidedBy.Collection != "dns" ||
		lastStep.Stage != traffic.StageVerdict || lastStep.Status != traffic.StatusBlocked || lastStep.Code != "verdict.dnsBlocked" {
		t.Fatalf("DNS-blocked with withheld IP must not attribute verdict to firewall allow rule: %+v", rBlk)
	}

	// 8. resolveUpstream=false with pfB-DNS not_serving must report verdict.dnsUnknown (not verdict.dnsNotResolved).
	coreNotServing := &fakeCore{
		dnsResult: pfblockerng.DNSSimulateResult{
			Target: "example.com", Qtype: "A", AddressesKnown: false,
			Steps: []pfblockerng.DNSStep{
				{ID: pfblockerng.DNSStepAccess, Status: pfblockerng.DNSUnknown, Code: "dns.access.notServing"},
			},
		},
	}
	rNS := sim(t, baseConfig(), traffic.Request{
		IngressSegmentID: "seg_lan", Protocol: traffic.ProtoTCP, SrcIP: "192.168.1.50", Destination: "example.com", DstPort: intPtr(443), ResolveUpstream: false,
	}, func(in *traffic.Input) { in.Core = coreNotServing })
	if rNS.Verdict != traffic.VerdictUnknown || findStep(rNS, traffic.StageVerdict).Code != "verdict.dnsUnknown" {
		t.Fatalf("not_serving must report verdict.dnsUnknown: %+v", rNS)
	}

	// 9. Multi-IP domain where one IP is dropped and another is rejected (none accepted) must report label.dropped, not label.someBlocked.
	mixedCfg := baseConfig()
	mixedCfg["rules"] = []any{
		map[string]any{
			"id": "rul_rej", "name": "Reject .2", "enabled": true, "action": "reject",
			"from":  map[string]any{"zones": []string{"zon_lan"}, "addresses": []string{}},
			"to":    map[string]any{"zones": []string{"zon_wan"}, "addresses": []string{"1.1.1.2"}},
			"ports": []string{"tcp/443"}, "log": false,
		},
	}
	coreMixed := &fakeCore{
		dnsResult: pfblockerng.DNSSimulateResult{
			Target: "blocked.example", Qtype: "A", AddressesKnown: true,
			Addresses: []netip.Addr{netip.MustParseAddr("1.1.1.1"), netip.MustParseAddr("1.1.1.2")},
			Steps:     []pfblockerng.DNSStep{{ID: pfblockerng.DNSStepAnswer, Status: pfblockerng.DNSPass, Code: "dns.answer.answered"}},
		},
	}
	rMix := sim(t, mixedCfg, traffic.Request{
		IngressSegmentID: "seg_lan", Protocol: traffic.ProtoTCP, SrcIP: "192.168.1.50", Destination: "blocked.example", DstPort: intPtr(443), ResolveUpstream: true,
	}, func(in *traffic.Input) { in.Core = coreMixed })
	if rMix.Verdict != traffic.VerdictDrop || rMix.VerdictCode != "label.dropped" {
		t.Fatalf("all-blocked mixed drop+reject must report label.dropped: %+v", rMix)
	}

	// 10. Truncated >16 domain targets where all 16 pass must report VerdictUnknown + warning.targetsTruncated.
	manyIPs := make([]netip.Addr, 17)
	for i := range manyIPs {
		manyIPs[i] = netip.AddrFrom4([4]byte{1, 1, 1, byte(i + 1)})
	}
	coreMany := &fakeCore{
		dnsResult: pfblockerng.DNSSimulateResult{
			Target: "many.example", Qtype: "A", AddressesKnown: true, Addresses: manyIPs,
			Steps: []pfblockerng.DNSStep{{ID: pfblockerng.DNSStepAnswer, Status: pfblockerng.DNSPass, Code: "dns.answer.answered"}},
		},
	}
	rMany := sim(t, baseConfig(), traffic.Request{
		IngressSegmentID: "seg_lan", Protocol: traffic.ProtoTCP, SrcIP: "192.168.1.50", Destination: "many.example", DstPort: intPtr(443), ResolveUpstream: true,
	}, func(in *traffic.Input) { in.Core = coreMany })
	if rMany.Verdict != traffic.VerdictUnknown || !hasWarning(rMany, "warning.targetsTruncated") ||
		rMany.DecidedBy != nil || rMany.Steps[len(rMany.Steps)-1].Status != traffic.StatusUnknown {
		t.Fatalf("truncated >16 accepted targets must yield unknown + warning.targetsTruncated: %+v", rMany)
	}

	// 11. Saved mode domain query when saved differs from live emits warning.liveDns.
	coreDomOK := &fakeCore{
		dnsResult: pfblockerng.DNSSimulateResult{
			Target: "ok.example", Qtype: "A", AddressesKnown: true,
			Addresses: []netip.Addr{netip.MustParseAddr("1.1.1.1")},
			Steps:     []pfblockerng.DNSStep{{ID: pfblockerng.DNSStepAnswer, Status: pfblockerng.DNSPass, Code: "dns.answer.answered"}},
		},
	}
	rSavedDNS := sim(t, baseConfig(), traffic.Request{
		Mode: traffic.ModeSaved, IngressSegmentID: "seg_lan", Protocol: traffic.ProtoTCP, SrcIP: "192.168.1.50", Destination: "ok.example", DstPort: intPtr(443), ResolveUpstream: true,
	}, func(in *traffic.Input) { in.Core = coreDomOK; in.SavedDiffersFromLive = true })
	if !hasWarning(rSavedDNS, "warning.liveDns") {
		t.Fatalf("saved mode domain simulation must emit warning.liveDns when saved differs from live: %+v", rSavedDNS.Warnings)
	}

	// 12. PfbWaiting=true causes live pfBlockerNG evaluation to yield unknown.updatePending.
	denyOut := map[string]any{"id": "ipl_wait", "name": "WaitList", "enabled": true, "family": "ipv4", "action": "deny", "outbound": map[string]any{}, "entries": []any{map[string]any{"kind": "feed", "ref": "fed_1", "enabled": true}}}
	if r := sim(t, pfbConfig("listsFirst", []any{denyOut}), traffic.Request{
		Mode: traffic.ModeLive, IngressSegmentID: "seg_lan", Protocol: traffic.ProtoTCP, SrcIP: "192.168.1.50", Destination: "1.1.1.1", DstPort: intPtr(443),
	}, func(in *traffic.Input) { in.Core = &fakeCore{}; in.PfbWaiting = true }); r.Verdict != traffic.VerdictUnknown || findStep(r, traffic.StageFilter).Code != "unknown.updatePending" {
		t.Fatalf("PfbWaiting must yield unknown.updatePending: %+v", r)
	}

	// 13. Static route to a segment beats default uplink via LPM.
	routeCfg := baseConfig()
	routeCfg["routes"] = []any{map[string]any{
		"id": "rte_corp", "destination": "10.99.0.0/16", "target": map[string]any{"kind": "segment", "id": "seg_dmz"},
		"gateway": "10.20.0.254", "metric": 100, "enabled": true,
	}}
	routeCfg["rules"] = append(routeCfg["rules"].([]any), map[string]any{
		"id": "rul_lan_dmz", "name": "LAN to DMZ", "enabled": true, "action": "accept",
		"from":  map[string]any{"zones": []string{"zon_lan"}, "addresses": []string{}},
		"to":    map[string]any{"zones": []string{"zon_dmz"}, "addresses": []string{}},
		"ports": []string{"tcp/443"}, "log": false,
	})
	rStatic := sim(t, routeCfg, traffic.Request{IngressSegmentID: "seg_lan", Protocol: traffic.ProtoTCP, SrcIP: "192.168.1.50", Destination: "10.99.1.5", DstPort: intPtr(443)})
	if rStatic.Verdict != traffic.VerdictAccept || findStep(rStatic, traffic.StageRouting).Code != "routing.staticGateway" || findStep(rStatic, traffic.StageRouting).Ref.ID != "rte_corp" {
		t.Fatalf("static route LPM failed: %+v", rStatic)
	}

	// 14. management.zones must NOT emit 8443 drop when management segment has no static IPv4 web address (nft.go:380).
	noWebCfg := baseConfig()
	noWebCfg["segments"].([]any)[1].(map[string]any)["addressing"] = map[string]any{"ipv4": map[string]any{"mode": "dhcp"}, "ipv6": map[string]any{"mode": "none"}}
	noWebCfg["management"] = map[string]any{
		"segment": "seg_lan", "allowedSources": []string{"192.168.1.10"}, "zones": []string{"zon_dmz"},
		"ssh": map[string]any{"enabled": false, "port": 22},
	}
	noWebCfg["rules"] = []any{map[string]any{
		"id": "rul_dmz_fw", "name": "DMZ to fw", "enabled": true, "action": "accept",
		"from":  map[string]any{"zones": []string{"zon_dmz"}, "addresses": []string{}},
		"to":    map[string]any{"zones": []string{"zon_firewall"}, "addresses": []string{}},
		"ports": []string{}, "log": false,
	}}
	if r := sim(t, noWebCfg, traffic.Request{IngressSegmentID: "seg_dmz", Protocol: traffic.ProtoTCP, SrcIP: "10.20.0.5", Destination: "10.20.0.1", DstPort: intPtr(8443)}); r.Verdict != traffic.VerdictAccept {
		t.Fatalf("management.zones without webAddrs must not drop 8443: %+v", r)
	}

	// 15. Hostile destinations: control chars and out-of-range URL ports fail validation; URL userinfo is stripped.
	for _, bad := range []string{"evil\x00.com", "evil\v.com", "evil\x7f.com", "https://example.com:999999999/", "https://example.com:0/", "https://example.com:+443/"} {
		if _, err := traffic.Simulate(t.Context(), traffic.Input{Declaration: mustJSON(t, baseConfig())}, traffic.Request{
			IngressSegmentID: "seg_lan", Protocol: traffic.ProtoTCP, SrcIP: "192.168.1.50", Destination: bad, DstPort: intPtr(443),
		}); err == nil {
			t.Fatalf("expected validation error for hostile destination %q", bad)
		}
	}
	rURL := sim(t, baseConfig(), traffic.Request{
		IngressSegmentID: "seg_lan", Protocol: traffic.ProtoTCP, SrcIP: "192.168.1.50", Destination: "https://user:secret@ok.example:8443/path?q=1", DstPort: intPtr(443), ResolveUpstream: true,
	}, func(in *traffic.Input) { in.Core = nil })
	if rURL.Target != "ok.example" {
		t.Fatalf("expected canonical host without userinfo/path, got %q", rURL.Target)
	}

	// 16. Invalid non-empty icmpType fails validation; defaultPolicy logging marks default drop as logged.
	if _, err := traffic.Simulate(t.Context(), traffic.Input{Declaration: mustJSON(t, baseConfig())}, traffic.Request{
		IngressSegmentID: "seg_lan", Protocol: traffic.ProtoICMP, SrcIP: "192.168.1.50", Destination: "1.1.1.1", ICMPType: "bogus",
	}); err == nil {
		t.Fatal("expected validation error for bogus icmpType")
	}
	logDefCfg := baseConfig()
	logDefCfg["logs"] = map[string]any{"firewall": map[string]any{"defaultPolicy": true}}
	if r := sim(t, logDefCfg, traffic.Request{IngressSegmentID: "seg_lan", Protocol: traffic.ProtoTCP, SrcIP: "192.168.1.50", Destination: "10.20.0.5", DstPort: intPtr(9999)}); findStep(r, traffic.StageVerdict).Code != "verdict.droppedLogged" {
		t.Fatalf("expected verdict.droppedLogged when defaultPolicy log is on: %+v", r)
	}

	// 17. More specific static /32 route beats a Proxy ARP /28 prefix.
	proxyRouteCfg := baseConfig()
	proxyRouteCfg["virtualAddresses"] = []any{map[string]any{
		"id": "vip_proxy", "name": "Proxy28", "segment": "seg_wan", "kind": "proxyArp", "address": "198.51.100.0/28",
	}}
	proxyRouteCfg["routes"] = []any{map[string]any{
		"id": "rte_host32", "destination": "198.51.100.5/32", "target": map[string]any{"kind": "segment", "id": "seg_dmz"},
		"gateway": "10.20.0.254", "metric": 100, "enabled": true,
	}}
	proxyRouteCfg["rules"] = append(proxyRouteCfg["rules"].([]any), map[string]any{
		"id": "rul_lan_dmz", "name": "LAN to DMZ", "enabled": true, "action": "accept",
		"from":  map[string]any{"zones": []string{"zon_lan"}, "addresses": []string{}},
		"to":    map[string]any{"zones": []string{"zon_dmz"}, "addresses": []string{}},
		"ports": []string{"tcp/443"}, "log": false,
	})
	rProxy := sim(t, proxyRouteCfg, traffic.Request{IngressSegmentID: "seg_lan", Protocol: traffic.ProtoTCP, SrcIP: "192.168.1.50", Destination: "198.51.100.5", DstPort: intPtr(443)})
	if rProxy.Verdict != traffic.VerdictAccept || findStep(rProxy, traffic.StageRouting).Ref.ID != "rte_host32" {
		t.Fatalf("more specific /32 static route must beat /28 proxy ARP: %+v", rProxy)
	}

	// 18. IPv6 static route with omitted metric (kernel effective 1024) loses to metric 100.
	v6MetricCfg := baseConfig()
	v6MetricCfg["segments"].([]any)[1].(map[string]any)["addressing"].(map[string]any)["ipv6"] = map[string]any{"mode": "static", "addresses": []string{"fd00:1::1/64"}}
	v6MetricCfg["segments"].([]any)[2].(map[string]any)["addressing"].(map[string]any)["ipv6"] = map[string]any{"mode": "static", "addresses": []string{"fd00:2::1/64"}}
	v6MetricCfg["routes"] = []any{
		map[string]any{"id": "rte_v6_default_metric", "destination": "2001:db8:99::/48", "target": map[string]any{"kind": "segment", "id": "seg_wan"}, "enabled": true},
		map[string]any{"id": "rte_v6_metric100", "destination": "2001:db8:99::/48", "target": map[string]any{"kind": "segment", "id": "seg_dmz"}, "metric": 100, "enabled": true},
	}
	v6MetricCfg["rules"] = []any{map[string]any{
		"id": "rul_lan_dmz", "name": "LAN to DMZ", "enabled": true, "action": "accept",
		"from":  map[string]any{"zones": []string{"zon_lan"}, "addresses": []string{}},
		"to":    map[string]any{"zones": []string{"zon_dmz"}, "addresses": []string{}},
		"ports": []string{"tcp/443"}, "log": false,
	}}
	rV6Metric := sim(t, v6MetricCfg, traffic.Request{IngressSegmentID: "seg_lan", Protocol: traffic.ProtoTCP, SrcIP: "fd00:1::50", Destination: "2001:db8:99::1", DstPort: intPtr(443)})
	if rV6Metric.Verdict != traffic.VerdictAccept || findStep(rV6Metric, traffic.StageRouting).Ref.ID != "rte_v6_metric100" {
		t.Fatalf("IPv6 metric 100 must beat omitted metric (1024): %+v", rV6Metric)
	}

	// 19. Backup static default 0.0.0.0/0 (metric 2000) loses to uplink default (metric 0/1024); lower metric (100) beats DHCPv4 (1024).
	backupDefCfg := baseConfig()
	backupDefCfg["routes"] = []any{map[string]any{
		"id": "rte_backup_def", "destination": "0.0.0.0/0", "target": map[string]any{"kind": "segment", "id": "seg_dmz"},
		"gateway": "10.20.0.254", "metric": 2000, "enabled": true,
	}}
	rBackup := sim(t, backupDefCfg, traffic.Request{IngressSegmentID: "seg_lan", Protocol: traffic.ProtoTCP, SrcIP: "192.168.1.50", Destination: "1.1.1.1", DstPort: intPtr(443)})
	if findStep(rBackup, traffic.StageRouting).Ref.ID != "seg_wan" {
		t.Fatalf("backup static default (metric 2000) must lose to WAN uplink default: %+v", rBackup)
	}
	lowerDefCfg := baseConfig()
	lowerDefCfg["segments"].([]any)[0].(map[string]any)["addressing"].(map[string]any)["ipv4"] = map[string]any{"mode": "dhcp"}
	lowerDefCfg["routes"] = []any{map[string]any{
		"id": "rte_low_def", "destination": "0.0.0.0/0", "target": map[string]any{"kind": "segment", "id": "seg_dmz"},
		"gateway": "10.20.0.254", "metric": 100, "enabled": true,
	}}
	rLower := sim(t, lowerDefCfg, traffic.Request{IngressSegmentID: "seg_lan", Protocol: traffic.ProtoTCP, SrcIP: "192.168.1.50", Destination: "1.1.1.1", DstPort: intPtr(443)})
	if findStep(rLower, traffic.StageRouting).Ref.ID != "rte_low_def" {
		t.Fatalf("static default (metric 100) must beat DHCPv4 uplink (metric 1024): %+v", rLower)
	}

	// 20. Truncated domain (>16 IPs) where all first 16 are dropped still returns VerdictUnknown (never definite drop).
	dropAddrs := make([]netip.Addr, 0, 18)
	for i := 1; i <= 18; i++ {
		dropAddrs = append(dropAddrs, netip.AddrFrom4([4]byte{198, 51, 100, byte(i)}))
	}
	dropAllCfg := baseConfig()
	dropAllCfg["rules"] = []any{}
	rTruncDrop := sim(t, dropAllCfg, traffic.Request{
		IngressSegmentID: "seg_lan", Protocol: traffic.ProtoTCP, SrcIP: "192.168.1.50", Destination: "manydrop.example", DstPort: intPtr(443), ResolveUpstream: true,
	}, func(in *traffic.Input) {
		in.Core = &fakeCore{
			dnsResult: pfblockerng.DNSSimulateResult{
				Target:         "manydrop.example",
				Qtype:          "A",
				AddressesKnown: true,
				Addresses:      dropAddrs,
				Steps:          []pfblockerng.DNSStep{{ID: pfblockerng.DNSStepAnswer, Status: pfblockerng.DNSPass, Code: "dns.answer.answered"}},
			},
		}
	})
	if rTruncDrop.Verdict != traffic.VerdictUnknown || findStep(rTruncDrop, traffic.StageVerdict).Code != "verdict.targetsTruncated" {
		t.Fatalf("truncated domain with all 16 dropped must yield unknown/verdict.targetsTruncated: %+v", rTruncDrop)
	}

	// 21. routing.local supplies {owner}, routing.unreachable supplies {label}, and static /128 metric 100 beats proxy NDP /128.
	rLocal := sim(t, baseConfig(), traffic.Request{IngressSegmentID: "seg_lan", Protocol: traffic.ProtoTCP, SrcIP: "192.168.1.50", Destination: "192.168.1.1", DstPort: intPtr(22)})
	if step := findStep(rLocal, traffic.StageRouting); step.Code != "routing.local" || step.Params["owner"] == "" {
		t.Fatalf("routing.local must supply owner param: %+v", step)
	}
	v6NdpCfg := baseConfig()
	v6NdpCfg["segments"].([]any)[1].(map[string]any)["addressing"].(map[string]any)["ipv6"] = map[string]any{"mode": "static", "addresses": []string{"fd00:1::1/64"}}
	v6NdpCfg["segments"].([]any)[2].(map[string]any)["addressing"].(map[string]any)["ipv6"] = map[string]any{"mode": "static", "addresses": []string{"fd00:2::1/64"}}
	v6NdpCfg["virtualAddresses"] = []any{map[string]any{
		"id": "vip_ndp", "name": "NDP128", "segment": "seg_wan", "kind": "proxyNdp", "address": "2001:db8:88::1/128",
	}}
	v6NdpCfg["routes"] = []any{map[string]any{
		"id": "rte_v6_128", "destination": "2001:db8:88::1/128", "target": map[string]any{"kind": "segment", "id": "seg_dmz"}, "metric": 100, "enabled": true,
	}}
	v6NdpCfg["rules"] = []any{map[string]any{
		"id": "rul_lan_dmz", "name": "LAN to DMZ", "enabled": true, "action": "accept",
		"from":  map[string]any{"zones": []string{"zon_lan"}, "addresses": []string{}},
		"to":    map[string]any{"zones": []string{"zon_dmz"}, "addresses": []string{}},
		"ports": []string{"tcp/443"}, "log": false,
	}}
	rNdpStatic := sim(t, v6NdpCfg, traffic.Request{IngressSegmentID: "seg_lan", Protocol: traffic.ProtoTCP, SrcIP: "fd00:1::50", Destination: "2001:db8:88::1", DstPort: intPtr(443)})
	if rNdpStatic.Verdict != traffic.VerdictAccept || findStep(rNdpStatic, traffic.StageRouting).Ref.ID != "rte_v6_128" {
		t.Fatalf("static /128 metric 100 must beat proxy NDP /128 (metric 1024): %+v", rNdpStatic)
	}
	v6UnreachCfg := baseConfig()
	v6UnreachCfg["segments"].([]any)[1].(map[string]any)["addressing"].(map[string]any)["ipv6"] = map[string]any{"mode": "static", "addresses": []string{"fd00:1::1/64"}}
	v6UnreachCfg["dhcp6"] = []any{map[string]any{
		"id": "d6_pool", "name": "LAN PD Pool", "segment": "seg_lan",
		"prefixDelegation": map[string]any{"prefix": "2001:db8:77::/56", "delegatedLength": 64},
	}}
	rUnreach := sim(t, v6UnreachCfg, traffic.Request{IngressSegmentID: "seg_lan", Protocol: traffic.ProtoTCP, SrcIP: "fd00:1::50", Destination: "2001:db8:77::1", DstPort: intPtr(443)})
	if step := findStep(rUnreach, traffic.StageRouting); step.Code != "routing.unreachable" || step.Params["label"] != "LAN PD Pool" {
		t.Fatalf("routing.unreachable must supply label param: %+v", step)
	}
}

// CrowdSec's bans stand after what a Permit group lets through the firewall and ahead of every Deny group, in both directions.
func TestCrowdSec(t *testing.T) {
	group := func(id, name, action string) map[string]any {
		return map[string]any{"id": id, "name": name, "enabled": true, "family": "ipv4", "action": action, "inbound": map[string]any{}, "outbound": map[string]any{},
			"entries": []any{map[string]any{"kind": "feed", "ref": "fed_1", "enabled": true}}}
	}
	withCrowdSec := func(url, place string, lists ...any) map[string]any {
		cfg := pfbConfig(place, lists)
		cfg["pfblockerng"].(map[string]any)["ipSettings"].(map[string]any)["crowdsec"] = map[string]any{"enabled": true, "url": url, "key": map[string]any{"secret": "ck", "version": "1"}}
		return cfg
	}
	const url = "http://192.0.2.10:8080"
	cfg := withCrowdSec(url, "listsFirst", group("ipl_bad", "BadIPs", "deny"), group("ipl_good", "Trusted", "permit"))
	held := func(address string, tables ...string) *fakeCore {
		a := netip.MustParseAddr(address)
		l := pfblockerng.ListedAddress{Address: a}
		for _, table := range tables {
			l.Sets = append(l.Sets, pfblockerng.ListedSet{Table: table, State: pfblockerng.SetHeld, Entry: address})
		}
		return &fakeCore{listed: map[netip.Addr]pfblockerng.ListedAddress{a: l}}
	}
	request := func(mode traffic.Mode, segment, protocol, from, to string, port int) traffic.Request {
		return traffic.Request{Mode: mode, IngressSegmentID: segment, Protocol: traffic.Protocol(protocol), SrcIP: from, Destination: to, DstPort: &port}
	}
	out := request(traffic.ModeLive, "seg_lan", "tcp", "192.168.1.50", "1.1.1.1", 443)
	saved := request(traffic.ModeSaved, "seg_lan", "tcp", "192.168.1.50", "1.1.1.1", 443)
	both := []string{"pfB_BadIPs_v4", "crowdsec_v4"}
	for _, tc := range []struct {
		name    string
		cfg     map[string]any
		live    map[string]any
		req     traffic.Request
		core    *fakeCore
		verdict traffic.Verdict
		code    string
		by      string
	}{
		{"out, TCP", cfg, nil, out, held("1.1.1.1", both...), traffic.VerdictReject, "filter.crowdsecOutboundRst", "crowdsec"},
		{"out, UDP", cfg, nil, request(traffic.ModeLive, "seg_lan", "udp", "192.168.1.50", "1.1.1.1", 53), held("1.1.1.1", both...), traffic.VerdictReject, "filter.crowdsecOutbound", "crowdsec"},
		{"in", cfg, nil, request(traffic.ModeLive, "seg_wan", "tcp", "1.1.1.1", "203.0.113.2", 443), held("1.1.1.1", both...), traffic.VerdictDrop, "filter.crowdsecInbound", "crowdsec"},
		{"a Permit group has it too", cfg, nil, out, held("1.1.1.1", append(both, "pfB_Trusted_v4")...), traffic.VerdictAccept, "filter.pfbPermit", "ipl_good"},
		{"no ban", cfg, nil, out, held("1.1.1.1", "pfB_BadIPs_v4"), traffic.VerdictReject, "filter.pfbDenyOutboundRst", "ipl_bad"},
		{"without a group", withCrowdSec(url, "listsFirst"), nil, out, held("1.1.1.1", "crowdsec_v4"), traffic.VerdictReject, "filter.crowdsecOutboundRst", "crowdsec"},
		{"own rules first", withCrowdSec(url, "ownFirst"), nil, out, held("1.1.1.1", "crowdsec_v4"), traffic.VerdictAccept, "filter.rule", "rul_lan_out"},
		{"Core cannot tell", withCrowdSec(url, "listsFirst"), nil, out, &fakeCore{listed: map[netip.Addr]pfblockerng.ListedAddress{netip.MustParseAddr("1.1.1.1"): {
			Sets: []pfblockerng.ListedSet{{Table: "crowdsec_v4", State: pfblockerng.SetUnknown, Reason: pfblockerng.SetReasonNotLoaded}}}}}, traffic.VerdictUnknown, "unknown.setsUnknown", "crowdsec"},
		// Without a group no Update runs, so Core has no sets of groups and its settings file waits for one. CrowdSec needs none.
		{"no Update yet", withCrowdSec(url, "listsFirst"), nil, out, &fakeCore{updateState: pfblockerng.UpdateState{PendingApply: true}, listed: map[netip.Addr]pfblockerng.ListedAddress{netip.MustParseAddr("1.1.1.1"): {
			SetsUnknown: true, Sets: []pfblockerng.ListedSet{{Table: "crowdsec_v4", State: pfblockerng.SetHeld, Entry: "1.1.1.1"}}}}}, traffic.VerdictReject, "filter.crowdsecOutboundRst", "crowdsec"},
		{"IPv6", cfg, nil, request(traffic.ModeLive, "seg_lan", "tcp", "2001:db8:1::50", "2606:4700:4700::1111", 443), held("2606:4700:4700::1111", "crowdsec_v6"), traffic.VerdictReject, "filter.crowdsecOutboundRst", "crowdsec"},
		{"Core does not answer", withCrowdSec(url, "listsFirst"), nil, out, &fakeCore{updateErr: errors.New("refused")}, traffic.VerdictUnknown, "unknown.coreUnavailable", "crowdsec"},
		{"saved as it runs", cfg, cfg, saved, held("1.1.1.1", "crowdsec_v4"), traffic.VerdictReject, "filter.crowdsecOutboundRst", "crowdsec"},
		{"saved with another server", withCrowdSec(url, "listsFirst"), withCrowdSec("http://192.0.2.11:8080", "listsFirst"), saved, held("1.1.1.1"), traffic.VerdictUnknown, "unknown.savedDiffers", "crowdsec"},
		{"saved, and off where it runs", withCrowdSec(url, "listsFirst"), pfbConfig("listsFirst", nil), saved, held("1.1.1.1"), traffic.VerdictUnknown, "unknown.savedDiffers", "crowdsec"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := sim(t, tc.cfg, tc.req, func(in *traffic.Input) {
				in.Core = tc.core
				if tc.live != nil {
					in.LiveDeclaration = mustJSON(t, tc.live)
				}
				if tc.name == "saved as it runs" {
					in.ComparePfbSets = unchanged("pfB_Trusted_v4", "crowdsec_v4", "crowdsec_v6")
				}
			})
			step := findStep(r, traffic.StageFilter)
			if r.Verdict != tc.verdict || step == nil || step.Code != tc.code || step.Ref == nil || step.Ref.ID != tc.by {
				t.Errorf("%s, %+v\nwant %s, %s by %s", r.Verdict, step, tc.verdict, tc.code, tc.by)
			}
			if tc.by == "crowdsec" && step != nil && step.Ref != nil && step.Ref.Collection != "pfblockerng.crowdsec" {
				t.Errorf("decided by %+v", step.Ref)
			}
		})
	}
}
