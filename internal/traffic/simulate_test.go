package traffic_test

import (
	"encoding/json"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/andaru-project/andaru/internal/generation"
	"github.com/andaru-project/andaru/internal/host"
	"github.com/andaru-project/andaru/internal/render"
	"github.com/andaru-project/andaru/internal/traffic"
)

func intPtr(v int) *int { return &v }

func mustJSON(t *testing.T, v any) json.RawMessage {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	return b
}

func cloneMap(t *testing.T, m map[string]any) map[string]any {
	t.Helper()
	b := mustJSON(t, m)
	var out map[string]any
	if err := json.Unmarshal(b, &out); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	return out
}

func baseConfig() map[string]any {
	return map[string]any{
		"links": []any{
			map[string]any{"id": "lnk_wan", "name": "WAN port", "kind": "ethernet", "mtu": 1500, "enabled": true, "permanentMac": "52:54:00:aa:bb:01"},
			map[string]any{"id": "lnk_lan", "name": "LAN port", "kind": "ethernet", "mtu": 1500, "enabled": true, "permanentMac": "52:54:00:aa:bb:02"},
			map[string]any{"id": "lnk_dmz", "name": "DMZ port", "kind": "ethernet", "mtu": 1500, "enabled": true, "permanentMac": "52:54:00:aa:bb:03"},
		},
		"segments": []any{
			map[string]any{
				"id": "seg_wan", "name": "WAN", "link": "lnk_wan", "zone": "zon_wan",
				"addressing": map[string]any{
					"ipv4": map[string]any{"mode": "static", "addresses": []string{"203.0.113.2/24"}, "gateway": "203.0.113.1"},
					"ipv6": map[string]any{"mode": "static", "addresses": []string{"2001:db8:1::2/64"}, "gateway": "2001:db8:1::1"},
				},
			},
			map[string]any{
				"id": "seg_lan", "name": "LAN", "link": "lnk_lan", "zone": "zon_lan",
				"addressing": map[string]any{
					"ipv4": map[string]any{"mode": "static", "addresses": []string{"192.168.1.1/24"}},
					"ipv6": map[string]any{"mode": "static", "addresses": []string{"fd00:1::1/64"}},
				},
			},
			map[string]any{
				"id": "seg_dmz", "name": "DMZ", "link": "lnk_dmz", "zone": "zon_dmz",
				"addressing": map[string]any{
					"ipv4": map[string]any{"mode": "static", "addresses": []string{"10.20.0.1/24"}},
					"ipv6": map[string]any{"mode": "none"},
				},
			},
		},
		"zones": []any{
			map[string]any{"id": "zon_wan", "name": "WAN", "color": "red"},
			map[string]any{"id": "zon_lan", "name": "LAN", "color": "green"},
			map[string]any{"id": "zon_dmz", "name": "DMZ", "color": "violet"},
		},
		"management": map[string]any{
			"segment":        "seg_lan",
			"allowedSources": []string{"adr_admin"},
			"ssh":            map[string]any{"enabled": true, "port": 22, "passwords": false},
		},
		"dhcp":             []any{map[string]any{"id": "dhp_lan", "name": "LAN DHCP", "segment": "seg_lan"}},
		"dhcp6":            []any{map[string]any{"id": "dh6_lan", "name": "LAN DHCPv6", "segment": "seg_lan"}},
		"virtualAddresses": []any{map[string]any{"id": "vip_dns", "name": "DNS VIP", "address": "172.16.53.53"}},
		"aliases": map[string]any{
			"addresses": []any{
				map[string]any{"id": "adr_admin", "name": "Admin workstation", "kind": "host", "address": "192.168.1.10"},
				map[string]any{"id": "adr_blocked", "name": "Blocked subnet", "kind": "network", "prefix": "198.51.100.0/24"},
				map[string]any{"id": "adr_range", "name": "Server range", "kind": "range", "first": "10.20.0.10", "last": "10.20.0.20"},
				map[string]any{"id": "adr_group", "name": "Combined", "kind": "group", "members": []string{"adr_admin", "adr_blocked"}},
			},
			"ports": []any{
				map[string]any{"id": "svc_https", "name": "HTTPS", "protocol": "tcp", "ports": []string{"443"}},
				map[string]any{"id": "svc_dns", "name": "DNS", "protocol": "udp", "ports": []string{"53"}},
				map[string]any{"id": "svc_ping", "name": "ICMP Echo", "protocol": "icmp", "types": []string{"echo-request"}},
				map[string]any{"id": "svc_web", "name": "Web group", "protocol": "group", "members": []string{"svc_https"}},
			},
		},
		"rules": []any{
			map[string]any{
				"id": "rul_block_tcp_https", "name": "Reject blocked HTTPS", "enabled": true, "action": "reject",
				"from":  map[string]any{"zones": []string{"zon_lan"}, "addresses": []string{}},
				"to":    map[string]any{"zones": []string{"zon_wan"}, "addresses": []string{"adr_blocked"}},
				"ports": []string{"svc_https"}, "log": true,
			},
			map[string]any{
				"id": "rul_block_bad", "name": "Reject bad net", "enabled": true, "action": "reject",
				"from":  map[string]any{"zones": []string{"zon_lan"}, "addresses": []string{}},
				"to":    map[string]any{"zones": []string{"zon_wan"}, "addresses": []string{"adr_blocked"}},
				"ports": []string{}, "log": false,
			},
			map[string]any{
				"id": "rul_lan_out", "name": "LAN outbound", "enabled": true, "action": "accept",
				"from":  map[string]any{"zones": []string{"zon_lan"}, "addresses": []string{}},
				"to":    map[string]any{"zones": []string{"zon_wan"}, "addresses": []string{}},
				"ports": []string{"svc_web"}, "log": false,
			},
			map[string]any{
				"id": "rul_lan_dmz", "name": "LAN to DMZ", "enabled": true, "action": "accept",
				"from":  map[string]any{"zones": []string{"zon_lan"}, "addresses": []string{}},
				"to":    map[string]any{"zones": []string{"zon_dmz"}, "addresses": []string{"adr_range"}},
				"ports": []string{}, "log": false,
			},
			map[string]any{
				"id": "rul_dns_vip", "name": "Allow LAN DNS", "enabled": true, "action": "accept",
				"from":  map[string]any{"zones": []string{"zon_lan"}, "addresses": []string{}},
				"to":    map[string]any{"zones": []string{"zon_firewall"}, "addresses": []string{}},
				"ports": []string{"svc_dns"}, "log": false,
			},
		},
		"nat": map[string]any{
			"outbound": map[string]any{"mode": "automatic"},
			"portForwards": []any{
				map[string]any{
					"id": "pfw_https", "name": "Web server", "enabled": true,
					"ingressZones": []string{"zon_wan"}, "protocol": "tcp",
					"from": []string{}, "to": map[string]any{"self": true},
					"ports": "443", "target": map[string]any{"address": "10.20.0.15"},
					"targetPort": 8443, "filterRule": "auto", "reflection": true,
				},
			},
			"oneToOne": []any{
				map[string]any{
					"id": "oto_skip", "name": "Exclude host", "enabled": true,
					"zone": "zon_wan", "internal": "10.20.0.50/32", "destination": []string{}, "noBinat": true,
				},
				map[string]any{
					"id": "oto_dmz", "name": "DMZ 1:1", "enabled": true,
					"zone": "zon_wan", "external": "203.0.113.64/28", "internal": "10.20.0.48/28", "destination": []string{},
				},
			},
		},
	}
}

func sim(t *testing.T, cfg map[string]any, req traffic.Request, inOpts ...func(*traffic.Input)) traffic.Response {
	t.Helper()
	in := traffic.Input{Declaration: mustJSON(t, cfg), SuggestChanges: true}
	for _, fn := range inOpts {
		fn(&in)
	}
	res, err := traffic.Simulate(t.Context(), in, req)
	if err != nil {
		t.Fatalf("Simulate(%+v): %v", req, err)
	}
	return res
}

func findStep(res traffic.Response, stage traffic.StepStage) *traffic.Step {
	for i := range res.Steps {
		if res.Steps[i].Stage == stage {
			return &res.Steps[i]
		}
	}
	return nil
}

func hasWarning(res traffic.Response, code string) bool {
	return slices.ContainsFunc(res.Warnings, func(w traffic.Note) bool { return w.Code == code })
}

func TestValidation(t *testing.T) {
	decl := mustJSON(t, baseConfig())
	check := func(name string, req traffic.Request, wantField, wantCode string) {
		t.Helper()
		_, err := traffic.Simulate(t.Context(), traffic.Input{Declaration: decl}, req)
		var ve *traffic.ValidationError
		if !errors.As(err, &ve) {
			t.Fatalf("%s: expected ValidationError, got %v", name, err)
		}
		found := false
		for _, is := range ve.Issues {
			if is.Field == wantField && is.Code == traffic.ValidationCode(wantCode) {
				found = true
			}
		}
		if !found {
			t.Fatalf("%s: expected (%s, %s) in %+v", name, wantField, wantCode, ve.Issues)
		}
	}

	check("family mismatch", traffic.Request{IngressSegmentID: "seg_lan", Protocol: traffic.ProtoTCP, SrcIP: "192.168.1.50", Destination: "2001:db8::1", DstPort: intPtr(443)}, "destination", "family")
	check("icmpv6 with ipv4", traffic.Request{IngressSegmentID: "seg_lan", Protocol: traffic.ProtoICMPv6, SrcIP: "192.168.1.50", Destination: "1.1.1.1"}, "protocol", "icmpv6")
	check("icmp with ipv6", traffic.Request{IngressSegmentID: "seg_lan", Protocol: traffic.ProtoICMP, SrcIP: "fd00:1::50", Destination: "2001:db8::1"}, "protocol", "icmp")
	check("port out of bounds", traffic.Request{IngressSegmentID: "seg_lan", Protocol: traffic.ProtoTCP, SrcIP: "192.168.1.50", Destination: "1.1.1.1", DstPort: intPtr(70000)}, "dstPort", "dstPort")
	check("ipv4-mapped ipv6 rejected", traffic.Request{IngressSegmentID: "seg_lan", Protocol: traffic.ProtoTCP, SrcIP: "::ffff:1.2.3.4", Destination: "1.1.1.1", DstPort: intPtr(443)}, "srcIp", "srcIp")
	check("cidr rejected as destination", traffic.Request{IngressSegmentID: "seg_lan", Protocol: traffic.ProtoTCP, SrcIP: "192.168.1.50", Destination: "1.1.1.0/24", DstPort: intPtr(443)}, "destination", "destination")
	check("missing segment", traffic.Request{IngressSegmentID: "seg_missing", Protocol: traffic.ProtoTCP, SrcIP: "192.168.1.50", Destination: "1.1.1.1", DstPort: intPtr(443)}, "ingressSegmentId", "ingress")
}

func TestAllowedLanToWanMasquerade(t *testing.T) {
	res := sim(t, baseConfig(), traffic.Request{
		IngressSegmentID: "seg_lan", Protocol: traffic.ProtoTCP,
		SrcIP: "192.168.1.50", SrcPort: intPtr(54321), Destination: "1.1.1.1", DstPort: intPtr(443),
	})
	if res.Verdict != traffic.VerdictAccept || res.Chain != traffic.ChainForward {
		t.Fatalf("verdict=%s chain=%s", res.Verdict, res.Chain)
	}
	if res.DecidedBy == nil || res.DecidedBy.Collection != "rules" || res.DecidedBy.ID != "rul_lan_out" || res.DecidedBy.Number != 3 {
		t.Fatalf("decidedBy = %+v", res.DecidedBy)
	}
	if res.FinalTuple != "TCP 203.0.113.2:54321 → 1.1.1.1:443" {
		t.Fatalf("finalTuple = %q", res.FinalTuple)
	}
	wantStages := []traffic.StepStage{traffic.StageIngress, traffic.StagePrerouting, traffic.StageRouting, traffic.StageFilter, traffic.StagePostrouting, traffic.StageVerdict}
	var gotStages []traffic.StepStage
	for _, s := range res.Steps {
		gotStages = append(gotStages, s.Stage)
	}
	if !slices.Equal(gotStages, wantStages) {
		t.Fatalf("stages = %v, want %v", gotStages, wantStages)
	}
}

func TestDefaultRulesAndManagementSources(t *testing.T) {
	cfg := baseConfig()
	cfg["rules"] = []any{
		map[string]any{"id": "rul_fw", "name": "Allow LAN to this firewall", "enabled": true, "action": "accept", "from": map[string]any{"zones": []string{"zon_lan"}, "addresses": []string{}}, "to": map[string]any{"zones": []string{"zon_firewall"}, "addresses": []string{}}, "ports": []string{}, "log": false},
		map[string]any{"id": "rul_any", "name": "Allow LAN to any network", "enabled": true, "action": "accept", "from": map[string]any{"zones": []string{"zon_lan"}, "addresses": []string{}}, "to": map[string]any{"zones": []string{}, "addresses": []string{}}, "ports": []string{}, "log": false},
	}

	dns := sim(t, cfg, traffic.Request{IngressSegmentID: "seg_lan", Protocol: traffic.ProtoUDP, SrcIP: "192.168.1.50", Destination: "192.168.1.1", DstPort: intPtr(53)})
	if dns.Chain != traffic.ChainInput || dns.DecidedBy == nil || dns.DecidedBy.ID != "rul_fw" {
		t.Fatalf("dns: chain=%s decidedBy=%+v", dns.Chain, dns.DecidedBy)
	}
	out := sim(t, cfg, traffic.Request{IngressSegmentID: "seg_lan", Protocol: traffic.ProtoTCP, SrcIP: "192.168.1.50", SrcPort: intPtr(54321), Destination: "1.1.1.1", DstPort: intPtr(443)})
	if out.DecidedBy == nil || out.DecidedBy.ID != "rul_any" || out.FinalTuple != "TCP 203.0.113.2:54321 → 1.1.1.1:443" {
		t.Fatalf("out: %+v", out)
	}
	ssh := sim(t, cfg, traffic.Request{IngressSegmentID: "seg_lan", Protocol: traffic.ProtoTCP, SrcIP: "192.168.1.50", Destination: "192.168.1.1", DstPort: intPtr(22)})
	if ssh.Verdict != traffic.VerdictDrop || ssh.DecidedBy == nil || ssh.DecidedBy.Collection != "management" {
		t.Fatalf("ssh: %+v", ssh)
	}
	admin := sim(t, cfg, traffic.Request{IngressSegmentID: "seg_lan", Protocol: traffic.ProtoTCP, SrcIP: "192.168.1.10", Destination: "192.168.1.1", DstPort: intPtr(22)})
	if admin.Verdict != traffic.VerdictAccept {
		t.Fatalf("admin: %+v", admin)
	}
}

func TestRejectTcpResetVsPlainReject(t *testing.T) {
	rst := sim(t, baseConfig(), traffic.Request{IngressSegmentID: "seg_lan", Protocol: traffic.ProtoTCP, SrcIP: "192.168.1.50", Destination: "198.51.100.25", DstPort: intPtr(443)})
	if rst.Verdict != traffic.VerdictReject || rst.VerdictCode != "label.rejectedRst" || rst.DecidedBy == nil || rst.DecidedBy.ID != "rul_block_tcp_https" {
		t.Fatalf("rst: %+v", rst)
	}
	if findStep(rst, traffic.StagePostrouting) != nil {
		t.Fatal("rejected packet must not have postrouting step")
	}

	plain := sim(t, baseConfig(), traffic.Request{IngressSegmentID: "seg_lan", Protocol: traffic.ProtoTCP, SrcIP: "192.168.1.50", Destination: "198.51.100.25", DstPort: intPtr(80)})
	if plain.Verdict != traffic.VerdictReject || plain.VerdictCode != "label.rejected" || plain.DecidedBy == nil || plain.DecidedBy.ID != "rul_block_bad" {
		t.Fatalf("plain: %+v", plain)
	}
}

func TestPortForwardDnatReflectionHairpin(t *testing.T) {
	wanHit := sim(t, baseConfig(), traffic.Request{IngressSegmentID: "seg_wan", Protocol: traffic.ProtoTCP, SrcIP: "198.51.100.9", SrcPort: intPtr(40000), Destination: "203.0.113.2", DstPort: intPtr(443)})
	if wanHit.Verdict != traffic.VerdictAccept || wanHit.Chain != traffic.ChainForward || wanHit.FinalTuple != "TCP 198.51.100.9:40000 → 10.20.0.15:8443" {
		t.Fatalf("wanHit: %+v", wanHit)
	}
	if wanHit.DecidedBy == nil || wanHit.DecidedBy.Kind != "portForwardAuto" || wanHit.DecidedBy.ID != "pfw_https" {
		t.Fatalf("wanHit decidedBy: %+v", wanHit.DecidedBy)
	}

	reflected := sim(t, baseConfig(), traffic.Request{IngressSegmentID: "seg_lan", Protocol: traffic.ProtoTCP, SrcIP: "192.168.1.50", Destination: "203.0.113.2", DstPort: intPtr(443)})
	if reflected.Verdict != traffic.VerdictAccept || reflected.DecidedBy == nil || reflected.DecidedBy.ID != "rul_lan_dmz" || reflected.FinalTuple != "TCP 192.168.1.50 → 10.20.0.15:8443" {
		t.Fatalf("reflected: %+v", reflected)
	}

	cfg := baseConfig()
	cfg["rules"] = append(cfg["rules"].([]any), map[string]any{
		"id": "rul_dmz_self", "name": "DMZ hairpin", "enabled": true, "action": "accept",
		"from":  map[string]any{"zones": []string{"zon_dmz"}, "addresses": []string{}},
		"to":    map[string]any{"zones": []string{"zon_dmz"}, "addresses": []string{}},
		"ports": []string{}, "log": false,
	})
	hairpin := sim(t, cfg, traffic.Request{IngressSegmentID: "seg_dmz", Protocol: traffic.ProtoTCP, SrcIP: "10.20.0.99", Destination: "203.0.113.2", DstPort: intPtr(443)})
	if hairpin.Verdict != traffic.VerdictAccept || hairpin.FinalTuple != "TCP 10.20.0.1 → 10.20.0.15:8443" {
		t.Fatalf("hairpin: %+v", hairpin)
	}
	post := findStep(hairpin, traffic.StagePostrouting)
	if post == nil || post.Ref == nil || post.Ref.Collection != "nat.reflection" {
		t.Fatalf("hairpin postrouting: %+v", post)
	}
}

func TestNoRedirectTargetSelfAndOneToOne(t *testing.T) {
	cfg := baseConfig()
	cfg["nat"].(map[string]any)["portForwards"] = []any{
		map[string]any{
			"id": "pfw_bypass", "name": "Admin DNS bypass", "enabled": true,
			"ingressZones": []string{"zon_lan"}, "protocol": "udp",
			"from": []string{"adr_admin"}, "to": map[string]any{"self": true}, "toNegated": true,
			"ports": "53", "noRedirect": true,
		},
		map[string]any{
			"id": "pfw_dns_redir", "name": "Intercept DNS", "enabled": true,
			"ingressZones": []string{"zon_lan"}, "protocol": "udp",
			"from": []string{}, "to": map[string]any{"self": true}, "toNegated": true,
			"ports": "53", "target": map[string]any{"self": true}, "filterRule": "none",
		},
	}

	bypassed := sim(t, cfg, traffic.Request{IngressSegmentID: "seg_lan", Protocol: traffic.ProtoUDP, SrcIP: "192.168.1.10", Destination: "8.8.8.8", DstPort: intPtr(53)})
	pre := findStep(bypassed, traffic.StagePrerouting)
	if pre == nil || pre.Ref == nil || pre.Ref.ID != "pfw_bypass" || bypassed.FinalTuple != "UDP 192.168.1.10 → 8.8.8.8:53" {
		t.Fatalf("bypassed: pre=%+v final=%q", pre, bypassed.FinalTuple)
	}

	redirected := sim(t, cfg, traffic.Request{IngressSegmentID: "seg_lan", Protocol: traffic.ProtoUDP, SrcIP: "192.168.1.50", Destination: "8.8.8.8", DstPort: intPtr(53)})
	if redirected.Verdict != traffic.VerdictAccept || redirected.Chain != traffic.ChainInput || redirected.FinalTuple != "UDP 192.168.1.50 → 192.168.1.1:53" || redirected.DecidedBy == nil || redirected.DecidedBy.ID != "rul_dns_vip" {
		t.Fatalf("redirected: %+v", redirected)
	}

	cfg2 := baseConfig()
	cfg2["rules"] = append(cfg2["rules"].([]any),
		map[string]any{"id": "rul_dmz_out", "name": "DMZ outbound", "enabled": true, "action": "accept", "from": map[string]any{"zones": []string{"zon_dmz"}, "addresses": []string{}}, "to": map[string]any{"zones": []string{"zon_wan"}, "addresses": []string{}}, "ports": []string{}, "log": false},
		map[string]any{"id": "rul_wan_dmz", "name": "WAN to DMZ", "enabled": true, "action": "accept", "from": map[string]any{"zones": []string{"zon_wan"}, "addresses": []string{}}, "to": map[string]any{"zones": []string{"zon_dmz"}, "addresses": []string{}}, "ports": []string{}, "log": false},
	)
	inbound := sim(t, cfg2, traffic.Request{IngressSegmentID: "seg_wan", Protocol: traffic.ProtoTCP, SrcIP: "1.1.1.1", Destination: "203.0.113.68", DstPort: intPtr(80)})
	if inbound.Verdict != traffic.VerdictAccept || inbound.FinalTuple != "TCP 1.1.1.1 → 10.20.0.52:80" {
		t.Fatalf("inbound 1:1: %+v", inbound)
	}
	if p := findStep(inbound, traffic.StagePrerouting); p == nil || p.Ref == nil || p.Ref.ID != "oto_dmz" || p.Ref.Number != 2 {
		t.Fatalf("inbound 1:1 pre: %+v", p)
	}
	outMapped := sim(t, cfg2, traffic.Request{IngressSegmentID: "seg_dmz", Protocol: traffic.ProtoTCP, SrcIP: "10.20.0.52", Destination: "1.1.1.1", DstPort: intPtr(80)})
	if outMapped.FinalTuple != "TCP 203.0.113.68 → 1.1.1.1:80" {
		t.Fatalf("outbound 1:1: %q", outMapped.FinalTuple)
	}
	outExcl := sim(t, cfg2, traffic.Request{IngressSegmentID: "seg_dmz", Protocol: traffic.ProtoTCP, SrcIP: "10.20.0.50", Destination: "1.1.1.1", DstPort: intPtr(80)})
	if outExcl.FinalTuple != "TCP 203.0.113.2 → 1.1.1.1:80" {
		t.Fatalf("outbound excluded 1:1: %q", outExcl.FinalTuple)
	}
	if p := findStep(outExcl, traffic.StagePostrouting); p == nil || p.Ref == nil || p.Ref.Collection != "nat.outbound" {
		t.Fatalf("outbound excluded post: %+v", p)
	}
}

func TestVipsBroadcastMulticastAndFixedRules(t *testing.T) {
	dnsVip := sim(t, baseConfig(), traffic.Request{IngressSegmentID: "seg_lan", Protocol: traffic.ProtoUDP, SrcIP: "192.168.1.50", Destination: "172.16.53.53", DstPort: intPtr(53)})
	if dnsVip.Verdict != traffic.VerdictAccept || dnsVip.Chain != traffic.ChainInput {
		t.Fatalf("dnsVip: %+v", dnsVip)
	}
	rt := findStep(dnsVip, traffic.StageRouting)
	if rt == nil || !rt.IsFirewall || rt.Ref == nil || rt.Ref.Collection != "virtualAddresses" || rt.Ref.ID != "vip_dns" {
		t.Fatalf("dnsVip routing: %+v", rt)
	}

	dhcp4 := sim(t, baseConfig(), traffic.Request{IngressSegmentID: "seg_lan", Protocol: traffic.ProtoUDP, SrcIP: "0.0.0.0", SrcPort: intPtr(68), Destination: "255.255.255.255", DstPort: intPtr(67)})
	if dhcp4.Verdict != traffic.VerdictAccept || dhcp4.DecidedBy == nil || dhcp4.DecidedBy.Kind != "dhcp4" {
		t.Fatalf("dhcp4: %+v", dhcp4)
	}

	dhcp6 := sim(t, baseConfig(), traffic.Request{IngressSegmentID: "seg_lan", Protocol: traffic.ProtoUDP, SrcIP: "fe80::1234", SrcPort: intPtr(546), Destination: "ff02::1:2", DstPort: intPtr(547)})
	if dhcp6.Verdict != traffic.VerdictAccept || dhcp6.DecidedBy == nil || dhcp6.DecidedBy.Kind != "dhcp6" {
		t.Fatalf("dhcp6: %+v", dhcp6)
	}

	ndp := sim(t, baseConfig(), traffic.Request{IngressSegmentID: "seg_lan", Protocol: traffic.ProtoICMPv6, SrcIP: "fe80::1234", Destination: "ff02::2", ICMPType: "nd-router-solicit"})
	if ndp.Verdict != traffic.VerdictAccept || ndp.DecidedBy == nil || ndp.DecidedBy.Collection != "fixed" {
		t.Fatalf("ndp: %+v", ndp)
	}

	for _, port := range []int{22, 8443} {
		okRes := sim(t, baseConfig(), traffic.Request{IngressSegmentID: "seg_lan", Protocol: traffic.ProtoTCP, SrcIP: "192.168.1.10", Destination: "192.168.1.1", DstPort: intPtr(port)})
		if okRes.Verdict != traffic.VerdictAccept || okRes.DecidedBy == nil || okRes.DecidedBy.Collection != "management" {
			t.Fatalf("mgmt allow port %d: %+v", port, okRes)
		}
		denyRes := sim(t, baseConfig(), traffic.Request{IngressSegmentID: "seg_lan", Protocol: traffic.ProtoTCP, SrcIP: "192.168.1.99", Destination: "192.168.1.1", DstPort: intPtr(port)})
		if denyRes.Verdict != traffic.VerdictDrop || denyRes.DecidedBy == nil || denyRes.DecidedBy.Collection != "management" {
			t.Fatalf("mgmt deny port %d: %+v", port, denyRes)
		}
	}
}

func TestLiveDynamicAddressesAndDisabledManagement(t *testing.T) {
	dynWan := baseConfig()
	dynWan["segments"].([]any)[0].(map[string]any)["addressing"] = map[string]any{
		"ipv4": map[string]any{"mode": "dhcp"},
		"ipv6": map[string]any{"mode": "none"},
	}
	liveLinks := []host.LinkStatus{{
		IfIndex: 2, Name: "enp1s0", LinkType: "ether", MTU: 1500, OperState: "UP",
		PermanentAddress: "52:54:00:AA:BB:01",
		Addresses:        []host.AddressStatus{{Family: "ipv4", Address: "198.51.100.77", PrefixLength: 24, Scope: "global"}},
	}}
	dynOut := sim(t, dynWan, traffic.Request{IngressSegmentID: "seg_lan", Protocol: traffic.ProtoTCP, SrcIP: "192.168.1.50", Destination: "1.1.1.1", DstPort: intPtr(443)},
		func(in *traffic.Input) {
			in.LiveLinks = liveLinks
			in.SavedDiffersFromLive = true
		},
	)
	if dynOut.Verdict != traffic.VerdictAccept || dynOut.FinalTuple != "TCP 198.51.100.77 → 1.1.1.1:443" || !hasWarning(dynOut, "warning.liveDynamic") {
		t.Fatalf("dynOut: %+v", dynOut)
	}

	disabledMgmt := baseConfig()
	disabledMgmt["links"].([]any)[1].(map[string]any)["enabled"] = false
	unfiltered := sim(t, disabledMgmt, traffic.Request{IngressSegmentID: "seg_dmz", Protocol: traffic.ProtoTCP, SrcIP: "10.20.0.10", Destination: "1.1.1.1", DstPort: intPtr(80)})
	if unfiltered.Verdict != traffic.VerdictDrop || !hasWarning(unfiltered, "warning.noManagement") {
		t.Fatalf("unfiltered: %+v", unfiltered)
	}

	noV6 := sim(t, dynWan, traffic.Request{IngressSegmentID: "seg_lan", Protocol: traffic.ProtoICMPv6, SrcIP: "fd00:1::50", Destination: "2606:4700:4700::1111", ICMPType: "echo-request"})
	if noV6.Verdict != traffic.VerdictNoRoute || noV6.Chain != traffic.ChainNone {
		t.Fatalf("noV6: %+v", noV6)
	}
}

func TestEdgeCasesDisabledLinkLocalRedirectsHairpinDHCP6PD(t *testing.T) {
	// 1. Disabled ingress link drops at ingress.
	disIng := baseConfig()
	disIng["links"].([]any)[2].(map[string]any)["enabled"] = false
	rDis := sim(t, disIng, traffic.Request{IngressSegmentID: "seg_dmz", Protocol: traffic.ProtoTCP, SrcIP: "10.20.0.10", Destination: "1.1.1.1", DstPort: intPtr(443)})
	if rDis.Verdict != traffic.VerdictDrop || rDis.VerdictCode != "label.interfaceDisabled" || !hasWarning(rDis, "warning.ingressDisabled") {
		t.Fatalf("disabled ingress: %+v", rDis)
	}

	// 2. MAC mismatch on dynamic WAN produces dynamicUplink warning + dynamic masquerade note.
	dynWan := baseConfig()
	dynWan["segments"].([]any)[0].(map[string]any)["addressing"] = map[string]any{
		"ipv4": map[string]any{"mode": "dhcp"},
		"ipv6": map[string]any{"mode": "none"},
	}
	mismatch := sim(t, dynWan, traffic.Request{IngressSegmentID: "seg_lan", Protocol: traffic.ProtoTCP, SrcIP: "192.168.1.50", Destination: "1.1.1.1", DstPort: intPtr(443)},
		func(in *traffic.Input) {
			in.LiveLinks = []host.LinkStatus{{IfIndex: 2, Name: "enp1s0", LinkType: "ether", PermanentAddress: "52:54:00:ff:ff:ff", Addresses: []host.AddressStatus{{Family: "ipv4", Address: "198.51.100.88", PrefixLength: 24, Scope: "global"}}}}
		},
	)
	if !hasWarning(mismatch, "warning.dynamicUplink") || mismatch.FinalNote == nil || mismatch.FinalNote.Code != "postrouting.note" {
		t.Fatalf("mac mismatch: warnings=%+v finalNote=%+v", mismatch.Warnings, mismatch.FinalNote)
	}

	// 3. Link-local scoping: cross-link and other-segment fe80::1 are no_route.
	withDmzLL := baseConfig()
	withDmzLL["segments"].([]any)[2].(map[string]any)["addressing"].(map[string]any)["ipv6"] = map[string]any{"mode": "static", "addresses": []string{"fe80::1/64"}}
	if r := sim(t, withDmzLL, traffic.Request{IngressSegmentID: "seg_lan", Protocol: traffic.ProtoICMPv6, SrcIP: "fe80::1234", Destination: "2001:db8:1::99", ICMPType: "echo-request"}); r.Verdict != traffic.VerdictNoRoute {
		t.Fatalf("cross-link LL: %+v", r)
	}
	if r := sim(t, withDmzLL, traffic.Request{IngressSegmentID: "seg_lan", Protocol: traffic.ProtoICMPv6, SrcIP: "fe80::1234", Destination: "fe80::1", ICMPType: "echo-request"}); r.Verdict != traffic.VerdictNoRoute {
		t.Fatalf("other-seg LL: %+v", r)
	}

	// 4. IPv4 target.self redirect drops on IPv4-less ingress.
	v4Less := baseConfig()
	v4Less["segments"].([]any)[2].(map[string]any)["addressing"] = map[string]any{"ipv4": map[string]any{"mode": "none"}, "ipv6": map[string]any{"mode": "none"}}
	v4Less["nat"].(map[string]any)["portForwards"] = []any{map[string]any{
		"id": "pfw_redir", "name": "DNS redirect", "enabled": true, "ingressZones": []string{"zon_dmz"},
		"protocol": "udp", "from": []string{}, "to": map[string]any{"self": true}, "toNegated": true,
		"ports": "53", "target": map[string]any{"self": true}, "filterRule": "auto",
	}}
	dropV4 := sim(t, v4Less, traffic.Request{IngressSegmentID: "seg_dmz", Protocol: traffic.ProtoUDP, SrcIP: "10.20.0.10", Destination: "8.8.8.8", DstPort: intPtr(53)})
	if dropV4.Verdict != traffic.VerdictDrop || findStep(dropV4, traffic.StagePrerouting).Code != "prerouting.redirectDropped" {
		t.Fatalf("ipv4-less redirect: %+v", dropV4)
	}

	// 5. Dual-subnet DMZ hairpin picks translated destination's connected route prefix (10.30.0.1).
	dualDmz := baseConfig()
	dualDmz["segments"].([]any)[2].(map[string]any)["addressing"] = map[string]any{"ipv4": map[string]any{"mode": "static", "addresses": []string{"10.20.0.1/24", "10.30.0.1/24"}}, "ipv6": map[string]any{"mode": "none"}}
	dualDmz["rules"] = append(dualDmz["rules"].([]any), map[string]any{
		"id": "rul_dmz_any", "name": "DMZ hairpin", "enabled": true, "action": "accept",
		"from":  map[string]any{"zones": []string{"zon_dmz"}, "addresses": []string{}},
		"to":    map[string]any{"zones": []string{"zon_dmz"}, "addresses": []string{}},
		"ports": []string{}, "log": false,
	})
	dualDmz["nat"].(map[string]any)["portForwards"] = []any{map[string]any{
		"id": "pfw_dual", "name": "Web dual", "enabled": true, "ingressZones": []string{"zon_wan"},
		"protocol": "tcp", "from": []string{}, "to": map[string]any{"self": true},
		"ports": "443", "target": map[string]any{"address": "10.30.0.15"}, "filterRule": "auto", "reflection": true,
	}}
	dh := sim(t, dualDmz, traffic.Request{IngressSegmentID: "seg_dmz", Protocol: traffic.ProtoTCP, SrcIP: "10.20.0.99", Destination: "203.0.113.2", DstPort: intPtr(443)})
	if dh.Verdict != traffic.VerdictAccept || dh.FinalTuple != "TCP 10.30.0.1 → 10.30.0.15:443" {
		t.Fatalf("dual hairpin: %+v", dh)
	}

	// 6. Fully excluded reflected 1:1 does NOT enable table-wide hairpin reflection.
	exclRefl := baseConfig()
	exclRefl["rules"] = append(exclRefl["rules"].([]any), map[string]any{
		"id": "rul_dmz_any", "name": "DMZ any", "enabled": true, "action": "accept",
		"from":  map[string]any{"zones": []string{"zon_dmz"}, "addresses": []string{}},
		"to":    map[string]any{"zones": []string{"zon_dmz"}, "addresses": []string{}},
		"ports": []string{}, "log": false,
	})
	exclRefl["nat"] = map[string]any{
		"outbound": map[string]any{"mode": "automatic"},
		"portForwards": []any{map[string]any{
			"id": "pfw_dmz_noreflect", "name": "DMZ local DNAT", "enabled": true, "ingressZones": []string{"zon_dmz"},
			"protocol": "tcp", "from": []string{}, "to": map[string]any{"self": true},
			"ports": "443", "target": map[string]any{"address": "10.20.0.15"}, "filterRule": "auto", "reflection": false,
		}},
		"oneToOne": []any{
			map[string]any{"id": "oto_excl", "name": "Exclude range", "enabled": true, "zone": "zon_wan", "internal": "10.20.0.48/28", "destination": []string{}, "noBinat": true},
			map[string]any{"id": "oto_refl", "name": "Excluded reflected", "enabled": true, "zone": "zon_wan", "external": "203.0.113.50/32", "internal": "10.20.0.50/32", "destination": []string{}, "reflection": true},
		},
	}
	noHp := sim(t, exclRefl, traffic.Request{IngressSegmentID: "seg_dmz", Protocol: traffic.ProtoTCP, SrcIP: "10.20.0.99", Destination: "10.20.0.1", DstPort: intPtr(443)})
	if noHp.FinalTuple != "TCP 10.20.0.99 → 10.20.0.15:443" {
		t.Fatalf("excluded reflection hairpin: %q", noHp.FinalTuple)
	}

	// 7. Multi-subnet uplink masquerade picks gateway-matched prefix vs connected prefix.
	multiWan := baseConfig()
	multiWan["segments"].([]any)[0].(map[string]any)["addressing"] = map[string]any{
		"ipv4": map[string]any{"mode": "static", "addresses": []string{"10.0.0.2/24", "203.0.113.2/24"}, "gateway": "203.0.113.1"},
		"ipv6": map[string]any{"mode": "none"},
	}
	if r := sim(t, multiWan, traffic.Request{IngressSegmentID: "seg_lan", Protocol: traffic.ProtoTCP, SrcIP: "10.10.0.50", Destination: "8.8.8.8", DstPort: intPtr(443)}); r.FinalTuple != "TCP 203.0.113.2 → 8.8.8.8:443" {
		t.Fatalf("viaGw: %q", r.FinalTuple)
	}
	if r := sim(t, multiWan, traffic.Request{IngressSegmentID: "seg_lan", Protocol: traffic.ProtoTCP, SrcIP: "10.10.0.50", Destination: "10.0.0.50", DstPort: intPtr(443)}); r.FinalTuple != "TCP 10.0.0.2 → 10.0.0.50:443" {
		t.Fatalf("viaConnected: %q", r.FinalTuple)
	}

	// 8. Without management, forward drops and input passes with warn.
	noMgmt := baseConfig()
	delete(noMgmt, "management")
	if r := sim(t, noMgmt, traffic.Request{IngressSegmentID: "seg_lan", Protocol: traffic.ProtoTCP, SrcIP: "192.168.1.50", Destination: "10.20.0.15", DstPort: intPtr(443)}); r.Verdict != traffic.VerdictDrop || findStep(r, traffic.StageFilter).Code != "filter.noManagementForward" {
		t.Fatalf("noMgmt forward: %+v", r)
	}
	if r := sim(t, noMgmt, traffic.Request{IngressSegmentID: "seg_lan", Protocol: traffic.ProtoTCP, SrcIP: "192.168.1.50", Destination: "192.168.1.1", DstPort: intPtr(443)}); r.Verdict != traffic.VerdictAccept || findStep(r, traffic.StageFilter).Status != traffic.StatusWarn {
		t.Fatalf("noMgmt input: %+v", r)
	}

	// 9. Static DHCPv6 PD pool unreachable + active PD lease + connected /64 beating /56 pool.
	pdCfg := baseConfig()
	pdCfg["segments"].([]any)[0].(map[string]any)["addressing"].(map[string]any)["ipv6"] = map[string]any{"mode": "static", "addresses": []string{"2001:db8:1::2/64"}, "gateway": "2001:db8:1::1"}
	pdCfg["segments"].([]any)[1].(map[string]any)["addressing"].(map[string]any)["ipv6"] = map[string]any{"mode": "static", "addresses": []string{"2001:db8:100::1/64"}}
	pdCfg["dhcp6"] = []any{map[string]any{"id": "dh6_lan", "name": "LAN PD", "segment": "seg_lan", "prefixDelegation": map[string]any{"prefix": "2001:db8:100::/56", "delegatedLength": 60}}}

	unleasedNoData := sim(t, pdCfg, traffic.Request{IngressSegmentID: "seg_lan", Protocol: traffic.ProtoTCP, SrcIP: "2001:db8:100::50", Destination: "2001:db8:100:20::99", DstPort: intPtr(443)})
	if unleasedNoData.Verdict != traffic.VerdictNoRoute || unleasedNoData.DecidedBy == nil || unleasedNoData.DecidedBy.Kind != "dhcp6Pool" || !hasWarning(unleasedNoData, "warning.leasesUnavailable") {
		t.Fatalf("unleasedNoData: %+v", unleasedNoData)
	}

	pdAllow := cloneMap(t, pdCfg)
	pdAllow["rules"] = append(pdAllow["rules"].([]any), map[string]any{
		"id": "rul_wan_lan6", "name": "Allow WAN to LAN PD", "enabled": true, "action": "accept",
		"from":  map[string]any{"zones": []string{"zon_wan"}, "addresses": []string{}},
		"to":    map[string]any{"zones": []string{"zon_lan"}, "addresses": []string{}},
		"ports": []string{"svc_https"}, "log": false,
	})
	leasedPd := sim(t, pdAllow, traffic.Request{IngressSegmentID: "seg_wan", Protocol: traffic.ProtoTCP, SrcIP: "2001:db8:1::99", Destination: "2001:db8:100:20::99", DstPort: intPtr(443)},
		func(in *traffic.Input) {
			in.Leases6Available = true
			in.LiveLeases6 = []generation.Lease6View{{Segment: "seg_lan", Type: "prefix", Address: "2001:db8:100:20::/60", DUID: "00:01:00:01:aa:bb", Hostname: "lab-router", State: "active"}}
		},
	)
	if leasedPd.Verdict != traffic.VerdictAccept || leasedPd.Chain != traffic.ChainForward || !hasWarning(leasedPd, "warning.delegatedInferred") || findStep(leasedPd, traffic.StageRouting).Code != "routing.delegatedHost" {
		t.Fatalf("leasedPd: %+v", leasedPd)
	}

	unleasedWithData := sim(t, pdCfg, traffic.Request{IngressSegmentID: "seg_lan", Protocol: traffic.ProtoTCP, SrcIP: "2001:db8:100::50", Destination: "2001:db8:100:30::99", DstPort: intPtr(443)},
		func(in *traffic.Input) { in.Leases6Available = true },
	)
	if unleasedWithData.Verdict != traffic.VerdictNoRoute || hasWarning(unleasedWithData, "warning.leasesUnavailable") {
		t.Fatalf("unleasedWithData: %+v", unleasedWithData)
	}

	connInside := sim(t, pdCfg, traffic.Request{IngressSegmentID: "seg_lan", Protocol: traffic.ProtoTCP, SrcIP: "2001:db8:100::50", Destination: "2001:db8:100::99", DstPort: intPtr(443)})
	if connInside.Chain != traffic.ChainForward || findStep(connInside, traffic.StageRouting).Code != "routing.connected" {
		t.Fatalf("connInside: %+v", connInside)
	}

	// 10. Dynamic PD pool + WAN held prefix unreachable + saved narrowed /62 + missing prefixes + renumbered lease.
	dynPd := baseConfig()
	dynPd["segments"].([]any)[0].(map[string]any)["addressing"].(map[string]any)["ipv6"] = map[string]any{"mode": "dhcp6", "requestPrefixLength": 56}
	dynPd["segments"].([]any)[1].(map[string]any)["addressing"].(map[string]any)["ipv6"] = map[string]any{"mode": "delegated", "from": "seg_wan", "subnetId": "0"}
	dynPd["dhcp6"] = []any{map[string]any{"id": "dh6_lan_dyn", "name": "LAN dynamic PD", "segment": "seg_lan", "prefixDelegation": map[string]any{"subnetId": "1", "length": 60, "delegatedLength": 64}}}
	pdLinks := []host.LinkStatus{
		{IfIndex: 1, Name: "enp1s0", LinkType: "ether", PermanentAddress: "52:54:00:aa:bb:01"},
		{IfIndex: 2, Name: "enp2s0", LinkType: "ether", PermanentAddress: "52:54:00:aa:bb:02", Addresses: []host.AddressStatus{{Family: "ipv6", Address: "2001:db8:aa00::1", PrefixLength: 64, Scope: "global"}}},
	}
	pdPrefixes := &generation.PrefixView{WANs: []generation.WANView{{Interface: "enp1s0", Current: &generation.HeldView{Prefix: "2001:db8:aa00::/56"}}}}

	if r := sim(t, dynPd, traffic.Request{IngressSegmentID: "seg_lan", Protocol: traffic.ProtoTCP, SrcIP: "2001:db8:aa00::50", Destination: "2001:db8:aa00:10::99", DstPort: intPtr(443)},
		func(in *traffic.Input) {
			in.LiveLinks, in.Leases6Available, in.LivePrefixes = pdLinks, true, pdPrefixes
		},
	); r.Verdict != traffic.VerdictNoRoute || r.DecidedBy == nil || r.DecidedBy.Kind != "dhcp6Pool" {
		t.Fatalf("dynUnleased: %+v", r)
	}
	if r := sim(t, dynPd, traffic.Request{IngressSegmentID: "seg_lan", Protocol: traffic.ProtoTCP, SrcIP: "2001:db8:aa00::50", Destination: "2001:db8:aa00:ff::10", DstPort: intPtr(443)},
		func(in *traffic.Input) {
			in.LiveLinks, in.Leases6Available, in.LivePrefixes = pdLinks, true, pdPrefixes
		},
	); r.Verdict != traffic.VerdictNoRoute || r.DecidedBy == nil || r.DecidedBy.Kind != "delegatedPrefix" {
		t.Fatalf("unusedWanDelegated: %+v", r)
	}

	narrowed := cloneMap(t, dynPd)
	narrowed["dhcp6"].([]any)[0].(map[string]any)["prefixDelegation"].(map[string]any)["length"] = 62
	if r := sim(t, narrowed, traffic.Request{IngressSegmentID: "seg_lan", Protocol: traffic.ProtoTCP, SrcIP: "2001:db8:aa00::50", Destination: "2001:db8:aa00:4::99", DstPort: intPtr(443)},
		func(in *traffic.Input) {
			in.LiveLinks, in.Leases6Available, in.LivePrefixes = pdLinks, true, pdPrefixes
		},
	); r.Verdict != traffic.VerdictNoRoute || findStep(r, traffic.StageRouting).Params["prefix"] != "2001:db8:aa00:4::/62" {
		t.Fatalf("dynNarrowed: %+v", r)
	}
	if r := sim(t, dynPd, traffic.Request{IngressSegmentID: "seg_lan", Protocol: traffic.ProtoTCP, SrcIP: "2001:db8:aa00::50", Destination: "2001:db8:aa00:10::99", DstPort: intPtr(443)},
		func(in *traffic.Input) { in.LiveLinks = pdLinks },
	); !hasWarning(r, "warning.poolsUnavailable") {
		t.Fatalf("dynNoPrefixes: %+v", r.Warnings)
	}

	renumCfg := cloneMap(t, dynPd)
	renumCfg["rules"] = append(renumCfg["rules"].([]any), map[string]any{
		"id": "rul_wan_lan_renum", "name": "Allow WAN to LAN", "enabled": true, "action": "accept",
		"from":  map[string]any{"zones": []string{"zon_wan"}, "addresses": []string{}},
		"to":    map[string]any{"zones": []string{"zon_lan"}, "addresses": []string{}},
		"ports": []string{"svc_https"}, "log": false,
	})
	if r := sim(t, renumCfg, traffic.Request{IngressSegmentID: "seg_wan", Protocol: traffic.ProtoTCP, SrcIP: "2001:db8:1::99", Destination: "2001:db8:aa00:10::99", DstPort: intPtr(443)},
		func(in *traffic.Input) {
			in.LiveLinks, in.Leases6Available = pdLinks, true
			in.LiveLeases6 = []generation.Lease6View{{Segment: "seg_lan", Type: "prefix", Address: "2001:db8:aa00:10::/64", Hostname: "downstream-rtr", State: "active"}}
			in.LivePrefixes = &generation.PrefixView{WANs: []generation.WANView{{Interface: "enp1s0", Current: &generation.HeldView{Prefix: "2001:db8:bb00::/56"}}}}
		},
	); r.Verdict != traffic.VerdictAccept || findStep(r, traffic.StageRouting).Params["prefix"] != "2001:db8:aa00:10::/64" {
		t.Fatalf("renumberedLease: %+v", r)
	}

	// 11. IPv6 target.self redirect drops on IPv6-less ingress.
	v6Less := baseConfig()
	v6Less["nat"].(map[string]any)["portForwards"] = []any{map[string]any{
		"id": "pfw_dns6_self", "name": "DNS6 intercept", "enabled": true, "family": "ipv6",
		"ingressZones": []string{"zon_dmz"}, "protocol": "udp", "from": []string{},
		"to": map[string]any{"self": true}, "toNegated": true, "ports": "53",
		"target": map[string]any{"self": true}, "filterRule": "auto",
	}}
	if r := sim(t, v6Less, traffic.Request{IngressSegmentID: "seg_dmz", Protocol: traffic.ProtoUDP, SrcIP: "2001:db8:2::10", Destination: "2606:4700:4700::1111", DstPort: intPtr(53)}); r.Verdict != traffic.VerdictDrop || findStep(r, traffic.StagePrerouting).Params["family"] != "IPv6" {
		t.Fatalf("ipv6-less redirect: %+v", r)
	}

	// 12. Live dummy interface sharing VLAN derived name does NOT supply VLAN lease.
	vlanCfg := baseConfig()
	vlanID := 100
	vlanCfg["links"] = append(vlanCfg["links"].([]any), map[string]any{
		"id": "lnk_112233445566", "name": "WAN VLAN", "kind": "vlan", "parent": "lnk_wan", "vlanId": vlanID, "mtu": 1500, "enabled": true,
	})
	vlanCfg["segments"].([]any)[0].(map[string]any)["link"] = "lnk_112233445566"
	vlanCfg["segments"].([]any)[0].(map[string]any)["addressing"] = map[string]any{"ipv4": map[string]any{"mode": "dhcp"}, "ipv6": map[string]any{"mode": "none"}}
	derivedVlan := render.KernelNames([]render.NamedLink{
		{ID: "lnk_wan", Kind: render.LinkEthernet, PermanentMAC: "52:54:00:aa:bb:01"},
		{ID: "lnk_112233445566", Kind: render.LinkVLAN, Parent: "lnk_wan", VLANID: &vlanID},
	})["lnk_112233445566"]
	dummyRes := sim(t, vlanCfg, traffic.Request{IngressSegmentID: "seg_lan", Protocol: traffic.ProtoTCP, SrcIP: "192.168.1.50", Destination: "1.1.1.1", DstPort: intPtr(443)},
		func(in *traffic.Input) {
			in.LiveLinks = []host.LinkStatus{{IfIndex: 9, Name: derivedVlan, Kind: "dummy", LinkType: "ether", Addresses: []host.AddressStatus{{Family: "ipv4", Address: "198.51.100.99", PrefixLength: 24, Scope: "global"}}}}
		},
	)
	if dummyRes.FinalTuple == "TCP 198.51.100.99 → 1.1.1.1:443" {
		t.Fatalf("dummy interface leaked into VLAN masquerade: %q", dummyRes.FinalTuple)
	}

	// 13. IPv6-only PPPoE WAN has no IPv4 default route.
	pppoe6 := baseConfig()
	pppoe6["links"] = append(pppoe6["links"].([]any), map[string]any{"id": "lnk_pppoe6", "name": "Fiber PPPoE", "kind": "pppoe", "parent": "lnk_wan", "mtu": 1492, "enabled": true})
	pppoe6["segments"].([]any)[0].(map[string]any)["link"] = "lnk_pppoe6"
	pppoe6["segments"].([]any)[0].(map[string]any)["addressing"] = map[string]any{"ipv4": map[string]any{"mode": "none"}, "ipv6": map[string]any{"mode": "dhcp6"}}
	if r := sim(t, pppoe6, traffic.Request{IngressSegmentID: "seg_lan", Protocol: traffic.ProtoTCP, SrcIP: "192.168.1.50", Destination: "1.1.1.1", DstPort: intPtr(443)}); r.Verdict != traffic.VerdictNoRoute {
		t.Fatalf("ipv6-only pppoe: %+v", r)
	}
}

func TestProxyArp(t *testing.T) {
	cfg := baseConfig()
	cfg["virtualAddresses"] = append(cfg["virtualAddresses"].([]any),
		map[string]any{"id": "vip_proxy_single", "name": "WAN extra 50", "kind": "proxyArp", "segment": "seg_wan", "address": "203.0.113.50"},
		map[string]any{"id": "vip_proxy_block", "name": "WAN extra /29", "kind": "proxyArp", "segment": "seg_wan", "address": "203.0.113.56/29"},
	)
	cfg["nat"].(map[string]any)["oneToOne"] = []any{
		map[string]any{"id": "oto_1", "name": "Server 1:1", "enabled": true, "zone": "zon_wan", "external": "203.0.113.50", "internal": "192.168.1.10", "destination": []string{}},
	}
	cfg["rules"] = append([]any{map[string]any{
		"id": "rul_allow_srv", "name": "Allow WAN to server", "enabled": true, "action": "accept",
		"from":  map[string]any{"zones": []string{"zon_wan"}, "addresses": []string{}},
		"to":    map[string]any{"zones": []string{"zon_lan"}, "addresses": []string{}},
		"ports": []string{}, "log": false,
	}}, cfg["rules"].([]any)...)

	if r := sim(t, cfg, traffic.Request{IngressSegmentID: "seg_wan", Protocol: traffic.ProtoTCP, SrcIP: "198.51.100.10", Destination: "203.0.113.50", DstPort: intPtr(443)}); r.Verdict != traffic.VerdictAccept || r.Chain != traffic.ChainForward || r.FinalTuple != "TCP 198.51.100.10 → 192.168.1.10:443" {
		t.Fatalf("translated proxyArp: %+v", r)
	}
	if r := sim(t, cfg, traffic.Request{IngressSegmentID: "seg_wan", Protocol: traffic.ProtoTCP, SrcIP: "198.51.100.10", Destination: "203.0.113.58", DstPort: intPtr(443)}); r.Verdict != traffic.VerdictNoRoute || r.DecidedBy == nil || r.DecidedBy.ID != "vip_proxy_block" {
		t.Fatalf("untranslated proxyArp: %+v", r)
	}

	// to.self does not match proxyArp; explicit alias does.
	withPF := cloneMap(t, cfg)
	aliases := withPF["aliases"].(map[string]any)
	aliases["addresses"] = append(aliases["addresses"].([]any), map[string]any{"id": "adr_proxy50", "name": "Proxy 50", "kind": "host", "address": "203.0.113.50"})
	withPF["nat"].(map[string]any)["oneToOne"] = []any{}
	withPF["nat"].(map[string]any)["portForwards"] = []any{
		map[string]any{"id": "pfw_self", "name": "Self only", "enabled": true, "family": "ipv4", "ingressZones": []string{"zon_wan"}, "protocol": "tcp", "from": []string{}, "to": map[string]any{"self": true}, "ports": "8080", "target": map[string]any{"address": "192.168.1.20"}},
		map[string]any{"id": "pfw_explicit", "name": "Explicit proxy IP", "enabled": true, "family": "ipv4", "ingressZones": []string{"zon_wan"}, "protocol": "tcp", "from": []string{}, "to": map[string]any{"address": "adr_proxy50"}, "ports": "8443", "target": map[string]any{"address": "192.168.1.20"}},
	}
	if r := sim(t, withPF, traffic.Request{IngressSegmentID: "seg_wan", Protocol: traffic.ProtoTCP, SrcIP: "198.51.100.10", Destination: "203.0.113.50", DstPort: intPtr(8080)}); r.Verdict != traffic.VerdictNoRoute || r.DecidedBy == nil || r.DecidedBy.ID != "vip_proxy_single" {
		t.Fatalf("selfMissed proxyArp: %+v", r)
	}
	if r := sim(t, withPF, traffic.Request{IngressSegmentID: "seg_wan", Protocol: traffic.ProtoTCP, SrcIP: "198.51.100.10", Destination: "203.0.113.50", DstPort: intPtr(8443)}); r.Verdict != traffic.VerdictAccept || r.FinalTuple != "TCP 198.51.100.10 → 192.168.1.20:8443" {
		t.Fatalf("explicitHit proxyArp: %+v", r)
	}

	// Disabled WAN link still drops proxyArp traffic.
	disWan := cloneMap(t, cfg)
	disWan["links"].([]any)[0].(map[string]any)["enabled"] = false
	if r := sim(t, disWan, traffic.Request{IngressSegmentID: "seg_lan", Protocol: traffic.ProtoTCP, SrcIP: "192.168.1.50", Destination: "203.0.113.58", DstPort: intPtr(443)}); r.Verdict != traffic.VerdictNoRoute || r.DecidedBy == nil || r.DecidedBy.ID != "vip_proxy_block" {
		t.Fatalf("disabledWan proxyArp: %+v", r)
	}

	// DNAT into proxyArp produces translated verdict code.
	dnatProxy := cloneMap(t, cfg)
	dnatProxy["nat"].(map[string]any)["oneToOne"] = []any{
		map[string]any{"id": "oto_bad", "name": "Bad 1:1 to proxy", "enabled": true, "zone": "zon_wan", "external": "203.0.113.50", "internal": "203.0.113.58", "destination": []string{}},
	}
	if r := sim(t, dnatProxy, traffic.Request{IngressSegmentID: "seg_wan", Protocol: traffic.ProtoTCP, SrcIP: "198.51.100.10", Destination: "203.0.113.50", DstPort: intPtr(443)}); r.Verdict != traffic.VerdictNoRoute || findStep(r, traffic.StageVerdict).Code != "verdict.proxyArpTranslated" {
		t.Fatalf("dnatToProxy: %+v", r)
	}
}

func TestRoutedBlocks(t *testing.T) {
	cfg := baseConfig()
	cfg["virtualAddresses"] = append(cfg["virtualAddresses"].([]any),
		map[string]any{"id": "vip_blk4", "name": "Routed v4 /29", "address": "198.51.100.0/29"},
		map[string]any{"id": "vip_blk6", "name": "Routed v6 /64", "address": "2001:db8:53::/64"},
	)
	cfg["aliases"].(map[string]any)["addresses"] = append(cfg["aliases"].(map[string]any)["addresses"].([]any),
		map[string]any{"id": "adr_blk4", "name": "Routed v4 alias", "kind": "network", "prefix": "198.51.100.0/29"},
	)
	cfg["nat"].(map[string]any)["portForwards"] = []any{
		map[string]any{"id": "pfw_to_blk", "name": "Forward into held block", "enabled": true, "family": "ipv4", "ingressZones": []string{"zon_wan"}, "protocol": "tcp", "from": []string{}, "to": map[string]any{"self": true}, "ports": "8443", "target": map[string]any{"address": "198.51.100.5"}, "targetPort": 443, "filterRule": "auto", "reflection": true},
		map[string]any{"id": "pfw_from_blk", "name": "Forward from held block alias", "enabled": true, "family": "ipv4", "ingressZones": []string{"zon_wan"}, "protocol": "tcp", "from": []string{}, "to": map[string]any{"address": "adr_blk4"}, "ports": "8080", "target": map[string]any{"address": "192.168.1.20"}, "reflection": true},
	}
	cfg["rules"] = append([]any{map[string]any{
		"id": "rul_in_wan", "name": "Allow WAN to firewall", "enabled": true, "action": "accept",
		"from":  map[string]any{"zones": []string{"zon_wan"}, "addresses": []string{}},
		"to":    map[string]any{"zones": []string{"zon_firewall"}, "addresses": []string{}},
		"ports": []string{}, "log": false,
	}}, cfg["rules"].([]any)...)

	for _, dst := range []string{"198.51.100.0", "198.51.100.5", "198.51.100.7"} {
		r := sim(t, cfg, traffic.Request{IngressSegmentID: "seg_wan", Protocol: traffic.ProtoICMP, SrcIP: "203.0.113.50", Destination: dst})
		if r.Verdict != traffic.VerdictAccept || r.Chain != traffic.ChainInput || findStep(r, traffic.StageRouting).Ref.ID != "vip_blk4" {
			t.Fatalf("direct v4 %s: %+v", dst, r)
		}
	}
	if r := sim(t, cfg, traffic.Request{IngressSegmentID: "seg_wan", Protocol: traffic.ProtoICMPv6, SrcIP: "2001:db8:99::1", Destination: "2001:db8:53::42"}); r.Verdict != traffic.VerdictAccept || r.Chain != traffic.ChainInput || findStep(r, traffic.StageRouting).Ref.ID != "vip_blk6" {
		t.Fatalf("direct v6: %+v", r)
	}

	noWanIn := cloneMap(t, cfg)
	noWanIn["rules"] = baseConfig()["rules"]
	if r := sim(t, noWanIn, traffic.Request{IngressSegmentID: "seg_wan", Protocol: traffic.ProtoTCP, SrcIP: "203.0.113.50", Destination: "198.51.100.3", DstPort: intPtr(8443)}); r.Verdict != traffic.VerdictAccept || r.Chain != traffic.ChainInput || r.FinalTuple != "TCP 203.0.113.50 → 198.51.100.5:443" || r.DecidedBy.Kind != "portForwardAuto" {
		t.Fatalf("forwardedToBlock: %+v", r)
	}

	// Internal reflection does NOT trigger for addresses inside a held block.
	if r := sim(t, cfg, traffic.Request{IngressSegmentID: "seg_lan", Protocol: traffic.ProtoTCP, SrcIP: "192.168.1.50", Destination: "198.51.100.3", DstPort: intPtr(8443)}); r.Chain != traffic.ChainInput || r.FinalTuple != "TCP 192.168.1.50 → 198.51.100.3:8443" {
		t.Fatalf("noReflectSelf: %+v", r)
	}
	if r := sim(t, cfg, traffic.Request{IngressSegmentID: "seg_lan", Protocol: traffic.ProtoTCP, SrcIP: "192.168.1.50", Destination: "198.51.100.3", DstPort: intPtr(8080)}); r.Chain != traffic.ChainInput || r.FinalTuple != "TCP 192.168.1.50 → 198.51.100.3:8080" {
		t.Fatalf("noReflectAlias: %+v", r)
	}

	negV6 := cloneMap(t, cfg)
	negV6["rules"] = baseConfig()["rules"]
	negV6["nat"].(map[string]any)["portForwards"] = []any{
		map[string]any{"id": "pfw_neg_self", "name": "Transparent proxy except self", "enabled": true, "family": "ipv4", "ingressZones": []string{"zon_lan"}, "protocol": "tcp", "from": []string{}, "to": map[string]any{"self": true}, "toNegated": true, "ports": "80", "target": map[string]any{"address": "192.168.1.20"}, "targetPort": 3128, "filterRule": "auto"},
		map[string]any{"id": "pfw_v6_blk", "name": "Forward v6 into held block", "enabled": true, "family": "ipv6", "ingressZones": []string{"zon_wan"}, "protocol": "tcp", "from": []string{}, "to": map[string]any{"self": true}, "ports": "8443", "target": map[string]any{"address": "2001:db8:53::99"}, "targetPort": 443, "filterRule": "auto"},
	}
	if r := sim(t, negV6, traffic.Request{IngressSegmentID: "seg_lan", Protocol: traffic.ProtoTCP, SrcIP: "192.168.1.50", Destination: "198.51.100.3", DstPort: intPtr(80)}); r.Chain != traffic.ChainInput || r.FinalTuple != "TCP 192.168.1.50 → 198.51.100.3:80" {
		t.Fatalf("negSkipped: %+v", r)
	}
	if r := sim(t, negV6, traffic.Request{IngressSegmentID: "seg_wan", Protocol: traffic.ProtoTCP, SrcIP: "2001:db8:99::1", Destination: "2001:db8:53::10", DstPort: intPtr(8443)}); r.Verdict != traffic.VerdictAccept || r.Chain != traffic.ChainInput || r.FinalTuple != "TCP 2001:db8:99::1 → [2001:db8:53::99]:443" || r.DecidedBy.ID != "pfw_v6_blk" {
		t.Fatalf("forwardedV6ToBlock: %+v", r)
	}
}

func TestProxyNdp(t *testing.T) {
	cfg := baseConfig()
	cfg["virtualAddresses"] = append(cfg["virtualAddresses"].([]any),
		map[string]any{"id": "vip_ndp", "name": "Inside v6 host", "kind": "proxyNdp", "segment": "seg_wan", "hostSegment": "seg_lan", "address": "2001:db8:1::50"},
	)
	cfg["nat"].(map[string]any)["portForwards"] = []any{
		map[string]any{"id": "pfw_v6_self", "name": "Self v6 forward", "enabled": true, "family": "ipv6", "ingressZones": []string{"zon_wan"}, "protocol": "tcp", "from": []string{}, "to": map[string]any{"self": true}, "ports": "443", "target": map[string]any{"self": true}, "filterRule": "auto"},
	}
	cfg["rules"] = append([]any{map[string]any{
		"id": "rul_wan_lan_v6", "name": "Allow WAN to LAN HTTPS", "enabled": true, "action": "accept",
		"from":  map[string]any{"zones": []string{"zon_wan"}, "addresses": []string{}},
		"to":    map[string]any{"zones": []string{"zon_lan"}, "addresses": []string{}},
		"ports": []string{}, "log": false,
	}}, cfg["rules"].([]any)...)

	if r := sim(t, cfg, traffic.Request{IngressSegmentID: "seg_wan", Protocol: traffic.ProtoTCP, SrcIP: "2001:db8:99::1", Destination: "2001:db8:1::50", DstPort: intPtr(443)}); r.Verdict != traffic.VerdictAccept || r.Chain != traffic.ChainForward || findStep(r, traffic.StageRouting).Ref.ID != "vip_ndp" {
		t.Fatalf("proxyNdp forwarded: %+v", r)
	}

	noRule := cloneMap(t, cfg)
	noRule["rules"] = baseConfig()["rules"]
	if r := sim(t, noRule, traffic.Request{IngressSegmentID: "seg_wan", Protocol: traffic.ProtoTCP, SrcIP: "2001:db8:99::1", Destination: "2001:db8:1::50", DstPort: intPtr(443)}); r.Verdict != traffic.VerdictDrop || r.Chain != traffic.ChainForward {
		t.Fatalf("proxyNdp blocked: %+v", r)
	}

	disHost := cloneMap(t, cfg)
	disHost["links"].([]any)[1].(map[string]any)["enabled"] = false
	if r := sim(t, disHost, traffic.Request{IngressSegmentID: "seg_wan", Protocol: traffic.ProtoTCP, SrcIP: "2001:db8:99::1", Destination: "2001:db8:1::50", DstPort: intPtr(443)}); findStep(r, traffic.StageRouting).Ref.ID != "seg_wan" {
		t.Fatalf("proxyNdp disabled host: %+v", findStep(r, traffic.StageRouting))
	}

	if r := sim(t, cfg, traffic.Request{IngressSegmentID: "seg_wan", Protocol: traffic.ProtoICMPv6, SrcIP: "fe80::1", Destination: "2001:db8:1::50"}); r.Verdict != traffic.VerdictNoRoute {
		t.Fatalf("proxyNdp link-local: %+v", r)
	}

	disUplink := cloneMap(t, cfg)
	disUplink["links"].([]any)[0].(map[string]any)["enabled"] = false
	disUplink["rules"] = append([]any{map[string]any{
		"id": "rul_dmz_lan", "name": "Allow DMZ to LAN", "enabled": true, "action": "accept",
		"from":  map[string]any{"zones": []string{"zon_dmz"}, "addresses": []string{}},
		"to":    map[string]any{"zones": []string{"zon_lan"}, "addresses": []string{}},
		"ports": []string{}, "log": false,
	}}, disUplink["rules"].([]any)...)
	if r := sim(t, disUplink, traffic.Request{IngressSegmentID: "seg_dmz", Protocol: traffic.ProtoTCP, SrcIP: "fd00:2::10", Destination: "2001:db8:1::50", DstPort: intPtr(443)}); r.Verdict != traffic.VerdictAccept || findStep(r, traffic.StageRouting).Ref.ID != "vip_ndp" {
		t.Fatalf("proxyNdp disabled uplink: %+v", r)
	}

	// Beats overlapping unreachable static PD pool.
	slaacPool := cloneMap(t, cfg)
	slaacPool["segments"].([]any)[0].(map[string]any)["addressing"].(map[string]any)["ipv6"] = map[string]any{"mode": "slaac"}
	slaacPool["dhcp6"] = append(slaacPool["dhcp6"].([]any), map[string]any{
		"id": "dh6_pd", "name": "PD pool", "segment": "seg_dmz", "prefixDelegation": map[string]any{"prefix": "2001:db8:1::/64", "delegatedLength": 64},
	})
	withoutNdp := cloneMap(t, slaacPool)
	withoutNdp["virtualAddresses"] = baseConfig()["virtualAddresses"]
	if r := sim(t, withoutNdp, traffic.Request{IngressSegmentID: "seg_wan", Protocol: traffic.ProtoTCP, SrcIP: "2001:db8:99::1", Destination: "2001:db8:1::50", DstPort: intPtr(443)}); r.Verdict != traffic.VerdictNoRoute {
		t.Fatalf("withoutNdpHitsUnreachable: %+v", r)
	}
	if r := sim(t, slaacPool, traffic.Request{IngressSegmentID: "seg_wan", Protocol: traffic.ProtoTCP, SrcIP: "2001:db8:99::1", Destination: "2001:db8:1::50", DstPort: intPtr(443)}); r.Verdict != traffic.VerdictAccept || findStep(r, traffic.StageRouting).Ref.ID != "vip_ndp" {
		t.Fatalf("beatsUnreachable: %+v", r)
	}

	// Same-segment LAN -> proxyNdp routes forward.
	if r := sim(t, cfg, traffic.Request{IngressSegmentID: "seg_lan", Protocol: traffic.ProtoTCP, SrcIP: "fd00:1::20", Destination: "2001:db8:1::50", DstPort: intPtr(443)}); r.Chain != traffic.ChainForward || findStep(r, traffic.StageRouting).Ref.ID != "vip_ndp" {
		t.Fatalf("sameSegment: %+v", r)
	}
}

func TestManagementAllowedSourcesEverywhere(t *testing.T) {
	dmzFw := baseConfig()
	dmzFw["rules"] = []any{map[string]any{
		"id": "rul_dmz_fw", "name": "DMZ to firewall", "enabled": true, "action": "accept",
		"from":  map[string]any{"zones": []string{"zon_dmz"}, "addresses": []string{}},
		"to":    map[string]any{"zones": []string{"zon_firewall"}, "addresses": []string{}},
		"ports": []string{}, "log": false,
	}}
	probe := func(dst string, port int, cfg map[string]any) traffic.Response {
		return sim(t, cfg, traffic.Request{IngressSegmentID: "seg_dmz", Protocol: traffic.ProtoTCP, SrcIP: "10.20.0.5", Destination: dst, DstPort: intPtr(port)})
	}
	for _, tc := range []struct {
		dst  string
		port int
	}{{"192.168.1.1", 22}, {"10.20.0.1", 22}, {"192.168.1.1", 8443}} {
		r := probe(tc.dst, tc.port, dmzFw)
		if r.Verdict != traffic.VerdictDrop || r.DecidedBy.Collection != "management" {
			t.Fatalf("expected management drop for %s:%d, got %+v", tc.dst, tc.port, r)
		}
	}
	if r := probe("10.20.0.1", 8443, dmzFw); r.DecidedBy.ID != "rul_dmz_fw" {
		t.Fatalf("8443 on non-listener: %+v", r)
	}

	rec := cloneMap(t, dmzFw)
	rec["management"].(map[string]any)["recoverySegments"] = []string{"seg_dmz"}
	if r := probe("10.20.0.1", 8443, rec); r.Verdict != traffic.VerdictDrop || r.DecidedBy.Collection != "management" {
		t.Fatalf("recovery 8443: %+v", r)
	}

	elsewhere := cloneMap(t, dmzFw)
	elsewhere["management"] = map[string]any{"segment": "seg_lan", "allowedSources": []string{"10.20.0.5"}}
	if r := probe("192.168.1.1", 22, elsewhere); r.DecidedBy.ID != "rul_dmz_fw" {
		t.Fatalf("allowed elsewhere: %+v", r)
	}

	open := cloneMap(t, dmzFw)
	open["management"] = map[string]any{"segment": "seg_lan", "allowedSources": []string{}}
	if r := probe("192.168.1.1", 22, open); r.DecidedBy.ID != "rul_dmz_fw" {
		t.Fatalf("open management: %+v", r)
	}

	zones := cloneMap(t, dmzFw)
	zones["management"] = map[string]any{"segment": "seg_lan", "allowedSources": []string{}, "zones": []string{"zon_tailnet"}}
	if r := probe("192.168.1.1", 22, zones); r.DecidedBy.ID != "rul_dmz_fw" {
		t.Fatalf("empty management zone: %+v", r)
	}

	lanTo := sim(t, dmzFw, traffic.Request{IngressSegmentID: "seg_lan", Protocol: traffic.ProtoTCP, SrcIP: "192.168.1.100", Destination: "10.20.0.1", DstPort: intPtr(8443)})
	if lanTo.DecidedBy.Collection == "management" {
		t.Fatalf("lanTo non-web 8443 should not be management: %+v", lanTo)
	}

	dhcpMgmt := cloneMap(t, dmzFw)
	dhcpMgmt["segments"].([]any)[1].(map[string]any)["addressing"].(map[string]any)["ipv4"] = map[string]any{"mode": "dhcp"}
	noWeb := sim(t, dhcpMgmt, traffic.Request{IngressSegmentID: "seg_lan", Protocol: traffic.ProtoTCP, SrcIP: "192.168.1.10", Destination: "10.20.0.1", DstPort: intPtr(8443)})
	if noWeb.DecidedBy.Collection == "management" {
		t.Fatalf("dhcp management should not claim 8443: %+v", noWeb)
	}
}

func TestInlineLiterals(t *testing.T) {
	cfg := baseConfig()
	cfg["management"] = map[string]any{"segment": "seg_lan", "allowedSources": []string{"192.168.1.99"}, "ssh": map[string]any{"enabled": true, "port": 2222}}
	cfg["rules"] = []any{map[string]any{
		"id": "rul_lit", "name": "Allow literal HTTPS", "enabled": true, "action": "accept",
		"from":  map[string]any{"zones": []string{"zon_lan"}, "addresses": []string{"192.168.1.50-192.168.1.60"}},
		"to":    map[string]any{"zones": []string{"zon_wan"}, "addresses": []string{"198.51.100.0/24"}},
		"ports": []string{"tcp/443", "icmp/echo-request"}, "log": false,
	}}

	if r := sim(t, cfg, traffic.Request{IngressSegmentID: "seg_lan", Protocol: traffic.ProtoTCP, SrcIP: "192.168.1.99", Destination: "192.168.1.1", DstPort: intPtr(2222)}); r.Verdict != traffic.VerdictAccept || r.DecidedBy.Collection != "management" {
		t.Fatalf("sshAllowed: %+v", r)
	}
	if r := sim(t, cfg, traffic.Request{IngressSegmentID: "seg_lan", Protocol: traffic.ProtoTCP, SrcIP: "192.168.1.100", Destination: "192.168.1.1", DstPort: intPtr(22)}); r.DecidedBy.Collection == "management" {
		t.Fatalf("port 22 when ssh is 2222: %+v", r)
	}
	sshOff := cloneMap(t, cfg)
	sshOff["management"].(map[string]any)["ssh"] = map[string]any{"enabled": false, "port": 2222}
	if r := sim(t, sshOff, traffic.Request{IngressSegmentID: "seg_lan", Protocol: traffic.ProtoTCP, SrcIP: "192.168.1.100", Destination: "192.168.1.1", DstPort: intPtr(2222)}); r.DecidedBy.Collection == "management" {
		t.Fatalf("ssh off: %+v", r)
	}
	if r := sim(t, cfg, traffic.Request{IngressSegmentID: "seg_lan", Protocol: traffic.ProtoTCP, SrcIP: "192.168.1.100", Destination: "192.168.1.1", DstPort: intPtr(2222)}); r.Verdict != traffic.VerdictDrop {
		t.Fatalf("sshDenied: %+v", r)
	}
	if r := sim(t, cfg, traffic.Request{IngressSegmentID: "seg_lan", Protocol: traffic.ProtoTCP, SrcIP: "192.168.1.55", Destination: "198.51.100.20", DstPort: intPtr(443)}); r.Verdict != traffic.VerdictAccept || r.DecidedBy.ID != "rul_lit" {
		t.Fatalf("litRuleHit: %+v", r)
	}
	if r := sim(t, cfg, traffic.Request{IngressSegmentID: "seg_lan", Protocol: traffic.ProtoICMP, SrcIP: "192.168.1.55", Destination: "198.51.100.20", ICMPType: "echo-request"}); r.Verdict != traffic.VerdictAccept || r.DecidedBy.ID != "rul_lit" {
		t.Fatalf("litIcmpHit: %+v", r)
	}

	grpNat := baseConfig()
	grpNat["aliases"].(map[string]any)["addresses"] = append(grpNat["aliases"].(map[string]any)["addresses"].([]any),
		map[string]any{"id": "adr_lit_grp", "name": "lit-grp", "kind": "group", "members": []string{"192.168.1.77"}},
	)
	grpNat["rules"] = []any{map[string]any{
		"id": "rul_neg", "name": "Allow except blocked", "enabled": true, "action": "accept",
		"from":  map[string]any{"zones": []string{"zon_lan"}, "addresses": []string{"adr_lit_grp"}},
		"to":    map[string]any{"zones": []string{"zon_wan"}, "addresses": []string{"198.51.100.1"}, "not": true},
		"ports": []string{"tcp/443-443"}, "log": false,
	}}
	grpNat["nat"].(map[string]any)["portForwards"] = []any{map[string]any{
		"id": "pfw_lit", "name": "Literal forward", "enabled": true, "ingressZones": []string{"zon_wan"},
		"protocol": "tcp", "from": []string{"198.51.100.88"}, "to": map[string]any{"address": "203.0.113.10"},
		"ports": "443", "target": map[string]any{"address": "192.168.1.50"}, "filterRule": "auto",
	}}
	if r := sim(t, grpNat, traffic.Request{IngressSegmentID: "seg_lan", Protocol: traffic.ProtoTCP, SrcIP: "192.168.1.77", Destination: "198.51.100.2", DstPort: intPtr(443)}); r.Verdict != traffic.VerdictAccept {
		t.Fatalf("neg literal pass: %+v", r)
	}
	if r := sim(t, grpNat, traffic.Request{IngressSegmentID: "seg_lan", Protocol: traffic.ProtoTCP, SrcIP: "192.168.1.77", Destination: "198.51.100.1", DstPort: intPtr(443)}); r.Verdict != traffic.VerdictDrop {
		t.Fatalf("neg literal drop: %+v", r)
	}
	if r := sim(t, grpNat, traffic.Request{IngressSegmentID: "seg_wan", Protocol: traffic.ProtoTCP, SrcIP: "198.51.100.88", Destination: "203.0.113.10", DstPort: intPtr(443)}); r.Verdict != traffic.VerdictAccept {
		t.Fatalf("literal port forward: %+v", r)
	}
}

func TestSimulateSchedules(t *testing.T) {
	cfg := baseConfig()
	lan := func(id, action, schedule string) map[string]any {
		r := map[string]any{"id": id, "name": id, "enabled": true, "action": action, "from": map[string]any{"zones": []string{"zon_lan"}, "addresses": []string{}}, "to": map[string]any{"zones": []string{"zon_wan"}, "addresses": []string{}}, "ports": []string{}, "log": false}
		if schedule != "" {
			r["schedule"] = schedule
		}
		return r
	}
	cfg["rules"] = []any{lan("rul_night", "drop", "sch_night"), lan("rul_any", "accept", "")}
	cfg["schedules"] = []any{map[string]any{"id": "sch_night", "name": "Night", "ranges": []any{map[string]any{"weekdays": []int{4, 5}, "start": "22:00", "end": "06:00"}}}}
	cfg["clock"] = map[string]any{"timeZone": "Europe/Amsterdam"}
	for _, tc := range []struct {
		at, want, warnCode string
		timeZone           string
	}{
		{"2026-12-18T20:59:00Z", "rul_any", "warning.scheduleOver", "Europe/Amsterdam"}, // Friday 21:59 there
		{"2026-12-18T21:00:00Z", "rul_night", "warning.scheduleActive", "Europe/Amsterdam"},
		{"2026-12-19T04:59:00Z", "rul_night", "warning.scheduleActive", "Europe/Amsterdam"},
		{"2026-12-19T05:00:00Z", "rul_any", "warning.scheduleOver", "Europe/Amsterdam"},
		{"2026-12-18T21:00:00Z", "rul_any", "warning.scheduleUnknown", "Europe/Nowhere"},
	} {
		cfg["clock"] = map[string]any{"timeZone": tc.timeZone}
		now, err := time.Parse(time.RFC3339, tc.at)
		if err != nil {
			t.Fatal(err)
		}
		res := sim(t, cfg, traffic.Request{IngressSegmentID: "seg_lan", Protocol: traffic.ProtoTCP, SrcIP: "192.168.1.50", Destination: "1.1.1.1", DstPort: intPtr(443)}, func(in *traffic.Input) { in.Now = now })
		if res.DecidedBy == nil || res.DecidedBy.ID != tc.want {
			t.Errorf("%s (%s): decided by %+v, want %s", tc.at, tc.timeZone, res.DecidedBy, tc.want)
		}
		if !slices.ContainsFunc(res.Warnings, func(n traffic.Note) bool { return n.Code == tc.warnCode && n.Params["schedule"] == "Night" }) {
			t.Errorf("%s (%s): expected warning %s for schedule Night, got %+v", tc.at, tc.timeZone, tc.warnCode, res.Warnings)
		}
	}
}

// The simulator judges what enters the firewall. A connection of the firewall itself, opened from the list, is none.
func TestSourceIsFirewall(t *testing.T) {
	for source, want := range map[string]bool{"203.0.113.2": true, "203.0.113.9": false} {
		r := sim(t, baseConfig(), traffic.Request{IngressSegmentID: "seg_wan", Protocol: traffic.ProtoTCP, SrcIP: source, Destination: "1.1.1.1", DstPort: intPtr(443)})
		if hasWarning(r, "warning.sourceIsFirewall") != want {
			t.Errorf("from %s: %+v", source, r.Warnings)
		}
	}
}
