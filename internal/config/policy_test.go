package config

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
)

const (
	adrHost  = "adr_00000001-0000-4000-8000-000000000001"
	adrNet6  = "adr_00000002-0000-4000-8000-000000000002"
	adrGroup = "adr_00000003-0000-4000-8000-000000000003"
	svcDNS   = "svc_00000001-0000-4000-8000-000000000001"
	svcGroup = "svc_00000002-0000-4000-8000-000000000002"
	rulA     = "rul_00000001-0000-4000-8000-000000000001"
	rulB     = "rul_00000002-0000-4000-8000-000000000002"
	rulC     = "rul_00000003-0000-4000-8000-000000000003"
)

// side is one side of a rule: its zones and, within them, its addresses.
func side(zones []any, addresses ...any) map[string]any {
	if zones == nil {
		zones = []any{}
	}
	if addresses == nil {
		addresses = []any{}
	}
	return map[string]any{"zones": zones, "addresses": addresses}
}

// policyFixture is the network fixture plus aliases, rules, outbound NAT and management.
func policyFixture(t *testing.T) map[string]any {
	t.Helper()
	d := fixtureMap(t)
	zone := item(d["zones"].([]any), 0)["id"].(string)
	lan := item(segmentsOf(d), 1) // management, without the fixture's delegated IPv6 (TestManagementCarriesIPv6 adds it)
	lan["addressing"].(map[string]any)["ipv6"] = map[string]any{"mode": "none"}
	seg := lan["id"].(string)
	d["aliases"] = map[string]any{
		"addresses": []any{
			// Saved out of ID order: the store sorts objects, never rules.
			map[string]any{"id": adrGroup, "name": "servers", "kind": "group", "members": []any{adrHost}},
			map[string]any{"id": adrHost, "name": "nas", "kind": "host", "address": "192.0.2.10"},
			map[string]any{"id": adrNet6, "name": "v6net", "kind": "network", "prefix": "2001:db8::/64"},
		},
		"ports": []any{
			map[string]any{"id": svcDNS, "name": "dns", "protocol": "udp", "ports": []any{"53"}},
			map[string]any{"id": svcGroup, "name": "web", "protocol": "group", "members": []any{svcDNS}},
		},
	}
	d["rules"] = []any{
		map[string]any{"id": rulB, "name": "b", "enabled": true, "action": "accept", "from": side([]any{zone}), "to": side(nil, adrGroup), "ports": []any{svcGroup}, "log": false},
		map[string]any{"id": rulA, "name": "a", "enabled": false, "action": "drop", "from": side(nil), "to": side(nil), "ports": []any{}, "log": true},
	}
	d["nat"] = map[string]any{"outbound": map[string]any{"mode": "automatic"}}
	d["management"] = map[string]any{"segment": seg, "allowedSources": []any{adrHost}}
	return d
}

func TestCanonicalKeepsPolicyOrder(t *testing.T) {
	d, err := decodeMap(t, policyFixture(t))
	if err != nil {
		t.Fatal(err)
	}
	if d.Rules[0].ID != rulB || d.Rules[1].ID != rulA {
		t.Fatalf("rule order changed: %s, %s", d.Rules[0].ID, d.Rules[1].ID)
	}
	if d.Aliases.Addresses[0].ID != adrHost || d.Aliases.Addresses[2].ID != adrGroup {
		t.Fatal("addresses not sorted by id")
	}
	// An empty filter section reads back as absent, so an untouched declaration keeps its form.
	plain, err := decodeMap(t, fixtureMap(t))
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := canonical(plain)
	for _, key := range []string{`"aliases"`, `"rules"`, `"nat"`, `"management"`} {
		if strings.Contains(string(raw), key) {
			t.Fatalf("%s appeared in a declaration without a filter: %s", key, raw)
		}
	}
}

func TestPolicyValidation(t *testing.T) {
	type edit func(d map[string]any)
	addr := func(d map[string]any, i int) map[string]any {
		return item(d["aliases"].(map[string]any)["addresses"].([]any), i)
	}
	svc := func(d map[string]any, i int) map[string]any {
		return item(d["aliases"].(map[string]any)["ports"].([]any), i)
	}
	fwd := func(d map[string]any, i int) map[string]any {
		return item(d["rules"].([]any), i)
	}
	zoneOf := func(d map[string]any) any { return item(d["zones"].([]any), 0)["id"] }
	for name, tc := range map[string]struct {
		edit edit
		path string
	}{
		"host not an address":    {func(d map[string]any) { addr(d, 1)["address"] = "nas.example" }, "/aliases/addresses/1/address"},
		"network with host bits": {func(d map[string]any) { addr(d, 2)["prefix"] = "2001:db8::1/64" }, "/aliases/addresses/2/prefix"},
		"range backwards": {func(d map[string]any) {
			addr(d, 1)["kind"] = "range"
			delete(addr(d, 1), "address")
			addr(d, 1)["first"] = "192.0.2.9"
			addr(d, 1)["last"] = "192.0.2.1"
		}, "/aliases/addresses/1/last"},
		"range across families": {func(d map[string]any) {
			addr(d, 1)["kind"] = "range"
			delete(addr(d, 1), "address")
			addr(d, 1)["first"] = "192.0.2.1"
			addr(d, 1)["last"] = "2001:db8::1"
		}, "/aliases/addresses/1/last"},
		"group of a group":          {func(d map[string]any) { addr(d, 0)["members"] = []any{adrGroup} }, "/aliases/addresses/0/members/0"},
		"empty group":               {func(d map[string]any) { addr(d, 0)["members"] = []any{} }, "/aliases/addresses/0/members"},
		"group of a missing member": {func(d map[string]any) { addr(d, 0)["members"] = []any{"adr_00000009-0000-4000-8000-000000000009"} }, "/aliases/addresses/0/members/0"},
		"port zero":                 {func(d map[string]any) { svc(d, 0)["ports"] = []any{"0"} }, "/aliases/ports/0/ports/0"},
		"port range backwards":      {func(d map[string]any) { svc(d, 0)["ports"] = []any{"90-80"} }, "/aliases/ports/0/ports/0"},
		"ports on icmp":             {func(d map[string]any) { svc(d, 0)["protocol"] = "icmp" }, "/aliases/ports/0/ports"},
		"unknown icmp type": {func(d map[string]any) {
			svc(d, 0)["protocol"] = "icmp"
			delete(svc(d, 0), "ports")
			svc(d, 0)["types"] = []any{"router-advertisement"}
		}, "/aliases/ports/0/types/0"},
		"tcp without ports":      {func(d map[string]any) { delete(svc(d, 0), "ports") }, "/aliases/ports/0/ports"},
		"rule from a port alias": {func(d map[string]any) { fwd(d, 0)["from"] = side(nil, svcDNS) }, "/rules/0/from/addresses/0"},
		"rule zone an address":   {func(d map[string]any) { fwd(d, 0)["from"] = side([]any{adrHost}) }, "/rules/0/from/zones/0"},
		"rule from a missing zone": {func(d map[string]any) {
			fwd(d, 0)["from"] = side([]any{"zon_00000009-0000-4000-8000-000000000009"})
		}, "/rules/0/from/zones/0"},
		"rule port a zone":  {func(d map[string]any) { fwd(d, 0)["ports"] = []any{zoneOf(d)} }, "/rules/0/ports/0"},
		"from the firewall": {func(d map[string]any) { fwd(d, 0)["from"] = side([]any{firewallZone}) }, "/rules/0/from/zones/0"},
		"the firewall beside a zone": {func(d map[string]any) {
			fwd(d, 0)["to"] = side([]any{firewallZone, zoneOf(d)})
		}, "/rules/0/to/zones"},
		"not without addresses": {func(d map[string]any) {
			fwd(d, 0)["from"] = map[string]any{"zones": []any{zoneOf(d)}, "addresses": []any{}, "not": true}
		}, "/rules/0/from/not"},
		"too many left out": {func(d map[string]any) {
			left := make([]any, maxLeftOut+1)
			for i := range left {
				left[i] = adrHost
			}
			fwd(d, 0)["from"] = map[string]any{"zones": []any{}, "addresses": left, "not": true}
		}, "/rules/0/from/addresses"},
		"too many left out on both sides": {func(d map[string]any) {
			left := slices.Repeat([]any{adrHost}, maxLeftOut/2+1)
			fwd(d, 0)["from"] = map[string]any{"zones": []any{}, "addresses": left, "not": true}
			fwd(d, 0)["to"] = map[string]any{"zones": []any{}, "addresses": left, "not": true}
		}, "/rules/0/to/addresses"},
		"a side that is a list": {func(d map[string]any) { fwd(d, 0)["from"] = []any{zoneOf(d)} }, "/rules/0/from"},
		"families never meet":   {func(d map[string]any) { fwd(d, 0)["from"] = side(nil, adrHost); fwd(d, 0)["to"] = side(nil, adrNet6) }, "/rules/0/to/addresses"},
		"port alias family never meets": {func(d map[string]any) {
			svc(d, 0)["protocol"] = "icmp"
			delete(svc(d, 0), "ports")
			svc(d, 0)["types"] = []any{"echo-request"}
			fwd(d, 0)["from"], fwd(d, 0)["to"], fwd(d, 0)["ports"] = side(nil, adrNet6), side(nil), []any{svcDNS}
		}, "/rules/0/ports"},
		"unknown action": {func(d map[string]any) { fwd(d, 0)["action"] = "allow" }, "/rules/0/action"},
		"management on nothing": {func(d map[string]any) {
			d["management"].(map[string]any)["segment"] = "seg_00000009-0000-4000-8000-000000000009"
		}, "/management/segment"},
		"management on DHCP": {func(d map[string]any) {
			item(segmentsOf(d), 1)["addressing"].(map[string]any)["ipv4"] = map[string]any{"mode": "dhcp"}
		}, "/management/segment"},
		"management without an IPv4 address": {func(d map[string]any) {
			item(segmentsOf(d), 1)["addressing"].(map[string]any)["ipv4"] = map[string]any{"mode": "none"}
		}, "/management/segment"},
		"management with a gateway": {func(d map[string]any) {
			item(segmentsOf(d), 1)["addressing"].(map[string]any)["ipv4"].(map[string]any)["gateway"] = "192.0.2.254"
		}, "/management/segment"},
		"management with an IPv6 gateway": {func(d map[string]any) {
			v6(d, 1)["mode"], v6(d, 1)["addresses"], v6(d, 1)["gateway"] = "static", []any{"fd00:1::1/64"}, "fd00:1::ffff"
		}, "/management/segment"},
		"management with SLAAC":           {func(d map[string]any) { v6(d, 1)["mode"] = "slaac" }, "/management/segment"},
		"management with a DHCPv6 client": {func(d map[string]any) { v6(d, 1)["mode"] = "dhcp6" }, "/management/segment"},
		"management source a zone": {func(d map[string]any) {
			d["management"].(map[string]any)["allowedSources"] = []any{item(d["zones"].([]any), 0)["id"]}
		}, "/management/allowedSources/0"},
		"recovery on nothing": {func(d map[string]any) {
			d["management"].(map[string]any)["recoverySegments"] = []any{"seg_00000009-0000-4000-8000-000000000009"}
		}, "/management/recoverySegments/0"},
		"recovery twice": {func(d map[string]any) {
			dmz := withDMZ(d)
			d["management"].(map[string]any)["recoverySegments"] = []any{dmz, dmz}
		}, "/management/recoverySegments/1"},
		"recovery on the management segment": {func(d map[string]any) {
			d["management"].(map[string]any)["recoverySegments"] = []any{d["management"].(map[string]any)["segment"]}
		}, "/management/recoverySegments/0"},
		"recovery on an uplink": {func(d map[string]any) {
			d["management"].(map[string]any)["recoverySegments"] = []any{item(segmentsOf(d), 0)["id"]}
		}, "/management/recoverySegments/0"},
		"recovery on a PPPoE link without an address": {func(d map[string]any) {
			d["management"].(map[string]any)["recoverySegments"] = []any{item(segmentsOf(d), 0)["id"]}
			item(segmentsOf(d), 0)["addressing"] = map[string]any{"ipv4": map[string]any{"mode": "none"}, "ipv6": map[string]any{"mode": "none"}}
		}, "/management/recoverySegments/0"},
		"management zone unknown": {func(d map[string]any) {
			d["management"].(map[string]any)["zones"] = []any{"zon_00000009-0000-4000-8000-000000000009"}
		}, "/management/zones/0"},
		"management zone twice": {func(d map[string]any) {
			tailnet := withTailnet(d)
			d["management"].(map[string]any)["zones"] = []any{tailnet, tailnet}
		}, "/management/zones/1"},
		"management zone holding a segment": {func(d map[string]any) {
			d["management"].(map[string]any)["zones"] = []any{item(segmentsOf(d), 1)["zone"]}
		}, "/management/zones/0"},
		"segment in a management zone": {func(d map[string]any) {
			d["management"].(map[string]any)["zones"] = []any{item(segmentsOf(d), 1)["zone"]}
		}, "/segments/1/zone"},
		"unknown NAT mode": {func(d map[string]any) { d["nat"].(map[string]any)["outbound"].(map[string]any)["mode"] = "hybrid" }, "/nat/outbound/mode"},
		"rule expanding past the line cap": {func(d map[string]any) {
			rep := func(id string, n int) []any {
				out := make([]any, n)
				for i := range out {
					out[i] = id
				}
				return out
			}
			fwd(d, 0)["from"], fwd(d, 0)["to"], fwd(d, 0)["ports"] = side(nil, rep(adrHost, 17)...), side(nil, rep(adrHost, 16)...), rep(svcDNS, 16)
		}, "/rules/0"},
		// 64 x 64 combinations, each rendered once per family: 8192 lines.
		"rule expanding past the line cap by family": {func(d map[string]any) {
			from, to := make([]any, 64), make([]any, 64)
			for i := range from {
				from[i], to[i] = zoneOf(d), zoneOf(d)
			}
			fwd(d, 0)["from"], fwd(d, 0)["to"], fwd(d, 0)["ports"] = side(from), side(to), []any{}
		}, "/rules/0"},
	} {
		t.Run(name, func(t *testing.T) {
			d := policyFixture(t)
			tc.edit(d)
			_, err := decodeMap(t, d)
			var v validationError
			raw, _ := json.Marshal(err)
			if e, ok := err.(validationError); ok {
				v = e
			}
			for _, f := range v {
				if f.Path == tc.path {
					return
				}
			}
			t.Fatalf("want an error at %s, got %v %s", tc.path, err, raw)
		})
	}
}

// Management needs its static IPv4 address; beside it, the segment may carry IPv6, static or from a delegated prefix.
func TestManagementCarriesIPv6(t *testing.T) {
	for name, ipv6 := range map[string]func(d map[string]any) map[string]any{
		"static": func(map[string]any) map[string]any {
			return map[string]any{"mode": "static", "addresses": []any{"2001:db8:1::1/64"}}
		},
		"from a delegated prefix": func(d map[string]any) map[string]any {
			return map[string]any{"mode": "delegated", "from": item(segmentsOf(d), 0)["id"], "subnetId": "abba",
				"ra": map[string]any{"mode": "stateless"}}
		},
	} {
		t.Run(name, func(t *testing.T) {
			d := policyFixture(t)
			item(segmentsOf(d), 1)["addressing"].(map[string]any)["ipv6"] = ipv6(d)
			accepted(t, d)
			// Without the static IPv4 address, IPv6 alone does not do.
			item(segmentsOf(d), 1)["addressing"].(map[string]any)["ipv4"] = map[string]any{"mode": "none"}
			_, err := decodeMap(t, d)
			if v, _ := err.(validationError); !slices.ContainsFunc(v, func(e FieldError) bool { return e.Key == string(policyManagementStaticIPv4) }) {
				t.Fatalf("no static IPv4: %v", err)
			}
		})
	}
}

// The web interface listens on management's static IPv4 address, so IPv6 sources alone would shut it out.
func TestManagementNeedsAnIPv4Source(t *testing.T) {
	for name, tc := range map[string]struct {
		sources     []any
		refused, ok bool
	}{
		"an IPv6 alias alone":   {[]any{adrNet6}, true, false},
		"an IPv6 literal alone": {[]any{"2001:db8:1::10"}, true, false},
		"both families":         {[]any{adrNet6, "192.0.2.10"}, false, true},
		"a group holding IPv4":  {[]any{adrGroup}, false, true},
		// A source that is no address is refused for that alone.
		"no address": {[]any{"nas.example"}, false, false},
	} {
		t.Run(name, func(t *testing.T) {
			d := policyFixture(t)
			d["management"].(map[string]any)["allowedSources"] = tc.sources
			_, err := decodeMap(t, d)
			v, _ := err.(validationError)
			refused := slices.ContainsFunc(v, func(e FieldError) bool { return e.Key == string(policyManagementSourcesIPv4) })
			if refused != tc.refused || (err == nil) != tc.ok {
				t.Fatalf("got %v", err)
			}
		})
	}
}

// A rule is judged against its group's members as they are now, not as they were when the rule was saved.
func TestRuleRevalidatedWhenGroupChanges(t *testing.T) {
	d := policyFixture(t)
	fwd := item(d["rules"].([]any), 0)
	fwd["from"], fwd["to"] = side(nil, adrNet6), side(nil, adrGroup)
	// servers holds an IPv4 host; v6net is IPv6: the rule can never match.
	if _, err := decodeMap(t, d); err == nil {
		t.Fatal("a rule whose families never meet was accepted")
	}
	item(d["aliases"].(map[string]any)["addresses"].([]any), 0)["members"] = []any{adrNet6}
	if _, err := decodeMap(t, d); err != nil {
		t.Fatalf("after the group changed family: %v", err)
	}
}

// A zone says where traffic arrives, not which family it is: only the addresses of the two sides must meet.
func TestZoneDoesNotGiveASideAFamily(t *testing.T) {
	d := policyFixture(t)
	r := item(d["rules"].([]any), 0)
	zone := item(d["zones"].([]any), 0)["id"]
	r["from"], r["to"] = side([]any{zone}), side(nil, adrNet6)
	if _, err := decodeMap(t, d); err != nil {
		t.Fatalf("a zone with every address refused beside an IPv6 destination: %v", err)
	}
	r["from"] = side([]any{zone}, adrHost)
	if _, err := decodeMap(t, d); err == nil {
		t.Fatal("an IPv4 host in a zone was accepted towards an IPv6 network")
	}
	// "Not these" leaves every other address of either family.
	r["from"] = map[string]any{"zones": []any{zone}, "addresses": []any{adrHost}, "not": true}
	if _, err := decodeMap(t, d); err != nil {
		t.Fatalf("every address but an IPv4 host refused towards an IPv6 network: %v", err)
	}
}

// A side that leaves addresses out is one filter line whatever it names, so it does not count towards the cap.
func TestLeftOutSideIsOneLine(t *testing.T) {
	d := policyFixture(t)
	r := item(d["rules"].([]any), 0)
	left, to := make([]any, maxLeftOut), make([]any, 300)
	if maxLeftOut != 40 {
		t.Fatal("maxLeftOut changed: change TestLeftOutCapLoads (render, integration) with it")
	}
	for i := range left {
		left[i] = adrHost
	}
	for i := range to {
		to[i] = adrHost
	}
	r["from"], r["to"], r["ports"] = map[string]any{"zones": []any{}, "addresses": left, "not": true}, side(nil, to...), []any{}
	if _, err := decodeMap(t, d); err != nil {
		t.Fatal(err)
	}
}

// Rules need not have names of their own: two lists became one, and a rule's place tells it apart.
func TestRulesMayShareAName(t *testing.T) {
	d := policyFixture(t)
	item(d["rules"].([]any), 1)["name"] = "b"
	if _, err := decodeMap(t, d); err != nil {
		t.Fatal(err)
	}
	item(d["rules"].([]any), 1)["id"] = rulB
	if _, err := decodeMap(t, d); err == nil {
		t.Fatal("two rules with one ID were accepted")
	}
}

// A rule to the firewall may name which of the firewall's addresses, and the sides are kept as sets.
func TestRuleToTheFirewall(t *testing.T) {
	d := policyFixture(t)
	zone := item(d["zones"].([]any), 0)["id"]
	r := item(d["rules"].([]any), 0)
	r["from"], r["to"] = side([]any{zone}, adrGroup, adrHost), side([]any{firewallZone}, adrHost)
	got, err := decodeMap(t, d)
	if err != nil {
		t.Fatal(err)
	}
	if !got.Rules[0].toFirewall() || got.Rules[1].toFirewall() {
		t.Fatalf("destinations: %+v", got.Rules)
	}
	if got.Rules[0].From.Addresses[0] != adrHost {
		t.Fatalf("a side's addresses are not sorted: %v", got.Rules[0].From.Addresses)
	}
}

// Inline literal addresses and ports are accepted without creating alias objects, canonicalized on save,
// and checked with the same family and format rules as aliases.
func TestInlineAddressAndPortLiterals(t *testing.T) {
	d := policyFixture(t)
	seg := item(segmentsOf(d), 1)["id"]
	d["management"] = map[string]any{
		"segment":        seg,
		"allowedSources": []any{"10.0.0.1", "10.0.0.0/24", "10.0.1.1-10.0.1.10", "2001:0db8::0001", adrHost},
	}
	r0 := item(d["rules"].([]any), 0)
	r0["from"] = side(nil, "192.0.2.10", "192.0.2.0/24", "192.0.2.50-192.0.2.60", adrHost)
	r0["to"] = map[string]any{"zones": []any{}, "addresses": []any{"198.51.100.1"}, "not": true}
	r0["ports"] = []any{"tcp/443-443,443", "udp/53,5353", "tcp/8000-8080", "icmp", "icmp/echo-request,echo-request", svcDNS}
	// Groups may hold literals alongside aliases.
	aliases := d["aliases"].(map[string]any)
	addrList := aliases["addresses"].([]any)
	for _, raw := range addrList {
		m := raw.(map[string]any)
		if m["kind"] == "group" {
			m["members"] = []any{adrHost, "10.9.9.9", "2001:0db8:0002::/64"}
		}
	}
	portList := aliases["ports"].([]any)
	for _, raw := range portList {
		m := raw.(map[string]any)
		if m["protocol"] == "group" {
			m["members"] = []any{svcDNS, "udp/53", "icmp/echo-reply"}
		}
	}
	got, err := decodeMap(t, d)
	if err != nil {
		t.Fatalf("inline literals refused: %v", err)
	}
	// IPv6 host literal is canonicalized.
	if !slices.Contains(got.Management.AllowedSources, "2001:db8::1") {
		t.Fatalf("allowedSources not canonicalized: %v", got.Management.AllowedSources)
	}
	if !slices.Contains(got.Management.AllowedSources, "10.0.0.1") {
		t.Fatalf("literal host missing from allowedSources: %v", got.Management.AllowedSources)
	}
	if got.Rules[0].Ports[0] != "tcp/443" || got.Rules[0].Ports[4] != "icmp/echo-request" {
		t.Fatalf("port literals not canonicalized: %v", got.Rules[0].Ports)
	}

	// Invalid inline literals and family mismatches are refused at the right paths.
	cases := []struct {
		name string
		edit func(map[string]any)
		path string
	}{
		{"host bits in management CIDR", func(d map[string]any) {
			d["management"].(map[string]any)["allowedSources"] = []any{"10.0.0.1/24"}
		}, "/management/allowedSources/0"},
		{"reversed range in management", func(d map[string]any) {
			d["management"].(map[string]any)["allowedSources"] = []any{"10.0.0.10-10.0.0.1"}
		}, "/management/allowedSources/0"},
		{"mixed family range in rule", func(d map[string]any) {
			item(d["rules"].([]any), 0)["from"] = side(nil, "10.0.0.1-2001:db8::1")
		}, "/rules/0/from/addresses/0"},
		{"junk string in rule addresses", func(d map[string]any) {
			item(d["rules"].([]any), 0)["from"] = side(nil, "not-an-address")
		}, "/rules/0/from/addresses/0"},
		{"IPv4 literal to IPv6 literal never matches", func(d map[string]any) {
			r := item(d["rules"].([]any), 0)
			r["from"] = side(nil, "10.0.0.1")
			r["to"] = side(nil, "2001:db8::1")
		}, "/rules/0/to/addresses"},
		{"IPv4 literal with icmpv6 literal never matches", func(d map[string]any) {
			r := item(d["rules"].([]any), 0)
			r["from"] = side(nil, "10.0.0.1")
			r["to"] = side(nil)
			r["ports"] = []any{"icmpv6/echo-request"}
		}, "/rules/0/ports"},
		{"bare port without protocol refused", func(d map[string]any) {
			item(d["rules"].([]any), 0)["ports"] = []any{"443"}
		}, "/rules/0/ports/0"},
		{"bad port range refused", func(d map[string]any) {
			item(d["rules"].([]any), 0)["ports"] = []any{"tcp/8080-8000"}
		}, "/rules/0/ports/0"},
		{"unknown icmp type refused", func(d map[string]any) {
			item(d["rules"].([]any), 0)["ports"] = []any{"icmp/not-a-type"}
		}, "/rules/0/ports/0"},
		{"bad literal in address group member", func(d map[string]any) {
			for _, raw := range d["aliases"].(map[string]any)["addresses"].([]any) {
				m := raw.(map[string]any)
				if m["kind"] == "group" {
					m["members"] = []any{"10.0.0.1/24"}
				}
			}
		}, "/aliases/addresses/0/members/0"},
		{"bad literal in port group member", func(d map[string]any) {
			for _, raw := range d["aliases"].(map[string]any)["ports"].([]any) {
				m := raw.(map[string]any)
				if m["protocol"] == "group" {
					m["members"] = []any{"tcp/0"}
				}
			}
		}, "/aliases/ports/1/members/0"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			m := policyFixture(t)
			tc.edit(m)
			refusedAt(t, m, tc.path)
		})
	}
}

func TestManagementZonesSaved(t *testing.T) {
	d := policyFixture(t)
	tailnet := withTailnet(d)
	d["management"].(map[string]any)["zones"] = []any{tailnet}
	got, err := decodeMap(t, d)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(got.Management.Zones, []string{tailnet}) {
		t.Fatalf("zones = %v", got.Management.Zones)
	}
}

// withTailnet adds a zone that holds no segment, as one an add-on's tunnel is bound to, and returns its ID.
func withTailnet(d map[string]any) string {
	id := "zon_00000000-0000-4000-8000-000000000009"
	d["zones"] = append(d["zones"].([]any), map[string]any{"id": id, "name": "tailnet"})
	return id
}

func TestRecoverySegmentsKeepTheirOrder(t *testing.T) {
	d := policyFixture(t)
	dmz := withDMZ(d)
	d["management"].(map[string]any)["recoverySegments"] = []any{dmz}
	got, err := decodeMap(t, d)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(got.Management.RecoverySegments, []string{dmz}) {
		t.Fatalf("recovery segments = %v", got.Management.RecoverySegments)
	}
}

// withDMZ adds a static LAN segment on the fixture's untagged uplink port, besides management, and returns its ID.
func withDMZ(d map[string]any) string {
	id := "seg_00000000-0000-4000-8000-000000000009"
	d["segments"] = append(segmentsOf(d), map[string]any{
		"id": id, "name": "dmz", "link": item(linksOf(d), 0)["id"], "zone": item(d["zones"].([]any), 1)["id"],
		"addressing": map[string]any{"ipv4": map[string]any{"mode": "static", "addresses": []any{"198.51.100.1/24"}}, "ipv6": map[string]any{"mode": "none"}},
	})
	return id
}
