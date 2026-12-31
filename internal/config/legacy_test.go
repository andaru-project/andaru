package config

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/andaru-project/andaru/internal/render"
)

const legacyZone = "zon_00000001-0000-4000-8000-000000000001"

// legacyDocument is a configuration as schema 1 saved it: two rule lists, sides that mix zones and addresses,
// and objects where the aliases are now.
func legacyDocument(t *testing.T) []byte {
	t.Helper()
	rule := func(id, name string, from, to []any) map[string]any {
		return map[string]any{"id": id, "name": name, "enabled": true, "action": "accept", "from": from, "to": to, "services": []any{svcDNS}, "log": false}
	}
	raw, err := canonical(map[string]any{
		"schemaVersion": 1, "links": []any{}, "segments": []any{},
		"zones": []any{map[string]any{"id": legacyZone, "name": "lan"}},
		"objects": map[string]any{
			"addresses": []any{map[string]any{"id": adrHost, "name": "nas", "kind": "host", "address": "192.0.2.10"}},
			"services":  []any{map[string]any{"id": svcDNS, "name": "dns", "protocol": "udp", "ports": []any{"53"}}},
		},
		"policy": map[string]any{
			// "From lan or from the nas" to the firewall, and "from lan or the nas, to the nas or to lan" through it.
			"input":   []any{rule(rulA, "dns", []any{adrHost, legacyZone}, []any{})},
			"forward": []any{rule(rulB, "dns", []any{legacyZone, adrHost}, []any{adrHost, legacyZone}), rule(rulC, "any", []any{}, []any{})},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestLegacyDocumentReadsAsTheCurrentForm(t *testing.T) {
	raw := legacyDocument(t)
	d, stored, origin, err := decodeSaved(raw)
	if err != nil || stored != 1 || d.SchemaVersion != schemaVersion {
		t.Fatalf("stored=%d schema=%d: %v", stored, d.SchemaVersion, err)
	}
	if len(d.Aliases.Addresses) != 1 || d.Aliases.Addresses[0].ID != adrHost || len(d.Aliases.Ports) != 1 || d.Aliases.Ports[0].ID != svcDNS {
		t.Fatalf("aliases: %+v", d.Aliases)
	}
	type row struct {
		id                          string
		fromZones, fromAddresses    []string
		toZones, toAddresses, ports []string
	}
	var got []row
	for _, r := range d.Rules {
		got = append(got, row{r.ID, r.From.Zones, r.From.Addresses, r.To.Zones, r.To.Addresses, r.Ports})
	}
	none, zone, host, firewall, dns := []string{}, []string{legacyZone}, []string{adrHost}, []string{firewallZone}, []string{svcDNS}
	want := []row{
		// The input rules first, to the firewall; a side that mixed zones and addresses is one rule per kind.
		{rulA, zone, none, firewall, none, dns},
		{derivedRuleID(rulA, 1), none, host, firewall, none, dns},
		{rulB, zone, none, zone, none, dns},
		{derivedRuleID(rulB, 1), zone, none, none, host, dns},
		{derivedRuleID(rulB, 2), none, host, zone, none, dns},
		{derivedRuleID(rulB, 3), none, host, none, host, dns},
		{rulC, none, none, none, none, dns},
	}
	if len(got) != len(want) {
		t.Fatalf("rules: %+v", got)
	}
	for i := range want {
		g, w := got[i], want[i]
		if g.id != w.id || !slices.Equal(g.fromZones, w.fromZones) || !slices.Equal(g.fromAddresses, w.fromAddresses) || !slices.Equal(g.toZones, w.toZones) || !slices.Equal(g.toAddresses, w.toAddresses) || !slices.Equal(g.ports, w.ports) {
			t.Fatalf("rule %d: got %+v, want %+v", i, g, w)
		}
	}
	if len(origin) != 4 || origin[derivedRuleID(rulA, 1)] != rulA || origin[derivedRuleID(rulB, 1)] != rulB || origin[derivedRuleID(rulB, 3)] != rulB {
		t.Fatalf("origin: %v", origin)
	}
	// The same document reads the same way each time, IDs included: the store upgrades it on every load.
	again, _, _, err := decodeSaved(raw)
	a, _ := canonical(d)
	b, _ := canonical(again)
	if err != nil || string(a) != string(b) {
		t.Fatalf("a second read differs: %v\n%s\n%s", err, a, b)
	}
	// What it reads as is itself a valid document of the current form.
	if _, was, _, err := decodeSaved(a); err != nil || was != schemaVersion {
		t.Fatalf("the upgraded document does not load: %d %v", was, err)
	}
}

func TestLegacyDocumentIsStillChecked(t *testing.T) {
	for name, edit := range map[string]func(d map[string]any){
		"the current form's field in a legacy document": func(d map[string]any) { d["rules"] = []any{} },
		"a rule naming a missing address": func(d map[string]any) {
			d["policy"].(map[string]any)["input"].([]any)[0].(map[string]any)["from"] = []any{"adr_00000009-0000-4000-8000-000000000009"}
		},
	} {
		t.Run(name, func(t *testing.T) {
			var d map[string]any
			if err := json.Unmarshal(legacyDocument(t), &d); err != nil {
				t.Fatal(err)
			}
			edit(d)
			raw, _ := json.Marshal(d)
			if _, _, _, err := decodeSaved(raw); err == nil {
				t.Fatal("accepted")
			}
		})
	}
}

// A zone on a legacy side stood for both families, so a rule could pair "lan or an IPv4 host" with what only
// IPv6 reaches. Split, its host half can never match: it is left out, as the engine before rendered nothing for it.
func TestLegacyRuleWhoseSplitHalfNeverMatchesStillLoads(t *testing.T) {
	for name, edit := range map[string]func(objects, policy map[string]any){
		"an IPv6 destination": func(objects, policy map[string]any) {
			objects["addresses"] = append(objects["addresses"].([]any), map[string]any{"id": adrNet6, "name": "v6net", "kind": "network", "prefix": "2001:db8::/64"})
			rule := policy["forward"].([]any)[0].(map[string]any)
			rule["from"], rule["to"] = []any{adrHost, legacyZone}, []any{adrNet6}
		},
		"an ICMPv6 service": func(objects, policy map[string]any) {
			objects["services"] = append(objects["services"].([]any), map[string]any{"id": svcGroup, "name": "ping6", "protocol": "icmpv6", "types": []any{"echo-request"}})
			policy["forward"].([]any)[0].(map[string]any)["from"] = []any{adrHost, legacyZone}
			policy["forward"].([]any)[0].(map[string]any)["to"] = []any{}
			policy["forward"].([]any)[0].(map[string]any)["services"] = []any{svcGroup}
		},
	} {
		t.Run(name, func(t *testing.T) {
			var m map[string]any
			if err := json.Unmarshal(legacyDocument(t), &m); err != nil {
				t.Fatal(err)
			}
			edit(m["objects"].(map[string]any), m["policy"].(map[string]any))
			raw, _ := json.Marshal(m)
			d, _, origin, err := decodeSaved(raw)
			if err != nil {
				t.Fatalf("a document the engine before saved does not load: %v", err)
			}
			var ids []string
			for _, r := range d.Rules {
				ids = append(ids, r.ID)
			}
			// rulB's zone half stays and its host half is gone; rulA is split as before.
			if want := []string{rulA, derivedRuleID(rulA, 1), rulB, rulC}; !slices.Equal(ids, want) {
				t.Fatalf("rules %v, want %v", ids, want)
			}
			if _, kept := origin[derivedRuleID(rulB, 1)]; kept || len(origin) != 1 {
				t.Fatalf("origin still names the rule left out: %v", origin)
			}
		})
	}
	// A rule that can never match and was not split is refused, as any document's is.
	var m map[string]any
	_ = json.Unmarshal(legacyDocument(t), &m)
	objects := m["objects"].(map[string]any)
	objects["addresses"] = append(objects["addresses"].([]any), map[string]any{"id": adrNet6, "name": "v6net", "kind": "network", "prefix": "2001:db8::/64"})
	rule := m["policy"].(map[string]any)["forward"].([]any)[1].(map[string]any)
	rule["from"], rule["to"] = []any{adrHost}, []any{adrNet6}
	raw, _ := json.Marshal(m)
	if _, _, _, err := decodeSaved(raw); err == nil {
		t.Fatal("a rule that never matched in the form before was accepted")
	}
}

// TestLegacyFormsLoad holds documents of the later schemas a release wrote. A release moved a configuration to
// schema 2 once a restore left a link's password unresolved, and to schema 3 once it held roles; either stayed
// after that, so schema 3 also comes with no roles. Each is the schema 1 document with those additions, and loads
// as the current form with its rules upgraded and what made it that schema intact.
func TestLegacyFormsLoad(t *testing.T) {
	const eth, ppp, role = "lnk_00000001-0000-4000-8000-000000000001", "lnk_00000002-0000-4000-8000-000000000002", "rol_00000001-0000-4000-8000-000000000001"
	links := []any{
		map[string]any{"id": eth, "name": "wan0", "kind": "ethernet", "mtu": 1500, "enabled": true, "permanentMac": "02:00:00:00:00:01"},
		map[string]any{"id": ppp, "name": "wan", "kind": "pppoe", "mtu": 1492, "enabled": true, "parent": eth, "username": "user", "password": map[string]any{"secret": "WAN_PASSWORD", "unresolved": true}},
	}
	roles := []any{map[string]any{"id": role, "name": "Operator", "capabilities": []any{"configuration.write", "status.read"}}}
	for _, tc := range []struct {
		schema int
		roles  []any
	}{{2, nil}, {3, roles}, {3, []any{}}} {
		var doc map[string]any
		if err := json.Unmarshal(legacyDocument(t), &doc); err != nil {
			t.Fatal(err)
		}
		doc["schemaVersion"], doc["links"] = tc.schema, links
		if tc.roles != nil {
			doc["roles"] = tc.roles
		}
		raw, err := canonical(doc)
		if err != nil {
			t.Fatal(err)
		}
		d, stored, _, err := decodeSaved(raw)
		if err != nil || stored != tc.schema || d.SchemaVersion != schemaVersion {
			t.Fatalf("schema %d: stored=%d schema=%d: %v", tc.schema, stored, d.SchemaVersion, err)
		}
		if len(d.Rules) != 7 || len(d.Aliases.Addresses) != 1 {
			t.Fatalf("schema %d: rules %d, aliases %+v", tc.schema, len(d.Rules), d.Aliases)
		}
		if len(d.Links) != 2 || d.Links[1].Password == nil || !d.Links[1].Password.Unresolved {
			t.Fatalf("schema %d: links: %+v", tc.schema, d.Links)
		}
		if len(d.Roles) != len(tc.roles) || len(tc.roles) == 1 && (d.Roles[0].ID != role || len(d.Roles[0].Capabilities) != 2) {
			t.Fatalf("schema %d: roles: %+v", tc.schema, d.Roles)
		}
	}
}

// A schema 3 forward negating no sources matched every source; it still loads as it was saved.
func TestLegacyEmptyNegatedSourceLoads(t *testing.T) {
	var doc map[string]any
	if err := json.Unmarshal(legacyDocument(t), &doc); err != nil {
		t.Fatal(err)
	}
	doc["schemaVersion"], doc["roles"] = 3, []any{}
	doc["nat"] = map[string]any{"outbound": map[string]any{"mode": "none"}, "portForwards": []any{map[string]any{
		"id": "pfw_00000001-0000-4000-8000-000000000001", "name": "web", "enabled": true, "ingressZones": []any{legacyZone},
		"protocol": "tcp", "from": []any{}, "fromNegated": true, "to": map[string]any{"self": true}, "ports": "8080",
		"target": map[string]any{"address": "192.0.2.10"}}}}
	raw, err := canonical(doc)
	if err != nil {
		t.Fatal(err)
	}
	d, _, _, err := decodeSaved(raw)
	if err != nil || len(d.NAT.PortForwards) != 1 || !d.NAT.PortForwards[0].FromNegated {
		t.Fatalf("forwards %+v: %#v", d.NAT.PortForwards, err)
	}
}

// sorted4 is the fixture as schema 4 saved it, its addresses in the order of their text.
func sorted4(t *testing.T, edit func(d map[string]any)) []byte {
	t.Helper()
	d := servicesFixture(t)
	edit(d)
	given, err := canonical(d)
	if err != nil {
		t.Fatal(err)
	}
	current, err := decodeDeclaration(given)
	if err != nil {
		t.Fatal(err)
	}
	current.SchemaVersion = legacyTarget
	raw, err := canonical(current)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// A document of schema 4 reads as it was, byte for byte but for the schema: its sorted order becomes the order kept.
func TestSchema4ReadsAsItWas(t *testing.T) {
	addresses := func(d map[string]any) []any {
		return segmentsOf(d)[1].(map[string]any)["addressing"].(map[string]any)["ipv4"].(map[string]any)["addresses"].([]any)
	}
	raw := sorted4(t, func(d map[string]any) {
		v4 := segmentsOf(d)[1].(map[string]any)["addressing"].(map[string]any)["ipv4"].(map[string]any)
		v4["addresses"] = []any{"192.0.2.7/24", "9.0.0.1/24"}
		segmentsOf(d)[1].(map[string]any)["addressing"].(map[string]any)["ipv6"] = map[string]any{"mode": "static", "addresses": []any{"fd00:1::1/64", "fd00:9::1/64"}}
	})
	// The engine of schema 4 took them in any order, from a file of settings sync for one, and sorted them.
	var given map[string]any
	if err := json.Unmarshal(raw, &given); err != nil {
		t.Fatal(err)
	}
	if got := addresses(given); got[0] != "192.0.2.7/24" {
		t.Fatalf("the fixture is not sorted: %v", got)
	}
	slices.Reverse(addresses(given))
	v6 := segmentsOf(given)[1].(map[string]any)["addressing"].(map[string]any)["ipv6"].(map[string]any)["addresses"].([]any)
	slices.Reverse(v6)
	reversed, _ := json.Marshal(given)
	want := strings.Replace(string(raw), `"schemaVersion":4`, `"schemaVersion":5`, 1)
	for name, saved := range map[string][]byte{"as saved": raw, "reversed": reversed} {
		d, stored, origin, err := decodeSaved(saved)
		if err != nil || stored != legacyTarget || origin != nil {
			t.Fatalf("%s: stored %d, origin %v: %#v", name, stored, origin, err)
		}
		if got, _ := canonical(d); string(got) != want {
			t.Errorf("%s reads as\n%s\nwant\n%s", name, got, want)
		}
	}
}

// Schema 5 keeps the addresses of a segment in the order given.
func TestAddressesKeepTheirOrder(t *testing.T) {
	for _, order := range [][]string{{"192.0.2.7/24", "10.0.0.1/24"}, {"192.0.2.7/24", "198.51.100.1/24"}} {
		d := servicesFixture(t)
		segmentsOf(d)[1].(map[string]any)["addressing"].(map[string]any)["ipv4"].(map[string]any)["addresses"] = []any{order[0], order[1]}
		read, err := decodeMap(t, d)
		if err != nil {
			t.Fatal(err)
		}
		raw, _ := canonical(read)
		again, stored, _, err := decodeSaved(raw)
		if err != nil || stored != schemaVersion || !slices.Equal(again.Segments[1].Addressing.IPv4.Addresses, order) {
			t.Fatalf("%v came back as %v: %v", order, again.Segments[1].Addressing.IPv4.Addresses, err)
		}
	}
}

// A feed that schema 4 held in the state flex has the two settings flex stood for, or none with credentials.
func TestSchema4FlexIsTwoSettings(t *testing.T) {
	for name, c := range map[string]struct {
		feed      map[string]any
		state     string
		skip, old bool
	}{
		"flex":                  {map[string]any{"state": "flex"}, "enabled", true, true},
		"flex with credentials": {map[string]any{"state": "flex", "credential": "fcr_1"}, "enabled", false, false},
		"flex without one":      {map[string]any{"state": "flex", "skipCertificateCheck": false}, "enabled", false, true},
		"on hold":               {map[string]any{"state": "hold"}, "hold", false, false},
		"one setting":           {map[string]any{"allowOldTls": true}, "", false, true},
	} {
		m := map[string]any{"pfblockerng": map[string]any{"ipFeeds": []any{c.feed}}}
		upgradeSortedAddresses(m)
		raw, _ := json.Marshal(c.feed)
		var f pfbFeed
		if err := json.Unmarshal(raw, &f); err != nil || f.State != c.state || f.SkipCertificateCheck != c.skip || f.AllowOldTLS != c.old {
			t.Errorf("%s: %s, %v", name, raw, err)
		}
	}
}

// A change of the first address that leaves a DHCP server behind is refused in words that name the server, for all it uses.
func TestOutsideServedNamesTheServer(t *testing.T) {
	d := servicesFixture(t)
	lan := segmentsOf(d)[1].(map[string]any)
	addressing := lan["addressing"].(map[string]any)
	addressing["ipv4"].(map[string]any)["addresses"] = []any{"198.51.100.1/24", "192.0.2.7/24"}
	addressing["ipv6"] = map[string]any{"mode": "static", "addresses": []any{"fd00:9::1/64", "fd00:1::1/64"}, "ra": map[string]any{"mode": "managed"}}
	d["dhcp"].([]any)[0].(map[string]any)["gateway"] = "192.0.2.1"
	d["dhcp6"] = []any{map[string]any{"id": "dh6_00000001-0000-4000-8000-000000000001", "name": "lan6", "segment": lan["id"],
		"ranges":       []any{map[string]any{"first": "fd00:1::100", "last": "fd00:1::1ff"}},
		"staticLeases": []any{map[string]any{"duid": "00:03:00:01:02:00:00:00:00:10", "address": "fd00:1::10"}}}}
	_, err := decodeMap(t, d)
	refused, _ := err.(validationError)
	for path, want := range map[string][3]string{
		"/dhcp/0/ranges/0":                {"192.0.2.100–192.0.2.199", "lan", "198.51.100.0/24"},
		"/dhcp/0/gateway":                 {"192.0.2.1", "lan", "198.51.100.0/24"},
		"/dhcp/0/staticLeases/0/address":  {"192.0.2.10", "lan", "198.51.100.0/24"},
		"/dhcp6/0/ranges/0":               {"fd00:1::100–fd00:1::1ff", "lan6", "fd00:9::/64"},
		"/dhcp6/0/staticLeases/0/address": {"fd00:1::10", "lan6", "fd00:9::/64"},
	} {
		i := slices.IndexFunc(refused, func(f FieldError) bool { return f.Path == path })
		if i < 0 {
			t.Errorf("%s is not refused: %#v", path, err)
			continue
		}
		f := refused[i]
		if got := [3]any{f.Params["value"], f.Params["name"], f.Params["subnet"]}; f.Key != string(dhcpOutsideServed) || got != [3]any{want[0], want[1], want[2]} {
			t.Errorf("%s: %s %v, want %v", path, f.Key, got, want)
		}
	}
}

// Whatever needs one address of a segment takes the first given, not the first by its text.
func TestTheFirstAddressServes(t *testing.T) {
	const seg = "seg_1"
	d := &declaration{Segments: []segment{{ID: seg}}}
	a := &d.Segments[0].Addressing
	a.IPv4.Mode, a.IPv4.Addresses = render.IPv4Static, []string{"192.0.2.7/24", "10.0.0.1/24"}
	a.IPv6.Mode, a.IPv6.Addresses = render.IPv6Static, []string{"fe80::1/64", "fd00:9::1/64", "fd00:1::1/64"}
	for name, served := range map[string]func(*declaration, string) (netip.Prefix, bool){"192.0.2.7/24": servedPrefix, "fd00:9::1/64": servedV6} {
		if p, ok := served(d, seg); !ok || p.String() != name {
			t.Errorf("got %s, want %s", p, name)
		}
	}
	if p, ok := servedV6Static(d, seg); !ok || p.String() != "fd00:9::1/64" {
		t.Errorf("DHCPv6 serves %s", p)
	}
	kept := `{"management":{"segment":"seg_1"},"segments":[{"id":"seg_1","addressing":{"ipv4":{"mode":"static","addresses":["192.0.2.7/24","10.0.0.1/24"]}}}]}`
	if got := KeptAddress([]byte(kept)); got != "192.0.2.7" {
		t.Errorf("a kept copy comes back on %q", got)
	}
}

// A document of schema 4 that fits the size limit still does once upgraded, however many characters JSON may escape it holds.
func TestSchema4NearTheSizeLimitLoads(t *testing.T) {
	raw := sorted4(t, func(d map[string]any) {
		var scripts []any
		for i := range 20 { // 1.2 MiB as saved, over 7 MiB with every & escaped
			scripts = append(scripts, map[string]any{"id": fmt.Sprintf("lsc_%08d-0000-4000-8000-000000000001", i),
				"name": fmt.Sprintf("ip_pre_big%d.star", i), "content": "# " + strings.Repeat("&", 60_000)})
		}
		d["pfblockerng"] = map[string]any{"scripts": scripts}
	})
	if _, stored, _, err := decodeSaved(raw); err != nil || stored != legacyTarget {
		t.Fatalf("stored %d: %v", stored, err)
	}
}
