package config

import (
	"encoding/json"
	"errors"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"testing"
)

func TestManagementLANClosure(t *testing.T) {
	vlan := 6
	d := declaration{
		Management: &management{Segment: "seg-lan", AllowedSources: []string{"addr-admin"}, RecoverySegments: []string{"seg-iot"}, Zones: []string{"zone-tailnet"}},
		Zones:      []zone{{identity: identity{ID: "zone-lan", Name: "lan"}}},
		Links: []link{
			{identity: identity{ID: "link-nic"}, Kind: "ethernet", Enabled: true},
			{identity: identity{ID: "link-vlan"}, Kind: "vlan", Enabled: true, Parent: "link-nic", VLANID: &vlan},
		},
		Segments: []segment{{
			identity: identity{ID: "seg-lan", Name: "lan"},
			Link:     "link-vlan", Zone: "zone-lan",
			Addressing: addressing{IPv4: ipv4{Mode: "static", Addresses: []string{"192.0.2.1/24"}}, IPv6: ipv6{Mode: "none"}},
		}},
	}
	raw, err := managementLAN(d)
	if err != nil {
		t.Fatal(err)
	}
	body := string(raw)
	for _, want := range []string{`"kind":"lan-closure"`, `"segment":"seg-lan"`, `"addr-admin"`, `"link-vlan"`, `"link-nic"`, `"zone-lan"`} {
		if !strings.Contains(body, want) {
			t.Fatalf("missing %s in %s", want, body)
		}
	}
	if strings.Contains(body, "TEST_ONLY_SECRET") || strings.Contains(body, "WAN_PASSWORD") {
		t.Fatalf("unbound secret leaked: %s", body)
	}
	if strings.Contains(body, "seg-iot") {
		t.Fatalf("a recovery segment the closure does not hold came along: %s", body)
	}
	if strings.Contains(body, "zone-tailnet") {
		t.Fatalf("a management zone the closure does not hold came along: %s", body)
	}
}

func TestNoManagementRefused(t *testing.T) {
	raw, err := managementLAN(declaration{})
	if err == nil || !strings.Contains(err.Error(), "NO_MANAGEMENT") || raw != nil {
		t.Fatalf("got %q %v", raw, err)
	}
}

// keptLAN records the closure of the policy fixture with the LAN as management, reached from a group.
func keptLAN(t *testing.T) []byte {
	t.Helper()
	d := policyFixture(t)
	d["management"] = map[string]any{"segment": item(segmentsOf(d), 1)["id"], "allowedSources": []any{adrGroup}}
	decl, err := decodeMap(t, d)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := managementLAN(decl)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestKeptLANDeclaration(t *testing.T) {
	docs, err := KeptDeclaration(keptLAN(t), ManagementDHCP{})
	if err != nil {
		t.Fatal(err)
	}
	if err = ValidateBackupDocuments(docs); err != nil {
		t.Fatalf("%v: %s", err, docs.Configuration)
	}
	var d declaration
	if err = json.Unmarshal(docs.Configuration, &d); err != nil {
		t.Fatal(err)
	}
	if d.Management == nil || len(d.Segments) != 1 || d.Segments[0].Name != "lan" || len(d.Links) != 3 || len(d.Zones) != 2 || d.Zones[1].Name != "WAN" || len(d.Aliases.Addresses) != 2 {
		t.Fatalf("declaration = %s", docs.Configuration)
	}
	if len(d.DHCP) != 0 || len(d.DHCP6) != 0 || len(d.NAT.PortForwards) != 0 {
		t.Fatalf("services or policy came along: %s", docs.Configuration)
	}
	// The policy is the box's defaults, as after the install seed.
	// The rules are named after the kept zone, which the fixture calls lan.
	if !defaultRulesFrom(d, d.Segments[0].Zone, "Allow lan to this firewall", "Allow lan to any network") || d.NAT.Outbound.Mode != "automatic" || !reflect.DeepEqual(d.DNS, defaultDNS(d.Segments[0].ID)) {
		t.Fatalf("defaults = %s", docs.Configuration)
	}
	if strings.Contains(string(docs.ConfigurationSecrets), "TEST_ONLY_SECRET") || strings.Contains(string(docs.Configuration), "wan") {
		t.Fatalf("the uplink came along: %s %s", docs.Configuration, docs.ConfigurationSecrets)
	}
}

// A copy edited to give management a gateway makes it reach out, which validation refuses.
func TestKeptLANRefusesAGateway(t *testing.T) {
	var doc map[string]any
	if err := json.Unmarshal(keptLAN(t), &doc); err != nil {
		t.Fatal(err)
	}
	doc["segments"].([]any)[0].(map[string]any)["addressing"].(map[string]any)["ipv4"].(map[string]any)["gateway"] = "192.0.2.254"
	body, _ := json.Marshal(doc)
	_, err := KeptDeclaration(body, ManagementDHCP{})
	var f *Fault
	if !errors.As(err, &f) || !slices.ContainsFunc(f.Details, func(e FieldError) bool { return e.Key == string(policyManagementUplink) }) {
		t.Fatal(err)
	}
}

// A management segment that carries IPv6 is kept with its static IPv4 address only: the copy validates on its own.
func TestKeptLANDropsIPv6(t *testing.T) {
	for name, v6addr := range map[string]map[string]any{
		"static":                  {"mode": "static", "addresses": []any{"2001:db8:1::1/64"}},
		"from a delegated prefix": {"mode": "delegated", "from": "seg_00000000-0000-4000-8000-000000000001", "subnetId": "abba", "ra": map[string]any{"mode": "stateless"}},
	} {
		t.Run(name, func(t *testing.T) {
			d := policyFixture(t)
			lan := item(segmentsOf(d), 1)
			lan["addressing"].(map[string]any)["ipv6"] = v6addr
			d["management"] = map[string]any{"segment": lan["id"], "allowedSources": []any{adrHost, adrNet6},
				"ssh": map[string]any{"enabled": true, "port": 2222, "passwords": true}}
			decl := accepted(t, d)
			raw, err := managementLAN(decl)
			if err != nil {
				t.Fatal(err)
			}
			docs, err := KeptDeclaration(raw, ManagementDHCP{})
			if err != nil {
				t.Fatalf("%v: %s", err, raw)
			}
			var kept declaration
			if err = json.Unmarshal(docs.Configuration, &kept); err != nil {
				t.Fatal(err)
			}
			want := addressing{IPv4: ipv4{Mode: "static", Addresses: []string{"192.0.2.7/24"}}, IPv6: ipv6{Mode: "none"}}
			if len(kept.Segments) != 1 || !reflect.DeepEqual(kept.Segments[0].Addressing, want) {
				t.Fatalf("kept addressing = %s", docs.Configuration)
			}
			// An IPv6 allowed source stays: it narrows who may manage once IPv6 is given back.
			if !slices.Equal(kept.Management.AllowedSources, []string{adrHost, adrNet6}) {
				t.Fatalf("allowed sources = %v", kept.Management.AllowedSources)
			}
			// A factory reset turns SSH off.
			if kept.Management.SSH != nil {
				t.Fatalf("SSH came along: %+v", kept.Management.SSH)
			}
		})
	}
}

// A copy edited to give management IPv6 is restored with the static IPv4 address only.
func TestKeptLANDropsEditedIPv6(t *testing.T) {
	var doc map[string]any
	if err := json.Unmarshal(keptLAN(t), &doc); err != nil {
		t.Fatal(err)
	}
	doc["segments"].([]any)[0].(map[string]any)["addressing"].(map[string]any)["ipv6"] = map[string]any{"mode": "static", "addresses": []any{"2001:db8:1::1/64"}}
	body, _ := json.Marshal(doc)
	docs, err := KeptDeclaration(body, ManagementDHCP{})
	if err != nil {
		t.Fatal(err)
	}
	var kept declaration
	if err = json.Unmarshal(docs.Configuration, &kept); err != nil {
		t.Fatal(err)
	}
	if kept.Segments[0].Addressing.IPv6.Mode != "none" {
		t.Fatalf("kept IPv6: %s", docs.Configuration)
	}
}

// A copy recorded before groups carried their members cannot be repaired without widening who may reach management,
// so it is refused, and disaster boot moves on to the next copy.
func TestKeptLANRefusesGroupWithoutMembers(t *testing.T) {
	var doc map[string]any
	if err := json.Unmarshal(keptLAN(t), &doc); err != nil {
		t.Fatal(err)
	}
	// Before groups carried their members, only the group itself was recorded.
	doc["addresses"] = slices.DeleteFunc(doc["addresses"].([]any), func(a any) bool { return a.(map[string]any)["id"] != adrGroup })
	body, _ := json.Marshal(doc)
	if _, err := KeptDeclaration(body, ManagementDHCP{}); err == nil {
		t.Fatal("a group with no members left validated")
	} else if !strings.Contains(err.Error(), "VALIDATION") {
		t.Fatalf("older copy: %v", err)
	}
}

func TestKeptLANRefusesNoAddress(t *testing.T) {
	var doc map[string]any
	if err := json.Unmarshal(keptLAN(t), &doc); err != nil {
		t.Fatal(err)
	}
	// Without its static IPv4 address, nobody could reach the management segment it restores.
	seg := doc["segments"].([]any)[0].(map[string]any)
	seg["addressing"].(map[string]any)["ipv4"] = map[string]any{"mode": "none"}
	body, _ := json.Marshal(doc)
	_, err := KeptDeclaration(body, ManagementDHCP{})
	var f *Fault
	if !errors.As(err, &f) || !slices.ContainsFunc(f.Details, func(e FieldError) bool { return e.Key == string(policyManagementStaticIPv4) }) {
		t.Fatalf("addressless management LAN: %v", err)
	}
}

func TestKeptLANPreservesLiteralAllowedSources(t *testing.T) {
	d := policyFixture(t)
	d["management"] = map[string]any{
		"segment":        item(segmentsOf(d), 1)["id"],
		"allowedSources": []any{"192.0.2.50", "192.0.2.0/24"},
	}
	decl, err := decodeMap(t, d)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := managementLAN(decl)
	if err != nil {
		t.Fatal(err)
	}
	docs, err := KeptDeclaration(raw, ManagementDHCP{})
	if err != nil {
		t.Fatal(err)
	}
	if err := ValidateBackupDocuments(docs); err != nil {
		t.Fatalf("kept LAN with literal allowedSources failed: %v\n%s", err, docs.Configuration)
	}
	if !strings.Contains(string(docs.Configuration), `"192.0.2.50"`) {
		t.Fatalf("literal source missing from kept declaration: %s", docs.Configuration)
	}
}

// A kept copy holds no private keys, so it restores without the certificate management named.
func TestKeptCopiesDropCertificates(t *testing.T) {
	var lan map[string]any
	if err := json.Unmarshal(keptLAN(t), &lan); err != nil {
		t.Fatal(err)
	}
	lan["management"].(map[string]any)["certificate"] = "crt_6c1f5d0e-2b3a-4c5d-8e9f-0a1b2c3d4e5f"
	raw, _ := json.Marshal(lan)
	docs, err := KeptDeclaration(raw, ManagementDHCP{})
	if err != nil {
		t.Fatal(err)
	}
	if err = ValidateBackupDocuments(docs); err != nil || strings.Contains(string(docs.Configuration), "crt_") {
		t.Fatalf("%v: %s", err, docs.Configuration)
	}
}

// The management segment's own DNS servers give way to the default resolver, which validation refuses beside them.
func TestKeptLANDropsSegmentDNS(t *testing.T) {
	var doc map[string]any
	if err := json.Unmarshal(keptLAN(t), &doc); err != nil {
		t.Fatal(err)
	}
	doc["segments"].([]any)[0].(map[string]any)["addressing"].(map[string]any)["dns"] = map[string]any{"servers": []any{"192.0.2.53"}}
	body, _ := json.Marshal(doc)
	docs, err := KeptDeclaration(body, ManagementDHCP{})
	if err == nil {
		err = ValidateBackupDocuments(docs)
	}
	if err != nil || strings.Contains(string(docs.Configuration), "192.0.2.53") {
		t.Fatalf("%v: %s", err, docs.Configuration)
	}
}

// defaultRulesFrom reports that d's rules are the default ones from zone: to this firewall and to any network, from
// every address of zone, any port.
func defaultRulesFrom(d declaration, zone, toFirewall, toAny string) bool {
	side := func(zones ...string) ruleSide {
		return ruleSide{Zones: append([]string{}, zones...), Addresses: []string{}}
	}
	want := []rule{
		{identity: identity{Name: toFirewall}, Enabled: true, Action: "accept", From: side(zone), To: side(firewallZone), Ports: []string{}},
		{identity: identity{Name: toAny}, Enabled: true, Action: "accept", From: side(zone), To: side(), Ports: []string{}},
	}
	if len(d.Rules) != len(want) {
		return false
	}
	for i, r := range d.Rules {
		if r.ID == "" {
			return false
		}
		r.ID = ""
		if !reflect.DeepEqual(r, want[i]) {
			return false
		}
	}
	return true
}

// A zone name too long to fit in a rule's name leaves it out of the default rules' names.
func TestKeptLANLongZoneName(t *testing.T) {
	var doc map[string]any
	if err := json.Unmarshal(keptLAN(t), &doc); err != nil {
		t.Fatal(err)
	}
	doc["zones"].([]any)[0].(map[string]any)["name"] = strings.Repeat("z", 128)
	body, _ := json.Marshal(doc)
	docs, err := KeptDeclaration(body, ManagementDHCP{})
	var d declaration
	if err == nil {
		err = json.Unmarshal(docs.Configuration, &d)
	}
	if err != nil || !defaultRulesFrom(d, d.Segments[0].Zone, "Default allow to this firewall", "Default allow to any network") {
		t.Fatalf("%v: %s", err, docs.Configuration)
	}
}

// A copy whose management segment names a zone it does not hold is refused, not a panic, before a reset stops anything.
func TestKeptLANRefusesMissingZone(t *testing.T) {
	var doc map[string]any
	if err := json.Unmarshal(keptLAN(t), &doc); err != nil {
		t.Fatal(err)
	}
	doc["zones"] = []any{}
	body, _ := json.Marshal(doc)
	_, err := KeptDeclaration(body, ManagementDHCP{})
	var f *Fault
	if !errors.As(err, &f) || !slices.ContainsFunc(f.Details, func(e FieldError) bool { return e.Key == string(topologyZoneMissing) }) {
		t.Fatalf("zone missing: %v", err)
	}
}

// A reset offers the derived range for a copy whose segment served none, the served range for one that did, and gives
// the fresh declaration the range chosen, named after the segment; a range outside the subnet is refused (#541).
func TestKeptLANDHCP(t *testing.T) {
	body := keptLAN(t)
	offered, err := KeptDHCP(body)
	if err != nil || !offered.Enabled || offered.First == "" {
		t.Fatalf("offered %+v, %v", offered, err)
	}
	docs, err := KeptDeclaration(body, offered)
	if err != nil {
		t.Fatal(err)
	}
	var d declaration
	if err = json.Unmarshal(docs.Configuration, &d); err != nil {
		t.Fatal(err)
	}
	if len(d.DHCP) != 1 || d.DHCP[0].Segment != d.Segments[0].ID || d.DHCP[0].Name != d.Segments[0].Name || d.DHCP[0].ID == "" ||
		!reflect.DeepEqual(d.DHCP[0].Ranges, []dhcpRange{{First: offered.First, Last: offered.Last}}) {
		t.Fatalf("dhcp = %+v", d.DHCP)
	}
	// The closure of that declaration records the range, which a later reset offers again.
	closure, err := managementLAN(d)
	if err != nil {
		t.Fatal(err)
	}
	// An entry with static leases only records no range: the next reset offers the derived one.
	leasesOnly := d
	leasesOnly.DHCP = []dhcpEntry{{identity: d.DHCP[0].identity, Segment: d.DHCP[0].Segment, Ranges: []dhcpRange{}}}
	if raw, err := managementLAN(leasesOnly); err != nil || strings.Contains(string(raw), `"dhcp"`) {
		t.Fatalf("an entry without ranges: %s, %v", raw, err)
	}
	d.DHCP[0].Ranges[0].Last = offered.First
	served, err := managementLAN(d)
	if again, err2 := KeptDHCP(served); err != nil || err2 != nil || again != (ManagementDHCP{Enabled: true, First: offered.First, Last: offered.First}) || !strings.Contains(string(closure), `"dhcp":{"enabled":true`) {
		t.Fatalf("offered again %+v, %v %v: %s", again, err, err2, closure)
	}
	_, err = KeptDeclaration(body, ManagementDHCP{Enabled: true, First: "203.0.113.10", Last: "203.0.113.20"})
	var f *Fault
	if !errors.As(err, &f) || len(f.Details) != 1 || f.Details[0].Path != "/dhcp/0/ranges/0" || f.Details[0].Key != string(dhcpRangeOutsideSubnet) {
		t.Fatalf("an outside range: %v %+v", err, f.Details)
	}
}

// The reset's check of a DHCP choice refuses only the DHCP entry: a copy refused for anything else is the reset's to
// meet as before, and off is never refused. A derived range holding another of the segment's addresses is offered off.
func TestCheckKeptDHCP(t *testing.T) {
	var doc map[string]any
	if err := json.Unmarshal(keptLAN(t), &doc); err != nil {
		t.Fatal(err)
	}
	addressing := doc["segments"].([]any)[0].(map[string]any)["addressing"].(map[string]any)["ipv4"].(map[string]any)
	offered, _ := KeptDHCP(keptLAN(t))
	addressing["gateway"] = "192.0.2.254"
	gateway, _ := json.Marshal(doc)
	if err := CheckKeptDHCP(gateway, offered); err != nil {
		t.Fatalf("a copy refused for its gateway: %v", err)
	}
	if err := CheckKeptDHCP(keptLAN(t), ManagementDHCP{}); err != nil {
		t.Fatalf("off: %v", err)
	}
	delete(addressing, "gateway")
	// The first address serves, and the derived range holds the second.
	p := netip.MustParsePrefix(addressing["addresses"].([]any)[0].(string)).Masked()
	at := func(n int) string {
		a := p.Addr()
		for range n {
			a = a.Next()
		}
		return netip.PrefixFrom(a, p.Bits()).String()
	}
	inside := at(150)
	addressing["addresses"] = []any{at(1), inside}
	two, _ := json.Marshal(doc)
	if got, err := KeptDHCP(two); err != nil || got != (ManagementDHCP{}) {
		t.Fatalf("a derived range holding %s: %+v, %v", inside, got, err)
	}
}

func TestDefaultDHCP(t *testing.T) {
	for address, want := range map[string]ManagementDHCP{
		"192.168.1.1/24":   {true, "192.168.1.100", "192.168.1.199"},
		"10.0.0.254/24":    {true, "10.0.0.100", "10.0.0.199"},
		"192.168.1.150/24": {true, "192.168.1.100", "192.168.1.149"},
		"192.168.1.110/24": {true, "192.168.1.111", "192.168.1.199"},
		"10.1.2.3/8":       {true, "10.1.2.100", "10.1.2.199"},
		"172.16.5.1/16":    {true, "172.16.5.100", "172.16.5.199"},
		"192.168.1.129/25": {true, "192.168.1.178", "192.168.1.227"},
		"192.168.1.1/28":   {true, "192.168.1.6", "192.168.1.11"},
		"192.168.1.1/29":   {true, "192.168.1.3", "192.168.1.5"},
		"192.168.1.4/29":   {true, "192.168.1.3", "192.168.1.3"},
		"192.168.1.1/30":   {},
		"192.168.1.0/31":   {},
		"192.168.1.1/32":   {},
	} {
		if got := DefaultDHCP(netip.MustParsePrefix(address)); got != want {
			t.Errorf("%s: %+v, want %+v", address, got, want)
		}
	}
}

// A kept copy edited by hand to a value of the wrong JSON type is reported without the name of a Go type.
func TestKeptCopyWrongTypeNamesNoGoType(t *testing.T) {
	body := []byte(`{"links": [{"kind": 42}]}`)
	_, dhcpErr := KeptDHCP(body)
	_, declarationErr := KeptDeclaration(body, ManagementDHCP{})
	for decoder, err := range map[string]error{"KeptDHCP": dhcpErr, "KeptDeclaration": declarationErr} {
		if err == nil || !strings.HasSuffix(err.Error(), "links.0.kind of type string") {
			t.Errorf("%s: error = %v", decoder, err)
		}
	}
}
