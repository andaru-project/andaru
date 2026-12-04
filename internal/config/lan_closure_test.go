package config

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
)

func TestManagementLANClosure(t *testing.T) {
	vlan := 6
	d := declaration{
		Management: &management{Segment: "seg-lan", AllowedSources: []string{"addr-admin"}, RecoverySegments: []string{"seg-iot"}},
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
	raw, err := managementLAN(d, map[string]string{"WAN_PASSWORD": "TEST_ONLY_SECRET"})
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
}

func TestUplinkManagementRefused(t *testing.T) {
	base := func() declaration {
		return declaration{
			Management: &management{Segment: "seg"},
			Links:      []link{{identity: identity{ID: "link"}, Kind: "ethernet", Enabled: true}},
			Segments: []segment{{
				identity: identity{ID: "seg"}, Link: "link",
				Addressing: addressing{IPv4: ipv4{Mode: "static", Addresses: []string{"192.0.2.1/24"}}, IPv6: ipv6{Mode: "none"}},
			}},
		}
	}
	d := base()
	d.Segments[0].Addressing.IPv4.Gateway = "192.0.2.254"
	raw, err := managementLAN(d, nil)
	if err == nil || !strings.Contains(err.Error(), "UPLINK_MANAGEMENT") || raw != nil {
		t.Fatalf("got %q %v", raw, err)
	}
}

func TestNoManagementRefused(t *testing.T) {
	raw, err := managementLAN(declaration{}, nil)
	if err == nil || !strings.Contains(err.Error(), "NO_MANAGEMENT") || raw != nil {
		t.Fatalf("got %q %v", raw, err)
	}
}

// keptLAN records the closure of the policy fixture with the delegated LAN as management, reached from a group.
func keptLAN(t *testing.T) []byte {
	t.Helper()
	d := policyFixture(t)
	d["management"] = map[string]any{"segment": item(segmentsOf(d), 1)["id"], "allowedSources": []any{adrGroup}}
	decl, err := decodeMap(t, d)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := managementLAN(decl, map[string]string{"WAN_PASSWORD": "TEST_ONLY_SECRET"})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestKeptLANDeclaration(t *testing.T) {
	docs, err := KeptDeclaration(keptLAN(t))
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
	if d.Management == nil || len(d.Segments) != 1 || d.Segments[0].Name != "lan" || len(d.Links) != 3 || len(d.Zones) != 1 || len(d.Aliases.Addresses) != 2 {
		t.Fatalf("declaration = %s", docs.Configuration)
	}
	if d.DNS != nil || len(d.DHCP) != 0 || len(d.DHCP6) != 0 || len(d.NAT.PortForwards) != 0 || len(d.Rules) != 0 {
		t.Fatalf("services or policy came along: %s", docs.Configuration)
	}
	if d.Segments[0].Addressing.IPv6.Mode != "none" {
		t.Fatalf("IPv6 delegated from the uplink came along: %+v", d.Segments[0].Addressing.IPv6)
	}
	if strings.Contains(string(docs.ConfigurationSecrets), "TEST_ONLY_SECRET") || strings.Contains(string(docs.Configuration), "wan") {
		t.Fatalf("the uplink came along: %s %s", docs.Configuration, docs.ConfigurationSecrets)
	}
}

func TestKeptLANRefusesUplink(t *testing.T) {
	var doc map[string]any
	if err := json.Unmarshal(keptLAN(t), &doc); err != nil {
		t.Fatal(err)
	}
	seg := doc["segments"].([]any)[0].(map[string]any)
	seg["addressing"].(map[string]any)["ipv4"].(map[string]any)["gateway"] = "192.0.2.254"
	body, _ := json.Marshal(doc)
	if _, err := KeptDeclaration(body); err == nil || !strings.Contains(err.Error(), "UPLINK_MANAGEMENT") {
		t.Fatalf("uplink closure: %v", err)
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
	if _, err := KeptDeclaration(body); err == nil {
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
	// Its only address was the delegated IPv6, which a copy cannot keep.
	seg := doc["segments"].([]any)[0].(map[string]any)
	seg["addressing"].(map[string]any)["ipv4"] = map[string]any{"mode": "none"}
	body, _ := json.Marshal(doc)
	if _, err := KeptDeclaration(body); err == nil || !strings.Contains(err.Error(), "NO_ADDRESS") {
		t.Fatalf("addressless management LAN: %v", err)
	}
}

// A kept copy carries no DHCPv6 server, so an advertisement that points clients at one becomes SLAAC, which a reset
// apply accepts; the saved declaration keeps its own mode.
func TestKeptSegmentDropsDHCPv6Advertisements(t *testing.T) {
	yes, no := true, false
	for _, ra := range []*advertisement{
		{Mode: "managed"}, {Mode: "assisted"}, {Mode: "stateless"},
		{Enabled: &yes, Managed: &yes, OtherInfo: &no},
	} {
		d := declaration{
			Management: &management{Segment: "seg"},
			Links:      []link{{identity: identity{ID: "link"}, Kind: "ethernet", Enabled: true}},
			Segments: []segment{{
				identity: identity{ID: "seg"}, Link: "link",
				Addressing: addressing{IPv4: ipv4{Mode: "static", Addresses: []string{"192.0.2.1/24"}}, IPv6: ipv6{Mode: "static", Addresses: []string{"2001:db8::1/64"}, RA: ra}},
			}},
		}
		raw, err := managementLAN(d, nil)
		if err != nil {
			t.Fatal(err)
		}
		var kept struct{ Segments []segment }
		if err := json.Unmarshal(raw, &kept); err != nil {
			t.Fatal(err)
		}
		if got := kept.Segments[0].Addressing.IPv6.RA.mode(); got != "unmanaged" {
			t.Errorf("%+v: kept mode %q", *ra, got)
		}
		if d.Segments[0].Addressing.IPv6.RA != ra || ra.mode() == "unmanaged" {
			t.Errorf("%+v: the saved declaration changed", *ra)
		}
	}
	unmanaged := &advertisement{Mode: "router"}
	if got := keptSegment(segment{Addressing: addressing{IPv6: ipv6{RA: unmanaged}}}).Addressing.IPv6.RA; got != unmanaged {
		t.Error("a mode that needs no DHCPv6 server changed")
	}
}

// An incomplete legacy advertisement is left alone for validation to refuse, not dereferenced.
func TestKeptSegmentLeavesIncompleteLegacyAdvertisements(t *testing.T) {
	incomplete := &advertisement{}
	if got := keptSegment(segment{Addressing: addressing{IPv6: ipv6{RA: incomplete}}}).Addressing.IPv6.RA; got != incomplete {
		t.Error("an incomplete advertisement changed")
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
	raw, err := managementLAN(decl, nil)
	if err != nil {
		t.Fatal(err)
	}
	docs, err := KeptDeclaration(raw)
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
	docs, err := KeptDeclaration(raw)
	if err != nil {
		t.Fatal(err)
	}
	if err = ValidateBackupDocuments(docs); err != nil || strings.Contains(string(docs.Configuration), "crt_") {
		t.Fatalf("%v: %s", err, docs.Configuration)
	}
}
