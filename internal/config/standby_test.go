package config

import (
	"errors"
	"reflect"
	"slices"
	"testing"
)

// The standby address is one of the management segment's static IPv4 addresses (the fixture's LAN holds
// 192.0.2.7/24); its gateway a neighbour in its subnet.
func TestManagementStandbyValidation(t *testing.T) {
	for name, tc := range map[string]struct {
		address, gateway, key string
	}{
		"valid":                  {"192.0.2.7/24", "192.0.2.1", ""},
		"the second address":     {"192.0.2.8/24", "192.0.2.7", ""},
		"another address":        {"198.51.100.7/24", "198.51.100.1", string(policyManagementStandbyAddress)},
		"another prefix length":  {"192.0.2.7/25", "192.0.2.1", string(policyManagementStandbyAddress)},
		"no prefix":              {"192.0.2.7", "192.0.2.1", string(policyManagementStandbyAddress)},
		"gateway is the address": {"192.0.2.7/24", "192.0.2.7", string(policyManagementStandbyGateway)},
		"gateway outside subnet": {"192.0.2.7/24", "203.0.113.1", string(policyManagementStandbyGateway)},
		"network address":        {"192.0.2.7/24", "192.0.2.0", string(policyManagementStandbyGateway)},
		"broadcast address":      {"192.0.2.7/24", "192.0.2.255", string(policyManagementStandbyGateway)},
	} {
		t.Run(name, func(t *testing.T) {
			d := policyFixture(t)
			v4(d, 1)["addresses"] = []any{"192.0.2.7/24", "192.0.2.8/24"}
			d["management"].(map[string]any)["standby"] = map[string]any{"address": tc.address, "gateway": tc.gateway}
			_, err := decodeMap(t, d)
			if tc.key == "" {
				if err != nil {
					t.Fatal(err)
				}
				return
			}
			if v, _ := err.(validationError); !slices.ContainsFunc(v, func(e FieldError) bool { return e.Key == tc.key }) {
				t.Fatalf("want %s, got %v", tc.key, err)
			}
		})
	}
	// A /31 has no network or broadcast address; a /32 leaves no room for a gateway. A short prefix can hold a
	// multicast or loopback address, which no route takes as its gateway.
	for _, tc := range []struct{ address, gateway, key string }{
		{"192.0.2.6/31", "192.0.2.7", ""},
		{"192.0.2.7/1", "224.0.0.1", string(policyManagementStandbyGateway)},
		{"10.0.0.7/1", "127.0.0.1", string(policyManagementStandbyGateway)},
		{"192.0.2.7/31", "192.0.2.6", ""},
		{"192.0.2.7/32", "192.0.2.7", string(policyManagementStandbyNoGateway)},
	} {
		d := policyFixture(t)
		v4(d, 1)["addresses"] = []any{tc.address}
		d["management"].(map[string]any)["standby"] = map[string]any{"address": tc.address, "gateway": tc.gateway}
		_, err := decodeMap(t, d)
		if v, _ := err.(validationError); tc.key == "" && err != nil || tc.key != "" && !slices.ContainsFunc(v, func(e FieldError) bool { return e.Key == tc.key }) {
			t.Fatalf("%s via %s: want %q, got %v", tc.address, tc.gateway, tc.key, err)
		}
	}
	// The schema takes both fields, and an IPv4 gateway only.
	for _, standby := range []map[string]any{{"address": "192.0.2.7/24"}, {"address": "192.0.2.7/24", "gateway": "2001:db8::1"}} {
		d := policyFixture(t)
		d["management"].(map[string]any)["standby"] = standby
		if _, err := decodeMap(t, d); err == nil {
			t.Fatalf("accepted %v", standby)
		}
	}
}

// standbyFixture is the policy fixture with a second static address on the management LAN, the standby block, a
// DHCP server and an IPsec connection, and the web interface's certificate when cert says so.
func standbyFixture(t *testing.T, cert bool) map[string]any {
	t.Helper()
	d := ipsecPKI(t, policyFixture(t))
	lan := item(segmentsOf(d), 1)
	v4(d, 1)["addresses"] = []any{"192.0.2.7/24", "192.0.2.8/24"}
	m := d["management"].(map[string]any)
	m["standby"] = map[string]any{"address": "192.0.2.8/24", "gateway": "192.0.2.7"}
	m["ssh"] = map[string]any{"enabled": true, "port": 2222, "passwords": false, "segments": []any{item(segmentsOf(d), 0)["id"]}}
	if cert {
		m["certificate"] = ipsCrt
	}
	d["dhcp"] = []any{map[string]any{"id": "dhp_00000000-0000-4000-8000-000000000001", "name": "lan", "segment": lan["id"],
		"ranges": []any{map[string]any{"first": "192.0.2.100", "last": "192.0.2.200"}}}}
	d["vpn"] = map[string]any{"ipsec": []any{ipsecConn(nil)}}
	return d
}

func TestStandbyDeclaration(t *testing.T) {
	for _, cert := range []bool{true, false} {
		saved, err := decodeMap(t, standbyFixture(t, cert))
		if err != nil {
			t.Fatal(err)
		}
		value, err := canonical(saved)
		if err != nil {
			t.Fatal(err)
		}
		raw, err := StandbyDeclaration(value)
		if err != nil {
			t.Fatal(err)
		}
		// Validated output: it decodes as a declaration of its own.
		d, err := decodeDeclaration(raw)
		if err != nil {
			t.Fatalf("%v: %s", err, raw)
		}
		lan := saved.Management.Segment
		want := addressing{IPv4: ipv4{Mode: "static", Addresses: []string{"192.0.2.8/24"}}, IPv6: ipv6{Mode: "none"}}
		if len(d.Segments) != 1 || d.Segments[0].ID != lan || !reflect.DeepEqual(d.Segments[0].Addressing, want) {
			t.Fatalf("segments = %+v", d.Segments)
		}
		if len(d.Routes) != 1 || d.Routes[0].Destination != "0.0.0.0/0" || d.Routes[0].Gateway != "192.0.2.7" ||
			d.Routes[0].Target != (routeTarget{Kind: "segment", ID: lan}) || !d.Routes[0].Enabled {
			t.Fatalf("routes = %+v", d.Routes)
		}
		if len(d.DHCP) != 0 || len(d.DHCP6) != 0 || len(d.VirtualAddresses) != 0 || len(d.VPN.IPsec) != 0 ||
			len(d.Addons) != 0 || len(d.NAT.PortForwards) != 0 || len(d.DDNS) != 0 {
			t.Fatalf("services came along: %s", raw)
		}
		if !defaultRulesFrom(d, d.Segments[0].Zone, "Allow lan to this firewall", "Allow lan to any network") ||
			d.NAT.Outbound.Mode != "automatic" || !reflect.DeepEqual(d.DNS, defaultDNS(lan)) {
			t.Fatalf("defaults = %s", raw)
		}
		if d.Management.Standby == nil || *d.Management.Standby != *saved.Management.Standby ||
			!reflect.DeepEqual(d.Management.SSH, &managementSSH{Enabled: true, Port: 2222}) {
			t.Fatalf("management = %+v", d.Management)
		}
		if cert {
			if d.Management.Certificate != ipsCrt || len(d.PKI.Certificates) != 1 || d.PKI.Certificates[0].ID != ipsCrt {
				t.Fatalf("certificate = %q %+v", d.Management.Certificate, d.PKI)
			}
		} else if d.Management.Certificate != "" || len(d.PKI.Certificates) != 0 || len(d.PKI.CAs) != 0 {
			t.Fatalf("a certificate came along: %s", raw)
		}
	}
}

// The DNS service cannot answer on a link-local address, and an apply is refused for one it is told to: a node whose only
// address is one takes its role without it.
func TestStandbyOnALinkLocalAddressHasNoDNS(t *testing.T) {
	d := standbyFixture(t, false)
	v4(d, 1)["addresses"] = []any{"192.0.2.7/24", "169.254.7.8/24"}
	delete(d, "dhcp")
	d["management"].(map[string]any)["standby"] = map[string]any{"address": "169.254.7.8/24", "gateway": "169.254.7.7"}
	saved, err := decodeMap(t, d)
	if err != nil {
		t.Fatal(err)
	}
	value, err := canonical(saved)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := StandbyDeclaration(value)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := decodeDeclaration(raw); err != nil || got.DNS != nil || len(got.Rules) != 2 {
		t.Fatalf("%v: %s", err, raw)
	}
}

func TestStandbyDeclarationNeedsTheBlock(t *testing.T) {
	saved, err := decodeMap(t, policyFixture(t))
	if err != nil {
		t.Fatal(err)
	}
	value, _ := canonical(saved)
	if _, err = StandbyDeclaration(value); !errors.Is(err, ErrNoStandby) {
		t.Fatalf("got %v", err)
	}
}
