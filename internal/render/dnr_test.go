package render

import (
	"encoding/json"
	"slices"
	"testing"

	"github.com/andaru-project/andaru/internal/delegation"
)

func kea4Option(t *testing.T, res Result, name string) (string, bool) {
	t.Helper()
	var doc struct {
		Dhcp4 struct {
			Subnet4 []struct {
				Options []map[string]any `json:"option-data"`
			} `json:"subnet4"`
		}
	}
	if err := json.Unmarshal([]byte(fileContent(t, res, keaPath)), &doc); err != nil {
		t.Fatal(err)
	}
	for _, o := range doc.Dhcp4.Subnet4[0].Options {
		if o["name"] == name {
			return o["data"].(string), true
		}
	}
	return "", false
}

func kea6Option(t *testing.T, res Result, name string) (string, bool) {
	t.Helper()
	var doc struct {
		Dhcp6 struct {
			Subnet6 []struct {
				Options []map[string]any `json:"option-data"`
			} `json:"subnet6"`
		}
	}
	if err := json.Unmarshal([]byte(fileContent(t, res, kea6Path)), &doc); err != nil {
		t.Fatal(err)
	}
	for _, o := range doc.Dhcp6.Subnet6[0].Options {
		if o["name"] == name {
			return o["data"].(string), true
		}
	}
	return "", false
}

func withDNR(t *testing.T, base string, encrypted map[string]any) Input {
	t.Helper()
	return change(t, fixture(t, base), func(d map[string]any) {
		if _, ok := d["dhcp"]; !ok {
			d["dhcp"] = []any{map[string]any{
				"id":        "dhc_00000001-0000-4000-8000-000000000001",
				"name":      "lan",
				"segment":   "seg_00000002-0000-4000-8000-000000000002",
				"ranges":    []any{map[string]any{"first": "192.0.2.100", "last": "192.0.2.200"}},
				"leaseTime": 7200,
			}}
		}
		d["pki"] = map[string]any{
			"certificates": []any{map[string]any{
				"id":      "crt_00000001-0000-4000-8000-000000000001",
				"name":    "dns",
				"certPem": "-----BEGIN CERTIFICATE-----\nQ0VSVA==\n-----END CERTIFICATE-----\n",
			}},
		}
		dns := d["dns"].(map[string]any)
		if encrypted != nil {
			dns["encrypted"] = encrypted
		}
	})
}

func TestDNRRendering(t *testing.T) {
	const (
		certID = "crt_00000001-0000-4000-8000-000000000001"
		adn    = "dns.example.com"
	)
	for _, tc := range []struct {
		name      string
		encrypted map[string]any
		wantV4    string
		wantV6    string
	}{
		{
			name:      "disabled when dnr false",
			encrypted: map[string]any{"dot": true, "doh": true, "doq": true, "dohPort": 4443, "name": adn, "certificate": certID, "dnr": false},
		},
		{
			name:      "disabled when no transport active",
			encrypted: map[string]any{"dot": false, "doh": false, "doq": false, "name": adn, "certificate": certID, "dnr": true},
		},
		{
			name:      "DoT only",
			encrypted: map[string]any{"dot": true, "doh": false, "doq": false, "name": adn, "certificate": certID, "dnr": true},
			wantV4:    `1, dns.example.com., 192.0.2.1, alpn=dot`,
			wantV6:    `1, dns.example.com., fd00:1::1, alpn=dot`,
		},
		{
			name:      "DoQ only",
			encrypted: map[string]any{"dot": false, "doh": false, "doq": true, "name": adn, "certificate": certID, "dnr": true},
			wantV4:    `1, dns.example.com., 192.0.2.1, alpn=doq`,
			wantV6:    `1, dns.example.com., fd00:1::1, alpn=doq`,
		},
		{
			name:      "DoT and DoQ",
			encrypted: map[string]any{"dot": true, "doh": false, "doq": true, "name": adn, "certificate": certID, "dnr": true},
			wantV4:    `1, dns.example.com., 192.0.2.1, alpn=dot\,doq`,
			wantV6:    `1, dns.example.com., fd00:1::1, alpn=dot\,doq`,
		},
		{
			name:      "DoH only on default listen port 4443",
			encrypted: map[string]any{"dot": false, "doh": true, "doq": false, "name": adn, "certificate": certID, "dnr": true},
			wantV4:    `1, dns.example.com., 192.0.2.1, alpn=h2 port=4443 dohpath=/dns-query{?dns}`,
			wantV6:    `1, dns.example.com., fd00:1::1, alpn=h2 port=4443 dohpath=/dns-query{?dns}`,
		},
		{
			name:      "DoH only on custom port 8443",
			encrypted: map[string]any{"dot": false, "doh": true, "doq": false, "dohPort": 8443, "name": adn, "certificate": certID, "dnr": true},
			wantV4:    `1, dns.example.com., 192.0.2.1, alpn=h2 port=8443 dohpath=/dns-query{?dns}`,
			wantV6:    `1, dns.example.com., fd00:1::1, alpn=h2 port=8443 dohpath=/dns-query{?dns}`,
		},
		{
			name:      "DoH only HAProxy-fronted on port 443",
			encrypted: map[string]any{"dot": false, "doh": true, "doq": false, "dohPort": 4443, "dnrDohPort": 443, "name": adn, "certificate": certID, "dnr": true},
			wantV4:    `1, dns.example.com., 192.0.2.1, alpn=h2 dohpath=/dns-query{?dns}`,
			wantV6:    `1, dns.example.com., fd00:1::1, alpn=h2 dohpath=/dns-query{?dns}`,
		},
		{
			name:      "DoT, DoQ, and DoH HAProxy-fronted on port 443",
			encrypted: map[string]any{"dot": true, "doh": true, "doq": true, "dohPort": 4443, "dnrDohPort": 443, "name": adn, "certificate": certID, "dnr": true},
			wantV4:    `1, dns.example.com., 192.0.2.1, alpn=dot\,doq\,h2 dohpath=/dns-query{?dns}`,
			wantV6:    `1, dns.example.com., fd00:1::1, alpn=dot\,doq\,h2 dohpath=/dns-query{?dns}`,
		},
		{
			name:      "DoT, DoQ, and DoH on custom port 4443",
			encrypted: map[string]any{"dot": true, "doh": true, "doq": true, "dohPort": 4443, "name": adn, "certificate": certID, "dnr": true},
			wantV4:    `1, dns.example.com., 192.0.2.1, alpn=dot\,doq | 2, dns.example.com., 192.0.2.1, alpn=h2 port=4443 dohpath=/dns-query{?dns}`,
			wantV6:    `1, dns.example.com., fd00:1::1, alpn=dot\,doq`,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			res := render(t, withDNR(t, "dhcp6", tc.encrypted))
			if !res.Realizable {
				t.Fatalf("unexpected findings: %+v", res.Findings)
			}
			gotV4, okV4 := kea4Option(t, res, "v4-dnr")
			if tc.wantV4 == "" {
				if okV4 {
					t.Errorf("unexpected v4-dnr = %q", gotV4)
				}
			} else if !okV4 || gotV4 != tc.wantV4 {
				t.Errorf("v4-dnr = (%q, %v), want %q", gotV4, okV4, tc.wantV4)
			}
			gotV6, okV6 := kea6Option(t, res, "v6-dnr")
			if tc.wantV6 == "" {
				if okV6 {
					t.Errorf("unexpected v6-dnr = %q", gotV6)
				}
			} else if !okV6 || gotV6 != tc.wantV6 {
				t.Errorf("v6-dnr = (%q, %v), want %q", gotV6, okV6, tc.wantV6)
			}
		})
	}
}

func TestDNRSkippedWhenOverriddenOrUnserved(t *testing.T) {
	enc := map[string]any{
		"dot": true, "doh": true, "doq": false, "dohPort": 4443,
		"name": "dns.example.com", "certificate": "crt_00000001-0000-4000-8000-000000000001", "dnr": true,
	}
	t.Run("custom DHCP dnsServers override", func(t *testing.T) {
		in := change(t, withDNR(t, "dhcp6", enc), func(d map[string]any) {
			item(d, "dhcp", 0)["dnsServers"] = []any{"1.1.1.1"}
			item(d, "dhcp6", 0)["dnsServers"] = []any{"2606:4700:4700::1111"}
		})
		res := render(t, in)
		if v, ok := kea4Option(t, res, "v4-dnr"); ok {
			t.Errorf("unexpected v4-dnr = %q", v)
		}
		if v, ok := kea6Option(t, res, "v6-dnr"); ok {
			t.Errorf("unexpected v6-dnr = %q", v)
		}
	})
	t.Run("segment not served by DNS", func(t *testing.T) {
		in := change(t, withDNR(t, "dhcp6", enc), func(d map[string]any) {
			d["dns"].(map[string]any)["segments"] = []any{}
		})
		res := render(t, in)
		if v, ok := kea4Option(t, res, "v4-dnr"); ok {
			t.Errorf("unexpected v4-dnr = %q", v)
		}
		if v, ok := kea6Option(t, res, "v6-dnr"); ok {
			t.Errorf("unexpected v6-dnr = %q", v)
		}
	})
	t.Run("custom DHCP option 162 or 144 overrides native DNR", func(t *testing.T) {
		in := change(t, withDNR(t, "dhcp6", enc), func(d map[string]any) {
			item(d, "dhcp", 0)["options"] = []any{map[string]any{"code": 162, "type": "hex", "data": "0001"}}
			item(d, "dhcp6", 0)["options"] = []any{map[string]any{"code": 144, "type": "hex", "data": "0001"}}
		})
		res := render(t, in)
		if v, ok := kea4Option(t, res, "v4-dnr"); ok {
			t.Errorf("unexpected native v4-dnr alongside custom option 162: %q", v)
		}
		if v, ok := kea6Option(t, res, "v6-dnr"); ok {
			t.Errorf("unexpected native v6-dnr alongside custom option 144: %q", v)
		}
	})
}

func TestDNRDelegatedDHCPv6(t *testing.T) {
	in := change(t, fixture(t, "dhcp6-delegated"), func(d map[string]any) {
		d["pki"] = map[string]any{
			"certificates": []any{map[string]any{
				"id":      "crt_00000001-0000-4000-8000-000000000001",
				"name":    "dns",
				"certPem": "-----BEGIN CERTIFICATE-----\nQ0VSVA==\n-----END CERTIFICATE-----\n",
			}},
		}
		d["dns"].(map[string]any)["encrypted"] = map[string]any{
			"dot": true, "doh": true, "doq": false, "dohPort": 4443, "dnrDohPort": 443,
			"name": "dns.example.com", "certificate": "crt_00000001-0000-4000-8000-000000000001", "dnr": true,
		}
	})
	res := render(t, in)
	if !res.Realizable {
		t.Fatalf("unexpected findings: %+v", res.Findings)
	}
	var tpl delegation.Template
	if err := json.Unmarshal([]byte(fileContent(t, res, kea6TemplatePath)), &tpl); err != nil {
		t.Fatal(err)
	}
	idx := slices.IndexFunc(tpl.Subnets[0].Options, func(o map[string]any) bool { return o["name"] == "v6-dnr" })
	if idx < 0 {
		t.Fatalf("missing v6-dnr in delegated template options: %+v", tpl.Subnets[0].Options)
	}
	want := `1, dns.example.com., fd00:a5d:1::1, alpn=dot\,h2 dohpath=/dns-query{?dns}`
	if got := tpl.Subnets[0].Options[idx]["data"]; got != want {
		t.Fatalf("delegated v6-dnr = %q, want %q", got, want)
	}
}
