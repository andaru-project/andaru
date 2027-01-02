package render

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/andaru-project/andaru/internal/pfblockerng"
)

func TestResolverVIPAutoAndVIPOnly(t *testing.T) {
	enc := map[string]any{
		"dot": true, "doh": true, "doq": true, "dohPort": 4443,
		"name": "dns.example.com", "certificate": "crt_00000001-0000-4000-8000-000000000001", "dnr": true,
	}
	in := change(t, withDNR(t, "dhcp6", enc), func(d map[string]any) {
		d["dns"].(map[string]any)["resolverVip"] = map[string]any{
			"ipv4": map[string]any{"mode": "auto", "address": "10.255.255.53"},
			"ipv6": map[string]any{"mode": "auto", "address": "fd00:53:53::1"},
		}
	})
	res := render(t, in)
	if !res.Realizable {
		t.Fatalf("unexpected findings: %+v", res.Findings)
	}
	vipNet := fileContent(t, res, networkDir+vipDevice+".network")
	contains(t, vipNet, "Address=10.255.255.53/32", "Address=fd00:53:53::1/128")

	plat := fileContent(t, res, pfblockerng.PlatformFile)
	contains(t, plat, `"resolverVips"`, `"address": "10.255.255.53"`, `"address": "fd00:53:53::1"`, `"auto": true`)

	// DHCPv4 & DHCPv6 advertise Resolver VIP + segment IP, and DNR uses standard port 443 on auto VIP.
	if v, ok := kea4Option(t, res, "domain-name-servers"); !ok || v != "10.255.255.53, 192.0.2.1" {
		t.Errorf("v4 domain-name-servers = (%q, %v)", v, ok)
	}
	if v, ok := kea4Option(t, res, "v4-dnr"); !ok || v != `1, dns.example.com., 10.255.255.53, alpn=dot\,doq\,h2 dohpath=/dns-query{?dns}` {
		t.Errorf("v4-dnr = (%q, %v)", v, ok)
	}
	if v, ok := kea6Option(t, res, "dns-servers"); !ok || v != "fd00:53:53::1, fd00:1::1" {
		t.Errorf("v6 dns-servers = (%q, %v)", v, ok)
	}
	if v, ok := kea6Option(t, res, "v6-dnr"); !ok || v != `1, dns.example.com., fd00:53:53::1, alpn=dot\,doq\,h2 dohpath=/dns-query{?dns}` {
		t.Errorf("v6-dnr = (%q, %v)", v, ok)
	}
	lines(t, networkFile(t, res, "ens19"), "EmitDNS=yes", "DNS=fd00:53:53::1 fd00:1::1")

	// VIP-only mode advertises only the Resolver VIPs and excludes segment IPs from platform.Listen.
	inOnly := change(t, in, func(d map[string]any) {
		d["dns"].(map[string]any)["resolverVip"].(map[string]any)["vipOnly"] = true
	})
	resOnly := render(t, inOnly)
	if v, ok := kea4Option(t, resOnly, "domain-name-servers"); !ok || v != "10.255.255.53" {
		t.Errorf("vipOnly v4 domain-name-servers = (%q, %v)", v, ok)
	}
	if v, ok := kea6Option(t, resOnly, "dns-servers"); !ok || v != "fd00:53:53::1" {
		t.Errorf("vipOnly v6 dns-servers = (%q, %v)", v, ok)
	}
	lines(t, networkFile(t, resOnly, "ens19"), "EmitDNS=yes", "DNS=fd00:53:53::1")
	platOnly := fileContent(t, resOnly, pfblockerng.PlatformFile)
	if strings.Contains(platOnly, `"192.0.2.1"`) || strings.Contains(platOnly, `"fd00:1::1"`) {
		t.Errorf("vipOnly platform.Listen should exclude segment IPs:\n%s", platOnly)
	}

	// Single-family VIP + vipOnly suppresses DNS/DNR on the other family's DHCP and RA.
	inV4Only := change(t, inOnly, func(d map[string]any) {
		delete(d["dns"].(map[string]any)["resolverVip"].(map[string]any), "ipv6")
	})
	resV4Only := render(t, inV4Only)
	if v, ok := kea6Option(t, resV4Only, "dns-servers"); ok {
		t.Errorf("v4-only vipOnly should not advertise v6 dns-servers: %q", v)
	}
	if v, ok := kea6Option(t, resV4Only, "v6-dnr"); ok {
		t.Errorf("v4-only vipOnly should not advertise v6-dnr: %q", v)
	}
	lines(t, networkFile(t, resV4Only, "ens19"), "EmitDNS=no")
}

func TestResolverVIPUserSelectedAndIndependentFamily(t *testing.T) {
	enc := map[string]any{
		"dot": true, "doh": false, "doq": false,
		"name": "dns.example.com", "certificate": "crt_00000001-0000-4000-8000-000000000001", "dnr": true,
	}
	in := change(t, withDNR(t, "dhcp6", enc), func(d map[string]any) {
		d["virtualAddresses"] = []any{map[string]any{
			"id": "vip_00000001-0000-4000-8000-000000000001", "name": "dns6", "address": "fd00:99::53",
		}}
		d["dns"].(map[string]any)["resolverVip"] = map[string]any{
			"ipv6": map[string]any{"mode": "vip", "virtualAddressId": "vip_00000001-0000-4000-8000-000000000001"},
		}
	})
	res := render(t, in)
	if !res.Realizable {
		t.Fatalf("unexpected findings: %+v", res.Findings)
	}
	// IPv4 has no Resolver VIP configured, so it stays unchanged.
	if v, ok := kea4Option(t, res, "domain-name-servers"); !ok || v != "192.0.2.1" {
		t.Errorf("v4 domain-name-servers = (%q, %v)", v, ok)
	}
	// IPv6 advertises user-selected VIP + segment IP.
	if v, ok := kea6Option(t, res, "dns-servers"); !ok || v != "fd00:99::53, fd00:1::1" {
		t.Errorf("v6 dns-servers = (%q, %v)", v, ok)
	}
	if v, ok := kea6Option(t, res, "v6-dnr"); !ok || v != `1, dns.example.com., fd00:99::53 fd00:1::1, alpn=dot` {
		t.Errorf("v6-dnr = (%q, %v)", v, ok)
	}
	// User VIP must appear only once in andaru-vip.network.
	vipNet := fileContent(t, res, networkDir+vipDevice+".network")
	if count := strings.Count(vipNet, "Address=fd00:99::53/128"); count != 1 {
		t.Errorf("expected 1 Address=fd00:99::53/128, got %d:\n%s", count, vipNet)
	}
	// Platform document marks user-selected VIP with auto=false.
	var doc struct {
		DNS struct {
			Interfaces struct {
				ResolverVIPs []pfblockerng.ResolverVIP `json:"resolverVips"`
			} `json:"interfaces"`
		} `json:"dns"`
	}
	if err := json.Unmarshal([]byte(fileContent(t, res, pfblockerng.PlatformFile)), &doc); err != nil {
		t.Fatal(err)
	}
	if len(doc.DNS.Interfaces.ResolverVIPs) != 1 || doc.DNS.Interfaces.ResolverVIPs[0].Auto || doc.DNS.Interfaces.ResolverVIPs[0].Address != "fd00:99::53" {
		t.Fatalf("unexpected resolverVips: %+v", doc.DNS.Interfaces.ResolverVIPs)
	}
}

func TestResolverVIPPreservesCustomDNS(t *testing.T) {
	in := change(t, withDNR(t, "dhcp6", nil), func(d map[string]any) {
		d["dns"].(map[string]any)["resolverVip"] = map[string]any{
			"ipv4": map[string]any{"mode": "auto", "address": "10.255.255.53"},
			"ipv6": map[string]any{"mode": "auto", "address": "fd00:53:53::1"},
		}
		item(d, "dhcp", 0)["dnsServers"] = []any{"1.1.1.1"}
		item(d, "dhcp6", 0)["dnsServers"] = []any{"2606:4700:4700::1111"}
		item(d, "segments", 1)["addressing"].(map[string]any)["ipv6"].(map[string]any)["ra"] = map[string]any{
			"mode": "managed",
			"dns":  map[string]any{"servers": []any{"2606:4700:4700::1111"}},
		}
	})
	res := render(t, in)
	if v, ok := kea4Option(t, res, "domain-name-servers"); !ok || v != "1.1.1.1" {
		t.Errorf("custom v4 dnsServers overwritten: %q", v)
	}
	if v, ok := kea6Option(t, res, "dns-servers"); !ok || v != "2606:4700:4700::1111" {
		t.Errorf("custom v6 dnsServers overwritten: %q", v)
	}
	lines(t, networkFile(t, res, "ens19"), "DNS=2606:4700:4700::1111")
}
