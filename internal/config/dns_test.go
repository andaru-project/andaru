package config

import (
	"bytes"
	"crypto/x509"
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/andaru-project/andaru/internal/pfblockerng"
	"github.com/andaru-project/andaru/internal/pki"
	"github.com/andaru-project/andaru/internal/render"
)

func setDNS(d map[string]any, segment int, servers []any, domains ...any) {
	dns := map[string]any{"servers": servers}
	if domains != nil {
		dns["searchDomains"] = domains
	}
	item(segmentsOf(d), segment)["addressing"].(map[string]any)["dns"] = dns
}

func TestDNSValidation(t *testing.T) {
	const base = "/segments/1/addressing/dns"
	server := func(values ...any) func(map[string]any) {
		return func(d map[string]any) { setDNS(d, 1, append([]any{}, values...)) }
	}
	domain := func(values ...any) func(map[string]any) {
		return func(d map[string]any) { setDNS(d, 1, []any{"192.0.2.53"}, values...) }
	}
	for _, tc := range []struct {
		name          string
		change        func(map[string]any)
		path, message string
	}{
		{"no addresses on the segment", func(d map[string]any) {
			a := item(segmentsOf(d), 1)["addressing"].(map[string]any)
			a["ipv4"], a["ipv6"] = map[string]any{"mode": "none"}, map[string]any{"mode": "none"}
			setDNS(d, 1, []any{"192.0.2.53"})
		}, base, "A segment without addresses cannot reach DNS servers."},
		{"second segment", func(d map[string]any) {
			setDNS(d, 0, []any{"192.0.2.53"})
			setDNS(d, 1, []any{"192.0.2.54"})
		}, base, "Only one segment may declare DNS servers."},
		{"empty", server(""), base + "/servers/0", "Invalid DNS server address."},
		{"a name", server("dns.example"), base + "/servers/0", "Invalid DNS server address."},
		{"zoned IPv4", server("192.0.2.53%eth0"), base + "/servers/0", "Invalid DNS server address."},
		{"zoned link-local", server("fe80::1%eth0"), base + "/servers/0", "Invalid DNS server address."},
		{"IPv4-mapped", server("::ffff:192.0.2.53"), base + "/servers/0", "Invalid DNS server address."},
		{"unspecified", server("0.0.0.0"), base + "/servers/0", "Invalid DNS server address."},
		{"loopback", server("127.0.0.1"), base + "/servers/0", "Invalid DNS server address."},
		{"multicast", server("224.0.0.1"), base + "/servers/0", "Invalid DNS server address."},
		{"link-local", server("192.0.2.53", "fe80::1"), base + "/servers/1", "Invalid DNS server address."},
		{"same server written two ways", server("2001:db8::53", "2001:0DB8::53"), base + "/servers/1", "DNS server is listed twice."},
		{"no servers", server(), base + "/servers", "Value does not satisfy the declared shape or constraint."},
		{"nine servers", server("192.0.2.1", "192.0.2.2", "192.0.2.3", "192.0.2.4", "192.0.2.5", "192.0.2.6", "192.0.2.7", "192.0.2.8", "192.0.2.9"), base + "/servers", "Value does not satisfy the declared shape or constraint."},
		{"upper case", domain("Example.org"), base + "/searchDomains/0", "Invalid search domain."},
		{"trailing dot", domain("example.org."), base + "/searchDomains/0", "Invalid search domain."},
		{"routing-only", domain("~example.org"), base + "/searchDomains/0", "Invalid search domain."},
		{"space", domain("exa mple.org"), base + "/searchDomains/0", "Invalid search domain."},
		// A newline would start a new line, and so a new key or section, in the rendered file.
		{"newline", domain("example.org\n[Match]"), base + "/searchDomains/0", "Invalid search domain."},
		{"leading hyphen", domain("-a.org"), base + "/searchDomains/0", "Invalid search domain."},
		{"long label", domain(strings.Repeat("a", 64) + ".org"), base + "/searchDomains/0", "Invalid search domain."},
		{"long name", domain(strings.Repeat(strings.Repeat("a", 49)+".", 5) + "aaaa"), base + "/searchDomains/0", "Value does not satisfy the declared shape or constraint."},
		{"duplicate domain", domain("a.example", "a.example"), base + "/searchDomains/1", "Search domain is listed twice."},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := fixtureMap(t)
			tc.change(d)
			_, e := decodeMap(t, d)
			ve, _ := e.(validationError)
			if !slices.ContainsFunc(ve, func(f FieldError) bool { return f.Path == tc.path && f.Message == tc.message }) {
				t.Fatalf("error %v; fields %+v; want %s %q", e, ve, tc.path, tc.message)
			}
		})
	}
	d := fixtureMap(t)
	setDNS(d, 1, []any{"192.0.2.53", "2001:db8::53"}, "example.org", "xn--bcher-kva.example", "lan", strings.Repeat("a", 63)+".org")
	if _, e := decodeMap(t, d); e != nil {
		t.Fatalf("valid DNS refused: %v", e)
	}
}

func TestDNSRoundTrip(t *testing.T) {
	d := fixtureMap(t)
	plain, e := decodeMap(t, d)
	if e != nil {
		t.Fatal(e)
	}
	if without, _ := canonical(plain); bytes.Contains(without, []byte("dns")) {
		t.Fatalf("a declaration without DNS gained the key: %s", without)
	}
	setDNS(d, 1, []any{"2001:0DB8::53", "192.0.2.53"}, "b.example", "a.example")
	got, e := decodeMap(t, d)
	if e != nil {
		t.Fatal(e)
	}
	out, e := canonical(got)
	// Order is the order servers are tried in; sorting it would change which one answers.
	if e != nil || !bytes.Contains(out, []byte(`"dns":{"searchDomains":["b.example","a.example"],"servers":["2001:db8::53","192.0.2.53"]}`)) {
		t.Fatalf("canonical = %s, %v", out, e)
	}
}

// A batch may edit only the earlier of two declaring segments; the error must land on an object the batch touched.
func TestSecondDNSDeclarerBlamesBoth(t *testing.T) {
	d := fixtureMap(t)
	setDNS(d, 0, []any{"192.0.2.53"})
	setDNS(d, 1, []any{"192.0.2.54"})
	_, e := decodeMap(t, d)
	ve, _ := e.(validationError)
	for _, path := range []string{"/segments/0/addressing/dns", "/segments/1/addressing/dns"} {
		if !slices.ContainsFunc(ve, func(f FieldError) bool {
			return f.Path == path && f.Message == "Only one segment may declare DNS servers."
		}) {
			t.Fatalf("no error at %s: %+v", path, ve)
		}
	}
}

// withEncryptedDNS is the services fixture's DNS with all three protocols, and a certificate for client.example.com.
func withEncryptedDNS(t *testing.T, leaf pki.Issued) *declaration {
	t.Helper()
	d := portsDeclaration()
	d.DNS = defaultDNS("seg_lan")
	d.DNS.Encrypted = &encryptedDNS{DoT: true, DoH: true, DoQ: true, DoHPort: pfblockerng.DoHListenPort, Name: "client.example.com", Certificate: "crt_1"}
	d.PKI.Certificates = []pkiCertificate{{ID: "crt_1", CertPEM: string(leaf.CertPEM)}}
	return d
}

func TestEncryptedDNSValidation(t *testing.T) {
	leaf := selfSignedLeaf(t)
	for name, c := range map[string]struct {
		change func(*declaration)
		want   string
	}{
		"valid":          {func(*declaration) {}, ""},
		"valid with DNR": {func(d *declaration) { d.DNS.Encrypted.DNR, d.DNS.Encrypted.DNRDoHPort = true, pfblockerng.DNSHTTPSPort }, ""},
		"DNR without transport": {func(d *declaration) {
			d.DNS.Encrypted = &encryptedDNS{DNR: true, Name: "client.example.com", Certificate: "crt_1"}
		}, "/dns/encrypted/dnr"},
		"DNR without name":       {func(d *declaration) { d.DNS.Encrypted.DNR, d.DNS.Encrypted.Name = true, "" }, "/dns/encrypted/name"},
		"no certificate":         {func(d *declaration) { d.DNS.Encrypted.Certificate = "" }, "/dns/encrypted/certificate"},
		"an unknown certificate": {func(d *declaration) { d.DNS.Encrypted.Certificate = "crt_2" }, "/dns/encrypted/certificate"},
		"no name":                {func(d *declaration) { d.DNS.Encrypted.Name = "" }, "/dns/encrypted/name"},
		"an address as the name": {func(d *declaration) { d.DNS.Encrypted.Name = "https://dns" }, "/dns/encrypted/name"},
		"all off, nothing set":   {func(d *declaration) { d.DNS.Encrypted = &encryptedDNS{DoHPort: pfblockerng.DoHListenPort} }, ""},
		"the metrics' port": {func(d *declaration) {
			d.Metrics = &metricsService{Enabled: true, Port: pfblockerng.DoHListenPort, Segments: []string{"seg_lan"}}
		}, "/dns/encrypted/dohPort"},
		"the web interface's port": {func(d *declaration) { d.DNS.Encrypted.DoHPort = 8443 }, "/dns/encrypted/dohPort"},
		"Unbound's port":           {func(d *declaration) { d.DNS.Encrypted.DoHPort = pfblockerng.UnboundProxyPort }, "/dns/encrypted/dohPort"},
		"the port that stands for none": {func(d *declaration) {
			d.DNS.Encrypted.DoHPort, d.Management.SSH = 0, &managementSSH{Enabled: true, Port: pfblockerng.DoHListenPort}
		}, "/dns/encrypted/dohPort"},
		"that port elsewhere": {func(d *declaration) { d.DNS.Encrypted.DoHPort, d.Management.Segment = 8443, "seg_wan" }, ""},
		"SSH on every address": {func(d *declaration) {
			d.Management.SSH = &managementSSH{Enabled: true, Port: pfblockerng.DoHListenPort}
		}, "/dns/encrypted/dohPort"},
		"itself as the upstream server": {func(d *declaration) {
			d.DNS.Mode, d.DNS.Upstreams = render.DNSForward, []upstream{{Address: "192.168.1.1", Protocol: "dot", TLSName: "client.example.com"}, {Address: "192.168.1.1:4443", Protocol: "dot", TLSName: "client.example.com"},
				{Address: "192.168.1.1:8853", Protocol: "dot", TLSName: "client.example.com"}}
		}, "/dns/upstreams/0/address /dns/upstreams/1/address"},
		"the metrics on 853": {func(d *declaration) {
			d.Metrics = &metricsService{Enabled: true, Port: pfblockerng.DNSTLSPort, Segments: []string{"seg_lan"}}
		}, "/dns/encrypted/dot"},
		"WireGuard on 853": {func(d *declaration) { d.VPN.WireGuard[0].ListenPort = pfblockerng.DNSTLSPort }, "/dns/encrypted/doq"},
		"valid auto Resolver VIPs": {func(d *declaration) {
			d.DNS.ResolverVIP = &resolverVIP{
				IPv4: &resolverVIPFamily{Mode: resolverVIPModeAuto, Address: "10.255.255.53"},
				IPv6: &resolverVIPFamily{Mode: resolverVIPModeAuto, Address: "fd00:53:53::1"},
			}
		}, ""},
		"auto Resolver VIP wrong family": {func(d *declaration) {
			d.DNS.ResolverVIP = &resolverVIP{IPv4: &resolverVIPFamily{Mode: resolverVIPModeAuto, Address: "fd00:53:53::1"}}
		}, "/dns/resolverVip/ipv4/address"},
		"auto Resolver VIP on segment subnet": {func(d *declaration) {
			d.DNS.ResolverVIP = &resolverVIP{IPv4: &resolverVIPFamily{Mode: resolverVIPModeAuto, Address: "192.168.1.99"}}
		}, "/dns/resolverVip/ipv4/address"},
		"vipOnly without any VIP": {func(d *declaration) {
			d.DNS.ResolverVIP = &resolverVIP{VIPOnly: true}
		}, "/dns/resolverVip/vipOnly"},
		"user VIP missing": {func(d *declaration) {
			d.DNS.ResolverVIP = &resolverVIP{IPv6: &resolverVIPFamily{Mode: resolverVIPModeVIP, VirtualAddressID: "vip_missing"}}
		}, "/dns/resolverVip/ipv6/virtualAddressId"},
		"user VIP valid IPv4": {func(d *declaration) {
			d.VirtualAddresses = []virtualAddress{{ID: "vip_1", Name: "dns4", Address: "172.16.53.53"}}
			d.DNS.ResolverVIP = &resolverVIP{IPv4: &resolverVIPFamily{Mode: resolverVIPModeVIP, VirtualAddressID: "vip_1"}, VIPOnly: true}
		}, ""},
		"user VIP wrong family": {func(d *declaration) {
			d.VirtualAddresses = []virtualAddress{{ID: "vip_1", Name: "dns4", Address: "172.16.53.53"}}
			d.DNS.ResolverVIP = &resolverVIP{IPv6: &resolverVIPFamily{Mode: resolverVIPModeVIP, VirtualAddressID: "vip_1"}}
		}, "/dns/resolverVip/ipv6/virtualAddressId"},
		"auto Resolver VIP broadcast rejected": {func(d *declaration) {
			d.DNS.ResolverVIP = &resolverVIP{IPv4: &resolverVIPFamily{Mode: resolverVIPModeAuto, Address: "255.255.255.255"}}
		}, "/dns/resolverVip/ipv4/address"},
		"forwarding self-loop on auto Resolver VIP 443": {func(d *declaration) {
			d.DNS.ResolverVIP = &resolverVIP{IPv4: &resolverVIPFamily{Mode: resolverVIPModeAuto, Address: "10.255.255.53"}}
			d.DNS.Mode = render.DNSForward
			d.DNS.Upstreams = []upstream{{Address: "10.255.255.53", Protocol: "doh", TLSName: "client.example.com"}}
		}, "/dns/upstreams/0/address"},
	} {
		t.Run(name, func(t *testing.T) {
			d := withEncryptedDNS(t, leaf)
			d.VirtualAddresses = nil
			c.change(d)
			var got []string
			for _, e := range validateServices(d) {
				got = append(got, e.Path)
			}
			if strings.Join(got, " ") != c.want {
				t.Errorf("%q, not %q", got, c.want)
			}
		})
	}
}

func TestAddonPortBesideEncryptedDNS(t *testing.T) {
	d := withEncryptedDNS(t, selfSignedLeaf(t))
	d.Addons[1].Ports[0] = addonPort{Name: "web", Protocol: "tcp", Port: pfblockerng.DoHListenPort, Listen: []string{"seg_lan"}}
	if got, want := portErrors(d), "/addons/1/ports/0/port: Port 4443/tcp is taken by DNS over HTTPS."; got != want {
		t.Errorf("%q, not %q", got, want)
	}
	d.Addons[1].Ports[0].Listen = []string{"203.0.113.5"}
	if got := portErrors(d); got != "" {
		t.Error(got)
	}
}

func TestEncryptedDNSUnusable(t *testing.T) {
	leaf := selfSignedLeaf(t) // for 2026
	during := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	for name, c := range map[string]struct {
		change func(*declaration)
		now    time.Time
		want   string
	}{
		"usable":      {func(*declaration) {}, during, ""},
		"ended":       {func(*declaration) {}, during.AddDate(1, 0, 0), "/dns/encrypted/certificate: This certificate expired on 2027-01-01. Renew it, or choose another."},
		"for another": {func(d *declaration) { d.DNS.Encrypted.Name = "dns.example.com" }, during, "/dns/encrypted/certificate: This certificate is not for dns.example.com. Choose one that names it, or change the name."},
		"for clients only": {func(d *declaration) {
			d.PKI.Certificates[0].CertPEM = string(selfSignedLeaf(t, x509.ExtKeyUsageClientAuth).CertPEM)
		}, during, "/dns/encrypted/certificate: This certificate is for clients only, so devices would refuse it. Choose a server certificate."},
		"ended, but off":  {func(d *declaration) { *d.DNS.Encrypted = encryptedDNS{Certificate: "crt_1"} }, during.AddDate(1, 0, 0), ""},
		"without the DNS": {func(d *declaration) { d.DNS = nil }, during.AddDate(1, 0, 0), ""},
	} {
		d := withEncryptedDNS(t, leaf)
		c.change(d)
		raw, err := json.Marshal(d)
		if err != nil {
			t.Fatal(err)
		}
		var got string
		for _, e := range EncryptedDNSUnusable(raw, c.now) {
			got += e.Path + ": " + e.Message
		}
		if got != c.want {
			t.Errorf("%s: %q, not %q", name, got, c.want)
		}
	}
}
