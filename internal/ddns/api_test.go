package ddns

import (
	"context"
	"strings"
	"testing"
)

const bearer = "Bearer tok"

func TestCloudflareUpdatesTheRecordInPlace(t *testing.T) {
	f := newFake(t, false,
		exchange{method: "GET", uri: "/zones?name=home.example.com", header: map[string]string{"Authorization": bearer}, status: 200, answer: `{"success":true,"result":[]}`},
		exchange{method: "GET", uri: "/zones?name=example.com", status: 200, answer: `{"success":true,"result":[{"id":"z1","name":"example.com"}]}`},
		exchange{method: "GET", uri: "/zones/z1/dns_records?name=home.example.com&type=A", header: map[string]string{"Authorization": bearer}, status: 200,
			answer: `{"success":true,"errors":[],"result":[{"id":"r1","type":"A","name":"home.example.com","content":"8.8.4.4","proxied":true,"ttl":1}]}`},
		exchange{method: "PATCH", uri: "/zones/z1/dns_records/r1", header: map[string]string{"Authorization": bearer, "Content-Type": "application/json"},
			body: `{"content":"8.8.8.8"}`, status: 200, answer: `{"success":true,"result":{"id":"r1","content":"8.8.8.8","proxied":true}}`},
	)
	n, _ := f.net("cloudflare")
	r := Run(context.Background(), n, Job{Provider: "cloudflare", Hostname: "home.example.com", Secrets: map[string]string{"apiToken": "tok"},
		IPv4: &Target{Address: "8.8.8.8", Due: true}})
	if o := outcome(t, r, IPv4); !o.OK || o.Unchanged || o.Address != "8.8.8.8" {
		t.Fatalf("outcome %+v", o)
	}
}

func TestCloudflareCreatesAMissingRecord(t *testing.T) {
	f := newFake(t, false,
		exchange{method: "GET", uri: "/zones?name=example.com", status: 200, answer: `{"success":true,"result":[{"id":"z1"}]}`},
		exchange{method: "GET", uri: "/zones/z1/dns_records?name=example.com&type=AAAA", status: 200, answer: `{"success":true,"result":[]}`},
		exchange{method: "POST", uri: "/zones/z1/dns_records", body: `{"content":"2001:4860::8","name":"example.com","proxied":false,"ttl":120,"type":"AAAA"}`,
			status: 200, answer: `{"success":true,"result":{"id":"r2"}}`},
	)
	n, _ := f.net("cloudflare")
	proxied := false
	r := Run(context.Background(), n, Job{Provider: "cloudflare", Hostname: "example.com", Secrets: map[string]string{"apiToken": "tok"},
		Settings: settings(t, APISettings{TTL: 120, Proxied: &proxied}), IPv6: &Target{Address: "2001:4860::8", Due: true}})
	if o := outcome(t, r, IPv6); !o.OK {
		t.Fatalf("outcome %+v", o)
	}
}

func TestCloudflareLeavesAMatchingRecord(t *testing.T) {
	f := newFake(t, false,
		exchange{method: "GET", uri: "/zones?name=example.com", status: 200, answer: `{"success":true,"result":[{"id":"z1"}]}`},
		exchange{method: "GET", uri: "/zones/z1/dns_records?name=example.com&type=A", status: 200, answer: `{"success":true,"result":[{"id":"r1","content":"8.8.8.8"}]}`},
	)
	n, _ := f.net("cloudflare")
	r := Run(context.Background(), n, Job{Provider: "cloudflare", Hostname: "example.com", IPv4: &Target{Address: "8.8.8.8", Due: true}})
	if o := outcome(t, r, IPv4); !o.OK || !o.Unchanged {
		t.Fatalf("outcome %+v", o)
	}
}

func TestCloudflareStopsOnABadToken(t *testing.T) {
	f := newFake(t, false, exchange{method: "GET", uri: "/zones?name=example.com", status: 403,
		answer: `{"success":false,"errors":[{"code":9109,"message":"Invalid access token"}]}`})
	n, _ := f.net("cloudflare")
	r := Run(context.Background(), n, Job{Provider: "cloudflare", Hostname: "example.com", IPv4: &Target{Address: "8.8.8.8", Due: true}})
	if o := outcome(t, r, IPv4); o.OK || !o.Stop || o.Error != "cloudflare: find the zone: status 403" {
		t.Fatalf("outcome %+v", o)
	}
}

func TestCloudflareStopsOnAnUnknownZone(t *testing.T) {
	f := newFake(t, false,
		exchange{method: "GET", uri: "/zones?name=a.example.com", status: 200, answer: `{"success":true,"result":[]}`},
		exchange{method: "GET", uri: "/zones?name=example.com", status: 200, answer: `{"success":true,"result":[]}`},
	)
	n, _ := f.net("cloudflare")
	r := Run(context.Background(), n, Job{Provider: "cloudflare", Hostname: "a.example.com", IPv4: &Target{Address: "8.8.8.8", Due: true}})
	if o := outcome(t, r, IPv4); o.OK || !o.Stop || o.Error != "cloudflare: no zone holds a.example.com" {
		t.Fatalf("outcome %+v", o)
	}
}

func TestHetznerSetsAnExistingRRSet(t *testing.T) {
	f := newFake(t, false,
		exchange{method: "GET", uri: "/zones?name=home.example.com", header: map[string]string{"Authorization": bearer}, status: 404, answer: `{"error":{"code":"not_found"}}`},
		exchange{method: "GET", uri: "/zones?name=example.com", status: 200, answer: `{"zones":[{"id":42,"name":"example.com"}]}`},
		exchange{method: "GET", uri: "/zones/42/rrsets/home/A", header: map[string]string{"Authorization": bearer}, status: 200,
			answer: `{"rrset":{"id":"home/A","name":"home","type":"A","ttl":600,"records":[{"value":"8.8.4.4","comment":""}]}}`},
		exchange{method: "POST", uri: "/zones/42/rrsets/home/A/actions/set_records", body: `{"records":[{"value":"8.8.8.8"}]}`, status: 201,
			answer: `{"action":{"id":1,"command":"set_rrset_records","status":"running"}}`},
	)
	n, _ := f.net("hetzner")
	r := Run(context.Background(), n, Job{Provider: "hetzner", Hostname: "home.example.com", Secrets: map[string]string{"apiToken": "tok"},
		IPv4: &Target{Address: "8.8.8.8", Due: true}})
	if o := outcome(t, r, IPv4); !o.OK || o.Unchanged {
		t.Fatalf("outcome %+v", o)
	}
}

func TestHetznerAddsAMissingRRSetAtTheApex(t *testing.T) {
	f := newFake(t, false,
		exchange{method: "GET", uri: "/zones?name=example.com", status: 200, answer: `{"zones":[{"id":42}]}`},
		exchange{method: "GET", uri: "/zones/42/rrsets/@/AAAA", status: 404, answer: `{"error":{"code":"not_found","message":"rrset not found"}}`},
		exchange{method: "POST", uri: "/zones/42/rrsets/@/AAAA/actions/add_records", body: `{"records":[{"value":"2001:4860::8"}],"ttl":300}`, status: 201,
			answer: `{"action":{"id":2,"command":"add_rrset_records"}}`},
	)
	n, _ := f.net("hetzner")
	r := Run(context.Background(), n, Job{Provider: "hetzner", Hostname: "example.com", Settings: settings(t, APISettings{TTL: 300}),
		IPv6: &Target{Address: "2001:4860::8", Due: true}})
	if o := outcome(t, r, IPv6); !o.OK {
		t.Fatalf("outcome %+v", o)
	}
}

func TestDigitalOceanPatchesTheRecord(t *testing.T) {
	f := newFake(t, false,
		exchange{method: "GET", uri: "/domains/home.example.com", header: map[string]string{"Authorization": bearer}, status: 404, answer: `{"id":"not_found"}`},
		exchange{method: "GET", uri: "/domains/example.com", status: 200, answer: `{"domain":{"name":"example.com","ttl":1800}}`},
		exchange{method: "GET", uri: "/domains/example.com/records?name=home.example.com&type=A", status: 200,
			answer: `{"domain_records":[{"id":3352896,"type":"A","name":"home","data":"8.8.4.4","ttl":1800}],"meta":{"total":1}}`},
		exchange{method: "PATCH", uri: "/domains/example.com/records/3352896", body: `{"data":"8.8.8.8","type":"A"}`, status: 200,
			answer: `{"domain_record":{"id":3352896,"data":"8.8.8.8"}}`},
	)
	n, _ := f.net("digitalocean")
	r := Run(context.Background(), n, Job{Provider: "digitalocean", Hostname: "home.example.com", Secrets: map[string]string{"apiToken": "tok"},
		IPv4: &Target{Address: "8.8.8.8", Due: true}})
	if o := outcome(t, r, IPv4); !o.OK {
		t.Fatalf("outcome %+v", o)
	}
}

func TestDigitalOceanCreatesAtTheApex(t *testing.T) {
	f := newFake(t, false,
		exchange{method: "GET", uri: "/domains/example.com", status: 200, answer: `{"domain":{"name":"example.com"}}`},
		exchange{method: "GET", uri: "/domains/example.com/records?name=example.com&type=AAAA", status: 200, answer: `{"domain_records":[],"meta":{"total":0}}`},
		exchange{method: "POST", uri: "/domains/example.com/records", body: `{"data":"2001:4860::8","name":"@","type":"AAAA"}`, status: 201,
			answer: `{"domain_record":{"id":1}}`},
	)
	n, _ := f.net("digitalocean")
	r := Run(context.Background(), n, Job{Provider: "digitalocean", Hostname: "example.com", IPv6: &Target{Address: "2001:4860::8", Due: true}})
	if o := outcome(t, r, IPv6); !o.OK {
		t.Fatalf("outcome %+v", o)
	}
}

func TestDigitalOceanStopsOnABadToken(t *testing.T) {
	f := newFake(t, false, exchange{method: "GET", uri: "/domains/example.com", status: 401, answer: `{"id":"Unauthorized","message":"Unable to authenticate you"}`})
	n, _ := f.net("digitalocean")
	r := Run(context.Background(), n, Job{Provider: "digitalocean", Hostname: "example.com", IPv6: &Target{Address: "2001:4860::8", Due: true}})
	if o := outcome(t, r, IPv6); o.OK || !o.Stop {
		t.Fatalf("outcome %+v", o)
	}
}

const porkbunKeys = `"apikey":"pk1_a","secretapikey":"sk1_b"`

func TestPorkbunEditsKeepingTheTTL(t *testing.T) {
	f := newFake(t, false,
		exchange{method: "POST", uri: "/dns/retrieve/home.example.com", body: "{" + porkbunKeys + "}", status: 400, answer: `{"status":"ERROR","message":"Invalid domain."}`},
		exchange{method: "POST", uri: "/dns/retrieve/example.com", body: "{" + porkbunKeys + "}", status: 200, answer: `{"status":"SUCCESS","records":[]}`},
		exchange{method: "POST", uri: "/dns/retrieveByNameType/example.com/A/home", body: "{" + porkbunKeys + "}", status: 200,
			answer: `{"status":"SUCCESS","records":[{"id":"106926659","name":"home.example.com","type":"A","content":"8.8.4.4","ttl":"3600","prio":"0","notes":""}]}`},
		exchange{method: "POST", uri: "/dns/editByNameType/example.com/A/home", body: `{"apikey":"pk1_a","content":"8.8.8.8","secretapikey":"sk1_b","ttl":"3600"}`, status: 200, answer: `{"status":"SUCCESS"}`},
	)
	n, _ := f.net("porkbun")
	r := Run(context.Background(), n, Job{Provider: "porkbun", Hostname: "home.example.com", Secrets: map[string]string{"apiKey": "pk1_a", "secretKey": "sk1_b"},
		IPv4: &Target{Address: "8.8.8.8", Due: true}})
	if o := outcome(t, r, IPv4); !o.OK {
		t.Fatalf("outcome %+v", o)
	}
}

func TestPorkbunCreatesAtTheApex(t *testing.T) {
	f := newFake(t, false,
		exchange{method: "POST", uri: "/dns/retrieve/example.com", body: "{" + porkbunKeys + "}", status: 200, answer: `{"status":"SUCCESS","records":[]}`},
		exchange{method: "POST", uri: "/dns/retrieveByNameType/example.com/AAAA", body: "{" + porkbunKeys + "}", status: 200, answer: `{"status":"SUCCESS","records":[]}`},
		exchange{method: "POST", uri: "/dns/create/example.com", body: `{"apikey":"pk1_a","content":"2001:4860::8","name":"","secretapikey":"sk1_b","ttl":"600","type":"AAAA"}`,
			status: 200, answer: `{"status":"SUCCESS","id":106926652}`},
	)
	n, _ := f.net("porkbun")
	r := Run(context.Background(), n, Job{Provider: "porkbun", Hostname: "example.com", Secrets: map[string]string{"apiKey": "pk1_a", "secretKey": "sk1_b"},
		IPv6: &Target{Address: "2001:4860::8", Due: true}})
	if o := outcome(t, r, IPv6); !o.OK {
		t.Fatalf("outcome %+v", o)
	}
}

func TestPorkbunStopsWhenNoDomainAnswers(t *testing.T) {
	f := newFake(t, false, exchange{method: "POST", uri: "/dns/retrieve/example.com", body: "{" + porkbunKeys + "}", status: 400,
		answer: `{"status":"ERROR","message":"Invalid API key. (002)"}`})
	n, _ := f.net("porkbun")
	r := Run(context.Background(), n, Job{Provider: "porkbun", Hostname: "example.com", Secrets: map[string]string{"apiKey": "pk1_a", "secretKey": "sk1_b"},
		IPv4: &Target{Address: "8.8.8.8", Due: true}})
	if o := outcome(t, r, IPv4); o.OK || !o.Stop || !strings.Contains(o.Error, "no domain holds example.com") {
		t.Fatalf("outcome %+v", o)
	}
}

func TestDuckDNSSendsBothFamiliesInOneCall(t *testing.T) {
	f := newFake(t, false, exchange{method: "GET", uri: "/update?domains=home&ip=8.8.8.8&ipv6=2001%3A4860%3A%3A8&token=a7c4d0ad-1",
		header: map[string]string{"User-Agent": "andaru-outbound"}, status: 200, answer: "OK"})
	n, _ := f.net("duckdns")
	r := Run(context.Background(), n, Job{Provider: "duckdns", Hostname: "home.duckdns.org", Secrets: map[string]string{"token": "a7c4d0ad-1"},
		IPv4: &Target{Address: "8.8.8.8"}, IPv6: &Target{Address: "2001:4860::8", Due: true}})
	if o := outcome(t, r, IPv4); !o.OK || o.Address != "8.8.8.8" {
		t.Fatalf("ipv4 %+v", o)
	}
	if o := outcome(t, r, IPv6); !o.OK || o.Address != "2001:4860::8" {
		t.Fatalf("ipv6 %+v", o)
	}
}

func TestDuckDNSIPv6AloneSendsNoIPv4(t *testing.T) {
	f := newFake(t, false, exchange{method: "GET", uri: "/update?domains=home&ipv6=2001%3A4860%3A%3A8&token=a7c4d0ad-1", status: 200, answer: "KO"})
	n, _ := f.net("duckdns")
	r := Run(context.Background(), n, Job{Provider: "duckdns", Hostname: "home.duckdns.org", Secrets: map[string]string{"token": "a7c4d0ad-1"},
		IPv6: &Target{Address: "2001:4860::8", Due: true}})
	if o := outcome(t, r, IPv6); o.OK || !o.Stop || strings.Contains(o.Error, "a7c4d0ad-1") {
		t.Fatalf("outcome %+v", o)
	}
	if r.IPv4 != nil {
		t.Fatalf("ipv4 %+v", r.IPv4)
	}
}
