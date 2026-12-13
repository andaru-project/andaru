package config

import (
	"bytes"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/andaru-project/andaru/internal/secret"
)

func ddnsEntryMap(fields map[string]any) map[string]any {
	e := map[string]any{
		"id": "ddn_00000000-0000-4000-8000-000000000001", "name": "home", "enabled": true, "provider": "cloudflare", "hostname": "home.example.com",
		"ipv4":    map[string]any{"publish": true, "source": "check", "segment": wanSeg},
		"ipv6":    map[string]any{"publish": true, "source": "host", "segment": lanSeg, "interfaceId": "::10"},
		"secrets": map[string]any{"apiToken": map[string]any{"secret": "ddns_cf"}},
	}
	for k, v := range fields {
		if v == nil {
			delete(e, k)
		} else {
			e[k] = v
		}
	}
	return e
}

func ddnsFixture(t *testing.T, fields map[string]any) map[string]any {
	t.Helper()
	d := fixtureMap(t)
	d["ddns"] = []any{ddnsEntryMap(fields)}
	return d
}

func TestDDNSAccepted(t *testing.T) {
	got := accepted(t, ddnsFixture(t, nil))
	if len(got.DDNS) != 1 || got.DDNS[0].IPv6.InterfaceID != "::10" {
		t.Fatalf("entries %+v", got.DDNS)
	}
	accepted(t, ddnsFixture(t, map[string]any{"provider": "custom", "secrets": map[string]any{"token": map[string]any{"secret": "t"}},
		"ipv6": map[string]any{"publish": false},
		"settings": map[string]any{"method": "POST", "url": "https://dyn.example/update?h={hostname}&ip=%IP%", "auth": "bearer",
			"body": `{"ip":"{ip}"}`, "headers": map[string]any{"Content-Type": "application/json"}, "success": map[string]any{"regex": "good|nochg"}}}))
	accepted(t, ddnsFixture(t, map[string]any{"provider": "rfc2136", "hostname": "home.lan.example", "secrets": map[string]any{"tsigKey": map[string]any{"secret": "k"}},
		"ipv4":     map[string]any{"publish": true, "source": "interface", "segment": wanSeg},
		"ipv6":     map[string]any{"publish": true, "source": "interface", "segment": wanSeg},
		"settings": map[string]any{"server": "192.168.1.2", "zone": "lan.example", "keyName": "ddns-key", "algorithm": "hmac-sha512", "ttl": 60}}))
	// Each family's check asks its own service: ipify by default, another preset, or a URL.
	got = accepted(t, ddnsFixture(t, map[string]any{"ipv4": map[string]any{"publish": true, "source": "check", "segment": wanSeg, "service": "dyndns"},
		"ipv6": map[string]any{"publish": true, "source": "check", "segment": wanSeg, "service": "noip"}}))
	if got.DDNS[0].IPv4.Service != "dyndns" || got.DDNS[0].IPv6.Service != "noip" {
		t.Fatalf("entries %+v", got.DDNS)
	}
	accepted(t, ddnsFixture(t, map[string]any{"ipv6": map[string]any{"publish": true, "source": "check", "segment": wanSeg, "service": "https://api64.ipify.org"}}))
	accepted(t, ddnsFixture(t, map[string]any{"ipv6": map[string]any{"publish": true, "source": "check", "segment": wanSeg}}))
	accepted(t, ddnsFixture(t, map[string]any{"provider": "duckdns", "hostname": "home.duckdns.org", "secrets": map[string]any{"token": map[string]any{"secret": "d"}}}))
	// A host source may ask for a static unique local /64 beside the delegated prefix, for a split-horizon zone.
	d := ddnsFixture(t, map[string]any{"ipv6": map[string]any{"publish": true, "source": "host", "segment": lanSeg, "interfaceId": "::10", "ula": true}})
	d["segments"].([]any)[1].(map[string]any)["addressing"].(map[string]any)["ipv6"].(map[string]any)["addresses"] = []any{"fd00:1::1/64"}
	got = accepted(t, d)
	if !got.DDNS[0].IPv6.ULA || fmt.Sprint(ddnsStatic64(got.Segments[1])) != "[fd00:1::/64]" {
		t.Fatalf("ULA entry %+v, /64s %v", got.DDNS[0].IPv6, ddnsStatic64(got.Segments[1]))
	}
	// The engine's view carries the choice and the static /64 beside the delegated prefix.
	if e := ddnsEntriesOf(&savedState{Config: got}, nil); !e[0].IPv6.ULA || !e[0].IPv6.Delegated || fmt.Sprint(e[0].IPv6.Static64) != "[fd00:1::/64]" {
		t.Fatalf("engine view %+v", e[0].IPv6)
	}
	// An uplink's family names its link, and the entry its days between forced updates.
	got = accepted(t, ddnsFixture(t, map[string]any{"forceAfter": 30, "ipv4": map[string]any{"publish": true, "source": "interface", "segment": wanSeg}}))
	if e := ddnsEntriesOf(&savedState{Config: got}, nil); e[0].ForceAfterDays != 30 || e[0].IPv4.LinkKind != "pppoe" ||
		e[0].IPv4.LinkName != "pp000000000000" || e[0].IPv4.Delegated {
		t.Fatalf("engine view %+v", e[0])
	}
	// A VLAN's name counts its tag and parent, so the engine is told it as the renderer gives it.
	got.Segments[0].Link = got.Links[1].ID
	if e := ddnsEntriesOf(&savedState{Config: got}, nil); e[0].IPv4.LinkName != "vl29986ded6380" {
		t.Fatalf("a VLAN uplink is %s", e[0].IPv4.LinkName)
	}
}

// A family's link is named as the running version names the same link; everything else is the head's.
func TestDDNSRunningLinks(t *testing.T) {
	got := accepted(t, ddnsFixture(t, map[string]any{"ipv4": map[string]any{"publish": true, "source": "interface", "segment": wanSeg}}))
	got.Segments[0].Link = got.Links[1].ID
	running := got
	running.Links, running.Segments = slices.Clone(got.Links), slices.Clone(got.Segments)
	// A VLAN tag saved but not applied: the device the box runs.
	tag := *got.Links[1].VLANID + 1
	got.Links[1].VLANID = &tag
	if e := ddnsEntriesOf(&savedState{Config: got}, ddnsBindings(&running)); e[0].IPv4.LinkName != "vl29986ded6380" {
		t.Fatalf("a VLAN tag not yet applied names %s", e[0].IPv4.LinkName)
	}
	if e := ddnsEntriesOf(&savedState{Config: got}, nil); e[0].IPv4.LinkName == "vl29986ded6380" || e[0].IPv4.LinkName == "" {
		t.Fatalf("the saved VLAN is named %q", e[0].IPv4.LinkName)
	}
	// A segment the running version binds to another link is named as the head names its link, even when the running
	// version holds that link: it carries another segment's addresses there.
	moved := running
	moved.Segments = slices.Clone(running.Segments)
	moved.Segments[0].Link = running.Links[0].ID
	if e, want := ddnsEntriesOf(&savedState{Config: got}, ddnsBindings(&moved)), ddnsLinks(&got)[got.Links[1].ID]; e[0].IPv4.LinkName != want.name {
		t.Fatalf("a segment moved to a retagged VLAN is named %s, want %s", e[0].IPv4.LinkName, want.name)
	}
	// A link only the head holds keeps the head's name.
	added := got.Links[1]
	added.ID = "l-added"
	got.Links = append(got.Links, added)
	got.Segments[0].Link = added.ID
	if e, want := ddnsEntriesOf(&savedState{Config: got}, ddnsBindings(&running)), ddnsLinks(&got)[added.ID]; e[0].IPv4.LinkName != want.name || want.name == "" || e[0].IPv4.LinkKind != "vlan" {
		t.Fatalf("a link only saved is %+v, want %+v", e[0].IPv4, want)
	}
	// Segments and their addressing are the head's: a segment the running version holds otherwise lends nothing.
	d := ddnsFixture(t, map[string]any{"ipv6": map[string]any{"publish": true, "source": "host", "segment": lanSeg, "interfaceId": "::10"}})
	d["segments"].([]any)[1].(map[string]any)["addressing"].(map[string]any)["ipv6"].(map[string]any)["addresses"] = []any{"fd00:1::1/64"}
	head := accepted(t, d)
	old := head
	old.Segments = slices.Clone(head.Segments)
	old.Segments[1].Addressing.IPv6.Addresses = []string{"fd00:2::1/64"}
	old.Segments[1].Link = head.Segments[0].Link
	e := ddnsEntriesOf(&savedState{Config: head}, ddnsBindings(&old))
	if fmt.Sprint(e[0].IPv6.Static64) != "[fd00:1::/64]" || !e[0].IPv6.Delegated || e[0].IPv6.LinkName != ddnsLinks(&head)[head.Segments[1].Link].name {
		t.Fatalf("a segment saved otherwise than it runs: %+v", e[0].IPv6)
	}
}

func TestDDNSValidation(t *testing.T) {
	const p = "/ddns/0"
	custom := func(settings map[string]any) map[string]any {
		return map[string]any{"provider": "custom", "secrets": nil, "settings": settings}
	}
	for name, c := range map[string]struct {
		fields map[string]any
		path   string
	}{
		"no family": {map[string]any{"ipv4": map[string]any{"publish": false}, "ipv6": map[string]any{"publish": false}}, p + "/ipv4/publish"},
		"missing segment": {map[string]any{"ipv4": map[string]any{"publish": true, "source": "interface", "segment": "seg_00000000-0000-4000-8000-0000000000ff"}},
			p + "/ipv4/segment"},
		"ipv4 from the lan":       {map[string]any{"ipv4": map[string]any{"publish": true, "source": "interface", "segment": lanSeg}}, p + "/ipv4/segment"},
		"ipv6 from the lan":       {map[string]any{"ipv6": map[string]any{"publish": true, "source": "interface", "segment": lanSeg}}, p + "/ipv6/segment"},
		"host on the uplink":      {map[string]any{"ipv6": map[string]any{"publish": true, "source": "host", "segment": wanSeg, "interfaceId": "::10"}}, p + "/ipv6/segment"},
		"host without id":         {map[string]any{"ipv6": map[string]any{"publish": true, "source": "host", "segment": lanSeg}}, p + "/ipv6/interfaceId"},
		"host id too long":        {map[string]any{"ipv6": map[string]any{"publish": true, "source": "host", "segment": lanSeg, "interfaceId": "1::10"}}, p + "/ipv6/interfaceId"},
		"check over http":         {map[string]any{"ipv4": map[string]any{"publish": true, "source": "check", "segment": wanSeg, "service": "http://ip.example"}}, p + "/ipv4/service"},
		"source without segment":  {map[string]any{"ipv4": map[string]any{"publish": true, "source": "check"}}, p + "/ipv4"},
		"ipv6 check over http":    {map[string]any{"ipv6": map[string]any{"publish": true, "source": "check", "segment": wanSeg, "service": "http://ip.example"}}, p + "/ipv6/service"},
		"ipv6 check from the lan": {map[string]any{"ipv6": map[string]any{"publish": true, "source": "check", "segment": lanSeg}}, p + "/ipv6/segment"},
		"unknown preset":          {map[string]any{"ipv4": map[string]any{"publish": true, "source": "check", "segment": wanSeg, "service": "whatismyip"}}, p + "/ipv4/service"},
		"ula on a check":          {map[string]any{"ipv6": map[string]any{"publish": true, "source": "check", "segment": wanSeg, "ula": true}}, p + "/ipv6/ula"},
		"ula without a ULA /64":   {map[string]any{"ipv6": map[string]any{"publish": true, "source": "host", "segment": lanSeg, "interfaceId": "::10", "ula": true}}, p + "/ipv6/ula"},
		"ipv6 service on host":    {map[string]any{"ipv6": map[string]any{"publish": true, "source": "host", "segment": lanSeg, "interfaceId": "::10", "service": "noip"}}, p + "/ipv6/service"},
		"bad hostname":            {map[string]any{"hostname": "Home.Example.com"}, p + "/hostname"},
		"duckdns elsewhere":       {map[string]any{"provider": "duckdns", "hostname": "home.example.com", "secrets": map[string]any{"token": map[string]any{"secret": "d"}}}, p + "/hostname"},
		"duckdns nested":          {map[string]any{"provider": "duckdns", "hostname": "a.home.duckdns.org", "secrets": map[string]any{"token": map[string]any{"secret": "d"}}}, p + "/hostname"},
		"missing secret":          {map[string]any{"secrets": nil}, p + "/secrets/apiToken"},
		"secret not a reference":  {map[string]any{"secrets": map[string]any{"apiToken": 5}}, p + "/secrets/apiToken"},
		"foreign secret":          {map[string]any{"secrets": map[string]any{"apiToken": map[string]any{"secret": "a"}, "other": map[string]any{"secret": "b"}}}, p + "/secrets/other"},
		"cloudflare unknown":      {map[string]any{"settings": map[string]any{"zone": "example.com"}}, p + "/settings"},
		"force after too long":    {map[string]any{"forceAfter": 91}, p + "/forceAfter"},
		"custom http":             {custom(map[string]any{"url": "http://dyn.example/"}), p + "/settings/url"},
		"custom ip in combined":   {custom(map[string]any{"url": "https://dyn.example/{ip}", "requests": "combined"}), p + "/settings/url"},
		"custom unknown secret":   {custom(map[string]any{"url": "https://dyn.example/{secret.nope}"}), p + "/settings/url"},
		"custom two success checks": {custom(map[string]any{"url": "https://dyn.example/", "success": map[string]any{"contains": "good", "regex": "nochg"}}),
			p + "/settings/success"},
		"custom basic":          {custom(map[string]any{"url": "https://dyn.example/", "auth": "basic", "username": "me"}), p + "/settings/auth"},
		"custom unpublished":    {map[string]any{"provider": "custom", "secrets": nil, "ipv6": map[string]any{"publish": false}, "settings": map[string]any{"url": "https://d.example/{ipv6}"}}, p + "/settings/url"},
		"rfc2136 outside zone":  {map[string]any{"provider": "rfc2136", "secrets": map[string]any{"tsigKey": map[string]any{"secret": "k"}}, "settings": map[string]any{"server": "ns.example.net", "zone": "other.example", "keyName": "k"}}, p + "/hostname"},
		"rfc2136 bad algorithm": {map[string]any{"provider": "rfc2136", "secrets": map[string]any{"tsigKey": map[string]any{"secret": "k"}}, "settings": map[string]any{"server": "ns", "zone": "example.com", "keyName": "k", "algorithm": "md5"}}, p + "/settings/algorithm"},
		"rfc2136 without key":   {map[string]any{"provider": "rfc2136", "secrets": nil, "settings": map[string]any{"server": "ns", "zone": "example.com", "keyName": "k"}}, p + "/secrets/tsigKey"},
	} {
		t.Run(name, func(t *testing.T) { refusedAt(t, ddnsFixture(t, c.fields), c.path) })
	}
}

// An entry's secrets are ddns secrets, shown only by state; {} keeps one on replace, leaving it out removes it, and
// the resolved accessor's hash follows a secret's value.
func TestDDNSSecrets(t *testing.T) {
	s := seededState(t)
	body := func(secrets map[string]any) map[string]any {
		fields := map[string]any{"id": nil, "secrets": nil, "ipv6": map[string]any{"publish": false}}
		if secrets != nil {
			fields["secrets"] = secrets
		}
		return ddnsEntryMap(fields)
	}
	id, s, err := acmeCreate(t, &s, "ddns", body(map[string]any{"apiToken": secretSet("ddns_cf", "cf-token")}), "8")
	if err != nil {
		t.Fatalf("create: %s", faultText(err))
	}
	if !strings.HasPrefix(id, "ddn_") || s.Secrets.Scopes["core"]["ddns_cf"].Kind != "ddns" {
		t.Fatalf("id %s secrets %+v", id, s.Secrets.Scopes["core"])
	}
	snap, err := publicSnapshot(s)
	if err != nil || bytes.Contains(snap.Value, []byte("cf-token")) || !bytes.Contains(snap.Value, []byte(`"apiToken":{"secret":"ddns_cf","isSet":true`)) {
		t.Fatalf("snapshot %s %v", snap.Value, err)
	}
	entries := ddnsEntriesOf(&s, nil)
	if len(entries) != 1 || entries[0].Secrets["apiToken"] != "ddns_cf" || entries[0].Hash == "" {
		t.Fatalf("entries %+v", entries)
	}
	hash := entries[0].Hash
	// andaru-outbound is given the values of the secrets entries reference, by name.
	if out := outboundSecretsOf(&s); len(out.Entries) != 1 || !maps.Equal(plainSecrets(out.Values), map[string]string{"ddns_cf": "cf-token"}) {
		t.Fatalf("outbound secrets %+v", out)
	}
	s, err = acmeReplace(t, s, "ddns", id, body(map[string]any{"apiToken": map[string]any{}}), "9")
	if err != nil {
		t.Fatalf("replace keeping the secret: %s", faultText(err))
	}
	if got := ddnsEntriesOf(&s, nil)[0]; got.Secrets["apiToken"] != "ddns_cf" || s.Secrets.Scopes["core"]["ddns_cf"].Value != "cf-token" || got.Hash != hash {
		t.Fatalf("kept: %+v (hash %s)", got, hash)
	}
	// The hash follows the entry itself, not only its secrets.
	renamed := body(map[string]any{"apiToken": map[string]any{}})
	renamed["hostname"] = "other.example.com"
	if r, err := acmeReplace(t, s, "ddns", id, renamed, "9"); err != nil || ddnsEntriesOf(&r, nil)[0].Hash == hash {
		t.Fatalf("renamed: %v", err)
	}
	s, err = acmeReplace(t, s, "ddns", id, body(map[string]any{"apiToken": map[string]any{"secret": "ddns_cf", "set": "new-token", "expectedVersion": "8"}}), "10")
	if err != nil {
		t.Fatalf("replace setting the secret: %s", faultText(err))
	}
	if got := ddnsEntriesOf(&s, nil)[0]; got.Secrets["apiToken"] != "ddns_cf" || s.Secrets.Scopes["core"]["ddns_cf"].Value != "new-token" || got.Hash == hash {
		t.Fatalf("set: %+v", got)
	}
	if _, err = acmeReplace(t, s, "ddns", id, body(nil), "11"); !strings.Contains(faultText(err), "/secrets/apiToken") {
		t.Fatalf("replace without the secret: %s", faultText(err))
	}
	if _, _, err := acmeCreate(t, &s, "ddns", body(map[string]any{"apiToken": map[string]any{}}), "11"); !strings.Contains(faultText(err), "No secret is stored to keep") {
		t.Fatalf("create keeping nothing: %s", faultText(err))
	}
	s, err = acmeDelete(t, s, "ddns", id, "11")
	if err != nil {
		t.Fatalf("delete: %s", faultText(err))
	}
	if _, ok := s.Secrets.Scopes["core"]["ddns_cf"]; ok || len(s.Config.DDNS) != 0 {
		t.Fatal("the secret outlived its entry")
	}
	// The entries take effect when saved: they never make the head differ from what was applied.
	raw, _ := json.Marshal(map[string]any{"ddns": []any{}, "links": []any{}})
	if bytes.Contains(realized(raw), []byte("ddns")) {
		t.Fatal("ddns is realized")
	}
}

// Each provider's TTL starts at its API's minimum: Cloudflare's 1 is automatic, then 30 and up.
func TestDDNSTTLMinimums(t *testing.T) {
	secrets := map[string]map[string]any{
		"cloudflare": {"apiToken": map[string]any{"secret": "a"}}, "hetzner": {"apiToken": map[string]any{"secret": "a"}},
		"digitalocean": {"apiToken": map[string]any{"secret": "a"}}, "porkbun": {"apiKey": map[string]any{"secret": "a"}, "secretKey": map[string]any{"secret": "b"}},
	}
	for _, c := range []struct {
		provider string
		ttl      int
		ok       bool
	}{
		{"cloudflare", 1, true}, {"cloudflare", 2, false}, {"cloudflare", 29, false}, {"cloudflare", 30, true},
		{"hetzner", 59, false}, {"hetzner", 60, true}, {"digitalocean", 29, false}, {"digitalocean", 30, true},
		{"porkbun", 599, false}, {"porkbun", 600, true},
	} {
		d := ddnsFixture(t, map[string]any{"provider": c.provider, "secrets": secrets[c.provider], "settings": map[string]any{"ttl": c.ttl}})
		if c.ok {
			accepted(t, d)
		} else {
			refusedAt(t, d, "/ddns/0/settings/ttl")
		}
	}
}

// A host source names a LAN segment with a /64; each rule says which it broke.
func TestDDNSHostSourceSegments(t *testing.T) {
	host := func(seg string) map[string]any {
		return map[string]any{"ipv6": map[string]any{"publish": true, "source": "host", "segment": seg, "interfaceId": "::10"}}
	}
	message := func(d map[string]any) string {
		t.Helper()
		_, e := decodeMap(t, d)
		ve, _ := e.(validationError)
		for _, f := range ve {
			if f.Path == "/ddns/0/ipv6/segment" {
				return f.Message
			}
		}
		t.Fatalf("error %v; fields %+v", e, ve)
		return ""
	}
	if got := message(ddnsFixture(t, host(wanSeg))); !strings.Contains(got, "LAN segment") {
		t.Fatalf("uplink: %q", got)
	}
	d := ddnsFixture(t, host(lanSeg))
	segmentsOf(d)[1].(map[string]any)["addressing"].(map[string]any)["ipv6"] = map[string]any{"mode": "static", "addresses": []any{"2001:db8:1::1/48"}}
	if got := message(d); !strings.Contains(got, "/64") {
		t.Fatalf("no /64: %q", got)
	}
}

// A secret is not empty, as the schema says, and an RFC 2136 TSIG key is base64.
func TestDDNSSecretValues(t *testing.T) {
	s := seededState(t)
	entry := func(provider string, secrets map[string]any, settings any) map[string]any {
		return ddnsEntryMap(map[string]any{"id": nil, "provider": provider, "hostname": "home.example.com", "secrets": secrets, "settings": settings,
			"ipv6": map[string]any{"publish": false}})
	}
	if _, _, err := acmeCreate(t, &s, "ddns", entry("cloudflare", map[string]any{"apiToken": secretSet("ddns_cf", "")}, nil), "8"); !strings.Contains(faultText(err), "VALIDATION_FAILED") {
		t.Fatalf("empty secret: %s", faultText(err))
	}
	rfc := map[string]any{"server": "192.168.1.2", "zone": "example.com", "keyName": "k"}
	if _, _, err := acmeCreate(t, &s, "ddns", entry("rfc2136", map[string]any{"tsigKey": secretSet("ddns_k", "not base64!")}, rfc), "8"); !strings.Contains(faultText(err), "base64") {
		t.Fatalf("TSIG key: %s", faultText(err))
	}
	s = seededState(t)
	_, s, err := acmeCreate(t, &s, "ddns", entry("rfc2136", map[string]any{"tsigKey": secretSet("ddns_k", "c2VjcmV0")}, rfc), "8")
	if err != nil {
		t.Fatalf("TSIG key in base64: %s", faultText(err))
	}
	// Another entry that changes the same secret is checked against the entry using it as a TSIG key.
	changed := map[string]any{"secret": "ddns_k", "set": "not base64!", "expectedVersion": "8"}
	other := entry("cloudflare", map[string]any{"apiToken": changed}, nil)
	other["name"] = "other"
	if _, _, err := acmeCreate(t, &s, "ddns", other, "9"); !strings.Contains(faultText(err), `/secrets/tsigKey"`) {
		t.Fatalf("TSIG key changed through another entry: %s", faultText(err))
	}
}

// A batch that creates a segment and a DDNS entry naming it by its local label gets the segment's ID.
func TestDDNSResolvesBatchLabels(t *testing.T) {
	v := map[string]any{"ipv4": map[string]any{"source": "interface", "segment": "@wan"}, "ipv6": map[string]any{"source": "host", "segment": "@lan"}}
	resolveReferences(v, "ddns", map[string]string{"wan": "seg_w", "lan": "seg_l"})
	if v["ipv4"].(map[string]any)["segment"] != "seg_w" || v["ipv6"].(map[string]any)["segment"] != "seg_l" {
		t.Fatalf("resolved %v", v)
	}
}

// plainSecrets is the values of loaded secrets, by name; nil when one prints as more than ***.
func plainSecrets(m map[string]secret.SecretValue) map[string]string {
	out := map[string]string{}
	for name, r := range m {
		if fmt.Sprint(r) != "***" {
			return nil
		}
		out[name] = string(r)
	}
	return out
}

// A Custom secret left out of a replace is removed, from the entry and from the store.
func TestDDNSCustomSecretLeftOut(t *testing.T) {
	s := seededState(t)
	body := func(secrets map[string]any) map[string]any {
		return ddnsEntryMap(map[string]any{"id": nil, "provider": "custom", "secrets": secrets, "ipv6": map[string]any{"publish": false},
			"settings": map[string]any{"url": "https://dyn.example/update?ip={ip}"}})
	}
	id, s, err := acmeCreate(t, &s, "ddns", body(map[string]any{"a": secretSet("ddns_a", "va"), "b": secretSet("ddns_b", "vb")}), "8")
	if err != nil {
		t.Fatalf("create: %s", faultText(err))
	}
	if s, err = acmeReplace(t, s, "ddns", id, body(map[string]any{"a": map[string]any{}}), "9"); err != nil {
		t.Fatalf("replace: %s", faultText(err))
	}
	if _, ok := s.Secrets.Scopes["core"]["ddns_b"]; ok || ddnsEntriesOf(&s, nil)[0].Secrets["b"] != "" || s.Secrets.Scopes["core"]["ddns_a"].Value != "va" {
		t.Fatalf("secrets %+v, entry %+v", s.Secrets.Scopes["core"], ddnsEntriesOf(&s, nil)[0].Secrets)
	}
}
