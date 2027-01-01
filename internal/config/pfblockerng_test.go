package config

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/andaru-project/andaru/internal/msg"
)

const (
	pfbFeed4 = "00000000-0000-4000-8000-000000000004"
	pfbFeed6 = "00000000-0000-4000-8000-000000000006"
	pfbList1 = "ipl_00000000-0000-4000-8000-000000000001"
	pfbList2 = "ipl_00000000-0000-4000-8000-000000000002"
	pfbPre   = "lsc_00000000-0000-4000-8000-000000000001"
	pfbOther = "lsc_00000000-0000-4000-8000-000000000002"
	pfbCreds = "fcr_00000000-0000-4000-8000-000000000001"
	pfbHook1 = "hok_00000000-0000-4000-8000-000000000001"
	pfbHook2 = "hok_00000000-0000-4000-8000-000000000002"
)

func with(base, fields map[string]any) map[string]any {
	for k, v := range fields {
		if v == nil {
			delete(base, k)
		} else {
			base[k] = v
		}
	}
	return base
}

func pfbListMap(fields map[string]any) map[string]any {
	return with(map[string]any{"id": pfbList1, "name": "Abuse", "enabled": true, "family": "ipv4", "action": "deny",
		"inbound": map[string]any{}, "outbound": map[string]any{}, "entries": []any{pfbEntryMap("feed", pfbFeed4)}}, fields)
}

func pfbEntryMap(kind, ref string) map[string]any {
	return map[string]any{"kind": kind, "ref": ref, "enabled": true}
}

func pfbFeedMap(fields map[string]any) map[string]any {
	return with(map[string]any{"id": pfbFeed4, "name": "Example", "family": "ipv4", "kind": "download", "source": "https://lists.example.com/a.txt", "format": "auto",
		"state": "enabled", "update": map[string]any{"every": "daily"}}, fields)
}

// pfbCustomMap is a Custom List.
func pfbCustomMap(fields map[string]any) map[string]any {
	return with(map[string]any{"id": pfbFeed4, "name": "Example", "family": "ipv4", "kind": "custom", "text": "192.0.2.1\n"}, fields)
}

func pfbSettingsMap(fields map[string]any) map[string]any {
	return with(map[string]any{"place": "listsFirst", "scheduledUpdates": true,
		"updateAt": map[string]any{"weekday": 7, "hour": 0, "minute": 0}, "checkText": false, "blockPrivateHosts": true, "reservedFilter": true}, fields)
}

// pfbFixture is a configuration with lists, a feed of each family, two scripts, two hooks, and the credentials {user, token}.
func pfbFixture(t *testing.T, lists ...map[string]any) map[string]any {
	t.Helper()
	d := fixtureMap(t)
	all := []any{}
	for _, l := range lists {
		all = append(all, l)
	}
	script := func(id, name string) map[string]any {
		return map[string]any{"id": id, "name": name, "content": "def transform(text, family):\n    return []\n"}
	}
	hook := func(id, name string) map[string]any {
		return map[string]any{"id": id, "name": name, "content": "def hook(ctx):\n    pass\n", "timeout": 60, "enabled": true}
	}
	d["pfblockerng"] = map[string]any{"ipFeeds": []any{pfbFeedMap(nil), pfbFeedMap(map[string]any{"id": pfbFeed6, "family": "ipv6"})}, "ipLists": all, "scripts": []any{script(pfbOther, "ip_pre_other.star"), script(pfbPre, "ip_pre_mine.star")},
		"hooks": []any{hook(pfbHook2, "hook_post_b.star"), hook(pfbHook1, "hook_pre_a.star")}, "credentials": []any{map[string]any{"id": pfbCreds, "name": "feed account",
			"secrets": map[string]any{"user": map[string]any{"secret": "fu"}, "token": map[string]any{"secret": "ft"}}}}}
	return d
}

func TestPfBlockerNGAccepted(t *testing.T) {
	d := pfbFixture(t,
		pfbListMap(map[string]any{
			"inbound":   map[string]any{"zones": []any{fixtureZone(t)}, "addresses": []any{"192.168.7.7", "10.0.0.0/8"}, "not": true, "ports": []any{"tcp/443", "icmp"}},
			"cidrLimit": 32, "killStates": true, "log": true,
			"entries": []any{pfbEntryMap("asn", "AS4294967295"), pfbEntryMap("feed", pfbFeed4), map[string]any{"kind": "country", "ref": "NL", "enabled": false}},
		}),
		// The other family may use the same name, for the list and for a feed, and one feed may be in several lists.
		pfbListMap(map[string]any{"id": pfbList2, "family": "ipv6", "action": "alias", "inbound": nil, "outbound": nil, "contents": "native", "killStates": false,
			"entries": []any{pfbEntryMap("country", "XK"), pfbEntryMap("feed", pfbFeed6)}}),
		pfbListMap(map[string]any{"id": "ipl_00000000-0000-4000-8000-000000000003", "name": "Again", "cidrLimit": 0, "log": false}))
	id := func(n int) string { return fmt.Sprintf("00000000-0000-4000-8000-%012d", n) }
	section := d["pfblockerng"].(map[string]any)
	section["ipFeeds"] = append(section["ipFeeds"].([]any),
		pfbFeedMap(map[string]any{"id": id(10), "name": "a", "source": "https://x.example/{token}", "credential": pfbCreds, "userField": "user", "passwordField": "token",
			"update": map[string]any{"every": "weekly", "at": map[string]any{"weekday": 3, "hour": 4, "minute": 45}}, "downloadFrom": "192.0.2.9"}),
		pfbFeedMap(map[string]any{"id": id(11), "name": "b", "credential": pfbCreds, "skipCertificateCheck": false, "allowOldTls": false, "headers": []any{map[string]any{"name": "X-Key", "value": "k {token}"}}}),
		pfbFeedMap(map[string]any{"id": id(12), "name": "c", "catalogFeed": pfbFeed4, "state": "hold", "script": pfbPre}),
		pfbFeedMap(map[string]any{"id": id(13), "name": "d", "source": "ftp://x.example/a", "credential": pfbCreds, "passwordField": "token"}),
		pfbFeedMap(map[string]any{"id": id(14), "name": "r", "source": "rsync://x.example/a", "format": "rsync"}),
		pfbFeedMap(map[string]any{"id": id(18), "name": "s", "skipCertificateCheck": true}),
		pfbFeedMap(map[string]any{"id": id(20), "name": "m", "mirrors": []any{"https://n.example/a", "https://m.example/a"}}),
		pfbFeedMap(map[string]any{"id": id(19), "name": "t", "state": "hold", "allowOldTls": true}),
		pfbFeedMap(map[string]any{"id": id(15), "name": "e", "source": "file:///var/lib/andaru/pfblockerng/feeds/a.txt", "script": "ip_pre_pfB_AWS_EU.star"}),
		pfbCustomMap(map[string]any{"id": id(16), "name": "f"}),
		pfbCustomMap(map[string]any{"id": id(17), "name": "g", "text": "host.example # mine\n", "update": map[string]any{"every": "1h"}, "script": pfbPre}))
	d["pfblockerng"].(map[string]any)["ipSettings"] = pfbSettingsMap(map[string]any{"combined": []any{"permit", "deny"}, "maxFailures": 3,
		"allowedHosts": []any{"192.168.0.0/16", "fd00::1"}, "proxy": map[string]any{"url": "http://proxy.example:3128", "username": "u", "password": map[string]any{"secret": "pp"}},
		"countrySource": "ip2location", "asnSource": "ipinfo", "ipinfoToken": map[string]any{"secret": "it"}, "ip2locationToken": map[string]any{"secret": "lt"}, "cidrLimitV4": 17, "cidrLimitV6": 64, "killStates": true,
		"reputation": map[string]any{"max": true, "maxLimit": 1, "dMax": true, "dMaxLimit": 50, "pMax": false, "pMaxLimit": 50, "excludedCountries": []any{"NL", "DE"}},
		"maxmind":    map[string]any{"account": "123456", "licenseKey": map[string]any{"secret": "mk"}},
		"crowdsec":   map[string]any{"enabled": true, "url": "http://crowdsec.example:8080", "key": map[string]any{"secret": "ck"}, "log": true},
		"haproxy":    true})
	got := accepted(t, d).PfBlockerNG
	if !got.IPSettings.HAProxy {
		t.Fatal("the switch for HAProxy is lost")
	}
	if c := got.IPSettings.CrowdSec; c == nil || !c.Enabled || !c.Log || c.URL != "http://crowdsec.example:8080" || c.Key.Secret != "ck" {
		t.Fatalf("CrowdSec %+v", c)
	}
	if i := slices.IndexFunc(got.IPFeeds, func(f pfbFeed) bool { return f.Name == "m" }); i < 0 || strings.Join(got.IPFeeds[i].Mirrors, ",") != "https://n.example/a,https://m.example/a" {
		t.Fatalf("the mirrors are in another order: %+v", got.IPFeeds)
	}
	// Kill States is on for a list unless it says no.
	if got.IPLists[0].KillStates != nil || got.IPLists[1].KillStates == nil || *got.IPLists[1].KillStates {
		t.Fatalf("%v %v", got.IPLists[0].KillStates, got.IPLists[1].KillStates)
	}
	// So is its log.
	if got.IPLists[0].Log != nil || got.IPLists[2].Log == nil || *got.IPLists[2].Log {
		t.Fatalf("log %v %v", got.IPLists[0].Log, got.IPLists[2].Log)
	}
	if got.Scripts[0].ID != pfbPre || got.Hooks[0].ID != pfbHook2 || got.IPLists[0].ID != pfbList1 || got.IPLists[1].Contents != "" || strings.Join(got.IPSettings.Combined, ",") != "deny,permit" ||
		strings.Join(got.IPLists[0].Inbound.Addresses, ",") != "10.0.0.0/8,192.168.7.7" {
		t.Fatalf("%+v", got)
	}
	if e := got.IPLists[0].Entries; len(e) != 3 || e[0] != (pfbEntry{"asn", "AS4294967295", true}) || e[2] != (pfbEntry{"country", "NL", false}) {
		t.Fatalf("the entries are in another order: %v", e)
	}
	if strings.Join(got.IPSettings.Reputation.ExcludedCountries, ",") != "DE,NL" {
		t.Fatalf("the countries are in no order: %v", got.IPSettings.Reputation)
	}
	// Nothing is held of a section that is not there.
	if empty := accepted(t, fixtureMap(t)); len(empty.PfBlockerNG.IPLists) != 0 {
		t.Fatal("a fresh box has a list")
	} else if raw, err := canonical(empty); err != nil || bytes.Contains(raw, []byte("pfblockerng")) {
		t.Fatalf("%s %v", raw, err)
	}
}

func fixtureZone(t *testing.T) string {
	t.Helper()
	return fixtureMap(t)["zones"].([]any)[0].(map[string]any)["id"].(string)
}

// White space around what is written goes before any check: a login or a repeated mirror behind it is found.
func TestPfBlockerNGTrimmed(t *testing.T) {
	s := seededState(t)
	feed := func(fields string) string {
		return `{"operations":[{"op":"create","collection":"pfblockerng.ipFeeds","value":{"name":"a","family":"ipv4","kind":"download","format":"auto","state":"enabled","update":{"every":"daily"},` + fields + `}}]}`
	}
	mustRun(t, &s, feed(`"source":" https://u:p@x.example/a\n","mirrors":["\u00a0https://m.example/a","https://n.example/a\t"]`))
	if f := s.Config.PfBlockerNG.IPFeeds[0]; f.Source != "https://u:p@x.example/a" || !slices.Equal(f.Mirrors, []string{"https://m.example/a", "https://n.example/a"}) {
		t.Errorf("%+v", f)
	}
	for path, fields := range map[string]string{
		"/value/mirrors/0": `"source":"https://x.example/a","mirrors":["https://x.example/a "]`,
		"/value/mirrors/1": `"source":"https://x.example/a","mirrors":["https://m.example/a"," https://m.example/a"]`,
		"/value\"":         `"source":"  "`,
		"/value/mirrors/2": `"source":"https://x.example/a","mirrors":["https://m.example/a","https://n.example/a","  "]`,
	} {
		refused := seededState(t)
		if _, err := run(t, &refused, feed(fields)); !strings.Contains(faultText(err), path) {
			t.Errorf("%s: %s", path, faultText(err))
		}
	}
	mustRun(t, &s, `{"operations":[
		{"op":"create","collection":"pfblockerng.credentials","localId":"c","value":{"name":"acct","secrets":{"token":{"secret":"ft","set":" hunter2\r\n","expectedVersion":"0"}}}},
		{"op":"create","collection":"pfblockerng.dnsFeeds","value":{"name":"b","kind":"download","format":"auto","state":"enabled","update":{"every":"daily"},"source":"https://y.example/a ","credential":"@c","headers":[{"name":"X-Key","value":" k {token}\n"}]}}]}`)
	if f, secret := s.Config.PfBlockerNG.DNSFeeds[0], s.Secrets.Scopes["core"]["ft"].Value; f.Source != "https://y.example/a" || f.Headers[0].Value != "k {token}" || secret != "hunter2" {
		t.Errorf("%+v %q", f, secret)
	}
	if _, err := run(t, &s, `{"operations":[{"op":"replace","collection":"oidc","expectedVersion":"0","value":{"issuer":"https://id.example","clientId":"a","clientSecret":{"secret":"oc","set":"  ","expectedVersion":"0"},"roles":[]}}]}`); !strings.Contains(faultText(err), "/clientSecret") {
		t.Errorf("a secret of spaces: %s", faultText(err))
	}
	// What was saved with white space, before it was trimmed, reads back as it was: the store compares the bytes.
	d := pfbFixture(t)
	d["pfblockerng"].(map[string]any)["ipFeeds"] = []any{pfbFeedMap(map[string]any{"source": " https://x.example/a", "mirrors": []any{"https://x.example/a"}})}
	if f := accepted(t, d).PfBlockerNG.IPFeeds[0]; f.Source != " https://x.example/a" {
		t.Errorf("%q", f.Source)
	}
}

func TestPfBlockerNGRefused(t *testing.T) {
	const p = "/pfblockerng/ipLists/0"
	entries := func(e ...any) map[string]any { return map[string]any{"entries": append([]any{}, e...)} }
	rule := func(fields map[string]any) map[string]any { return map[string]any{"outbound": fields} }
	for name, c := range map[string]struct {
		fields map[string]any
		path   string
	}{
		"name with a hyphen":       {map[string]any{"name": "a-b"}, p + "/name"},
		"name too long":            {map[string]any{"name": strings.Repeat("a", 25)}, p + "/name"},
		"script of the list":       {map[string]any{"script": pfbPre}, p + "/script"},
		"Core's field names":       {map[string]any{"customList": "192.0.2.1"}, p},
		"no direction":             {map[string]any{"inbound": nil, "outbound": nil}, p + "/action"},
		"alias with a rule":        {map[string]any{"action": "alias"}, p + "/action"},
		"deny prepared as permit":  {map[string]any{"contents": "permit"}, p + "/contents"},
		"missing zone":             {rule(map[string]any{"zones": []any{"zon_00000000-0000-4000-8000-0000000000ff"}}), p + "/outbound/zones/0"},
		"the firewall as a zone":   {rule(map[string]any{"zones": []any{"zon_firewall"}}), p + "/outbound/zones/0"},
		"missing address":          {rule(map[string]any{"addresses": []any{"adr_00000000-0000-4000-8000-0000000000ff"}}), p + "/outbound/addresses/0"},
		"other family":             {rule(map[string]any{"addresses": []any{"2001:db8::1"}}), p + "/outbound/addresses"},
		"port of the other family": {rule(map[string]any{"ports": []any{"icmpv6"}}), p + "/outbound/ports"},
		"missing port":             {rule(map[string]any{"ports": []any{"443"}}), p + "/outbound/ports/0"},
		"nothing left out":         {rule(map[string]any{"not": true}), p + "/outbound/not"},
		"on and empty":             {entries(), p + "/entries"},
		"on with all entries off":  {entries(map[string]any{"kind": "country", "ref": "DE", "enabled": false}), p + "/entries"},
		"a country twice":          {entries(pfbEntryMap("country", "DE"), pfbEntryMap("country", "DE")), p + "/entries/1/ref"},
		"a country in small":       {entries(pfbEntryMap("country", "br")), p + "/entries/0/ref"},
		"a continent":              {entries(pfbEntryMap("country", "Europe")), p + "/entries/0/ref"},
		"an AS number too high":    {entries(pfbEntryMap("asn", "AS4294967296")), p + "/entries/0/ref"},
		"an AS number without AS":  {entries(pfbEntryMap("asn", "64500")), p + "/entries/0/ref"},
		"a feed by its name":       {entries(pfbEntryMap("feed", "Example")), p + "/entries/0/ref"},
		"a feed that is not there": {entries(pfbEntryMap("feed", "00000000-0000-4000-8000-0000000000ff")), p + "/entries/0/ref"},
		"a feed of IPv6":           {entries(pfbEntryMap("feed", pfbFeed6)), p + "/entries/0/ref"},
		"an address as an entry":   {entries(pfbEntryMap("address", "192.0.2.1")), p + "/entries/0/kind"},
	} {
		t.Run(name, func(t *testing.T) { refusedAt(t, pfbFixture(t, pfbListMap(c.fields)), c.path) })
	}
	for name, c := range map[string]struct {
		fields map[string]any
		path   string
	}{
		"GeoIP":                   {map[string]any{"format": "geoip"}, "/format"},
		"own script":              {map[string]any{"script": "mine.star"}, "/script"},
		"shell script":            {map[string]any{"script": "ip_pre_mine.sh"}, "/script"},
		"missing script":          {map[string]any{"script": "lsc_00000000-0000-4000-8000-0000000000ff"}, "/script"},
		"own script by its name":  {map[string]any{"script": "ip_pre_mine.star"}, "/script"},
		"script after the parse":  {map[string]any{"script": "ip_post_mine.star"}, "/script"},
		"download address":        {map[string]any{"downloadFrom": "wan"}, "/downloadFrom"},
		"download from 0.0.0.0":   {map[string]any{"downloadFrom": "0.0.0.0"}, "/downloadFrom"},
		"download from ::":        {map[string]any{"downloadFrom": "::"}, "/downloadFrom"},
		"download from both":      {map[string]any{"downloadFrom": "::ffff:0.0.0.0"}, "/downloadFrom"},
		"unknown credentials":     {map[string]any{"credential": "fcr_00000000-0000-4000-8000-0000000000ff"}, "/credential"},
		"sign-in without any":     {map[string]any{"passwordField": "token"}, "/credential"},
		"no check with a set":     {map[string]any{"credential": pfbCreds, "skipCertificateCheck": true}, "/skipCertificateCheck"},
		"old TLS with a set":      {map[string]any{"credential": pfbCreds, "allowOldTls": true}, "/allowOldTls"},
		"field not in the set":    {map[string]any{"credential": pfbCreds, "userField": "nobody"}, "/userField"},
		"field in the source":     {map[string]any{"credential": pfbCreds, "source": "https://x.example/{token}/{key}"}, "/source"},
		"field in a header":       {map[string]any{"credential": pfbCreds, "headers": []any{map[string]any{"name": "X", "value": "{key}"}}}, "/headers/0/value"},
		"credentials for rsync":   {map[string]any{"credential": pfbCreds, "source": "rsync://x.example/a", "format": "rsync", "passwordField": "token"}, "/credential"},
		"a field in ftp's source": {map[string]any{"credential": pfbCreds, "source": "ftp://x.example/{token}", "passwordField": "token"}, "/source"},
		"headers over ftp":        {map[string]any{"credential": pfbCreds, "source": "ftp://x.example/a", "passwordField": "token", "headers": []any{map[string]any{"name": "X", "value": "{token}"}}}, "/headers"},
		"mirrors with a set":      {map[string]any{"credential": pfbCreds, "mirrors": []any{"https://m.example/a"}}, "/mirrors"},
		"the source as a mirror":  {map[string]any{"source": "https://x.example/a", "mirrors": []any{"https://m.example/a", "https://x.example/a"}}, "/mirrors/1"},
		"a mirror twice":          {map[string]any{"mirrors": []any{"https://m.example/a", "https://n.example/a", "https://m.example/a"}}, "/mirrors/2"},
		"too many mirrors":        {map[string]any{"mirrors": slices.Repeat([]any{"https://m.example/a"}, 17)}, "/mirrors"},
		"an empty mirror":         {map[string]any{"mirrors": []any{""}}, "/mirrors/0"},
		"feed name with a hyphen": {map[string]any{"name": "a-b"}, "/name"},
		"a prefixed ID":           {map[string]any{"id": pfbList1}, "/id"},
		"an AS number as a feed":  {map[string]any{"format": "asn"}, "/format"},
		"a feed that is off":      {map[string]any{"state": "disabled"}, "/state"},
		"a state of schema 4":     {map[string]any{"state": "flex"}, "/state"},
		"no update":               {map[string]any{"update": nil}, ""},
		"a download with text":    {map[string]any{"text": "192.0.2.1"}, "/text"},
		"no kind":                 {map[string]any{"kind": nil}, ""},
	} {
		t.Run(name, func(t *testing.T) {
			d := pfbFixture(t)
			d["pfblockerng"].(map[string]any)["ipFeeds"] = []any{pfbFeedMap(c.fields)}
			refusedAt(t, d, "/pfblockerng/ipFeeds/0"+c.path)
		})
	}
	for field, value := range map[string]any{"source": "https://x.example/a", "mirrors": []any{"https://m.example/a"}, "format": "auto", "state": "hold", "skipCertificateCheck": true, "allowOldTls": true, "downloadFrom": "192.0.2.1", "credential": pfbCreds, "catalogFeed": pfbFeed6} {
		d := pfbFixture(t)
		d["pfblockerng"].(map[string]any)["ipFeeds"] = []any{pfbCustomMap(map[string]any{field: value})}
		refusedAt(t, d, "/pfblockerng/ipFeeds/0/"+field)
	}
	for _, c := range []struct {
		fields map[string]any
		path   string
	}{{map[string]any{"name": "Other"}, "/id"}, {map[string]any{"id": pfbFeed6}, "/name"}} {
		d := pfbFixture(t)
		d["pfblockerng"].(map[string]any)["ipFeeds"] = []any{pfbFeedMap(nil), pfbFeedMap(c.fields)}
		refusedAt(t, d, "/pfblockerng/ipFeeds/1"+c.path)
	}
	refusedAt(t, pfbFixture(t, pfbListMap(nil), pfbListMap(map[string]any{"id": pfbList2})), "/pfblockerng/ipLists/1/name")
	for _, c := range [][2]string{{"name", "ip_pre_mine.sh"}, {"name", "ip_post_mine.star"}, {"name", "ip_pre_pfB_mine.star"}, {"name", "ip_pre_PFb_AWS_EU.star"}, {"content", ""}} {
		d := pfbFixture(t)
		d["pfblockerng"].(map[string]any)["scripts"].([]any)[0].(map[string]any)[c[0]] = c[1]
		refusedAt(t, d, "/pfblockerng/scripts/0/"+c[0])
	}
	d := pfbFixture(t)
	d["pfblockerng"].(map[string]any)["scripts"].([]any)[1].(map[string]any)["name"] = "ip_pre_other.star"
	refusedAt(t, d, "/pfblockerng/scripts/1/name")
	for _, c := range []struct {
		field string
		value any
	}{{"name", "hook_pre_a.sh"}, {"name", "hook_a.star"}, {"name", "hook_pre_a-b.star"}, {"name", "ip_pre_a.star"}, {"content", ""}, {"timeout", 0}, {"timeout", 3601}, {"enabled", nil}} {
		d := pfbFixture(t)
		with(d["pfblockerng"].(map[string]any)["hooks"].([]any)[0].(map[string]any), map[string]any{c.field: c.value})
		if c.value == nil {
			refusedAt(t, d, "/pfblockerng/hooks/0")
		} else {
			refusedAt(t, d, "/pfblockerng/hooks/0/"+c.field)
		}
	}
	d = pfbFixture(t)
	d["pfblockerng"].(map[string]any)["hooks"].([]any)[1].(map[string]any)["name"] = "hook_post_b.star"
	refusedAt(t, d, "/pfblockerng/hooks/1/name")
	d = pfbFixture(t)
	d["pfblockerng"].(map[string]any)["ipSettings"] = pfbSettingsMap(map[string]any{"allowedHosts": []any{"host.example"}})
	refusedAt(t, d, "/pfblockerng/ipSettings/allowedHosts/0")
	// Core takes 0 to 6 failed downloads a day.
	d["pfblockerng"].(map[string]any)["ipSettings"] = pfbSettingsMap(map[string]any{"maxFailures": 7})
	refusedAt(t, d, "/pfblockerng/ipSettings/maxFailures")
	const settings = "/pfblockerng/ipSettings"
	reputation := func(change map[string]any) map[string]any {
		r := map[string]any{"max": false, "maxLimit": 5, "dMax": false, "dMaxLimit": 5, "pMax": false, "pMaxLimit": 50}
		for k, v := range change {
			if v == nil {
				delete(r, k)
			} else {
				r[k] = v
			}
		}
		return map[string]any{"reputation": r}
	}
	for name, c := range map[string]struct {
		fields map[string]any
		path   string
		key    msg.Key // the message's key, where it is checked
	}{
		"no filter switch":          {map[string]any{"reservedFilter": nil}, settings, ""},
		"IPv4 limit above 17":       {map[string]any{"cidrLimitV4": 18}, settings + "/cidrLimitV4", ""},
		"IPv6 limit above 64":       {map[string]any{"cidrLimitV6": 65}, settings + "/cidrLimitV6", ""},
		"a reputation limit of 0":   {reputation(map[string]any{"maxLimit": 0}), settings + "/reputation/maxLimit", ""},
		"a reputation limit of 51":  {reputation(map[string]any{"pMaxLimit": 51}), settings + "/reputation/pMaxLimit", ""},
		"a mode without its limit":  {reputation(map[string]any{"dMaxLimit": nil}), settings + "/reputation", ""},
		"a negative IPv4 limit":     {map[string]any{"cidrLimitV4": -1}, settings + "/cidrLimitV4", ""},
		"a negative IPv6 limit":     {map[string]any{"cidrLimitV6": -1}, settings + "/cidrLimitV6", ""},
		"a Max limit of 51":         {reputation(map[string]any{"maxLimit": 51}), settings + "/reputation/maxLimit", ""},
		"a pMax limit of 0":         {reputation(map[string]any{"pMaxLimit": 0}), settings + "/reputation/pMaxLimit", ""},
		"no max":                    {reputation(map[string]any{"max": nil}), settings + "/reputation", ""},
		"no maxLimit":               {reputation(map[string]any{"maxLimit": nil}), settings + "/reputation", ""},
		"no pMax":                   {reputation(map[string]any{"pMax": nil}), settings + "/reputation", ""},
		"no pMaxLimit":              {reputation(map[string]any{"pMaxLimit": nil}), settings + "/reputation", ""},
		"no dMax":                   {reputation(map[string]any{"dMax": nil}), settings + "/reputation", ""},
		"a dMax limit of 51":        {reputation(map[string]any{"dMaxLimit": 51}), settings + "/reputation/dMaxLimit", ""},
		"a dMax limit of 0":         {reputation(map[string]any{"dMaxLimit": 0}), settings + "/reputation/dMaxLimit", ""},
		"an excluded name":          {reputation(map[string]any{"excludedCountries": []any{"Germany"}}), settings + "/reputation/excludedCountries/0", ""},
		"an excluded one twice":     {reputation(map[string]any{"excludedCountries": []any{"DE", "DE"}}), settings + "/reputation/excludedCountries", ""},
		"a key without an account":  {map[string]any{"maxmind": map[string]any{"licenseKey": map[string]any{"secret": "mk"}}}, settings + "/maxmind", ""},
		"an account without a key":  {map[string]any{"maxmind": map[string]any{"account": "1"}}, settings + "/maxmind", ""},
		"an account that is a name": {map[string]any{"maxmind": map[string]any{"account": "me@x.example", "licenseKey": map[string]any{"secret": "mk"}}}, settings + "/maxmind/account", ""},
		"HAProxy as a word":         {map[string]any{"haproxy": "true"}, settings + "/haproxy", ""},
		"CrowdSec without a key":    {map[string]any{"crowdsec": map[string]any{"enabled": true, "url": "http://c.example:8080"}}, settings + "/crowdsec", ""},
		"CrowdSec without a URL":    {map[string]any{"crowdsec": map[string]any{"enabled": true, "key": map[string]any{"secret": "ck"}}}, settings + "/crowdsec", ""},
		"CrowdSec without a switch": {map[string]any{"crowdsec": map[string]any{"url": "http://c.example:8080", "key": map[string]any{"secret": "ck"}}}, settings + "/crowdsec", ""},
		// Core checks the address only while CrowdSec is on; these two would be a password in the ordinary settings.
		"a CrowdSec URL with a login, CrowdSec off": {map[string]any{"crowdsec": map[string]any{"enabled": false, "url": "http://u:p@c.example:8080", "key": map[string]any{"secret": "ck"}}},
			settings + "/crowdsec/url", pfblockerngCrowdSecURL},
		"a CrowdSec URL with a query, CrowdSec off": {map[string]any{"crowdsec": map[string]any{"enabled": false, "url": "http://c.example:8080/?token=1", "key": map[string]any{"secret": "ck"}}},
			settings + "/crowdsec/url", pfblockerngCrowdSecURL},
	} {
		t.Run(name, func(t *testing.T) {
			d := pfbFixture(t)
			d["pfblockerng"].(map[string]any)["ipSettings"] = pfbSettingsMap(c.fields)
			refusedKey(t, d, c.path, c.key)
		})
	}
	refusedAt(t, pfbFixture(t, pfbListMap(map[string]any{"cidrLimit": 33})), "/pfblockerng/ipLists/0/cidrLimit")
	refusedAt(t, pfbFixture(t, pfbListMap(map[string]any{"cidrLimit": -1})), "/pfblockerng/ipLists/0/cidrLimit")
	refusedKey(t, pfbFixture(t, pfbListMap(map[string]any{"family": "ipv6", "cidrLimit": 16})), "/pfblockerng/ipLists/0/cidrLimit", pfblockerngLimitIPv4Only)
}

// An Exempt list has entries alone: no rule, no combined list, no Kill States and no limit. A setting at its default is none.
func TestPfBlockerNGExempt(t *testing.T) {
	exempt := func(fields map[string]any) map[string]any {
		return pfbListMap(with(map[string]any{"action": "exempt", "inbound": nil, "outbound": nil}, fields))
	}
	got := accepted(t, pfbFixture(t, exempt(map[string]any{"entries": []any{pfbEntryMap("feed", pfbFeed4), pfbEntryMap("country", "NL"), pfbEntryMap("asn", "AS64500")}}),
		exempt(map[string]any{"id": pfbList2, "family": "ipv6", "entries": []any{pfbEntryMap("feed", pfbFeed6)}, "killStates": true, "cidrLimit": 0, "log": true}))).PfBlockerNG
	if len(got.IPLists) != 2 || got.IPLists[1].Action != "exempt" || got.IPLists[1].KillStates != nil || got.IPLists[1].Log != nil {
		t.Fatalf("%+v", got.IPLists)
	}
	for field, c := range map[string]struct {
		value any
		path  string
		key   msg.Key
	}{
		"inbound":    {map[string]any{}, "/action", pfblockerngExemptRule},
		"outbound":   {map[string]any{}, "/action", pfblockerngExemptRule},
		"contents":   {"deny", "/contents", pfblockerngContentsAliasOnly},
		"killStates": {false, "/killStates", pfblockerngExemptSetting},
		"cidrLimit":  {16, "/cidrLimit", pfblockerngExemptSetting},
		"log":        {false, "/log", pfblockerngExemptSetting},
	} {
		refusedKey(t, pfbFixture(t, exempt(map[string]any{field: c.value})), "/pfblockerng/ipLists/0"+c.path, c.key)
	}
	refusedAt(t, pfbFixture(t, exempt(map[string]any{"entries": []any{}})), "/pfblockerng/ipLists/0/entries")
	// An IPv6 one has a limit refused for its action alone.
	_, e := decodeMap(t, pfbFixture(t, exempt(map[string]any{"family": "ipv6", "entries": []any{pfbEntryMap("feed", pfbFeed6)}, "cidrLimit": 16})))
	if ve, _ := e.(validationError); len(ve) != 1 || ve[0].Path != "/pfblockerng/ipLists/0/cidrLimit" || ve[0].Key != string(pfblockerngExemptSetting) {
		t.Errorf("%v: %+v", e, ve)
	}
}

// pfBlockerNG runs for an Exempt list alone too: its secrets are realized, and its changes wait for an apply.
func TestPfBlockerNGRunsForAnExemptList(t *testing.T) {
	p := accepted(t, pfbFixture(t, pfbListMap(map[string]any{"action": "exempt", "inbound": nil, "outbound": nil, "entries": []any{pfbEntryMap("country", "NL")}}))).PfBlockerNG
	if !p.realized() {
		t.Error("pfBlockerNG does not run")
	}
	raw, err := json.Marshal(map[string]any{"pfblockerng": p})
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(realized(raw), realized(json.RawMessage(`{}`))) {
		t.Error("the list waits for no apply")
	}
}

// An alias list that a rule names is not made Exempt, as it is not turned off or deleted.
func TestPfBlockerNGExemptInUse(t *testing.T) {
	list := pfbListMap(map[string]any{"action": "alias", "inbound": nil, "outbound": nil, "entries": []any{pfbEntryMap("country", "NL")}})
	delete(list, "id")
	s := seededState(t)
	id, s, err := acmeCreate(t, &s, "pfblockerng.ipLists", list, "8")
	if err != nil {
		t.Fatal(faultText(err))
	}
	mustRun(t, &s, `{"operations":[{"op":"create","collection":"rules","value":{"name":"r","enabled":true,"action":"drop","log":false,"ports":[],"from":{"zones":[],"addresses":["`+id+`"]},"to":{"zones":[],"addresses":[]}}}]}`)
	version := string(versionOf(&s, objectKey{"pfblockerng.ipLists", id}).Version)
	replace := func(fields map[string]any) string {
		raw, err := json.Marshal(with(list, fields))
		if err != nil {
			t.Fatal(err)
		}
		return `{"operations":[{"op":"replace","collection":"pfblockerng.ipLists","id":"` + id + `","expectedVersion":"` + version + `","value":` + string(raw) + `}]}`
	}
	_, off := run(t, &s, replace(map[string]any{"enabled": false}))
	_, exempt := run(t, &s, replace(map[string]any{"enabled": true, "action": "exempt"}))
	if off == nil || exempt == nil || faultText(off) != faultText(exempt) {
		t.Fatalf("off: %s\nExempt: %s", faultText(off), faultText(exempt))
	}
}

// refusedKey is refusedAt that also checks the message's key, unless key is empty.
func refusedKey(t *testing.T, d map[string]any, path string, key msg.Key) {
	t.Helper()
	_, e := decodeMap(t, d)
	ve, _ := e.(validationError)
	if !slices.ContainsFunc(ve, func(f FieldError) bool { return f.Path == path && (key == "" || f.Key == string(key)) }) {
		t.Fatalf("error %v; fields %+v; want %s %s", e, ve, path, key)
	}
}

// A rule may name an alias list that is on, and a combined set that is made; never left out, as both start empty.
func TestPfBlockerNGSetsInRules(t *testing.T) {
	alias := map[string]any{"action": "alias", "inbound": nil, "outbound": nil}
	fixture := func(list map[string]any, side map[string]any) map[string]any {
		d := pfbFixture(t, pfbListMap(list))
		d["pfblockerng"].(map[string]any)["ipSettings"] = pfbSettingsMap(map[string]any{"combined": []any{"deny"}})
		d["rules"] = []any{map[string]any{"id": "rul_00000000-0000-4000-8000-000000000099", "name": "r", "enabled": true, "action": "drop", "log": false, "ports": []any{},
			"from": side, "to": map[string]any{"zones": []any{}, "addresses": []any{}}}}
		return d
	}
	side := func(address string, not bool) map[string]any {
		return map[string]any{"zones": []any{}, "addresses": []any{address}, "not": not}
	}
	accepted(t, fixture(alias, side(pfbList1, false)))
	accepted(t, fixture(nil, side("combined:deny", false)))
	const at = "/rules/0/from/addresses/0"
	refusedAt(t, fixture(nil, side(pfbList1, false)), at)
	refusedAt(t, fixture(alias, side(pfbList1, true)), at)
	refusedAt(t, fixture(nil, side("combined:deny", true)), at)
	refusedAt(t, fixture(nil, side("combined:permit", false)), at)
	off := fixture(alias, side(pfbList1, false))
	off["pfblockerng"].(map[string]any)["ipLists"].([]any)[0].(map[string]any)["enabled"] = false
	refusedAt(t, off, at)
	// CrowdSec makes no combined set: with it alone, the set would keep what the groups last put in it.
	alone := fixture(nil, side("combined:deny", false))
	alone["pfblockerng"].(map[string]any)["ipLists"].([]any)[0].(map[string]any)["enabled"] = false
	alone["pfblockerng"].(map[string]any)["ipSettings"].(map[string]any)["crowdsec"] = map[string]any{"enabled": true, "url": "https://c.example:8080", "key": map[string]any{"secret": "ck"}}
	refusedAt(t, alone, at)
	// Nor as a member of an alias, whose content is saved.
	d := fixture(alias, side(pfbList1, false))
	d["aliases"] = map[string]any{"ports": []any{}, "addresses": []any{map[string]any{"id": "adr_00000000-0000-4000-8000-000000000099", "name": "g", "kind": "group", "members": []any{pfbList1}}}}
	refusedAt(t, d, "/aliases/addresses/0/members/0")
}

// A Custom List's domain names are looked up again by a frequency of its own, which cannot be never.
func TestPfBlockerNGCustomSourceFrequency(t *testing.T) {
	for every, ok := range map[string]bool{"1h": true, "weekly": true, "never": false} {
		d := fixtureMap(t)
		d["pfblockerng"] = map[string]any{"ipFeeds": []any{pfbCustomMap(map[string]any{"text": "host.example\n", "update": map[string]any{"every": every}})}}
		if ok {
			accepted(t, d)
		} else {
			refusedAt(t, d, "/pfblockerng/ipFeeds/0/update/every")
		}
	}
}

func TestPfBlockerNGChanges(t *testing.T) {
	s := seededState(t)
	value := func(v map[string]any) string {
		delete(v, "id")
		raw, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return string(raw)
	}
	p := mustRun(t, &s, `{"operations":[
		{"op":"create","collection":"pfblockerng.credentials","localId":"c","value":{"name":"acct","secrets":{"token":{"secret":"ft","set":"hunter2","expectedVersion":"0"}}}},
		{"op":"create","collection":"pfblockerng.ipFeeds","localId":"f","value":`+value(pfbFeedMap(map[string]any{"credential": "@c", "passwordField": "token"}))+`},
		{"op":"create","collection":"pfblockerng.ipLists","localId":"a","value":`+value(pfbListMap(map[string]any{"entries": []any{pfbEntryMap("feed", "@f")}}))+`},
		{"op":"replace","collection":"pfblockerng.ipSettings","expectedVersion":"0","value":`+value(pfbSettingsMap(map[string]any{"proxy": map[string]any{"url": "http://p.example:3128", "password": map[string]any{"secret": "pp", "set": "hunter3", "expectedVersion": "0"}}}))+`}]}`)
	a, creds := p.Created["a"], p.Created["c"]
	if !strings.HasPrefix(a, "ipl_") || !strings.HasPrefix(creds, "fcr_") || s.Config.PfBlockerNG.IPFeeds[0].Credential != creds || s.Config.PfBlockerNG.IPLists[0].Entries[0].Ref != p.Created["f"] || len(p.Created["f"]) != 36 || s.Secrets.Scopes["core"]["ft"].Kind != "pfblockerng" {
		t.Fatalf("%+v %+v", p.Created, s.Config.PfBlockerNG)
	}
	snap, err := publicSnapshot(s)
	if err != nil || bytes.Contains(snap.Value, []byte("hunter")) || !bytes.Contains(snap.Value, []byte(`"token":{"secret":"ft","isSet":true`)) || len(snap.UnusedSecrets) != 0 {
		t.Fatalf("snapshot %s %v", snap.Value, err)
	}
	if refs := s.Config.PfBlockerNG.realizedSecrets(); len(refs) != 2 || refs[0].ref.Secret != "ft" || refs[1].ref.Secret != "pp" {
		t.Fatalf("realized %+v", refs)
	}
	// The lists have an order, as Core keeps an address that two lists hold in the first.
	p = mustRun(t, &s, `{"operations":[{"op":"create","collection":"pfblockerng.ipLists","localId":"b","before":"`+a+`","value":`+
		value(pfbListMap(map[string]any{"name": "Second", "entries": []any{pfbEntryMap("asn", "AS64500")}}))+`}]}`)
	if l := s.Config.PfBlockerNG.IPLists; len(l) != 2 || l[0].ID != p.Created["b"] {
		t.Fatalf("%+v", l)
	}
	version := func(c Collection, id string) string { return string(versionOf(&s, objectKey{c, id}).Version) }
	// {} keeps a stored secret; a proxy left out goes with its password.
	mustRun(t, &s, `{"operations":[{"op":"replace","collection":"pfblockerng.credentials","id":"`+creds+`","expectedVersion":"`+version("pfblockerng.credentials", creds)+`","value":{"name":"renamed","secrets":{"token":{}}}},
		{"op":"replace","collection":"pfblockerng.ipSettings","expectedVersion":"`+version("pfblockerng.ipSettings", "pfblockerng.ipSettings")+`","value":`+value(pfbSettingsMap(nil))+`}]}`)
	if core := s.Secrets.Scopes["core"]; core["ft"].Value != "hunter2" || core["pp"].Value != "" || s.Config.PfBlockerNG.Credentials[0].Name != "renamed" {
		t.Fatalf("%+v", core)
	}
	// Credentials in use stay.
	_, err = run(t, &s, `{"operations":[{"op":"delete","collection":"pfblockerng.credentials","id":"`+creds+`","expectedVersion":"`+version("pfblockerng.credentials", creds)+`"}]}`)
	if !strings.Contains(faultText(err), string(pfblockerngUsedByFeed)) || !strings.Contains(faultText(err), "Example") {
		t.Fatalf("delete: %s", faultText(err))
	}
	// A secret Core cannot use is refused where it is written.
	_, err = run(t, &s, `{"operations":[{"op":"create","collection":"pfblockerng.credentials","value":{"name":"x","secrets":{"k":{"secret":"x1","set":"a\nb","expectedVersion":"0"}}}}]}`)
	if !strings.Contains(faultText(err), "/secrets/k") || strings.Contains(faultText(err), `a\nb`) {
		t.Fatalf("control character: %s", faultText(err))
	}
}

// A feed names the administrator's scripts as it names credentials: one made in the same batch, and none is deleted while a
// feed names it.
func TestPfBlockerNGScripts(t *testing.T) {
	s := seededState(t)
	feed := pfbFeedMap(map[string]any{"script": "@pre"})
	delete(feed, "id")
	raw, err := json.Marshal(feed)
	if err != nil {
		t.Fatal(err)
	}
	p := mustRun(t, &s, `{"operations":[{"op":"create","collection":"pfblockerng.scripts","localId":"pre","value":{"name":"ip_pre_a.star","content":"y"}},
		{"op":"create","collection":"pfblockerng.ipFeeds","value":`+string(raw)+`}]}`)
	if f := s.Config.PfBlockerNG.IPFeeds[0]; !strings.HasPrefix(f.Script, "lsc_") || f.Script != p.Created["pre"] {
		t.Fatalf("%+v %+v", f, p.Created)
	}
	if snap, err := publicSnapshot(s); err != nil || !bytes.Contains(snap.Value, []byte(`"content":"y"`)) {
		t.Fatalf("snapshot %s %v", snap.Value, err)
	}
	id := p.Created["pre"]
	_, err = run(t, &s, `{"operations":[{"op":"delete","collection":"pfblockerng.scripts","id":"`+id+`","expectedVersion":"`+string(versionOf(&s, objectKey{"pfblockerng.scripts", id}).Version)+`"}]}`)
	if !strings.Contains(faultText(err), string(pfblockerngUsedByFeed)) {
		t.Fatalf("delete: %s", faultText(err))
	}
}

// A predefined feed is created with the catalog's ID, once, and again after it was deleted. None is deleted while a list has it.
func TestPfBlockerNGFeedIDs(t *testing.T) {
	s := seededState(t)
	batch := func(op string) string { return `{"operations":[` + op + `]}` }
	create := func(collection string, value map[string]any) string {
		raw, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		return `{"op":"create","collection":"` + collection + `","value":` + string(raw) + `}`
	}
	feed := create("pfblockerng.ipFeeds", pfbFeedMap(nil))
	remove := func(collection Collection, id string) string {
		return `{"op":"delete","collection":"` + string(collection) + `","id":"` + id + `","expectedVersion":"` + string(versionOf(&s, objectKey{collection, id}).Version) + `"}`
	}
	if _, err := run(t, &s, batch(feed+","+feed)); !strings.Contains(faultText(err), string(changesObjectExists)) {
		t.Fatalf("one ID twice in a batch: %s", faultText(err))
	}
	list := pfbListMap(nil)
	delete(list, "id")
	mustRun(t, &s, batch(feed+","+create("pfblockerng.ipLists", list)))
	if f := s.Config.PfBlockerNG.IPFeeds; len(f) != 1 || f[0].ID != pfbFeed4 {
		t.Fatalf("%+v", f)
	}
	if _, err := run(t, &s, batch(feed)); !strings.Contains(faultText(err), string(changesObjectExists)) {
		t.Fatalf("one that is there: %s", faultText(err))
	}
	if _, err := run(t, &s, batch(remove("pfblockerng.ipFeeds", pfbFeed4))); !strings.Contains(faultText(err), string(pfblockerngUsedByList)) || !strings.Contains(faultText(err), "Abuse") {
		t.Fatalf("one in a list: %s", faultText(err))
	}
	mustRun(t, &s, batch(remove("pfblockerng.ipFeeds", pfbFeed4)+","+remove("pfblockerng.ipLists", s.Config.PfBlockerNG.IPLists[0].ID)))
	mustRun(t, &s, batch(feed))
	if f := s.Config.PfBlockerNG.IPFeeds; len(f) != 1 || f[0].ID != pfbFeed4 {
		t.Fatalf("again: %+v", f)
	}
}

// A feed that is refused although the batch does not touch it, by Andaru or by Core, is named beside the reason, which keeps its
// own key and parameters. The place is the operation's, not one in the saved declaration.
func TestPfBlockerNGRefusesAnotherFeed(t *testing.T) {
	reason := msg.New(pfblockerngCredentialField).With(map[string]any{"field": "token"})
	op := func(op Op, id, version string, value map[string]any) Operation {
		raw, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		o := Operation{Op: op, Collection: "pfblockerng.ipLists", ID: id, Value: raw}
		if version != "" {
			v := Version(version)
			o.ExpectedVersion = &v
		}
		return o
	}
	s := seededState(t)
	list := pfbListMap(nil)
	delete(list, "id")
	feed, err := json.Marshal(pfbFeedMap(nil))
	if err != nil {
		t.Fatal(err)
	}
	batch := Changes{Operations: []Operation{{Op: "create", Collection: "pfblockerng.ipFeeds", Value: feed}, op("create", "", "", list)}}
	p, err := prepareChanges(&s, batch, "8", fixedTime)
	if err != nil {
		t.Fatal(err)
	}
	s = p.State
	saved := s.Config.PfBlockerNG.IPLists[0].ID
	version := string(versionOf(&s, objectKey{"pfblockerng.ipLists", saved}).Version)
	refuses := func(*declaration, secretDocument) []FieldError {
		return []FieldError{fieldError("/pfblockerng/ipFeeds/0/source", reason)}
	}
	for what, c := range map[string]struct {
		op   Operation
		path string
	}{
		"create":  {op("create", "", "", with(pfbListMap(map[string]any{"name": "Second"}), map[string]any{"id": nil})), "/operations/0"},
		"replace": {op("replace", saved, version, with(pfbListMap(map[string]any{"name": "Renamed"}), map[string]any{"id": nil})), "/operations/0/id"},
	} {
		_, err := prepareChanges(&s, Changes{Operations: []Operation{c.op}, checkLists: refuses}, "9", fixedTime)
		var f *Fault
		if !errors.As(err, &f) || len(f.Details) != 2 {
			t.Fatalf("%s: %s", what, faultText(err))
		}
		if d := f.Details[0]; d.Key != string(pfblockerngFeedRefused) || d.Params["feed"] != "Example" || d.Path != c.path {
			t.Errorf("%s: the feed is not named: %+v", what, d)
		}
		if d := f.Details[1]; d.Key != string(reason.Key) || d.Params["field"] != "token" || d.Path != c.path {
			t.Errorf("%s: the reason is gone: %+v", what, d)
		}
	}
}

// Hooks are a list of their own: they run in its order, which the administrator sets.
func TestPfBlockerNGHooks(t *testing.T) {
	s := seededState(t)
	empty := mustRun(t, &s, `{"operations":[{"op":"order","collection":"pfblockerng.hooks","expectedVersion":"0","value":[]}]}`)
	if r, err := resultView(empty); err != nil || len(r.Items) != 1 || r.Items[0].Version != "0" {
		t.Fatalf("the order of a list that never had an entry: %+v %v", r, err)
	}
	hook := func(name string) string {
		return `{"name":"` + name + `","content":"def hook(ctx):\n    pass\n","timeout":30,"enabled":true}`
	}
	p := mustRun(t, &s, `{"operations":[{"op":"create","collection":"pfblockerng.hooks","localId":"a","value":`+hook("hook_pre_a.star")+`}]}`)
	a := p.Created["a"]
	p = mustRun(t, &s, `{"operations":[{"op":"create","collection":"pfblockerng.hooks","localId":"b","before":"`+a+`","value":`+hook("hook_post_b.star")+`}]}`)
	b := p.Created["b"]
	if got := s.Config.PfBlockerNG.Hooks; !strings.HasPrefix(a, "hok_") || len(got) != 2 || got[0].ID != b || got[1].Timeout != 30 || !got[1].Enabled {
		t.Fatalf("%q %+v", a, got)
	}
	list := versionOf(&s, listKey("pfblockerng.hooks")).Version
	mustRun(t, &s, `{"operations":[{"op":"order","collection":"pfblockerng.hooks","expectedVersion":"`+string(list)+`","value":["`+a+`","`+b+`"]}]}`)
	if got := s.Config.PfBlockerNG.Hooks; got[0].ID != a {
		t.Fatalf("order: %+v", got)
	}
	if snap, err := publicSnapshot(s); err != nil || !bytes.Contains(snap.Value, []byte(`"hooks":[{"id":"`+a+`"`)) {
		t.Fatalf("snapshot %s %v", snap.Value, err)
	}
}

// With no list on nothing runs, so nothing waits for an apply; a description never does.
func TestPfBlockerNGRealized(t *testing.T) {
	content, hookContent, source := "a", "a", "https://x.example/a"
	view := func(enabled bool, description, updated string) json.RawMessage {
		raw, _ := json.Marshal(map[string]any{"pfblockerng": map[string]any{
			"ipFeeds":     []any{pfbFeedMap(map[string]any{"description": description, "source": source})},
			"ipLists":     []any{pfbListMap(map[string]any{"enabled": enabled, "description": description})},
			"scripts":     []any{map[string]any{"id": pfbPre, "name": "ip_pre_a.star", "description": description, "content": content}},
			"hooks":       []any{map[string]any{"id": pfbHook1, "name": "hook_pre_a.star", "description": description, "content": hookContent, "timeout": 60, "enabled": true}},
			"credentials": []any{map[string]any{"id": pfbCreds, "name": "feed account", "secrets": map[string]any{"k": map[string]any{"secret": "x", "isSet": true, "version": "3", "updatedAt": updated}}}},
			"ipSettings": map[string]any{"place": "listsFirst", "ipinfoToken": map[string]any{"secret": "y", "version": "3", "updatedAt": updated},
				"ip2locationToken": map[string]any{"secret": "l", "version": "3", "updatedAt": updated},
				"maxmind":          map[string]any{"account": "1", "licenseKey": map[string]any{"secret": "z", "version": "3", "updatedAt": updated}}}}})
		return raw
	}
	if !bytes.Equal(realized(view(true, "a", "2026-01-01")), realized(view(true, "b", "2026-02-02"))) {
		t.Fatal("a description or the time of a secret's change waits for an apply")
	}
	if bytes.Equal(realized(view(true, "", "")), realized(view(false, "", ""))) || !bytes.Equal(realized(view(false, "", "")), realized(json.RawMessage(`{}`))) {
		t.Fatal("a list that is turned off is realized")
	}
	was := realized(view(true, "", ""))
	if content = "b"; bytes.Equal(was, realized(view(true, "", ""))) {
		t.Fatal("a script's change waits for no apply")
	}
	was = realized(view(true, "", ""))
	if hookContent = "b"; bytes.Equal(was, realized(view(true, "", ""))) {
		t.Fatal("a hook's change waits for no apply")
	}
	was = realized(view(true, "", ""))
	if source = "https://x.example/b"; bytes.Equal(was, realized(view(true, "", ""))) {
		t.Fatal("a feed's change waits for no apply")
	}
}

// A search that asks for them finds the alias lists a rule may name, of the family it asks for.
func TestPfBlockerNGSearchable(t *testing.T) {
	s := pfbSettings{IPLists: []pfbIPList{
		{identity: identity{ID: "four", Name: "Four"}, Enabled: true, Family: "ipv4", Action: "alias"},
		{identity: identity{ID: "six", Name: "Six"}, Enabled: true, Family: "ipv6", Action: "alias"},
		{identity: identity{ID: "off", Name: "Off"}, Family: "ipv4", Action: "alias"},
		{identity: identity{ID: "deny", Name: "Deny"}, Enabled: true, Family: "ipv4", Action: "deny"},
		{identity: identity{ID: "exempt", Name: "Exempt"}, Enabled: true, Family: "ipv4", Action: "exempt"},
	}}
	if both := s.searchable(""); len(both) != 2 || both[0].ID != "four" || !both[0].dynamic() {
		t.Fatalf("%+v", both)
	}
	if six := s.searchable("ipv6"); len(six) != 1 || six[0].ID != "six" {
		t.Fatalf("%+v", six)
	}
	// A combined list that is made is found too, for either family.
	s.IPSettings = &pfbIPSettings{Combined: []string{"deny", "native"}}
	if six := s.searchable("ipv6"); len(six) != 3 || six[1].ID != "combined:deny" || !six[1].dynamic() || six[1].Name == "" {
		t.Fatalf("%+v", six)
	}
	// Native is Alias Native in the web UI, so those words find it.
	if four := s.searchable("ipv4"); len(four) != 3 || four[2].ID != "combined:native" || !strings.Contains(four[2].Name, "Alias Native") {
		t.Fatalf("%+v", four)
	}
	// While every list is off, no combined list is made.
	for i := range s.IPLists {
		s.IPLists[i].Enabled = false
	}
	if none := s.searchable(""); len(none) != 0 {
		t.Fatalf("%+v", none)
	}
}

// Core judges a batch that changes what it gets, and only such a batch; its refusal lands on the operation's field.
// Core judges the section also while no list is on, with its secrets, and again when one of them changes.
func TestPfBlockerNGSecretsWhileOff(t *testing.T) {
	p := accepted(t, pfbFixture(t, pfbListMap(map[string]any{"enabled": false}))).PfBlockerNG
	p.IPSettings = &pfbIPSettings{IPinfoToken: &secretReference{Secret: "it"}, IP2LocationToken: &secretReference{Secret: "lt"}}
	if len(p.realizedSecrets()) != 0 || len(p.coreSecrets()) != 2 || !pfBlockerNGChanged(&p, &p, map[string]bool{"core\x00lt": true}) {
		t.Fatalf("%+v %+v", p.realizedSecrets(), p.coreSecrets())
	}
}

func TestPfBlockerNGJudged(t *testing.T) {
	s := seededState(t)
	asked := 0
	var refuse []FieldError
	save := func(batch string) error {
		t.Helper()
		c, err := DecodeChanges([]byte(batch))
		if err != nil {
			t.Fatal(err)
		}
		c.checkLists = func(d *declaration, secrets secretDocument) []FieldError {
			asked++
			if len(d.PfBlockerNG.IPLists) != 1 {
				t.Errorf("%+v", d.PfBlockerNG)
			}
			return refuse
		}
		n, _ := strconv.Atoi(string(s.Version))
		p, err := prepareChanges(&s, c, Version(strconv.Itoa(n+1)), fixedTime)
		if err == nil {
			s = p.State
		}
		return err
	}
	list := pfbListMap(nil)
	delete(list, "id")
	feed, err := json.Marshal(pfbFeedMap(map[string]any{"credential": "@c", "passwordField": "token"}))
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(list)
	if err != nil {
		t.Fatal(err)
	}
	create := `{"operations":[{"op":"create","collection":"pfblockerng.credentials","localId":"c","value":{"name":"acct","secrets":{"token":{"secret":"ft","set":"hunter2","expectedVersion":"0"}}}},
		{"op":"create","collection":"pfblockerng.ipFeeds","value":` + string(feed) + `},
		{"op":"create","collection":"pfblockerng.ipLists","value":` + string(raw) + `}]}`
	refuse = []FieldError{fieldError("/pfblockerng/ipFeeds/0/source", msg.Wrap("pfblockerng.refused", errors.New("no such URL")))}
	err = save(create)
	if text := faultText(err); asked != 1 || !strings.Contains(text, `/operations/1/value/source`) || !strings.Contains(text, "no such URL") {
		t.Fatalf("%d %s", asked, text)
	}
	refuse, s = nil, seededState(t) // the store reads its state again for each save
	if err = save(create); err != nil || asked != 2 {
		t.Fatalf("%d %s", asked, faultText(err))
	}
	if err = save(`{"operations":[{"op":"create","collection":"zones","value":{"name":"another"}}]}`); err != nil || asked != 2 {
		t.Fatalf("a zone: %d %s", asked, faultText(err))
	}
	// A new value of a secret is all that changes here.
	creds := s.Config.PfBlockerNG.Credentials[0].ID
	if err = save(`{"operations":[{"op":"replace","collection":"pfblockerng.credentials","id":"` + creds + `","expectedVersion":"` + string(versionOf(&s, objectKey{"pfblockerng.credentials", creds}).Version) +
		`","value":{"name":"acct","secrets":{"token":{"secret":"ft","set":"hunter4","expectedVersion":"` + string(s.Secrets.Scopes["core"]["ft"].Version) + `"}}}}]}`); err != nil || asked != 3 {
		t.Fatalf("a secret: %d %s", asked, faultText(err))
	}
}

// TestPfBlockerNGInSnapshot: the snapshot holds a list also while no settings and no credentials are saved, as on a new box.
func TestPfBlockerNGInSnapshot(t *testing.T) {
	s := seededState(t)
	list := pfbListMap(map[string]any{"entries": []any{pfbEntryMap("country", "NL")}})
	delete(list, "id")
	id, s, err := acmeCreate(t, &s, "pfblockerng.ipLists", list, "8")
	if err != nil {
		t.Fatalf("create: %s", faultText(err))
	}
	snap, err := publicSnapshot(s)
	if err != nil || !bytes.Contains(snap.Value, []byte(`"pfblockerng":{"ipLists":[{"id":"`+id)) {
		t.Fatalf("%s %v", snap.Value, err)
	}
}

// MaxMind's license key is a secret as the others: written once, kept with {}, shown to nobody, given to Core, and gone with
// the account.
func TestPfBlockerNGMaxMind(t *testing.T) {
	s := seededState(t)
	settings := func(fields map[string]any) string {
		raw, err := json.Marshal(pfbSettingsMap(fields))
		if err != nil {
			t.Fatal(err)
		}
		version := "0"
		if s.Config.PfBlockerNG.IPSettings != nil {
			version = string(versionOf(&s, listKey("pfblockerng.ipSettings")).Version)
		}
		return `{"op":"replace","collection":"pfblockerng.ipSettings","expectedVersion":"` + version + `","value":` + string(raw) + `}`
	}
	list := pfbListMap(map[string]any{"entries": []any{pfbEntryMap("country", "DE")}})
	delete(list, "id")
	raw, err := json.Marshal(list)
	if err != nil {
		t.Fatal(err)
	}
	key := func(set string) map[string]any {
		return map[string]any{"maxmind": map[string]any{"account": "123456", "licenseKey": map[string]any{"secret": "mk", "set": set, "expectedVersion": "0"}}}
	}
	mustRun(t, &s, `{"operations":[{"op":"create","collection":"pfblockerng.ipLists","value":`+string(raw)+`},`+settings(key("hunter2"))+`]}`)
	snap, err := publicSnapshot(s)
	if err != nil || bytes.Contains(snap.Value, []byte("hunter")) || !bytes.Contains(snap.Value, []byte(`"licenseKey":{"secret":"mk","isSet":true`)) || !bytes.Contains(snap.Value, []byte(`"ref":"DE"`)) {
		t.Fatalf("snapshot %s %v", snap.Value, err)
	}
	if refs := s.Config.PfBlockerNG.realizedSecrets(); len(refs) != 1 || refs[0].ref.Secret != "mk" || refs[0].path != "/pfblockerng/ipSettings/maxmind/licenseKey" || s.Secrets.Scopes["core"]["mk"].Kind != "pfblockerng" {
		t.Fatalf("realized %+v", refs)
	}
	mustRun(t, &s, `{"operations":[`+settings(map[string]any{"maxmind": map[string]any{"account": "654321", "licenseKey": map[string]any{}}})+`]}`)
	if m := s.Config.PfBlockerNG.IPSettings.MaxMind; m.Account != "654321" || s.Secrets.Scopes["core"]["mk"].Value != "hunter2" {
		t.Fatalf("%+v", m)
	}
	mustRun(t, &s, `{"operations":[`+settings(nil)+`]}`)
	if s.Config.PfBlockerNG.IPSettings.MaxMind != nil || s.Secrets.Scopes["core"]["mk"].Value != "" {
		t.Fatal("the key outlives the account")
	}
	// So are the tokens of the other sources.
	token := func(name string) map[string]any {
		return map[string]any{"secret": name, "set": "hunter-" + name, "expectedVersion": "0"}
	}
	mustRun(t, &s, `{"operations":[`+settings(map[string]any{"countrySource": "ip2location", "ipinfoToken": token("it"), "ip2locationToken": token("lt")})+`]}`)
	if snap, err = publicSnapshot(s); err != nil || bytes.Contains(snap.Value, []byte("hunter")) || !bytes.Contains(snap.Value, []byte(`"ip2locationToken":{"secret":"lt","isSet":true`)) ||
		s.Secrets.Scopes["core"]["it"].Value != "hunter-it" || s.Secrets.Scopes["core"]["lt"].Value != "hunter-lt" {
		t.Fatalf("tokens: %s %v", snap.Value, err)
	}
	if _, err = run(t, &s, `{"operations":[`+settings(map[string]any{"countrySource": "other"})+`]}`); !strings.Contains(faultText(err), "/countrySource") {
		t.Fatalf("unknown source: %s", faultText(err))
	}
	if _, err = run(t, &s, `{"operations":[`+settings(key("a\nb"))+`]}`); !strings.Contains(faultText(err), "/maxmind/licenseKey") {
		t.Fatalf("control character: %s", faultText(err))
	}
}

func TestPfBlockerNGCrowdSecHTTPSettings(t *testing.T) {
	s := seededState(t)
	fields := pfbSettingsMap(map[string]any{
		"haproxy": true,
		"crowdsec": map[string]any{
			"enabled": true, "url": "https://crowdsec.example:8080",
			"key":    map[string]any{"secret": "ck", "set": "bouncer-key", "expectedVersion": "0"},
			"appsec": map[string]any{"url": "http://crowdsec.example:7422", "failureAction": "deny"},
			"captcha": map[string]any{"provider": "turnstile", "siteKey": "site-key",
				"secret": map[string]any{"secret": "captcha", "set": "provider-secret", "expectedVersion": "0"}},
		},
	})
	payload := func() string {
		t.Helper()
		value, err := json.Marshal(fields)
		if err != nil {
			t.Fatal(err)
		}
		version := "0"
		if s.Config.PfBlockerNG.IPSettings != nil {
			version = string(versionOf(&s, listKey("pfblockerng.ipSettings")).Version)
		}
		return `{"operations":[{"op":"replace","collection":"pfblockerng.ipSettings","expectedVersion":"` + version + `","value":` + string(value) + `}]}`
	}
	mustRun(t, &s, payload())
	snapshot, err := publicSnapshot(s)
	if err != nil || bytes.Contains(snapshot.Value, []byte("provider-secret")) ||
		!bytes.Contains(snapshot.Value, []byte(`"captcha":{"provider":"turnstile","secret":{"secret":"captcha","isSet":true`)) {
		t.Fatalf("CAPTCHA secret snapshot: %s %v", snapshot.Value, err)
	}
	found := false
	for _, ref := range s.Config.PfBlockerNG.realizedSecrets() {
		if ref.path == "/pfblockerng/ipSettings/crowdsec/captcha/secret" && ref.ref.Secret == "captcha" {
			found = true
		}
	}
	if !found || s.Secrets.Scopes["core"]["captcha"].Kind != "pfblockerng" {
		t.Error("active CAPTCHA does not use a typed pfBlockerNG secret")
	}
	crowdsec := fields["crowdsec"].(map[string]any)
	crowdsec["key"] = map[string]any{}
	crowdsec["captcha"].(map[string]any)["secret"] = map[string]any{}
	fields["haproxy"] = false
	mustRun(t, &s, payload())
	for _, ref := range s.Config.PfBlockerNG.realizedSecrets() {
		if ref.ref.Secret == "captcha" {
			t.Error("CAPTCHA secret is realized while HAProxy is off")
		}
	}
	if s.Secrets.Scopes["core"]["captcha"].Value != "provider-secret" {
		t.Error("turning HAProxy off lost the CAPTCHA secret")
	}
	captcha := crowdsec["captcha"].(map[string]any)
	captcha["provider"] = "hcaptcha"
	for _, secret := range []map[string]any{{}, {"secret": "captcha"}} {
		captcha["secret"] = secret
		_, err := run(t, &s, payload())
		if text := faultText(err); !strings.Contains(text, "/crowdsec/captcha/secret") || !strings.Contains(text, "config.pfblockerng.captchaProviderSecret") {
			t.Errorf("provider change without a new secret = %s", text)
		}
	}
	captcha["secret"] = map[string]any{"secret": "new_captcha", "set": "other-provider-secret", "expectedVersion": "0"}
	mustRun(t, &s, payload())
	if s.Secrets.Scopes["core"]["new_captcha"].Value != "other-provider-secret" || s.Secrets.Scopes["core"]["captcha"].Value != "" {
		t.Error("changing providers did not replace the old CAPTCHA credential")
	}
	delete(crowdsec, "captcha")
	mustRun(t, &s, payload())
	if s.Secrets.Scopes["core"]["new_captcha"].Value != "" {
		t.Error("removing provider settings left the CAPTCHA secret in the secret store")
	}
}

func TestPfBlockerNGAppSecRefusesInvalidSettingsWhileOff(t *testing.T) {
	for _, tc := range []struct {
		url, timeout, field string
		key                 msg.Key
	}{
		{"http://user:password@appsec.example:7422", "500ms", "url", pfblockerngCrowdSecURL},
		{"http://appsec.example:7422/?token=x", "500ms", "url", pfblockerngCrowdSecURL},
		{"ftp://appsec.example", "500ms", "url", pfblockerngCrowdSecURL},
		{"http://appsec.example:7422", "49ms", "timeout", "config.pfblockerng.appsecTimeout"},
		{"http://appsec.example:7422", "31s", "timeout", "config.pfblockerng.appsecTimeout"},
	} {
		t.Run(tc.field+"/"+tc.timeout+"/"+strconv.Itoa(len(tc.url)), func(t *testing.T) {
			d := pfbFixture(t)
			d["pfblockerng"].(map[string]any)["ipSettings"] = pfbSettingsMap(map[string]any{
				"crowdsec": map[string]any{"enabled": false, "url": "http://crowdsec.example:8080", "key": map[string]any{"secret": "ck"},
					"appsec": map[string]any{"url": tc.url, "timeout": tc.timeout}},
			})
			refusedKey(t, d, "/pfblockerng/ipSettings/crowdsec/appsec/"+tc.field, tc.key)
		})
	}
}

// CrowdSec's key is a secret as the others, and Core has the settings with CrowdSec alone: no list needs to be on.
func TestPfBlockerNGCrowdSec(t *testing.T) {
	s := seededState(t)
	settings := func(fields map[string]any) string {
		raw, err := json.Marshal(pfbSettingsMap(fields))
		if err != nil {
			t.Fatal(err)
		}
		version := "0"
		if s.Config.PfBlockerNG.IPSettings != nil {
			version = string(versionOf(&s, listKey("pfblockerng.ipSettings")).Version)
		}
		return `{"op":"replace","collection":"pfblockerng.ipSettings","expectedVersion":"` + version + `","value":` + string(raw) + `}`
	}
	crowdsec := func(enabled bool, key map[string]any) map[string]any {
		return map[string]any{"crowdsec": map[string]any{"enabled": enabled, "url": "https://crowdsec.example:8080", "key": key}}
	}
	mustRun(t, &s, `{"operations":[`+settings(crowdsec(true, map[string]any{"secret": "ck", "set": "hunter2", "expectedVersion": "0"}))+`]}`)
	snap, err := publicSnapshot(s)
	if err != nil || bytes.Contains(snap.Value, []byte("hunter")) || !bytes.Contains(snap.Value, []byte(`"key":{"secret":"ck","isSet":true`)) {
		t.Fatalf("snapshot %s %v", snap.Value, err)
	}
	if refs := s.Config.PfBlockerNG.realizedSecrets(); len(refs) != 1 || refs[0].ref.Secret != "ck" || refs[0].path != "/pfblockerng/ipSettings/crowdsec/key" || s.Secrets.Scopes["core"]["ck"].Kind != "pfblockerng" {
		t.Fatalf("realized with CrowdSec alone %+v", refs)
	}
	// It runs for CrowdSec alone, so the change waits for an apply. When the key was written does not.
	raw, err := json.Marshal(map[string]any{"pfblockerng": s.Config.PfBlockerNG})
	if err != nil || bytes.Equal(realized(raw), realized(json.RawMessage(`{}`))) {
		t.Errorf("CrowdSec alone waits for no apply: %v", err)
	}
	if later := bytes.Replace(raw, []byte(`"secret":"ck"`), []byte(`"secret":"ck","version":"7","updatedAt":"2026-12-31T00:00:00Z"`), 1); bytes.Equal(later, raw) || !bytes.Equal(realized(later), realized(raw)) {
		t.Errorf("the key's version waits for an apply: %s", raw)
	}
	mustRun(t, &s, `{"operations":[`+settings(crowdsec(false, map[string]any{}))+`]}`)
	if c := s.Config.PfBlockerNG.IPSettings.CrowdSec; c.Enabled || s.Secrets.Scopes["core"]["ck"].Value != "hunter2" {
		t.Fatalf("turned off, the key is kept: %+v", c)
	}
	if refs := s.Config.PfBlockerNG.realizedSecrets(); len(refs) != 0 {
		t.Fatalf("realized with CrowdSec off and no list %+v", refs)
	}
	// Nor does one that is off wait for its key, or for an apply, while a list has Core run.
	listed := s.Config.PfBlockerNG
	listed.IPLists = []pfbIPList{{Enabled: true}}
	if refs := listed.realizedSecrets(); len(refs) != 0 {
		t.Errorf("Core is given the key of a CrowdSec that is off: %+v", refs)
	}
	moved := *listed.IPSettings
	moved.CrowdSec = &pfbCrowdSec{URL: "https://other.example", Key: listed.IPSettings.CrowdSec.Key}
	was, _ := json.Marshal(map[string]any{"pfblockerng": listed})
	listed.IPSettings = &moved
	now, _ := json.Marshal(map[string]any{"pfblockerng": listed})
	if !bytes.Equal(realized(was), realized(now)) {
		t.Error("a change of a CrowdSec that is off waits for an apply")
	}
	mustRun(t, &s, `{"operations":[`+settings(nil)+`]}`)
	if s.Config.PfBlockerNG.IPSettings.CrowdSec != nil || s.Secrets.Scopes["core"]["ck"].Value != "" {
		t.Fatal("the key outlives its settings")
	}
}
