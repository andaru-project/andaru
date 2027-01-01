package pfblockerng

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/andaru-project/andaru/internal/msg"
	"github.com/andaru-project/andaru/internal/secret"
)

// feedID is the n-th feed's ID.
func feedID(n int) string { return fmt.Sprintf("00000000-0000-4000-8000-%012d", n) }

// declaration has each kind of list, feed and entry, with a list and feeds in between that are of the other family, and a feed that
// two lists have.
const declaration = `{"links":[],"pfblockerng":{"ipFeeds":[
	{"id":"00000000-0000-4000-8000-000000000001","name":"basic","family":"ipv4","kind":"download","source":"https://x.example/{token}","format":"auto","state":"enabled","credential":"fcr_2","userField":"user","passwordField":"token",
	 "update":{"every":"daily","at":{"weekday":3,"hour":4,"minute":45}},"downloadFrom":"192.0.2.9"},
	{"id":"00000000-0000-4000-8000-000000000002","name":"names","family":"ipv6","kind":"custom","text":"2001:db8::/32\nhost.example\n","update":{"every":"1h"}},
	{"id":"00000000-0000-4000-8000-000000000003","name":"header","family":"ipv4","kind":"download","source":"https://y.example/a","format":"regex","state":"enabled","script":"ip_pre_pfB_AWS_EU.star","credential":"fcr_2","headers":[{"name":"X-Key","value":"k {token}"}],"update":{"every":"never"}},
	{"id":"00000000-0000-4000-8000-000000000004","name":"ftp","family":"ipv4","kind":"download","source":"ftp://z.example/a","format":"auto","state":"hold","credential":"fcr_2","userField":"user","passwordField":"token","update":{"every":"12h"}},
	{"id":"00000000-0000-4000-8000-000000000005","name":"sync","family":"ipv4","kind":"download","catalogFeed":"00000000-0000-4000-8000-000000000099","source":"rsync://z.example/a","mirrors":["rsync://m.example/a","rsync://n.example/a"],"format":"rsync","state":"enabled","skipCertificateCheck":true,"allowOldTls":true,"update":{"every":"weekly"}},
	{"id":"00000000-0000-4000-8000-000000000006","name":"typed","family":"ipv4","kind":"custom","text":"198.51.100.0/24\n"}],
	"ipLists":[
	{"id":"ipl_1","name":"Abuse","enabled":true,"family":"ipv4","action":"deny","inbound":{},"outbound":{"ports":["tcp/443"]},"cidrLimit":20,
	 "entries":[{"kind":"feed","ref":"00000000-0000-4000-8000-000000000001","enabled":true},{"kind":"country","ref":"BR","enabled":true},{"kind":"feed","ref":"00000000-0000-4000-8000-000000000006","enabled":true},
		{"kind":"feed","ref":"00000000-0000-4000-8000-000000000003","enabled":true},{"kind":"feed","ref":"00000000-0000-4000-8000-000000000004","enabled":false},{"kind":"asn","ref":"AS64500","enabled":true},{"kind":"country","ref":"DE","enabled":false}]},
	{"id":"ipl_2","name":"Abuse","enabled":true,"family":"ipv6","action":"alias","entries":[{"kind":"feed","ref":"00000000-0000-4000-8000-000000000002","enabled":true},{"kind":"country","ref":"BR","enabled":true}]},
	{"id":"ipl_3","name":"Off","enabled":false,"family":"ipv4","action":"permit","inbound":{},"killStates":false,
	 "entries":[{"kind":"feed","ref":"00000000-0000-4000-8000-000000000005","enabled":true},{"kind":"feed","ref":"00000000-0000-4000-8000-000000000001","enabled":true}]}],
	"credentials":[{"id":"fcr_1","name":"unused","secrets":{"user":{"secret":"other"}}},
		{"id":"fcr_2","name":"my account","secrets":{"user":{"secret":"fu","version":"3"},"token":{"secret":"ft","version":"4"}}}],
	"ipSettings":{"place":"ownFirst","combined":["deny"],"scheduledUpdates":true,"updateAt":{"weekday":1,"hour":2,"minute":15},
		"maxFailures":3,"checkText":true,"blockPrivateHosts":true,"allowedHosts":["10.0.0.0/8"],
		"proxy":{"url":"http://p.example:3128","username":"u","password":{"secret":"pp"}},"countrySource":"ip2location","asnSource":"ip2location","ipinfoToken":{"secret":"it"},"ip2locationToken":{"secret":"lt"},"maxmind":{"account":"123456","licenseKey":{"secret":"mk"}},
		"reservedFilter":true,"cidrLimitV4":16,"cidrLimitV6":48,"reputation":{"max":true,"maxLimit":5,"dMax":true,"dMaxLimit":10,"pMax":false,"pMaxLimit":50,"excludedCountries":["DE","NL"]},"killStates":true}}}`

var secrets = map[string]secret.SecretValue{"fu": "some/one", "ft": "s3cret-token", "pp": "proxy-pass", "it": "ipinfo-token", "lt": "ip2location-token", "mk": "maxmind_key", "other": "unused-value"}

func read(t *testing.T) *Settings {
	t.Helper()
	s, err := Read(json.RawMessage(declaration))
	if err != nil || s == nil {
		t.Fatal(s, err)
	}
	return s
}

func TestFileGolden(t *testing.T) {
	content, shown := read(t).File(secrets, DNSOff)
	golden := filepath.Join("testdata", "settings.json")
	if os.Getenv("UPDATE_GOLDEN") != "" {
		if err := os.WriteFile(golden, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(golden)
	if err != nil || content != string(want) {
		t.Fatalf("%v: the file differs from %s (UPDATE_GOLDEN=1 writes it):\n%s", err, golden, content)
	}
	if strings.Contains(content, "unused-value") {
		t.Error("the file holds credentials that no feed uses")
	}
	for _, v := range secrets {
		if strings.Contains(shown, string(v)) || strings.Contains(shown, "some%2Fone") {
			t.Errorf("the shown content holds a secret:\n%s", shown)
		}
	}
	if strings.Count(shown, "<redacted>") != 6 { // the two fields, the proxy's password, the two tokens and the license key; ftp's two are escaped
		t.Errorf("%d redacted:\n%s", strings.Count(shown, "<redacted>"), shown)
	}
}

// What pfB-DNS does: it answers plain DNS, and asks Unbound or the system's upstream servers alone. One of Core's defaults would
// do harm: it asks public servers while Unbound does not answer.
func TestDNSSettings(t *testing.T) {
	for name, s := range map[string]*Settings{"for DNS alone": ForDNS(), "beside lists": read(t)} {
		type file struct {
			Revision    uint64
			Projections map[string]struct{ Values map[string]any }
		}
		var recursive, forward, forwardTLS, forwardHTTPS, forwardQUIC, off file
		for dns, f := range map[DNS]*file{DNSRecursive: &recursive, DNSForward: &forward, DNSForwardTLS: &forwardTLS, DNSForwardHTTPS: &forwardHTTPS, DNSForwardQUIC: &forwardQUIC, DNSOff: &off} {
			content, _ := s.File(secrets, dns)
			if err := json.Unmarshal([]byte(content), f); err != nil {
				t.Fatal(err)
			}
			if state, err := ReadFile([]byte(content)); err != nil || state.ServesDNS != (dns != DNSOff) || state.Lists != (name == "beside lists") {
				t.Errorf("%s: %+v %v, with DNS %q", name, state, err, dns)
			}
		}
		for mode, c := range map[string]struct {
			file            file
			mode, transport string
		}{"recursive": {recursive, "unbound", "normal"}, "forward": {forward, "standalone", "normal"}, "forward over TLS": {forwardTLS, "standalone", "dot"},
			"forward over HTTPS": {forwardHTTPS, "standalone", "doh"}, "forward over QUIC": {forwardQUIC, "standalone", "doq"}} {
			if c.file.Revision != off.Revision {
				t.Errorf("%s, %s: DNS changes the revision, which starts an Update of the lists", name, mode)
			}
			if got := c.file.Projections["dns"].Values; got["pfbDnsEnabled"] != true || got["replyLogging"] != true || got["control"] != false {
				t.Errorf("%s, %s: dns %v", name, mode, got)
			}
			if got := c.file.Projections["pfbdns"].Values; got["mode"] != c.mode || got["transport"] != c.transport || got["servers"] != "system" || got["unboundFallback"] != false {
				t.Errorf("%s, %s: pfbdns %v", name, mode, got)
			}
		}
		if name == "for DNS alone" && recursive.Projections["schedule"].Values["scheduledUpdates"] != false {
			t.Errorf("%s: Core updates lists", name)
		}
	}
}

// The revision is above 0, the same for the same configuration and another once a secret has another version. Its value is
// not in it, as the revision is shown and logged.
func TestRevision(t *testing.T) {
	revision := func(declaration string, secrets map[string]secret.SecretValue) uint64 {
		t.Helper()
		s, err := Read(json.RawMessage(declaration))
		if err != nil {
			t.Fatal(err)
		}
		var out [2]struct{ Revision uint64 }
		content, shown := s.File(secrets, DNSOff)
		for i, text := range []string{content, shown} {
			if err := json.Unmarshal([]byte(text), &out[i]); err != nil || out[i].Revision == 0 || out[i].Revision > 1<<53 {
				t.Fatal(out[i].Revision, err)
			}
		}
		if out[0] != out[1] {
			t.Error("another revision is shown")
		}
		return out[0].Revision
	}
	was := revision(declaration, secrets)
	if revision(declaration, secrets) != was || revision(declaration, map[string]secret.SecretValue{"ft": "changed"}) != was {
		t.Error("the revision depends on more than the configuration")
	}
	if revision(strings.Replace(declaration, `"id":"ipl_1"`, `"log":true,"id":"ipl_1"`, 1), secrets) != was {
		t.Error("a list's log, which is the firewall's alone, starts an Update")
	}
	for what, change := range map[string][2]string{"a secret's version": {`"ft","version":"4"`, `"ft","version":"5"`}, "another secret": {`"secret":"ft"`, `"secret":"other"`}, "a line of a Custom List": {"198.51.100.0", "198.51.101.0"}, "an entry": {"AS64500", "AS64501"}} {
		if revision(strings.Replace(declaration, change[0], change[1], 1), secrets) == was {
			t.Errorf("the revision does not follow %s", what)
		}
	}
}

// Both settings are off unless a feed has them, on hold too.
func TestFeedStatesBothTLSSettings(t *testing.T) {
	s := read(t)
	for name, c := range map[string]struct {
		feed      Feed
		state     FeedState
		skip, old bool
	}{
		"neither":       {Feed{}, "enabled", false, false},
		"one, on hold":  {Feed{State: "hold", SkipCertificateCheck: true}, "hold", true, false},
		"the other one": {Feed{AllowOldTLS: true}, "enabled", false, true},
	} {
		got := s.feed(c.feed, func(string) string { return "" })
		if got["state"] != c.state || got["skipCertificateCheck"] != c.skip || got["allowOldTls"] != c.old {
			t.Errorf("%s: %v %v %v", name, got["state"], got["skipCertificateCheck"], got["allowOldTls"])
		}
	}
}

// The revision is the pending token, by which Core starts an Update: it follows the lists that are on, their entries that are on,
// and the feeds and credentials of those, and nothing that no list is made from. The document holds the rest too.
func TestRevisionFollowsWhatMakesTheLists(t *testing.T) {
	file := func(change func(*Settings)) (revision uint64, document string) {
		t.Helper()
		s := read(t)
		change(s)
		content, _ := s.File(secrets, DNSOff)
		f, err := ReadFile([]byte(content))
		if err != nil {
			t.Fatal(err)
		}
		document, _, _ = strings.Cut(content, `"revision"`)
		return f.Revision, document
	}
	was, document := file(func(*Settings) {})
	unused := Feed{ID: feedID(7), Name: "unused", Family: "ipv4", Kind: "download", Source: "https://x.example/", Format: "auto", State: "enabled"}
	for what, c := range map[string]struct {
		change  func(*Settings)
		follows bool
		hidden  bool // the document does not have it either
	}{
		"a new feed that no list has":      {change: func(s *Settings) { s.IPFeeds = append(s.IPFeeds, unused) }},
		"a feed that only an off list has": {change: func(s *Settings) { s.IPFeeds[4].Source = "rsync://z.example/b" }},
		"a feed whose entry is off":        {change: func(s *Settings) { s.IPFeeds[3].Source = "ftp://z.example/b" }},
		"a list that is off":               {change: func(s *Settings) { s.IPLists[2].Action = "deny" }},
		"a new list that is off": {change: func(s *Settings) {
			s.IPLists = append(s.IPLists, IPList{ID: "ipl_4", Name: "New", Family: "ipv4", Action: "alias"})
		}},
		"an unused set of credentials": {change: func(s *Settings) { s.Credentials = s.Credentials[1:] }, hidden: true},
		"a set that an unused feed has": {change: func(s *Settings) {
			unused := unused
			unused.Credential, unused.PasswordField = "fcr_1", "user"
			s.IPFeeds = append(s.IPFeeds, unused)
		}},
		// Core takes the kept copy of the catalog's feed for a new version of it, in an Update.
		"what a feed is a variant of":  {change: func(s *Settings) { s.IPFeeds[0].CatalogFeed = feedID(98) }, follows: true},
		"a feed that a list has":       {change: func(s *Settings) { s.IPFeeds[0].Source = "https://x.example/b" }, follows: true},
		"a list turned off":            {change: func(s *Settings) { s.IPLists[1].Enabled = false }, follows: true},
		"a list turned on":             {change: func(s *Settings) { s.IPLists[2].Enabled = true }, follows: true},
		"an entry turned off":          {change: func(s *Settings) { s.IPLists[0].Entries[0].Enabled = false }, follows: true},
		"a list made Exempt":           {change: func(s *Settings) { s.IPLists[1].Action = "exempt" }, follows: true},
		"another source of countries":  {change: func(s *Settings) { s.IPSettings.CountrySource = SourceIPinfo }, follows: true},
		"another source of AS numbers": {change: func(s *Settings) { s.IPSettings.ASNSource = SourceIPinfo }, follows: true},
		"an entry turned on":           {change: func(s *Settings) { s.IPLists[0].Entries[4].Enabled = true }, follows: true},
	} {
		now, changed := file(c.change)
		if (now != was) != c.follows {
			t.Errorf("%s: the revision follows it is %v", what, now != was)
		}
		if !c.hidden && changed == document {
			t.Errorf("%s: the document does not have it", what)
		}
	}
	// Also of a list that has no set: what it holds changes the others.
	exempt := func(s *Settings) { s.IPLists[1].Action = "exempt" }
	before, _ := file(exempt)
	if after, _ := file(func(s *Settings) { exempt(s); s.IPLists[1].Entries[1].Ref = "DE" }); after == before {
		t.Error("the revision does not follow an entry of an Exempt list")
	}
}

// Without a list that is on there is no document, and without settings of its own Core's defaults are stated.
func TestRead(t *testing.T) {
	for _, d := range []string{`{}`, `{"pfblockerng":{"credentials":[]}}`, `{"pfblockerng":{"ipLists":[{"enabled":false}]}}`} {
		if s, err := Read(json.RawMessage(d)); s != nil || err != nil {
			t.Errorf("%s: %v %v", d, s, err)
		}
	}
	s, err := Read(json.RawMessage(`{"pfblockerng":{"ipLists":[{"enabled":true}]}}`))
	want := &IPSettings{Place: "listsFirst", ScheduledUpdates: true, UpdateAt: Slot{Weekday: 7}, BlockPrivateHosts: true, ReservedFilter: true,
		CIDRLimitV4: 8, CIDRLimitV6: 32}
	if err != nil || !reflect.DeepEqual(s.IPSettings, want) {
		t.Fatalf("%+v %v", s, err)
	}
}

// Each switch of the filter for private addresses and of reputation reaches Core as it is set, off as well as on.
func TestFilterAndReputation(t *testing.T) {
	d := strings.Replace(declaration, `"reservedFilter":true`, `"reservedFilter":false`, 1)
	d = strings.Replace(d, `"max":true,"maxLimit":5,"dMax":true,"dMaxLimit":10,"pMax":false,"pMaxLimit":50,"excludedCountries":["DE","NL"]},"killStates":true`,
		`"max":false,"maxLimit":5,"dMax":false,"dMaxLimit":10,"pMax":true,"pMaxLimit":20},"killStates":false`, 1)
	s, err := Read(json.RawMessage(d))
	if err != nil {
		t.Fatal(err)
	}
	content, _ := s.File(nil, DNSOff)
	var out struct {
		Projections struct {
			Ingest struct{ Values map[string]any }
			IP     struct{ Values map[string]any } `json:"policy/ip"`
		}
	}
	if err := json.Unmarshal([]byte(content), &out); err != nil {
		t.Fatal(err)
	}
	if v := out.Projections.Ingest.Values; v["reservedFilter"] != false {
		t.Errorf("ingest: %v", v)
	}
	if v := out.Projections.IP.Values; v["max"] != false || v["dMax"] != false || !reflect.DeepEqual(v["countryWhitelist"], []any{}) || v["pMax"] != true || v["pMaxLimit"] != 20.0 || v["killStates"] != false {
		t.Errorf("policy/ip: %v", v)
	}
}

// The pending token is the file's revision, so the same settings have the same one, whenever it is written, and the rest of
// the file stays as it is.
func TestWithToken(t *testing.T) {
	content, _ := read(t).File(secrets, DNSOff)
	was, err := ReadFile([]byte(content))
	if err != nil || was.Token != "" || was.Revision == 0 {
		t.Fatalf("a rendered file: %+v %v", was, err)
	}
	first, err := WithToken([]byte(content))
	if err != nil {
		t.Fatal(err)
	}
	if f, err := ReadFile(first); err != nil || f != (FileState{Revision: was.Revision, Token: strconv.FormatUint(was.Revision, 10), Lists: true, IPLists: true}) {
		t.Fatalf("%+v %v", f, err)
	}
	if again, err := WithToken(first); err != nil || string(again) != string(first) {
		t.Errorf("a second time: %v", err)
	}
	if rest := strings.Replace(string(first), `  "pendingToken": "`+strconv.FormatUint(was.Revision, 10)+"\",\n", "", 1); rest != content {
		t.Errorf("more than the token changed:\n%s", rest)
	}
	for _, broken := range []string{"", "{}", `{"password":"hunter2`, `{"revision":"hunter2"}`} {
		if _, err := WithToken([]byte(broken)); err == nil || strings.Contains(err.Error(), "hunter2") {
			t.Errorf("%s: %v", broken, err)
		}
	}
}

// An Exempt list is one for Core, in no class; one that is off is off.
func TestExempt(t *testing.T) {
	s, err := Read(json.RawMessage(`{"pfblockerng":{"ipLists":[{"name":"x","enabled":true,"family":"ipv4","action":"exempt"},{"name":"y","enabled":false,"family":"ipv6","action":"exempt"}]}}`))
	if err != nil {
		t.Fatal(err)
	}
	doc := s.document(func(string) string { return "" }, DNSOff)
	for family, action := range map[string]string{"ipv4": "Exempt", "ipv6": "Disabled"} {
		if g := doc["feeds/"+family]["groups"].([]any)[0].(map[string]any); g["action"] != action || g["listClass"] != "none" {
			t.Errorf("%s: %v", family, g)
		}
	}
}

// Core names no set for an Exempt list, which is as it should be. What failed of a set that the list had with another action is
// no failure of it, and what fails of its feeds is.
func TestExemptHasNoSet(t *testing.T) {
	d := strings.Replace(declaration, `"action":"alias"`, `"action":"exempt"`, 1)
	c, _ := fake(t, `echo '{"sets":[{"name":"pfB_Abuse_v4","family":"ipv4","resource":"ip-set/Abuse/ipv4"}]}'`)
	r, err := c.Check(t.Context(), json.RawMessage(d), secrets)
	if err != nil || len(r.Problems) != 0 || !slices.Equal(r.Sets, []Set{{"pfB_Abuse_v4", 4, "ipl_1"}}) {
		t.Fatalf("%+v %v", r, err)
	}
	s, err := Read(json.RawMessage(d))
	if err != nil {
		t.Fatal(err)
	}
	why := msg.New(failedOther)
	failed := s.Failed([]Failure{{"ip-set/Abuse/ipv6", 1, why}, {"ip-set/Abuse/ipv4", 1, why}, {"feed/ipv6:" + feedID(2), 1, why}, {"feed/ipv6:country-BR", 1, why}})
	if len(failed) != 3 || failed[0].ID != "ipl_1" || failed[1].Kind != FailedFeed || failed[2].Kind != FailedCountry {
		t.Errorf("%+v", failed)
	}
}

// Core does not know what narrows a Deny list's rule, and must not let the list stand in for one that blocks more.
func TestNarrowedDeny(t *testing.T) {
	for rules, want := range map[string]string{
		`"action":"deny","inbound":{}`:                                                   "Deny_Inbound",
		`"action":"deny","outbound":{}`:                                                  "Deny_Outbound",
		`"action":"deny","inbound":{},"outbound":{}`:                                     "Deny_Both",
		`"action":"deny","inbound":{"zones":["wan"]}`:                                    "Alias_Deny",
		`"action":"deny","inbound":{},"outbound":{"addresses":["192.0.2.1"],"not":true}`: "Alias_Deny",
		`"action":"deny","inbound":{"not":true}`:                                         "Alias_Deny",
		`"action":"deny","inbound":{"ports":["tcp/443"]},"outbound":{}`:                  "Alias_Deny",
		`"action":"permit","inbound":{"ports":["tcp/443"]}`:                              "Permit_Inbound",
		`"action":"alias","contents":"deny"`:                                             "Alias_Deny",
	} {
		s, err := Read(json.RawMessage(`{"pfblockerng":{"ipLists":[{"name":"x","enabled":true,"family":"ipv4",` + rules + `}]}}`))
		if err != nil {
			t.Fatal(err)
		}
		l := &s.IPLists[0]
		if l.action() != want || l.Action != "alias" && l.class() != l.Action {
			t.Errorf("%s: %s of class %s, not %s", rules, l.action(), l.class(), want)
		}
	}
}

func TestPaths(t *testing.T) {
	s := read(t)
	const p = "/pfblockerng"
	for field, want := range map[string]string{
		"feeds/ipv4.groups[1].name":                           p + "/ipLists/2/name",
		"feeds/ipv6.groups[0].entries":                        p + "/ipLists/1/entries",
		"feeds/ipv4.groups[0].entries[2].ref":                 p + "/ipLists/0/entries/2/ref",
		"feeds/ipv4.groups[0].entries[1].name":                p + "/ipLists/0/entries/1",
		"feeds/ipv4.feeds[1].url":                             p + "/ipFeeds/2/source",
		"feeds/ipv4.feeds[3].mirrors":                         p + "/ipFeeds/4/mirrors",
		"feeds/ipv4.feeds[3].mirrors[1].url":                  p + "/ipFeeds/4/mirrors/1",
		"feeds/ipv4.feeds[1].headers[0].value":                p + "/ipFeeds/2/headers/0/value",
		"feeds/ipv4.feeds[1].headers[0].name":                 p + "/ipFeeds/2/headers/0/name",
		"feeds/ipv4.feeds[0].minute":                          p + "/ipFeeds/0/update/at/minute",
		"feeds/ipv6.feeds[0].updateFrequency":                 p + "/ipFeeds/1/update/every",
		"feeds/ipv4.feeds[4].text":                            p + "/ipFeeds/5/text",
		"feeds/ipv4.feeds[5].text":                            p,
		"feeds/ipv4.feeds":                                    p,
		"feeds/ipv4.groups[7].name":                           p,
		"feeds/ipv4.groups":                                   p,
		"schedule.minute":                                     p + "/ipSettings/updateAt/minute",
		"ingest.feedHostAllowlist[0].cidr":                    p + "/ipSettings/allowedHosts/0",
		"ingest.proxyUrl":                                     p + "/ipSettings/proxy/url",
		"extras.ipinfoToken":                                  p + "/ipSettings/ipinfoToken",
		"extras.ip2locationToken":                             p + "/ipSettings/ip2locationToken",
		"extras.countryProvider":                              p + "/ipSettings/countrySource",
		"extras.asnProvider":                                  p + "/ipSettings/asnSource",
		"extras.top1mToken":                                   p + "/dnsSettings/cloudflareToken",
		"credentials.sets[0].values[0].value":                 p + "/credentials/1/secrets/token",
		"credentials.sets[4].values[0].value":                 p,
		"feeds/ipv4.feeds[0].skipCertificateCheck":            p + "/ipFeeds/0/skipCertificateCheck",
		"feeds/ipv4.feeds[0].allowOldTls":                     p + "/ipFeeds/0/allowOldTls",
		"policy/ip.dMax":                                      p + "/ipSettings/reputation/dMax",
		"policy/ip.dMaxLimit":                                 p + "/ipSettings/reputation/dMaxLimit",
		"policy/ip.countryWhitelist[1].code":                  p + "/ipSettings/reputation/excludedCountries/1",
		"extras.maxmindAccount":                               p + "/ipSettings/maxmind/account",
		"extras.maxmindKey":                                   p + "/ipSettings/maxmind/licenseKey",
		"policy/ip.dedup":                                     p,
		"policy/ip.max":                                       p + "/ipSettings/reputation/max",
		"policy/ip.maxLimit":                                  p + "/ipSettings/reputation/maxLimit",
		"policy/ip.killStates":                                p + "/ipSettings/killStates",
		"policy/ip.pMaxLimit":                                 p + "/ipSettings/reputation/pMaxLimit",
		"ingest.cidrLimitV6":                                  p + "/ipSettings/cidrLimitV6",
		"ingest.reservedFilter":                               p + "/ipSettings/reservedFilter",
		"ingest.cidrLimitV4":                                  p + "/ipSettings/cidrLimitV4",
		"feeds/ipv4.groups[0].cidrLimit":                      p + "/ipLists/0/cidrLimit",
		"feeds/ipv4.groups[1].statesRemoval":                  p + "/ipLists/2/killStates",
		"something":                                           p,
		"":                                                    p,
		"feeds/ipv4.groups[99999999999999999999].entries[0].": p,
	} {
		if got := s.path(field); got != want {
			t.Errorf("%s: %s, not %s", field, got, want)
		}
	}
}

// fake is a Core that keeps what it is given in dir and answers with script.
func fake(t *testing.T, script string) (c Checker, dir string) {
	t.Helper()
	root := t.TempDir()
	for _, d := range []string{"bin", "share"} {
		if err := os.MkdirAll(filepath.Join(root, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	c = Checker{Program: filepath.Join(root, "bin", "pfb-core"), File: filepath.Join(root, "settings.json")}
	for path, text := range map[string]string{filepath.Join(root, "share/feeds.bundle"): "signature\n" + `{"scripts":{"ip_pre_pfB_AWS_EU.star":"def transform(text, family):\n    return text\n"}}`,
		c.Program: "#!/bin/sh\nPATH=/usr/bin:/bin\necho \"$*\" >" + root + "/args\ncat \"$3\" >" + root + "/current\n[ -z \"$5\" ] || cat \"$5\" >" + root + "/scripts\ncat >" + root + "/document\n" + script + "\n"} {
		if err := os.WriteFile(path, []byte(text), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	return c, root
}

const withScripts = `{"pfblockerng":{"ipFeeds":[{"id":"00000000-0000-4000-8000-000000000011","name":"a","family":"ipv4","kind":"download","script":"lsc_1","source":"https://x.example/","format":"auto","state":"enabled",
	"credential":"crd_1","userField":"key","update":{"every":"daily"}}],
	"ipLists":[{"id":"ipl_1","name":"Mine","enabled":true,"family":"ipv4","action":"alias","entries":[{"kind":"feed","ref":"00000000-0000-4000-8000-000000000011","enabled":true}]}],
	"credentials":[{"id":"crd_1","secrets":{"key":{"secret":"k","version":"1"}}}],
	"scripts":[{"id":"lsc_1","name":"ip_pre_mine.star","content":"def transform(text, family):\n    return text.splitlines()\n"},
		{"id":"lsc_2","name":"ip_pre_other.star","content":"load('ip_pre_mine.star', t='transform')\ndef transform(text, family):\n    return t(text, family)\n"}]}}`

// The feeds' scripts go to Core by their file names, and the revision follows what is in any script, as one may load another.
func TestScripts(t *testing.T) {
	revision := func(declaration string) (uint64, string) {
		t.Helper()
		s, err := Read(json.RawMessage(declaration))
		if err != nil {
			t.Fatal(err)
		}
		content, _ := s.File(nil, DNSOff)
		var out struct{ Revision uint64 }
		if err := json.Unmarshal([]byte(content), &out); err != nil {
			t.Fatal(err)
		}
		return out.Revision, content
	}
	was, content := revision(withScripts)
	if !strings.Contains(content, `"preScript": "ip_pre_mine.star"`) || !strings.Contains(content, `"postScript": ""`) || strings.Contains(content, "splitlines") {
		t.Error(content)
	}
	if now, _ := revision(strings.Replace(withScripts, "splitlines", "split", 1)); now == was {
		t.Error("the revision does not follow a script")
	}
	if now, _ := revision(strings.Replace(withScripts, "return t(text, family)", "return []", 1)); now == was {
		t.Error("the revision does not follow a script that no feed names, which one may load")
	}
	// Without a feed that runs one of them, no script makes a list.
	shipped := strings.Replace(withScripts, `"script":"lsc_1"`, `"script":"ip_pre_pfB_AWS_EU.star"`, 1)
	was, _ = revision(shipped)
	if now, _ := revision(strings.Replace(shipped, "splitlines", "split", 1)); now != was {
		t.Error("the revision follows a script that no feed runs")
	}
}

const withHooks = `{"pfblockerng":{"ipLists":[{"id":"ipl_1","name":"Mine","enabled":true,"family":"ipv4","action":"alias","entries":[{"kind":"asn","ref":"AS64500","enabled":true}]}],
	"hooks":[{"id":"hok_2","name":"hook_post_b.star","description":"after","content":"def hook(ctx):\n    pass\n","timeout":60,"enabled":false},
		{"id":"hok_1","name":"hook_pre_a.star","content":"load('hook_post_b.star', b='hook')\n# this is not for a list\ndef hook(ctx):\n    http.get('https://x.example/')\n","timeout":5,"enabled":true}]}}`

// The hooks are rows of Core's document in their order, each at the point in time its name says. A hook changes nothing
// that an Update makes, so the revision, which is the pending token by which Core starts an Update, does not follow them: Core reads the rows and the files at each Update.
func TestHooks(t *testing.T) {
	file := func(declaration string) (rows []map[string]any, revision uint64) {
		t.Helper()
		s, err := Read(json.RawMessage(declaration))
		if err != nil {
			t.Fatal(err)
		}
		content, _ := s.File(nil, DNSOff)
		var out struct {
			Revision    uint64
			Projections struct {
				Hooks struct {
					Values struct{ Rows []map[string]any }
				}
			}
		}
		if err := json.Unmarshal([]byte(content), &out); err != nil || strings.Contains(content, "def hook") {
			t.Fatal(content, err)
		}
		return out.Projections.Hooks.Values.Rows, out.Revision
	}
	rows, was := file(withHooks)
	want := []map[string]any{{"id": "0", "when": "post", "script": "hook_post_b.star", "timeout": 60.0, "enabled": false, "credentialSets": []any{}},
		{"id": "1", "when": "pre", "script": "hook_pre_a.star", "timeout": 5.0, "enabled": true, "credentialSets": []any{}}}
	if !reflect.DeepEqual(rows, want) {
		t.Errorf("%v", rows)
	}
	for _, change := range [][2]string{{"is not for", "is never for"}, {`"timeout":5`, `"timeout":6`}, {`"enabled":false`, `"enabled":true`}} {
		if _, now := file(strings.Replace(withHooks, change[0], change[1], 1)); now != was {
			t.Errorf("%s: the revision follows the hooks", change[1])
		}
	}
	if rows, _ := file(withScripts); rows == nil || len(rows) != 0 {
		t.Errorf("no hook: %v", rows)
	}
}

// Core loads the scripts, all at once and each alone when that fails, also while no list is on.
func TestCheckScripts(t *testing.T) {
	answer := `[ "$1" = --star-script ] || { echo '{"sets":[{"name":"pfB_Mine_v4","family":"ipv4","resource":"ip-set/Mine/ipv4"}]}'; exit 0; }
dir=$(dirname "$(sed -n 's/.*"script": "\(.*\)".*/\1/p' "$(dirname "$0")/../document")")
echo "$dir" >>"$(dirname "$0")/../runs"
[ -e "$dir/ip_pre_pfB_AWS_EU.star" ] || { echo "no shipped script" >&2; exit 2; }
for s in $(sed -n 's/^load("\([^"]*\)".*/\1/p' "$dir/andaru_check.star"); do
	grep -q transform "$dir/$s" || { echo "Starlark script $dir/andaru_check.star failed: cannot load $s: $dir/$s:1:1: s3cret-token" >&2; exit 1; }
done`
	off := strings.Replace(withScripts, `"enabled":true`, `"enabled":false`, 1)
	for name, c := range map[string]struct {
		declaration string
		runs        int
		want        []Problem
	}{
		"good":             {withScripts, 1, nil},
		"good, no list":    {off, 1, nil},
		"one bad":          {strings.Replace(withScripts, "def transform(text, family)", "x", 1), 3, []Problem{{Path: "/pfblockerng/scripts/0/content", Message: msg.New(scriptFails)}}},
		"one bad, no list": {strings.Replace(off, "def transform(text, family)", "x", 1), 3, []Problem{{Path: "/pfblockerng/scripts/0/content", Message: msg.New(scriptFails)}}},
	} {
		t.Run(name, func(t *testing.T) {
			checker, root := fake(t, answer)
			r, err := checker.Check(t.Context(), json.RawMessage(c.declaration), map[string]secret.SecretValue{"k": "s3cret-token"})
			if err != nil {
				t.Fatal(err)
			}
			var got []Problem
			if r != nil {
				got = r.Problems
			}
			if !slices.EqualFunc(got, c.want, func(a, b Problem) bool { return a.Path == b.Path && a.Message.Key == b.Message.Key }) {
				t.Fatalf("%+v", got)
			}
			raw, _ := os.ReadFile(filepath.Join(root, "runs"))
			dirs := strings.Fields(string(raw))
			if len(dirs) != c.runs {
				t.Errorf("%d runs", len(dirs))
			}
			for _, p := range got {
				if d, _ := p.Message.Params["detail"].(string); p.Message.Key == scriptFails && d != "cannot load ip_pre_mine.star: ip_pre_mine.star:1:1: ***" {
					t.Errorf("detail %q", d)
				}
			}
			for _, dir := range dirs {
				if _, err := os.Stat(dir); err == nil {
					t.Errorf("%s is left", dir)
				}
			}
		})
	}
}

// A bundle that lacks scripts only leaves the administrator's to load.
func TestCheckScriptsAlone(t *testing.T) {
	checker, root := fake(t, `[ "$1" = --star-script ] || echo '{"sets":[{"name":"pfB_Mine_v4","family":"ipv4","resource":"ip-set/Mine/ipv4"}]}'`)
	if err := os.WriteFile(filepath.Join(root, "share/feeds.bundle"), []byte("signature\n{}"), 0o644); err != nil {
		t.Fatal(err)
	}
	r, err := checker.Check(t.Context(), json.RawMessage(withScripts), nil)
	if err != nil || r == nil || len(r.Problems) != 0 {
		t.Fatalf("%+v %v", r, err)
	}
	// One that does not read is the check's own fault, not a script's.
	if err := os.WriteFile(filepath.Join(root, "share/feeds.bundle"), []byte("signature\n{"), 0o644); err != nil {
		t.Fatal(err)
	}
	if r, err = checker.Check(t.Context(), json.RawMessage(withScripts), nil); err == nil || !strings.Contains(err.Error(), "share/feeds.bundle: ") {
		t.Fatalf("%+v %v", r, err)
	}
}

// Core loads the hooks as it loads the scripts, from a folder of their own, and without http: a check must not reach the
// network, as the engine is root. A hook needs its hook().
func TestCheckHooks(t *testing.T) {
	answer := `[ "$1" = --star-script ] || { echo '{"sets":[{"name":"pfB_Mine_v4","family":"ipv4","resource":"ip-set/Mine/ipv4"}]}'; exit 0; }
doc="$(dirname "$0")/../document"
dir=$(dirname "$(sed -n 's/.*"script": "\(.*\)".*/\1/p' "$doc")")
[ -e "$dir/ip_pre_pfB_AWS_EU.star" ] && { echo "a list script" >&2; exit 1; }
for s in $(sed -n 's/^load("\([^"]*\)", t[0-9]*="hook").*/\1/p' "$dir/andaru_check.star"); do
	tail -n 1 "$dir/$s" | grep -qx 'http = None' || { echo "$s: http is there" >&2; exit 1; }
	grep -q 'def hook' "$dir/$s" || { echo "Starlark script $dir/andaru_check.star failed: cannot load $s: $dir/$s:1:1: no hook" >&2; exit 1; }
done`
	off := strings.Replace(withHooks, `"enabled":true,"family"`, `"enabled":false,"family"`, 1)
	for name, c := range map[string]struct {
		declaration string
		want        []Problem
	}{
		"good":             {withHooks, nil},
		"good, no list":    {off, nil},
		"one bad":          {strings.Replace(withHooks, "def hook(ctx):\\n    http", "x = 1\\ndef other(ctx):\\n    http", 1), []Problem{{Path: "/pfblockerng/hooks/1/content", Message: msg.New(scriptFails)}}},
		"one bad, no list": {strings.Replace(off, "def hook(ctx):\\n    pass", "x = 1", 1), []Problem{{Path: "/pfblockerng/hooks/0/content", Message: msg.New(scriptFails)}}},
	} {
		t.Run(name, func(t *testing.T) {
			checker, _ := fake(t, answer)
			r, err := checker.Check(t.Context(), json.RawMessage(c.declaration), nil)
			if err != nil {
				t.Fatal(err)
			}
			var got []Problem
			if r != nil {
				got = r.Problems
			}
			if !slices.EqualFunc(got, c.want, func(a, b Problem) bool { return a.Path == b.Path && a.Message.Key == b.Message.Key }) {
				t.Fatalf("%+v", got)
			}
		})
	}
}

// A check that cannot be ended says what it found by then: here the program is gone after the first hook that does not load.
func TestCheckHooksCutShort(t *testing.T) {
	c, _ := fake(t, `[ "$1" = --star-script ] || { echo '{}'; exit 0; }
[ -e "$0.batch" ] && rm "$0"
touch "$0.batch"
exit 1`)
	_, hooks, _ := strings.Cut(withHooks, `"hooks":`)
	r, err := c.Check(t.Context(), json.RawMessage(`{"pfblockerng":{"hooks":`+hooks), nil) // without a list, Core judges the hooks alone
	if err != nil || len(r.Problems) != 1 || r.Problems[0].Path != "/pfblockerng/hooks/0/content" {
		t.Fatalf("%+v %v", r, err)
	}
}

// What Core or a script prints is kept up to a limit, and a secret that the limit cuts is not shown.
func TestCheckPrintsTooMuch(t *testing.T) {
	const fill = `i=0; while [ $i -lt 100 ]; do printf '%s' 0123456789012345678901234567890123456789; i=$((i+1)); done`
	c, _ := fake(t, `(`+fill+`; printf '%070d' 0; echo s3cret-token; `+fill+`) >&2; exit 3`)
	_, err := c.Check(t.Context(), json.RawMessage(strings.Replace(withScripts, `"scripts":`, `"none":`, 1)), map[string]secret.SecretValue{"k": "s3cret-token"})
	if err == nil || len(err.Error()) > 4300 || strings.Contains(err.Error(), "s3cret") || !strings.Contains(err.Error(), "0***") {
		t.Errorf("%d bytes: %v", len(err.Error()), err)
	}
	c, _ = fake(t, `head -c 4200000 /dev/zero`)
	if _, err = c.Check(t.Context(), json.RawMessage(declaration), secrets); err == nil || !strings.Contains(err.Error(), "the report is too long") {
		t.Errorf("a long report: %v", err)
	}
}

func TestCheckSets(t *testing.T) {
	t.Setenv("PFB_TEST_INHERITED", "1") // what the engine's environment holds is not Core's
	c, root := fake(t, `[ -z "$PFB_TEST_INHERITED" ] || exit 3
		echo '{"fieldErrors":[],"faults":[],"sets":[{"name":"pfB_Abuse_v4","family":"ipv4","resource":"ip-set/Abuse/ipv4","action":"deny"},
		{"name":"pfB_Abuse_v6","family":"ipv6","resource":"ip-set/Abuse/ipv6"},{"name":"pfB_Deny_Aggregated_v6","family":"ipv6","resource":"ip-aggregate/deny/ipv6"}]}'`)
	r, err := c.Check(t.Context(), json.RawMessage(declaration), secrets)
	if err != nil || len(r.Problems) > 0 || !slices.Equal(r.Sets, []Set{{"pfB_Abuse_v4", 4, "ipl_1"}, {"pfB_Abuse_v6", 6, "ipl_2"}, {"pfB_Deny_Aggregated_v6", 6, "combined:deny"}}) {
		t.Fatalf("%+v %v", r, err)
	}
	given := func(name string) string {
		raw, err := os.ReadFile(filepath.Join(root, name))
		if err != nil {
			t.Fatal(err)
		}
		return string(raw)
	}
	if args := given("args"); args != "--check-settings --current-settings /dev/fd/3 --list-scripts /dev/fd/4\n" {
		t.Errorf("args %q", args)
	}
	if given("scripts") != "[\n  \"ip_pre_pfB_AWS_EU.star\"\n]\n" { // which a newer catalog could have alone
		t.Errorf("scripts %q", given("scripts"))
	}
	if given("current") != "{}" || given("document") != encode(read(t).document(values(secrets), DNSOff)) {
		t.Error("another document was judged")
	}
	// The settings in force go in as the check takes them, whatever their size.
	content, _ := read(t).File(secrets, DNSOff)
	if err := os.WriteFile(c.File, []byte(strings.Replace(content, "198.51.100.0/24", strings.Repeat("198.51.100.0/24 ", 20000), 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Check(t.Context(), json.RawMessage(declaration), secrets); err != nil {
		t.Fatal(err)
	}
	if got := given("current"); len(got) < 300000 || strings.Contains(got, "revision") || !strings.Contains(got, `"listClass": "deny"`) {
		t.Errorf("%d bytes of current settings", len(got))
	}
}

func TestCheckRefuses(t *testing.T) {
	c, _ := fake(t, `echo '{"fieldErrors":[{"field":"feeds/ipv4.feeds[0].url","message":"no s3cret-token here","code":"from_the_future"},
		{"field":"feeds/ipv4.feeds[1].credential","message":"x","code":"reserved_header","params":{"header":"s3cret-token"}},
		{"field":"feeds/ipv4.feeds[1].credential","message":"without its param","code":"repeated_header"},
		{"field":"feeds/ipv4.feeds[2].url","message":"must match","code":"pattern_mismatch","params":{"pattern":"x"}},
		{"field":"feeds/ipv4.feeds[2].name","message":"x","code":"reserved_value","params":{"value":"x"}},
		{"field":"feeds/ipv4.feeds[3].preScript","message":"x","code":"pattern_mismatch","params":{"pattern":"x"}},
		{"field":"feeds/ipv4.feeds[1].preScript","message":"x","code":"unknown_list_script","params":{"script":"ip_pre_s3cret-token.star"}},
		{"field":"extras.maxmindKey","message":"must match","code":"pattern_mismatch","params":{"pattern":"x"}},
		{"field":"extras.ipinfoToken","message":"\"ipinfo-token\" is reserved","code":"reserved_value","params":{"value":"ipinfo-token"}},
		{"field":"feeds/ipv4.feeds[4].text","message":"x","code":"typed_line","params":{"line":3,"value":"s3cret-token!"}},
		{"field":"feeds/ipv4.feeds[4].text","message":"without its params","code":"typed_line"},
		{"field":"feeds/ipv4.feeds[4].text","message":"without its params","code":"typed_exempt_size"}],"faults":["broken"],"sets":[]}'; exit 1`)
	r, err := c.Check(t.Context(), json.RawMessage(declaration), secrets)
	if err != nil || len(r.Problems) != 13 || len(r.Sets) != 0 {
		t.Fatalf("%+v %v", r, err)
	}
	for i, want := range []struct {
		path string
		key  msg.Key
	}{{"/pfblockerng/ipFeeds/0/source", refused}, {"/pfblockerng/ipFeeds/2/credential", headerReserved}, {"/pfblockerng/ipFeeds/2/credential", refused},
		{"/pfblockerng/ipFeeds/3/source", characters}, {"/pfblockerng/ipFeeds/3/name", nameReserved}, {"/pfblockerng/ipFeeds/4/script", characters}, {"/pfblockerng/ipFeeds/2/script", scriptMissing}, {"/pfblockerng/ipSettings/maxmind/licenseKey", licenseKey}, {"/pfblockerng/ipSettings/ipinfoToken", refused}, {"/pfblockerng/ipFeeds/5/text", typedLine}, {"/pfblockerng/ipFeeds/5/text", refused}, {"/pfblockerng/ipFeeds/5/text", refused}, {"/pfblockerng", refused}} {
		if p := r.Problems[i]; p.Path != want.path || p.Message.Key != want.key {
			t.Errorf("%+v", p)
		}
	}
	for i, want := range map[int]string{0: "no *** here", 1: "***", 6: "ip_pre_***.star", 8: `"***" is reserved`, 9: "***!"} {
		if p := r.Problems[i].Message.Params; p["detail"] != want && p["header"] != want && p["script"] != want && p["value"] != want {
			t.Errorf("%d: %v", i, p)
		}
	}
}

// What Core refuses is the requester's own text, who reads the answer: a stored secret is hidden in it, and the start of one is
// not, as that would tell a guess from a wrong one a character at a time. A long text is cut.
func TestCheckTellsNoStartOfASecret(t *testing.T) {
	guess, long := "s3cret-tok…", strings.Repeat("é", 4000)
	for _, text := range []string{guess, long} {
		c, _ := fake(t, `[ "$1" = --star-script ] && { echo "`+guess+`" >&2; exit 1; }
echo '{"fieldErrors":[{"field":"feeds/ipv4.feeds[0].text","message":"`+text+`","code":"from_the_future"},
{"field":"feeds/ipv4.feeds[0].text","message":"x","code":"typed_line","params":{"line":1,"value":"`+text+`"}},
{"field":"feeds/ipv4.feeds[0].credential","message":"x","code":"reserved_header","params":{"header":"`+text+`"}},
{"field":"feeds/ipv4.feeds[0].preScript","message":"x","code":"unknown_list_script","params":{"script":"`+text+`"}},
{"field":"feeds/ipv4.feeds[0].credential","message":"x","code":"unknown_credential_set","params":{"set":"`+text+`"}}],"faults":["`+text+`"]}'; exit 1`)
		r, err := c.Check(t.Context(), json.RawMessage(withScripts), map[string]secret.SecretValue{"k": "s3cret-token"})
		if err != nil || len(r.Problems) != 8 { // the two scripts, five fields and the fault
			t.Fatalf("%+v %v", r, err)
		}
		for i, p := range r.Problems {
			said := ""
			for _, v := range p.Message.Params {
				if v, ok := v.(string); ok {
					said += v
				}
			}
			if want := text; i < 2 && !strings.Contains(said, guess) || i >= 2 && want == guess && said != guess || len(said) > 300 || !utf8.ValidString(said) {
				t.Errorf("%d: %q", i, said)
			}
		}
	}
}

// Core judges the feeds and the lists also while no list is on, and names no set then.
func TestCheckWhileOff(t *testing.T) {
	const feeds = `"ipFeeds":[{"id":"00000000-0000-4000-8000-000000000001","name":"typed","family":"ipv4","kind":"custom","text":"AS64500"}]`
	const list = `"ipLists":[{"id":"ipl_1","name":"A","family":"ipv4","action":"deny","entries":[]}]`
	refuses, _ := fake(t, `echo '{"fieldErrors":[{"field":"feeds/ipv4.feeds[0].text","message":"x","code":"typed_as_number","params":{"line":1,"value":"AS64500"}}]}'; exit 1`)
	for _, section := range []string{feeds, feeds + "," + list} {
		r, err := refuses.Check(t.Context(), json.RawMessage(`{"pfblockerng":{`+section+`}}`), nil)
		if err != nil || r == nil || len(r.Problems) != 1 || r.Problems[0].Path != "/pfblockerng/ipFeeds/0/text" || r.Problems[0].Message.Key != typedAsNumber {
			t.Errorf("%s: %+v %v", section, r, err)
		}
	}
	// A feed of DNS lists is judged before a list has it, as one of IP lists is.
	names, _ := fake(t, `echo '{"fieldErrors":[{"field":"feeds/dnsbl.feeds[0].text","message":"x","code":"typed_line","params":{"line":1,"value":"no such"}}]}'; exit 1`)
	if r, err := names.Check(t.Context(), json.RawMessage(`{"pfblockerng":{"dnsFeeds":[{"id":"1","name":"a","kind":"custom","content":"domains","text":"no such"}]}}`), nil); err != nil || r == nil || len(r.Problems) != 1 {
		t.Errorf("a feed of DNS lists alone: %+v %v", r, err)
	}
	takes, root := fake(t, `echo '{"sets":[]}'`)
	if r, err := takes.Check(t.Context(), json.RawMessage(`{"pfblockerng":{`+list+`}}`), nil); r != nil || err != nil {
		t.Errorf("a good list: %+v %v", r, err)
	}
	if document, err := os.ReadFile(filepath.Join(root, "document")); err != nil || !strings.Contains(string(document), `"cidrLimitV6": 32`) {
		t.Errorf("not judged with Core's defaults: %v\n%s", err, document)
	}
	if r, err := (Checker{Program: "/nowhere/pfb-core"}).Check(t.Context(), json.RawMessage(`{"pfblockerng":{"credentials":[{"id":"crd_1","name":"a","secrets":{}}]}}`), nil); r != nil || err != nil {
		t.Errorf("neither a feed nor a list: %+v %v", r, err)
	}
}

// Core names a header it refuses, and the feed's credentials as the place: the header's own input is that place here.
func TestCheckHeaders(t *testing.T) {
	const feed = `{"pfblockerng":{"ipFeeds":[{"id":"00000000-0000-4000-8000-000000000001","name":"a","family":"ipv4","kind":"download","source":"https://x.example/","format":"auto","state":"enabled","credential":"crd_1",
		"headers":[{"name":"X-A","value":"a"},{"name":"Host","value":"b"},{"name":"x-a","value":"c"},{"name":"X B","value":"d"},{"name":"X-C","value":"e"}]}]}}`
	for problem, want := range map[string]string{
		`"code":"reserved_header","params":{"header":"Host"}`:     "/headers/1/name",
		`"code":"repeated_header","params":{"header":"x-a"}`:      "/headers/2/name",
		`"code":"invalid_header_name"`:                            "/headers/3/name",
		`"code":"invalid_header_value","params":{"header":"X-C"}`: "/headers/4/value",
		`"code":"reserved_header","params":{"header":"Gone"}`:     "/credential",
		`"code":"authorization_and_basic"`:                        "/credential",
	} {
		c, _ := fake(t, `echo '{"fieldErrors":[{"field":"feeds/ipv4.feeds[0].credential","message":"x",`+problem+`}]}'; exit 1`)
		r, err := c.Check(t.Context(), json.RawMessage(feed), nil)
		if err != nil || r == nil || len(r.Problems) != 1 || r.Problems[0].Path != "/pfblockerng/ipFeeds/0"+want {
			t.Errorf("%s: %+v %v", problem, r, err)
		}
	}
}

// Each code of Core's check that a saved configuration can end with has its text: a code that loses it fails here.
func TestCheckEveryCode(t *testing.T) {
	codes := []struct {
		code, field, param string // param is that of the code, if it has one
		key                msg.Key
	}{
		{"api_key_placeholder", "url", "", keyPlaceholder}, {"authorization_and_basic", "url", "", basicAndAuthorization},
		{"credential_field_in_host", "url", "", fieldInHost}, {"credentials_in_url", "url", "", credentialsInSource},
		{"credentials_need_http", "url", "", headersNeedHTTP}, {"credentials_need_scheme", "url", "", schemeRequired},
		{"credential_fields_missing", "credential", "", failedCredentials},
		{"duplicate_key", "url", "", twice}, {"invalid_header_name", "url", "", headerName}, {"invalid_proxy_url", "url", "", proxyURL},
		{"local_path", "url", "", localSource}, {"pattern_mismatch", "url", "", characters}, {"reserved_group_name", "url", "", nameReserved},
		{"url_required", "url", "", sourceRequired}, {"reserved_value", "name", "", nameReserved}, {"lookup_frequency", "updateFrequency", "", lookupFrequency},
		{"invalid_header_value", "url", "X-A", headerValue}, {"repeated_header", "url", "X-A", headerTwice}, {"reserved_header", "url", "X-A", headerReserved},
		{"unknown_credential_set", "credential", "qfeeds", unknownCredentials}, {"typed_line", "text", "what", typedLine},
		{"typed_other_family", "text", "2001:db8::1", typedOtherFamily}, {"typed_as_number", "text", "AS1", typedAsNumber},
		{"typed_exempt_size", "text", "10.0.0.0/7", typedExemptSize},
	}
	var errs []string
	for _, c := range codes {
		params := "{}"
		if c.param != "" {
			params = `{"line":2,"min":8,"max":32,"header":"` + c.param + `","set":"` + c.param + `","value":"` + c.param + `"}`
		}
		errs = append(errs, `{"field":"feeds/ipv4.feeds[0].`+c.field+`","message":"x","code":"`+c.code+`","params":`+params+`}`)
	}
	c, _ := fake(t, `echo '{"fieldErrors":[`+strings.Join(errs, ",")+`],"sets":[]}'; exit 1`)
	r, err := c.Check(t.Context(), json.RawMessage(declaration), secrets)
	if err != nil || len(r.Problems) != len(errs) {
		t.Fatalf("%+v %v", r, err)
	}
	for i, want := range codes {
		if p := r.Problems[i]; p.Message.Key != want.key || want.param != "" && !slices.Contains(slices.Collect(maps.Values(p.Message.Params)), any(want.param)) {
			t.Errorf("%s: %+v", want.code, p.Message)
		}
		if want.code == "typed_exempt_size" && !maps.Equal(r.Problems[i].Message.Params, map[string]any{"line": 2, "value": "10.0.0.0/7", "min": 8, "max": 32}) {
			t.Errorf("%s: %+v", want.code, r.Problems[i].Message.Params)
		}
	}
}

// A code that the image's table of countries lacks is refused at its place, also while no list is on.
func TestCheckCountries(t *testing.T) {
	table := filepath.Join(t.TempDir(), "countries.json")
	if err := os.WriteFile(table, []byte(`[[1,"DE","Germany","Europe"],[2,"GB","United Kingdom","Europe"]]`), 0o600); err != nil {
		t.Fatal(err)
	}
	// Off: a code is refused all the same.
	d := json.RawMessage(`{"pfblockerng":{"ipLists":[{"id":"ipl_1","name":"A","family":"ipv4","entries":[{"kind":"country","ref":"DE"},{"kind":"asn","ref":"AS1"},{"kind":"country","ref":"UK"}]}],"ipSettings":{"reputation":{"excludedCountries":["GB","ZZ"]}}}}`)
	c, _ := fake(t, "echo '{}'")
	c.Countries = table
	r, err := c.Check(t.Context(), d, nil)
	if err != nil || r == nil {
		t.Fatal(r, err)
	}
	got := ""
	for _, p := range r.Problems {
		got += fmt.Sprintln(p.Path, p.Message.Key, p.Message.Params["code"])
	}
	if want := "/pfblockerng/ipLists/0/entries/2/ref pfblockerng.countryUnknown UK\n/pfblockerng/ipSettings/reputation/excludedCountries/1 pfblockerng.countryUnknown ZZ\n"; got != want {
		t.Errorf("got\n%swant\n%s", got, want)
	}
	// A list that is on, beside what Core says.
	on, _ := fake(t, "echo '{}'")
	on.Countries = table
	r, err = on.Check(t.Context(), json.RawMessage(strings.Replace(string(d), `"family"`, `"enabled":true,"family"`, 1)), nil)
	if err != nil || r == nil || len(r.Problems) != 2 {
		t.Fatalf("a list that is on: %+v %v", r, err)
	}
	// Without a table that reads, no code is refused.
	c.Countries = "/nowhere/countries.json"
	if r, err := c.Check(t.Context(), d, nil); r != nil || err != nil {
		t.Fatalf("without the table: %+v %v", r, err)
	}
}

// A list whose name is that of a combined list's set gets none, and Core does not say so.
func TestCheckNameReserved(t *testing.T) {
	c, _ := fake(t, `echo '{"sets":[{"name":"pfB_Abuse_v6","family":"ipv6","resource":"ip-set/Abuse/ipv6"},{"name":"pfB_Deny_Aggregated_v4","family":"ipv4","resource":"ip-aggregate/deny/ipv4"}]}'`)
	r, err := c.Check(t.Context(), json.RawMessage(strings.Replace(declaration, `"name":"Abuse"`, `"name":"Deny_Aggregated"`, 1)), secrets)
	if err != nil || len(r.Problems) != 1 || r.Problems[0].Path != "/pfblockerng/ipLists/0/name" || r.Problems[0].Message.Key != nameReserved {
		t.Fatalf("%+v %v", r, err)
	}
}

// Core may refuse the file in force, which an older one took: the document is then judged as a new one.
func TestCheckAfterAnUpgrade(t *testing.T) {
	c, root := fake(t, `[ "$(cat `+"$0.current"+`)" = "{}" ] && echo '{}' && exit 0; echo "the current settings are not valid" >&2; exit 2`)
	raw, _ := os.ReadFile(c.Program)
	if err := os.WriteFile(c.Program, []byte(strings.Replace(string(raw), root+"/current", "$0.current", 1)), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(c.File, []byte(`{"format":1,"revision":1,"projections":{"dns":{"values":{"old":true}}}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if r, err := c.Check(t.Context(), json.RawMessage(declaration), secrets); err != nil || r == nil {
		t.Fatal(r, err)
	}
}

func TestCheckFails(t *testing.T) {
	for name, script := range map[string]string{
		"no document":      `echo "cannot read s3cret-token" >&2; exit 2`,
		"no report":        `echo no`,
		"too long":         `head -c 5000000 /dev/zero`,
		"unknown resource": `echo '{"sets":[{"name":"pfB_x_v4","family":"ipv4","resource":"ip-set/x/ipv4"}]}'`,
	} {
		t.Run(name, func(t *testing.T) {
			c, _ := fake(t, script)
			_, err := c.Check(t.Context(), json.RawMessage(declaration), secrets)
			if m, ok := err.(*msg.Error); !ok || m.Key != checkFailed || strings.Contains(m.Error(), "s3cret") {
				t.Fatalf("%v", err)
			}
		})
	}
	if _, err := (Checker{Program: "/nowhere/pfb-core", File: "/nowhere/settings.json"}).Check(t.Context(), json.RawMessage(declaration), secrets); err == nil || err.(*msg.Error).Key != checkFailed {
		t.Fatalf("a missing program: %v", err)
	}
	// A check that would succeed, with no time left for it: by its own limit, and by the caller's.
	c, _ := fake(t, `echo '{}'`)
	c.limit = -1
	late, cancel := context.WithDeadline(t.Context(), time.Unix(1, 0))
	defer cancel()
	for ctx, c := range map[context.Context]Checker{t.Context(): c, late: {Program: c.Program, File: c.File}} {
		if _, err := c.Check(ctx, json.RawMessage(declaration), secrets); err == nil || err.(*msg.Error).Key != checkTimedOut {
			t.Errorf("%v", err)
		}
	}
	// No list, no program.
	if r, err := (Checker{Program: "/nowhere/pfb-core"}).Check(t.Context(), json.RawMessage(`{}`), nil); r != nil || err != nil {
		t.Fatal(r, err)
	}
}

// TestRealCore has the Core named by PFB_CORE, as image/Containerfile installs it, judge the document.
func TestRealCore(t *testing.T) {
	program := os.Getenv("PFB_CORE")
	if program == "" {
		t.Skip("PFB_CORE names no Core")
	}
	c := Checker{Program: program, File: filepath.Join("testdata", "settings.json")}
	r, err := c.Check(t.Context(), json.RawMessage(declaration), secrets)
	if err != nil || !slices.Equal(r.Sets, []Set{{"pfB_Deny_Aggregated_v4", 4, "combined:deny"}, {"pfB_Deny_Aggregated_v6", 6, "combined:deny"}, {"pfB_Abuse_v4", 4, "ipl_1"}, {"pfB_Abuse_v6", 6, "ipl_2"}}) {
		t.Fatalf("%+v %v", r, err)
	}
	// One field takes the address that downloads leave from, of either family.
	if r, err = c.Check(t.Context(), json.RawMessage(strings.Replace(declaration, `"downloadFrom":"192.0.2.9"`, `"downloadFrom":"2001:db8::9"`, 1)), secrets); err != nil || len(r.Problems) != 0 {
		t.Fatalf("%+v %v", r, err)
	}
	c.File = "/nowhere/settings.json"
	// A predefined feed, whose set of credentials has the catalog's name for it, a variant of it, a feed of the
	// administrator's own, a Custom List with a domain name, a country and an AS number, and a list that has some of them too.
	catalog, err := ReadCatalog(filepath.Join(filepath.Dir(program), "../share/feeds.bundle"))
	if err != nil {
		t.Fatal(err)
	}
	var qfeeds string
	for _, f := range catalog.IPv4 {
		if f.Credential == "qfeeds" && qfeeds == "" {
			qfeeds = f.ID
		}
	}
	entry := func(kind, ref string) string { return `{"kind":"` + kind + `","ref":"` + ref + `","enabled":true}` }
	shared := `{"pfblockerng":{"ipFeeds":[
		{"id":"` + qfeeds + `","name":"QFeeds","family":"ipv4","source":"https://x.example/{api_token}","credential":"fcr_1"},
		{"id":"` + feedID(1) + `","name":"Variant","family":"ipv4","catalogFeed":"` + qfeeds + `","source":"https://y.example/{api_token}","credential":"fcr_1"},
		{"id":"` + feedID(2) + `","name":"Own","family":"ipv4","source":"https://z.example/","update":{"every":"1h"}},
		{"id":"` + feedID(3) + `","name":"Typed","family":"ipv4","kind":"custom","text":"192.0.2.1 # mine\nhost.example\n","update":{"every":"1h"}}],
		"ipLists":[{"id":"ipl_1","name":"One","enabled":true,"family":"ipv4","action":"alias","entries":[` + strings.Join([]string{entry("feed", qfeeds),
		entry("feed", feedID(1)), entry("feed", feedID(2)), entry("feed", feedID(3)), entry("country", "NL"), entry("asn", "AS64500")}, ",") + `]},
		{"id":"ipl_2","name":"Two","enabled":true,"family":"ipv4","action":"alias","entries":[` + entry("feed", feedID(2)) + `,` + entry("country", "NL") + `]}],
		"credentials":[{"id":"fcr_1","name":"qfeeds","secrets":{"api_token":{"secret":"ft"}}}]}}`
	if r, err = c.Check(t.Context(), json.RawMessage(shared), secrets); err != nil || len(r.Problems) != 0 || !slices.Equal(r.Sets, []Set{{"pfB_One_v4", 4, "ipl_1"}, {"pfB_Two_v4", 4, "ipl_2"}}) {
		t.Fatalf("%+v %v", r, err)
	}
	r, err = c.Check(t.Context(), json.RawMessage(strings.Replace(declaration, `"name":"Abuse"`, `"name":"Deny_Aggregated"`, 1)), secrets)
	if err != nil || len(r.Problems) != 1 || r.Problems[0].Message.Key != nameReserved {
		t.Fatalf("%+v %v", r, err)
	}
	scriptSecrets := map[string]secret.SecretValue{"k": "list-key"} // Core refuses a credential without a value
	if r, err = c.Check(t.Context(), json.RawMessage(withScripts), scriptSecrets); err != nil || len(r.Problems) != 0 || len(r.Sets) != 1 {
		t.Fatalf("%+v %v", r, err)
	}
	for text, wrong := range map[string]string{"def transform(text, family)": "def transform(text", `transform(text, family):\n    return text`: `other(text, family):\n    return text`, "ip_pre_mine.star', ": "ip_pre_none.star', "} {
		r, err = c.Check(t.Context(), json.RawMessage(strings.Replace(withScripts, text, wrong, 1)), nil)
		if err != nil || len(r.Problems) == 0 || r.Problems[0].Message.Key != scriptFails {
			t.Fatalf("%s: %+v %v", wrong, r, err)
		}
		for _, p := range r.Problems {
			t.Logf("%s: %v", p.Path, p.Message)
			if strings.Contains(p.Message.Error(), "/") {
				t.Errorf("a path of this box in %v", p.Message)
			}
		}
	}
	// A script may load one that Core ships.
	if r, err = c.Check(t.Context(), json.RawMessage(strings.Replace(withScripts, "ip_pre_mine.star', ", "ip_pre_pfB_AWS_EU.star', ", 1)), scriptSecrets); err != nil || len(r.Problems) != 0 {
		t.Fatalf("%+v %v", r, err)
	}
	// A hook loads with Core's own interpreter, and may use http in its hook(), never at its top level here.
	if r, err = c.Check(t.Context(), json.RawMessage(withHooks), nil); err != nil || len(r.Problems) != 0 {
		t.Fatalf("%+v %v", r, err)
	}
	for _, wrong := range [][2]string{
		{"def hook(ctx):\\n    http", "def other(ctx):\\n    http"},
		{"pass", "pass("},
		{"pass", "run(['true'])"}, // a name that Core does not know
		{"def hook(ctx):\\n    http", "http.get('http://192.0.2.1/')\\ndef hook(ctx):\\n    http"},
	} {
		r, err = c.Check(t.Context(), json.RawMessage(strings.Replace(withHooks, wrong[0], wrong[1], 1)), nil)
		if err != nil || len(r.Problems) == 0 || r.Problems[0].Message.Key != scriptFails || !strings.HasPrefix(r.Problems[0].Path, "/pfblockerng/hooks/") {
			t.Fatalf("%s: %+v %v", wrong[1], r, err)
		}
		t.Logf("%s: %v", r.Problems[0].Path, r.Problems[0].Message)
	}
	// Its API takes what the engine asks for the catalog and for an Update with.
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil { // Core makes its socket in a private folder only
		t.Fatal(err)
	}
	client := Client{Socket: filepath.Join(dir, "s")}
	core := exec.CommandContext(t.Context(), program, "--socket", client.Socket, "--state-dir", filepath.Join(dir, "state"), "--allow-uid", strconv.Itoa(os.Getuid()),
		"--update-cmd", "/bin/true", "--update-loop")
	core.Stderr = t.Output()
	if err := core.Start(); err != nil {
		t.Fatal(err)
	}
	first := core
	t.Cleanup(func() { _ = first.Wait() }) // t.Context has ended it
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	for client.Version(ctx) != nil {
		if ctx.Err() != nil {
			t.Fatal("Core does not answer")
		}
		time.Sleep(10 * time.Millisecond)
	}
	used, err := client.Catalog(t.Context(), "pt-BR")
	if err != nil || len(used.IPv4) == 0 || used.Version == "" || used.Version != catalog.Version || used.Newer != "" {
		t.Fatalf("%+v %v", used, err)
	}
	if err := client.AcceptCatalog(t.Context(), used.Version); err != nil { // which Core uses already
		t.Fatal(err)
	}
	if err := client.AcceptCatalog(t.Context(), "v2026-01-01.1.0000000"); !errors.Is(err, Conflict) {
		t.Fatalf("a catalog that does not wait: %v", err)
	}
	for want, parse := range map[string]bool{DownloadNone: true, DownloadScheduled: false, DownloadFeeds: true, DownloadAll: false} {
		// Without settings it ends at once, as failed: its worker must not outlive the folder either.
		if u := update(ctx, t, client, parse, want); u.ForceParse != parse || u.ForceDownload != want {
			t.Fatalf("%+v", u)
		}
	}
	// What Core names what failed by. The feed's host is one that it refuses to ask, and there is no data of countries or AS numbers.
	s, err := Read(json.RawMessage(`{"pfblockerng":{"ipFeeds":[{"id":"` + feedID(2) + `","name":"Own","family":"ipv6","source":"http://127.0.0.1/","update":{"every":"1h"}}],
		"ipLists":[{"id":"ipl_1","name":"One","enabled":true,"family":"ipv6","action":"alias","entries":[` + entry("feed", feedID(2)) + `,` + entry("country", "NL") + `,` + entry("asn", "AS64500") + `]}]}}`))
	if err != nil {
		t.Fatal(err)
	}
	updates := updatedCore(t, program, s, nil)
	failures, err := updates.Failures(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]msg.Key{}
	for _, f := range s.Failed(failures) {
		got[f.Kind+" "+f.Family+" "+f.ID+strings.Join(f.Refs, ",")] = f.Reason.Key
	}
	if want := map[string]msg.Key{"feed ipv6 " + feedID(2): failedDownload, "country ipv6 NL": failedCountryNone, "asn ipv6 AS64500": failedASNData}; !maps.Equal(got, want) {
		t.Errorf("failed: %v, of %+v", got, failures)
	}
	// Each thing that a saved configuration can still have wrong, and its text's key.
	declare := func(list, feed, settings string) string {
		return `{"pfblockerng":{"ipFeeds":[{"id":"` + feedID(1) + `","name":"a","family":"ipv4",` + feed + `}],
			"ipLists":[{"id":"ipl_1","name":"` + list + `","enabled":true,"family":"ipv4","action":"alias","entries":[{"kind":"feed","ref":"` + feedID(1) + `","enabled":true}]}],
			"credentials":[{"id":"crd_1","secrets":{"key":{"secret":"ft"},"user":{"secret":"fu"},"empty":{"secret":"none"}}}],
			"ipSettings":{"scheduledUpdates":true,"updateAt":{"weekday":7,"hour":0,"minute":0}` + settings + `}}}`
	}
	const good = `"source":"https://x.example/"`
	custom := func(text string) string { return `"kind":"custom","text":"` + text + `"` }
	header := func(name, value string) string {
		return good + `,"credential":"crd_1","headers":[{"name":"` + name + `","value":"` + value + `"}]`
	}
	// A script of pfBlockerNG's own that the image lacks may come with the newer catalog that Core uses.
	if r, err := c.Check(t.Context(), json.RawMessage(declare("Mine", good+`,"script":"ip_pre_pfB_newer.star"`, "")), secrets); err != nil || len(r.Problems) != 0 {
		t.Fatalf("a script of a newer catalog: %+v %v", r, err)
	}
	for _, wrong := range []struct {
		declaration, path string
		key               msg.Key
	}{
		{declare("Mine", good+`,"script":"ip_pre_none.star"`, ""), "/ipFeeds/0/script", scriptMissing},
		{declare("Mine", good+`,"credential":"crd_1","userField":"user","passwordField":"empty"`, ""), "/ipFeeds/0/credential", failedCredentials},
		{declare("DNSBLIP", good, ""), "/ipLists/0/name", nameReserved},
		{declare("Mine", good+`},{"id":"`+feedID(2)+`","name":"pfB_Top","family":"ipv4",`+good, ""), "/ipFeeds/1/name", nameReserved},
		{declare("Mine", `"source":""`, ""), "/ipFeeds/0/source", sourceRequired},
		{declare("Mine", `"source":"/etc/passwd"`, ""), "/ipFeeds/0/source", localSource},
		{declare("Mine", `"source":"https://u:p@x.example/"`, ""), "/ipFeeds/0/source", credentialsInSource},
		{declare("Mine", `"source":"https://x.example/_API_KEY_"`, ""), "/ipFeeds/0/source", keyPlaceholder},
		{declare("Mine", `"source":"https://x.example/<a>"`, ""), "/ipFeeds/0/source", characters},
		{declare("Mine", good+`,"mirrors":["https://m.example/","/etc/passwd"]`, ""), "/ipFeeds/0/mirrors/1", localSource},
		{declare("Mine", good+`,"mirrors":["https://u:p@m.example/"]`, ""), "/ipFeeds/0/mirrors/0", credentialsInMirror},
		{declare("Mine", good+`,"mirrors":["https://m.example/<a>"]`, ""), "/ipFeeds/0/mirrors/0", characters},
		{declare("Mine", `"source":"https://{key}.example/","credential":"crd_1"`, ""), "/ipFeeds/0/credential", fieldInHost},
		{declare("Mine", `"source":"ftp://x.example/","credential":"crd_1","headers":[{"name":"X","value":"y"}]`, ""), "/ipFeeds/0/credential", headersNeedHTTP},
		{declare("Mine", `"source":"x.example/","credential":"crd_1","userField":"user"`, ""), "/ipFeeds/0/credential", schemeRequired},
		{declare("Mine", good+`,"credential":"crd_1","skipCertificateCheck":true`, ""), "/ipFeeds/0/skipCertificateCheck", refused},
		{declare("Mine", good+`,"credential":"crd_1","allowOldTls":true`, ""), "/ipFeeds/0/allowOldTls", refused},
		{declare("Mine", header("X Y", "z"), ""), "/ipFeeds/0/headers/0/name", headerName},
		{declare("Mine", header("Host", "z"), ""), "/ipFeeds/0/headers/0/name", headerReserved},
		{declare("Mine", header(`X","value":"y"},{"name":"x`, "z"), ""), "/ipFeeds/0/headers/1/name", headerTwice},
		{declare("Mine", header(`X","value":"y"},{"name":"X`, "z"), ""), "/ipFeeds/0/headers/1/name", twice},
		{declare("Mine", header("X", `z\u0001`), ""), "/ipFeeds/0/headers/0/value", headerValue},
		{declare("Mine", header("Authorization", "z")+`,"userField":"user"`, ""), "/ipFeeds/0/credential", basicAndAuthorization},
		{declare("Mine", custom("192.0.2.1 # mine\\nno such\\n"), ""), "/ipFeeds/0/text", typedLine},
		{declare("Mine", custom("2001:db8::1"), ""), "/ipFeeds/0/text", typedOtherFamily},
		{declare("Mine", custom("AS64500"), ""), "/ipFeeds/0/text", typedAsNumber},
		{strings.Replace(declare("Mine", custom("10.0.0.0/7"), ""), `"alias"`, `"exempt"`, 1), "/ipFeeds/0/text", typedExemptSize},
		// Core judges a feed also while no list is on.
		{strings.Replace(declare("Mine", custom("AS64500"), ""), `"enabled":true,"family"`, `"enabled":false,"family"`, 1), "/ipFeeds/0/text", typedAsNumber},
		{declare("Mine", custom("host.example"), ""), "/ipFeeds/0/update/every", lookupFrequency},
		// Core asks for the set of a feed of its catalog by the name that the catalog has for it.
		{strings.ReplaceAll(declare("Mine", good, ""), feedID(1), qfeeds), "/ipFeeds/0/credential", unknownCredentials},
		{declare("Mine", good, `,"allowedHosts":["10.0.0.0/8","10.0.0.0/8"]`), "/ipSettings/allowedHosts/1", twice},
		{declare("Mine", good, `,"proxy":{"url":"http://x"}`), "/ipSettings/proxy/url", proxyURL},
		{declare("Mine", good, `,"maxmind":{"account":"1","licenseKey":{"secret":"ft"}}`), "/ipSettings/maxmind/licenseKey", licenseKey},
	} {
		r, err := c.Check(t.Context(), json.RawMessage(wrong.declaration), secrets)
		if err != nil || len(r.Problems) != 1 || r.Problems[0].Path != "/pfblockerng"+wrong.path || r.Problems[0].Message.Key != wrong.key {
			t.Errorf("%s: %+v %v", wrong.key, r, err)
			continue
		}
		if p := r.Problems[0].Message.Params; wrong.key == typedExemptSize && (p["min"] != 8 || p["max"] != 32) {
			t.Errorf("%s: %+v", wrong.key, p)
		}
	}
}

// updatedCore is a Core with s in force and data as what it downloaded before (the files of geoip by their names, the names of
// UT1's categories by their references), once an Update of it has ended.
func updatedCore(t *testing.T, program string, s *Settings, data map[string]string, more ...string) Client {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute) // Core looks domain names up for one at most
	defer cancel()
	dir := t.TempDir()
	file := func(name string) string { return filepath.Join(dir, name) }
	if err := errors.Join(os.Chmod(dir, 0o700), os.MkdirAll(file("geoip/cc"), 0o700), os.MkdirAll(file("db/ut1"), 0o700)); err != nil { // Core makes its socket in a private folder only
		t.Fatal(err)
	}
	content, _ := s.File(secrets, DNSForward)
	write := map[string]string{"settings": content}
	for ref, text := range data {
		if category, ok := strings.CutPrefix(ref, "ut1/"); ok {
			write["db/ut1/ut1_"+category] = text
		} else {
			write["geoip/"+ref] = text
		}
	}
	for name, text := range write {
		if err := os.WriteFile(file(name), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	client := Client{Socket: file("u")}
	core := exec.CommandContext(t.Context(), program, "--socket", client.Socket, "--state-dir", file("state"), "--allow-uid", strconv.Itoa(os.Getuid()),
		"--settings-file", file("settings"), "--resource-dir", file("resources"), "--db-dir", file("db"), "--geoip-dir", file("geoip"), "--asn-table", file("geoip/asn.txt"),
		"--update-cmd", "/bin/true", "--update-loop")
	core.Args = append(core.Args, more...)
	core.Stderr = t.Output()
	if err := core.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = core.Wait() }) // t.Context has ended it
	for client.Version(ctx) != nil {
		if ctx.Err() != nil {
			t.Fatal("Core does not answer")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if u := update(ctx, t, client, false, DownloadNone); u.Result != Succeeded {
		t.Fatalf("%+v", u)
	}
	return client
}

// update is an Update asked for, once it has ended. Core starts one by itself when a quarter hour begins, and refuses another
// meanwhile: it is asked again until it takes this one, and again when one of its own came after it, as only the last is known.
func update(ctx context.Context, t *testing.T, client Client, parse bool, download string) UpdateState {
	t.Helper()
	for ctx.Err() == nil {
		asked := client.StartUpdate(ctx, parse, download)
		if asked != nil && asked != Conflict {
			t.Fatal(asked)
		}
		u, err := client.Update(ctx)
		for ; err == nil && u.Running; u, err = client.Update(ctx) {
			time.Sleep(10 * time.Millisecond)
		}
		if err != nil {
			t.Fatal(err)
		}
		if asked == nil && u.Trigger == "manual" {
			return u
		}
	}
	t.Fatal("no Update of its own ended")
	return UpdateState{}
}

// An Exempt list takes its addresses out of what the Deny lists have of countries, as the editor says, and leaves what is typed in
// a Custom List of theirs without domain names. The other kinds of list keep them, and it has no set.
func TestRealCoreExempt(t *testing.T) {
	program := os.Getenv("PFB_CORE")
	if program == "" {
		t.Skip("PFB_CORE names no Core")
	}
	entry := func(kind, ref string) string { return `{"kind":"` + kind + `","ref":"` + ref + `","enabled":true}` }
	list := func(n, name, action, entries string) string {
		return `{"id":"ipl_` + n + `","name":"` + name + `","enabled":true,"family":"ipv4","entries":[` + entries + `],"action":` + action + `}`
	}
	feeds := `"ipFeeds":[{"id":"` + feedID(1) + `","name":"Blocked","family":"ipv4","kind":"custom","text":"192.0.2.0/24"},
		{"id":"` + feedID(2) + `","name":"Opened","family":"ipv4","kind":"custom","text":"192.0.2.7\n198.51.100.7\n198.18.1.7\n198.18.2.200\n"},
		{"id":"` + feedID(3) + `","name":"Mixed","family":"ipv4","kind":"custom","text":"198.18.1.7\n198.18.1.8\nno-such-host.invalid\n","update":{"every":"1h"}},
		{"id":"` + feedID(4) + `","name":"Many","family":"ipv4","kind":"custom","text":"198.18.2.1\n198.18.2.3\n198.18.2.5\n"}]`
	settings := `"ipSettings":{"combined":["deny"],"reservedFilter":false,"scheduledUpdates":true,"updateAt":{"weekday":7,"hour":0,"minute":0},
		"reputation":{"max":false,"maxLimit":5,"dMax":false,"dMaxLimit":5,"pMax":true,"pMaxLimit":2}}`
	open := list("9", "Open", `"exempt"`, entry("feed", feedID(2))+","+entry("country", "DE"))
	check := func(lists string) *Report {
		r, err := Checker{Program: program, File: "/nowhere/settings.json"}.Check(t.Context(), json.RawMessage(`{"pfblockerng":{`+feeds+`,"ipLists":[`+lists+`],`+settings+`}}`), secrets)
		if err != nil || len(r.Problems) != 0 {
			t.Fatalf("%+v %v", r, err)
		}
		return r
	}
	combined := []Set{{"pfB_Deny_Aggregated_v4", 4, "combined:deny"}, {"pfB_Deny_Aggregated_v6", 6, "combined:deny"}}
	if r := check(open); !slices.Equal(r.Sets, combined) {
		t.Errorf("the sets of an Exempt list alone: %+v", r.Sets)
	}
	lists := strings.Join([]string{list("1", "Block", `"deny","inbound":{}`, entry("country", "BR")+","+entry("feed", feedID(1))),
		list("2", "Narrow", `"deny","inbound":{"ports":["tcp/443"]}`, entry("country", "BR")), list("3", "Join", `"alias","contents":"deny"`, entry("country", "BR")),
		list("4", "Allow", `"permit","inbound":{}`, entry("country", "BR")), list("5", "Count", `"match","inbound":{}`, entry("country", "BR")), list("6", "Own", `"alias"`, entry("country", "BR")),
		list("7", "Mix", `"deny","inbound":{}`, entry("feed", feedID(3))), list("8", "Whole", `"deny","inbound":{}`, entry("feed", feedID(4))), open}, ",")
	names := []string{"pfB_Open_v4"}
	for _, set := range check(lists).Sets {
		names = append(names, set.Name)
	}
	if slices.Sort(names); !slices.Equal(names, []string{"pfB_Allow_v4", "pfB_Block_v4", "pfB_Count_v4", "pfB_Deny_Aggregated_v4", "pfB_Deny_Aggregated_v6", "pfB_Join_v4",
		"pfB_Mix_v4", "pfB_Narrow_v4", "pfB_Open_v4", "pfB_Own_v4", "pfB_Whole_v4"}) {
		t.Fatalf("sets: %v", names)
	}
	s, err := Read(json.RawMessage(`{"pfblockerng":{` + feeds + `,"ipLists":[` + lists + `],` + settings + `}}`))
	if err != nil {
		t.Fatal(err)
	}
	core := updatedCore(t, program, s, map[string]string{"cc/BR_v4.txt": "198.51.100.0/24\n203.0.113.0/24\n", "cc/DE_v4.txt": "203.0.113.128/25\n"})
	if text, err := core.Metrics(t.Context()); err != nil || !strings.Contains(string(text), "\npfblockerng_metrics_source_up{") {
		t.Errorf("metrics: %q %v", text, err)
	}
	blocked := []string{"pfB_Allow_v4", "pfB_Block_v4", "pfB_Count_v4", "pfB_Deny_Aggregated_v4", "pfB_Join_v4", "pfB_Narrow_v4", "pfB_Own_v4"}
	opened := []string{"pfB_Allow_v4", "pfB_Count_v4", "pfB_Own_v4"}
	for address, want := range map[string][]string{
		"198.51.100.8":  blocked,
		"198.51.100.7":  opened,
		"203.0.113.200": opened, // by the country of the Exempt list
		"203.0.113.100": blocked,
		"192.0.2.7":     {"pfB_Block_v4", "pfB_Deny_Aggregated_v4"},
		"198.18.1.7":    nil, // typed beside a domain name
		"198.18.1.8":    {"pfB_Deny_Aggregated_v4", "pfB_Mix_v4"},
		"198.18.2.200":  nil, // of a /24 that Reputation blocks
		"198.18.2.201":  {"pfB_Deny_Aggregated_v4", "pfB_Whole_v4"},
	} {
		holders, err := core.Holders(t.Context(), names, netip.MustParseAddr(address))
		var got []string
		for _, h := range holders {
			got = append(got, h.Table)
		}
		if err != nil || !slices.Equal(got, want) {
			t.Errorf("%s: %v, not %v (%v)", address, got, want, err)
		}
	}
}

// remediation is what Core answers HAProxy about a client at its SPOA socket, which the add-on's rule refuses the client by: allow or ban.
func remediation(t *testing.T, socket, client string) string {
	t.Helper()
	conn, err := net.Dial("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	text := func(s string) string { return string(rune(len(s))) + s } // a string of under 240 bytes: its length, then itself
	exchange := func(kind byte, ids, payload string) string {
		body := string(kind) + "\x00\x00\x00\x01" + ids + payload // the one frame of its message
		answer := make([]byte, 4)
		if _, err := conn.Write(append(binary.BigEndian.AppendUint32(nil, uint32(len(body))), body...)); err != nil {
			t.Fatal(err)
		}
		if _, err := io.ReadFull(conn, answer); err != nil {
			t.Fatal(err)
		}
		answer = make([]byte, binary.BigEndian.Uint32(answer))
		if _, err := io.ReadFull(conn, answer); err != nil {
			t.Fatal(err)
		}
		return string(answer)
	}
	exchange(1, "\x00\x00", text("supported-versions")+"\x08"+text("2.0")+text("max-frame-size")+"\x03\xfc\xf0\x06"+text("capabilities")+"\x08"+text("")) // HAPROXY-HELLO, frames of 16380 bytes
	address := netip.MustParseAddr(client).As4()
	ack := exchange(3, "\x01\x01", text("check")+"\x01"+text("src-ip")+"\x06"+string(address[:])) // NOTIFY, as the add-on's message
	_, value, found := strings.Cut(ack, text("remediation")+"\x08")
	if !found || len(value) == 0 || len(value) <= int(value[0]) {
		t.Fatalf("%s: the answer %q names no remediation", client, ack)
	}
	return value[1 : 1+value[0]]
}

// HAProxy's answer follows the lists as an Update left them, so an Exempt list lets a client through HAProxy that a Deny list of a
// country or of a feed has, whatever a Permit list says. It does not where the address is typed in a Custom List of the Deny
// list. CrowdSec's answer is apart from the lists, and its bouncer needs an Outpost, which this Core has not.
func TestRealCoreHAProxyExempt(t *testing.T) {
	program := os.Getenv("PFB_CORE")
	if program == "" {
		t.Skip("PFB_CORE names no Core")
	}
	entry := func(kind, ref string) string { return `{"kind":"` + kind + `","ref":"` + ref + `","enabled":true}` }
	list := func(n, name, action, entries string) string {
		return `{"id":"ipl_` + n + `","name":"` + name + `","enabled":true,"family":"ipv4","entries":[` + entries + `],"action":` + action + `}`
	}
	s, err := Read(json.RawMessage(`{"pfblockerng":{"ipFeeds":[{"id":"` + feedID(1) + `","name":"Blocked","family":"ipv4","kind":"custom","text":"192.0.2.0/24"},
		{"id":"` + feedID(2) + `","name":"Opened","family":"ipv4","kind":"custom","text":"192.0.2.7\n198.51.100.7\n"}],
		"ipLists":[` + strings.Join([]string{list("1", "Block", `"deny","inbound":{}`, entry("country", "BR")+","+entry("feed", feedID(1))),
		list("2", "Allow", `"permit","inbound":{}`, entry("country", "BR")),
		list("3", "Open", `"exempt"`, entry("feed", feedID(2))+","+entry("country", "DE"))}, ",") + `],
		"ipSettings":{"haproxy":true,"reservedFilter":false,"scheduledUpdates":true,
		"updateAt":{"weekday":7,"hour":0,"minute":0}}}}`))
	if err != nil {
		t.Fatal(err)
	}
	folder := t.TempDir()
	if err := os.Chmod(folder, 0o700); err != nil { // Core makes its socket in a private folder only
		t.Fatal(err)
	}
	socket := filepath.Join(folder, "spoa")
	updatedCore(t, program, s, map[string]string{"cc/BR_v4.txt": "198.51.100.0/24\n203.0.113.0/24\n", "cc/DE_v4.txt": "203.0.113.128/25\n"}, "--spoa-socket", socket)
	for client, want := range map[string]string{
		"198.51.100.8":  "ban",   // of the Deny list's country; the Permit list has it too
		"198.51.100.7":  "allow", // in the Exempt list's feed
		"203.0.113.100": "ban",
		"203.0.113.200": "allow", // of the Exempt list's country
		"192.0.2.7":     "ban",   // typed in a Custom List of the Deny list without domain names
		"198.18.9.9":    "allow",
	} {
		if got := remediation(t, socket, client); got != want {
			t.Errorf("%s: %s, not %s", client, got, want)
		}
	}
}

// Once other sources of the data of countries and of AS numbers are chosen, an Update asks those for it, and while they give none the
// lists made of the former source's data stay.
func TestRealCoreSources(t *testing.T) {
	program := os.Getenv("PFB_CORE")
	if program == "" {
		t.Skip("PFB_CORE names no Core")
	}
	var mu sync.Mutex
	asked := map[string]bool{}
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { // no request leaves this machine
		mu.Lock()
		defer mu.Unlock()
		asked[r.Method+" "+r.Host] = true
		w.WriteHeader(http.StatusBadGateway)
	}))
	defer proxy.Close()
	s, err := Read(json.RawMessage(`{"pfblockerng":{"ipLists":[{"id":"ipl_1","name":"One","enabled":true,"family":"ipv4","action":"alias",
		"entries":[{"kind":"country","ref":"BR","enabled":true},{"kind":"asn","ref":"AS64500","enabled":true}]}],
		"ipSettings":{"updateAt":{"weekday":7,"hour":0,"minute":0},"proxy":{"url":"` + proxy.URL + `"},
			"countrySource":"ipinfo","asnSource":"ip2location","ipinfoToken":{"secret":"it"},"ip2locationToken":{"secret":"lt"}}}}`))
	if err != nil {
		t.Fatal(err)
	}
	core := updatedCore(t, program, s, map[string]string{"cc/BR_v4.txt": "198.51.100.0/24\n",
		// The rest of what an Update with MaxMind's data leaves, without which Core asks any source.
		"cc/.geoip_isos": "BR\n", "cc/Top_Spammers_v4.info": "BR\n", "cc/.geoip_locale": "en"})
	mu.Lock()
	if want := map[string]bool{"CONNECT ipinfo.io:443": true, "CONNECT www.ip2location.com:443": true}; !maps.Equal(asked, want) {
		t.Errorf("asked %v, not %v", asked, want)
	}
	mu.Unlock()
	if holders, err := core.Holders(t.Context(), []string{"pfB_One_v4"}, netip.MustParseAddr("198.51.100.7")); err != nil || len(holders) != 1 {
		t.Errorf("the country's list did not stay: %v %v", holders, err)
	}
	failures, err := core.Failures(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	got := map[msg.Key]any{}
	for _, f := range s.Failed(failures) {
		got[f.Reason.Key] = f.Reason.Params["source"]
	}
	if want := map[msg.Key]any{failedCountryData: nil, failedASNDownload: nil, failedASNData: "IP2Location"}; !maps.Equal(got, want) {
		t.Errorf("failed: %v, of %+v", got, failures)
	}
}

// Core asks a feed's mirrors in order once its address fails, until one answers.
func TestRealCoreMirrors(t *testing.T) {
	program := os.Getenv("PFB_CORE")
	if program == "" {
		t.Skip("PFB_CORE names no Core")
	}
	var mu sync.Mutex
	var asked []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if !slices.Contains(asked, r.URL.Path) {
			asked = append(asked, r.URL.Path)
		}
		if r.URL.Path != "/second" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		fmt.Fprintln(w, "192.0.2.1")
	}))
	defer server.Close()
	at := func(path string) string { return `"` + server.URL + path + `"` }
	s, err := Read(json.RawMessage(`{"pfblockerng":{"ipFeeds":[{"id":"` + feedID(1) + `","name":"Mirrored","family":"ipv4","source":` + at("/own") + `,
			"mirrors":[` + at("/first") + `,` + at("/second") + `,` + at("/third") + `],"update":{"every":"daily"}}],
		"ipLists":[{"id":"ipl_1","name":"One","enabled":true,"family":"ipv4","action":"alias","entries":[{"kind":"feed","ref":"` + feedID(1) + `","enabled":true}]}],
		"ipSettings":{"updateAt":{"weekday":7,"hour":0,"minute":0}}}}`))
	if err != nil {
		t.Fatal(err)
	}
	core := updatedCore(t, program, s, nil)
	mu.Lock()
	if want := []string{"/own", "/first", "/second"}; !slices.Equal(asked, want) {
		t.Errorf("asked %v, not %v", asked, want)
	}
	mu.Unlock()
	if failures, err := core.Failures(t.Context()); err != nil || len(failures) != 0 {
		t.Errorf("failed: %+v %v", failures, err)
	}
	if holders, err := core.Holders(t.Context(), []string{"pfB_One_v4"}, netip.MustParseAddr("192.0.2.1")); err != nil || len(holders) != 1 {
		t.Errorf("the mirror's list is not there: %v %v", holders, err)
	}
}

// The feeds are apart from the lists, whose entries name them. A country and an AS number have a name in Core's logs, which is no
// feed's, and a set of credentials has its own name where Core takes it.
func TestDocument(t *testing.T) {
	d := strings.Replace(declaration, `"name":"typed"`, `"name":"country_BR"`, 1)
	d = strings.Replace(d, `"name":"my account"`, `"name":"qfeeds"`, 1)
	s, err := Read(json.RawMessage(d))
	if err != nil {
		t.Fatal(err)
	}
	doc := s.document(func(string) string { return "" }, DNSOff)
	rows := func(projection, list, field string) (out []any) {
		for _, row := range doc[projection][list].([]any) {
			out = append(out, row.(map[string]any)[field])
		}
		return out
	}
	if got := rows("feeds/ipv4", "feeds", "id"); !reflect.DeepEqual(got, []any{feedID(1), feedID(3), feedID(4), feedID(5), feedID(6)}) {
		t.Errorf("the IPv4 feeds: %v", got)
	}
	var names []any
	for _, e := range doc["feeds/ipv4"]["groups"].([]any)[0].(map[string]any)["entries"].([]any) {
		names = append(names, e.(map[string]any)["name"])
	}
	if want := []any{"", "country_BR_", "", "", "", "asn_AS64500", "country_DE"}; !reflect.DeepEqual(names, want) {
		t.Errorf("the entries' names: %q", names)
	}
	if got := rows("credentials", "sets", "id"); !reflect.DeepEqual(got, []any{"qfeeds"}) {
		t.Errorf("the sets: %v", got)
	}
	if got := rows("feeds/ipv4", "feeds", "credential"); !reflect.DeepEqual(got, []any{"qfeeds", "qfeeds", "", "", ""}) {
		t.Errorf("the feeds' sets: %v", got)
	}
}

// TestRealCoreCrowdSec has the Core named by PFB_CORE judge CrowdSec's settings, with and without a list.
func TestRealCoreCrowdSec(t *testing.T) {
	program := os.Getenv("PFB_CORE")
	if program == "" {
		t.Skip("PFB_CORE names no Core")
	}
	c := Checker{Program: program, File: "/nowhere/settings.json"}
	keys := maps.Clone(secrets)
	keys["ck"] = "bouncer-key"
	const crowdsec = `"crowdsec":{"enabled":true,"url":"http://crowdsec.example:8080","key":{"secret":"ck"}}`
	for name, declared := range map[string]string{"alone": `{"pfblockerng":{"ipSettings":{"place":"listsFirst","updateAt":{"weekday":7,"hour":0,"minute":0},` + crowdsec + `}}}`,
		"with lists": strings.Replace(declaration, `"ipSettings":{`, `"ipSettings":{`+crowdsec+`,`, 1)} {
		if r, err := c.Check(t.Context(), json.RawMessage(declared), keys); err != nil || r == nil || len(r.Problems) != 0 {
			t.Fatalf("%s: %+v %v", name, r, err)
		}
	}
	// A key that Core refuses is the key's problem, and its text does not have the key.
	keys["ck"] = "a key with spaces"
	r, err := c.Check(t.Context(), json.RawMessage(`{"pfblockerng":{"ipSettings":{"place":"listsFirst","updateAt":{"weekday":7,"hour":0,"minute":0},`+crowdsec+`}}}`), keys)
	if err != nil || len(r.Problems) != 1 || r.Problems[0].Path != "/pfblockerng/ipSettings/crowdsec/key" || strings.Contains(r.Problems[0].Message.Error(), "a key with spaces") {
		t.Fatalf("%+v %v", r, err)
	}
}

// CrowdSec's settings reach Core, its key from the secret store and hidden where the file is shown. Core runs with CrowdSec
// alone, and a change of CrowdSec's settings is no reason for an Update: Core follows it at once.
func TestCrowdSec(t *testing.T) {
	const alone = `{"pfblockerng":{"ipSettings":{"place":"listsFirst","crowdsec":{"enabled":true,"url":"http://crowdsec.example:8080","key":{"secret":"ck","version":"2"}}}}}`
	s, err := Read(json.RawMessage(alone))
	if err != nil || s == nil {
		t.Fatalf("CrowdSec alone: %v %v", s, err)
	}
	if off, err := Read(json.RawMessage(strings.Replace(alone, `"enabled":true`, `"enabled":false`, 1))); off != nil || err != nil {
		t.Fatalf("CrowdSec off and no list: %v %v", off, err)
	}
	if refs := s.Refs(); !reflect.DeepEqual(refs, map[string]Secret{"/pfblockerng/ipSettings/crowdsec/key": {Secret: "ck", Version: "2"}}) {
		t.Fatalf("refs %v", refs)
	}
	type file struct {
		Revision    uint64
		Projections map[string]struct{ Values map[string]any }
	}
	parse := func(text string) (out file) {
		t.Helper()
		if err := json.Unmarshal([]byte(text), &out); err != nil {
			t.Fatal(err)
		}
		return out
	}
	content, shown := s.File(map[string]secret.SecretValue{"ck": "bouncer-key"}, DNSOff)
	want := map[string]any{"enabled": true, "lapiUrl": "http://crowdsec.example:8080", "apiKey": "bouncer-key", "logLevel": "info", "spoa": false}
	if got := parse(content).Projections["crowdsec"].Values; !reflect.DeepEqual(got, want) {
		t.Errorf("Core is given %v, not %v", got, want)
	}
	if state, err := ReadFile([]byte(content)); err != nil || !state.CrowdSec || state.Lists || state.HAProxy {
		t.Errorf("the file's state: %+v %v", state, err)
	}
	if strings.Contains(shown, "bouncer-key") || parse(shown).Projections["crowdsec"].Values["apiKey"] != "<redacted>" {
		t.Errorf("the key is shown: %s", shown)
	}
	for field, path := range map[string]string{"crowdsec.lapiUrl": "/pfblockerng/ipSettings/crowdsec/url", "crowdsec.apiKey": "/pfblockerng/ipSettings/crowdsec/key",
		"crowdsec.enabled": "/pfblockerng/ipSettings/crowdsec/enabled"} {
		if got := s.path(field); got != path {
			t.Errorf("%s: %s, not %s", field, got, path)
		}
	}
	// Core judges CrowdSec's settings when there is nothing else, and its refusal is the field's.
	c, dir := fake(t, `echo '{"fieldErrors":[{"field":"crowdsec.apiKey","message":"bad bouncer-key","code":"invalid"}],"faults":[],"sets":[]}'; exit 1`)
	r, err := c.Check(t.Context(), json.RawMessage(alone), map[string]secret.SecretValue{"ck": "bouncer-key"})
	if err != nil || r == nil || len(r.Problems) != 1 || r.Problems[0].Path != "/pfblockerng/ipSettings/crowdsec/key" {
		t.Fatalf("CrowdSec alone is not judged: %+v %v", r, err)
	}
	if text := fmt.Sprint(r.Problems[0].Message, r.Problems[0].Message.Params); strings.Contains(text, "bouncer-key") {
		t.Errorf("the problem shows the key: %s", text)
	}
	if given, _ := os.ReadFile(filepath.Join(dir, "document")); !strings.Contains(string(given), `"apiKey": "bouncer-key"`) {
		t.Errorf("Core judged %s", given)
	}
	// With a list: off is said too, and the revision, which is the token of an Update, does not follow CrowdSec.
	lists := read(t)
	plain, _ := lists.File(secrets, DNSOff)
	if state, err := ReadFile([]byte(plain)); err != nil || state.CrowdSec || !state.Lists {
		t.Errorf("the file's state without CrowdSec: %+v %v", state, err)
	}
	if got := parse(plain).Projections["crowdsec"].Values; !reflect.DeepEqual(got, map[string]any{"enabled": false, "lapiUrl": "", "apiKey": "", "logLevel": "info", "spoa": false}) {
		t.Errorf("without CrowdSec Core is given %v", got)
	}
	both, err := Read(json.RawMessage(strings.Replace(declaration, `"ipSettings":{`, `"ipSettings":{"crowdsec":{"enabled":true,"url":"http://c.example","key":{"secret":"ck"}},`, 1)))
	if err != nil {
		t.Fatal(err)
	}
	with, _ := both.File(secrets, DNSOff)
	if parse(with).Revision != parse(plain).Revision {
		t.Error("the revision follows CrowdSec's settings")
	}
	other, err := Read(json.RawMessage(strings.Replace(declaration, `"ipSettings":{`, `"ipSettings":{"crowdsec":{"enabled":true,"url":"http://other.example","key":{"secret":"ck","version":"9"}},`, 1)))
	if err != nil {
		t.Fatal(err)
	}
	if changed, _ := other.File(secrets, DNSOff); parse(changed).Revision != parse(plain).Revision || changed == with {
		t.Error("another address or key is another revision, or no other file")
	}
	// One that is saved and off gives Core neither its address nor its key, and waits for no secret.
	off, err := Read(json.RawMessage(strings.Replace(declaration, `"ipSettings":{`, `"ipSettings":{"crowdsec":{"enabled":false,"url":"http://c.example","key":{"secret":"ck"}},`, 1)))
	if err != nil {
		t.Fatal(err)
	}
	// With CrowdSec on and every list off, the file has no list that is on.
	idle, err := Read(json.RawMessage(strings.ReplaceAll(strings.Replace(declaration, `"ipSettings":{`, `"ipSettings":{"crowdsec":{"enabled":true,"url":"http://c.example","key":{"secret":"ck"}},`, 1), `"enabled":true,"family"`, `"enabled":false,"family"`)))
	if err != nil || idle == nil {
		t.Fatalf("%v %v", idle, err)
	}
	listless, _ := idle.File(secrets, DNSOff)
	if state, err := ReadFile([]byte(listless)); err != nil || !state.CrowdSec || state.Lists {
		t.Errorf("the file's state with every list off: %+v %v", state, err)
	}
	kept, _ := off.File(map[string]secret.SecretValue{"ck": "bouncer-key"}, DNSOff)
	if _, waits := off.Refs()["/pfblockerng/ipSettings/crowdsec/key"]; waits || strings.Contains(kept, "bouncer-key") || strings.Contains(kept, "c.example") {
		t.Errorf("CrowdSec is off, and Core is given %v", parse(kept).Projections["crowdsec"].Values)
	}
}

// The switch that lets HAProxy ask turns on Core's answers from the lists and, while CrowdSec is on, from CrowdSec: one
// switch for both, as pfBlockerNG has on pfSense. Core follows it at once, so it is no reason for an Update.
func TestRealCoreHAProxy(t *testing.T) {
	values := func(declared string) (uint64, map[string]any, map[string]any) {
		t.Helper()
		s, err := Read(json.RawMessage(declared))
		if err != nil || s == nil {
			t.Fatalf("%v %v", s, err)
		}
		keys := maps.Clone(secrets)
		keys["ck"] = "bouncer-key"
		content, _ := s.File(keys, DNSOff)
		var f struct {
			Revision    uint64
			Projections map[string]struct{ Values map[string]any }
		}
		if err := json.Unmarshal([]byte(content), &f); err != nil {
			t.Fatal(err)
		}
		return f.Revision, f.Projections["spoa"].Values, f.Projections["crowdsec"].Values
	}
	const crowdsec = `"crowdsec":{"enabled":true,"url":"http://c.example","key":{"secret":"ck"}},`
	plain, spoa, bouncer := values(strings.Replace(declaration, `"ipSettings":{`, `"ipSettings":{`+crowdsec, 1))
	if spoa["enabled"] != false || bouncer["spoa"] != false {
		t.Errorf("off: %v %v", spoa, bouncer)
	}
	on, spoa, bouncer := values(strings.Replace(declaration, `"ipSettings":{`, `"ipSettings":{"haproxy":true,`+crowdsec, 1))
	if !reflect.DeepEqual(spoa, map[string]any{"enabled": true}) || bouncer["spoa"] != true {
		t.Errorf("on: %v %v", spoa, bouncer)
	}
	if on != plain {
		t.Error("the revision follows the switch")
	}
	for declared, want := range map[string]bool{`"haproxy":true,` + crowdsec: true, `"haproxy":true,`: true, crowdsec: false} {
		read, err := Read(json.RawMessage(strings.Replace(declaration, `"ipSettings":{`, `"ipSettings":{`+declared, 1)))
		if err != nil {
			t.Fatal(err)
		}
		keys := maps.Clone(secrets)
		keys["ck"] = "bouncer-key"
		content, _ := read.File(keys, DNSOff)
		if state, err := ReadFile([]byte(content)); err != nil || state.HAProxy != want {
			t.Errorf("%s: the file's state %+v %v", declared, state, err)
		}
	}
	// Without CrowdSec only the lists answer.
	if _, spoa, bouncer := values(strings.Replace(declaration, `"ipSettings":{`, `"ipSettings":{"haproxy":true,`, 1)); spoa["enabled"] != true || bouncer["spoa"] != false {
		t.Errorf("without CrowdSec: %v %v", spoa, bouncer)
	}
	// With no IP list on, only CrowdSec answers: Core would read the files that the last Update of a list left (its lists
	// have no Update any more), and refuse the clients of a group that is off.
	alone := `{"pfblockerng":{"ipSettings":{"place":"listsFirst","haproxy":true,` + crowdsec + `"updateAt":{"weekday":7,"hour":0,"minute":0}}}}`
	if _, spoa, bouncer := values(alone); spoa["enabled"] != false || bouncer["spoa"] != true {
		t.Errorf("CrowdSec alone: %v %v", spoa, bouncer)
	}
	if lone, err := Read(json.RawMessage(alone)); err != nil {
		t.Fatal(err)
	} else if content, _ := lone.File(map[string]secret.SecretValue{"ck": "bouncer-key"}, DNSOff); true {
		if state, err := ReadFile([]byte(content)); err != nil || !state.HAProxy {
			t.Errorf("CrowdSec alone: the file's state %+v %v", state, err)
		}
	}
	s := read(t)
	for _, field := range []string{"spoa.enabled", "crowdsec.spoa"} {
		if got := s.path(field); got != "/pfblockerng/ipSettings/haproxy" {
			t.Errorf("%s: %s", field, got)
		}
	}
	if program := os.Getenv("PFB_CORE"); program != "" {
		c := Checker{Program: program, File: "/nowhere/settings.json"}
		keys := maps.Clone(secrets)
		keys["ck"] = "bouncer-key"
		declared := strings.Replace(declaration, `"ipSettings":{`, `"ipSettings":{"haproxy":true,`+crowdsec, 1)
		if r, err := c.Check(t.Context(), json.RawMessage(declared), keys); err != nil || r == nil || len(r.Problems) != 0 {
			t.Errorf("Core: %+v %v", r, err)
		}
	}
}
