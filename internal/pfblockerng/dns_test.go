package pfblockerng

import (
	"encoding/json"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/andaru-project/andaru/internal/msg"
	"github.com/andaru-project/andaru/internal/secret"
)

func dnsEntry(n int, action DNSAction) string {
	return `{"kind":"feed","ref":"` + feedID(n) + `","enabled":true,"action":"` + string(action) + `"}`
}

// namesDeclaration has only DNS lists on: each content of a Custom List, each action, and a feed that no list has, while a
// combined list is asked for.
var namesDeclaration = `{"pfblockerng":{
	"dnsFeeds":[
		{"id":"` + feedID(1) + `","name":"Ads","kind":"custom","content":"domains","text":"ads.example\n"},
		{"id":"` + feedID(2) + `","name":"Patterns","kind":"custom","content":"regex","text":"^track[0-9]+\\.\n"},
		{"id":"` + feedID(3) + `","name":"Zones","kind":"custom","content":"tlds","text":"zip\n"},
		{"id":"` + feedID(4) + `","name":"Allowed","kind":"custom","content":"domains","text":"good.ads.example\n"},
		{"id":"` + feedID(5) + `","name":"Four","kind":"custom","content":"domains","text":"v4only.example\n"},
		{"id":"` + feedID(6) + `","name":"Unused","kind":"download","source":"https://x.example/","format":"auto","state":"enabled"}],
	"dnsLists":[
		{"id":"dnl_1","name":"Ads","enabled":true,"entries":[` + dnsEntry(1, DNSDeny) + `,` + dnsEntry(2, DNSDeny) + `,` + dnsEntry(3, DNSDeny) + `,` + dnsEntry(4, DNSPermit) + `]},
		{"id":"dnl_2","name":"IPv4_only","enabled":true,"entries":[` + dnsEntry(5, DNSNoAAAA) + `]},
		{"id":"dnl_3","name":"Off","enabled":false,"entries":[]}],
	"ipSettings":{"combined":["deny"],"scheduledUpdates":true,"updateAt":{"weekday":7,"hour":0,"minute":0}}}}`

// The document has the DNS lists that are on and off, with the feeds apart, and turns blocking on while one is on.
func TestDNSLists(t *testing.T) {
	s, err := Read(json.RawMessage(namesDeclaration))
	if err != nil || s == nil {
		t.Fatal(s, err)
	}
	doc := s.document(func(string) string { return "" }, DNSOff)
	feeds, groups := doc["feeds/dnsbl"]["feeds"].([]any), doc["feeds/dnsbl"]["groups"].([]any)
	if len(feeds) != 6 || len(groups) != 3 || len(doc["feeds/ipv4"]["feeds"].([]any)) != 0 {
		t.Fatalf("%v %v", feeds, groups)
	}
	for i, content := range []string{"domains", "regex", "tlds", "domains", "domains", "domains"} {
		if f := feeds[i].(map[string]any); f["id"] != feedID(i+1) || f["content"] != content {
			t.Errorf("feed %d: %v", i, f)
		}
	}
	for i, action := range []string{"unbound", "unbound", "Disabled"} {
		if g := groups[i].(map[string]any); g["action"] != action {
			t.Errorf("group %d: %v", i, g)
		}
	}
	if e := groups[1].(map[string]any)["entries"].([]any)[0]; !reflect.DeepEqual(e, map[string]any{"kind": "feed", "ref": feedID(5), "enabled": true, "action": "noaaaa"}) {
		t.Errorf("%v", e)
	}
	policy := doc["policy/dnsbl"]
	if policy["enabled"] != true || policy["logBlocks"] != true || len(policy["groups"].([]any)) != 3 {
		t.Errorf("%v", policy)
	}
	for _, g := range policy["groups"].([]any) {
		if g := g.(map[string]any); g["logBlocks"] != true || g["blockResponse"] != "null" {
			t.Errorf("does not log each block, or does not answer with the null address: %v", g)
		}
	}
	// Core finds a list's row by its name, and logs the blocks of one without.
	for i, name := range []string{"Ads", "IPv4_only", "Off"} {
		if g := policy["groups"].([]any)[i].(map[string]any); g["name"] != name {
			t.Errorf("the row of %s: %v", name, g)
		}
	}
	s.DNSLists[0].Entries[1].Enabled = false
	if e := s.document(func(string) string { return "" }, DNSOff)["feeds/dnsbl"]["groups"].([]any)[0].(map[string]any)["entries"].([]any)[1].(map[string]any); e["enabled"] != false {
		t.Errorf("an entry that is off: %v", e)
	}
	if policy := read(t).document(func(string) string { return "" }, DNSForward)["policy/dnsbl"]; policy["enabled"] != false {
		t.Errorf("without a DNS list: %v", policy)
	}
}

// Without the DNS log no answer and no block is logged. Whether blocks are is part of the lists, so an Update follows, but only with
// names to block.
func TestUnlogged(t *testing.T) {
	file := func(s *Settings, dns DNS) (string, uint64) {
		t.Helper()
		content, _ := s.File(nil, dns)
		f, err := ReadFile([]byte(content))
		if err != nil {
			t.Fatal(err)
		}
		return content, f.Revision
	}
	for name, c := range map[string]struct {
		declaration string
		dns         DNS
		follows     bool
	}{"with DNS lists": {namesDeclaration, DNSForward, true}, "for DNS alone": {"{}", DNSForward, false}, "with a policy": {policiesDeclaration, DNSForward, true}, "with the DNS service off": {namesDeclaration, DNSOff, false}} {
		s, err := section(json.RawMessage(c.declaration))
		if err != nil {
			t.Fatal(err)
		}
		logged, was := file(s, c.dns)
		s.Unlogged = true
		unlogged, now := file(s, c.dns)
		for _, field := range []string{`"replyLogging": `, `"logBlocks": `} {
			if strings.Contains(logged, field+"false") || strings.Contains(unlogged, field+"true") || strings.Count(logged, field+"true") != strings.Count(unlogged, field+"false") {
				t.Errorf("%s: %s does not follow the DNS log", name, field)
			}
		}
		if c.follows && !strings.Contains(logged, `"logBlocks": true`) {
			t.Errorf("%s: the blocks are not logged", name)
		}
		if (was != now) != c.follows {
			t.Errorf("%s: an Update follows it is %v", name, !c.follows)
		}
	}
}

// Core makes the DNS lists only while it answers DNS, so an Update must follow once it does, and none when only the way it asks
// changes.
func TestDNSListsRevision(t *testing.T) {
	revision := func(dns DNS, change func(*Settings)) uint64 {
		t.Helper()
		s, err := Read(json.RawMessage(namesDeclaration))
		if err != nil {
			t.Fatal(err)
		}
		change(s)
		content, _ := s.File(nil, dns)
		f, err := ReadFile([]byte(content))
		if err != nil || !f.Lists {
			t.Fatalf("%+v %v", f, err)
		}
		return f.Revision
	}
	same := func(*Settings) {}
	was := revision(DNSForward, same)
	if revision(DNSRecursive, same) != was || revision(DNSOff, same) == was {
		t.Error("the revision does not follow whether Core answers DNS, and that alone")
	}
	for what, c := range map[string]struct {
		change  func(*Settings)
		follows bool
	}{
		"a feed that no list has": {func(s *Settings) { s.DNSFeeds[5].Source = "https://y.example/" }, false},
		"a list that is off":      {func(s *Settings) { s.DNSLists[2].Name = "Other" }, false},
		"a line":                  {func(s *Settings) { s.DNSFeeds[0].Text = "other.example" }, true},
		"an action":               {func(s *Settings) { s.DNSLists[0].Entries[0].Action = DNSPermit }, true},
		"an entry turned off":     {func(s *Settings) { s.DNSLists[0].Entries[1].Enabled = false }, true},
		"the order":               {func(s *Settings) { slices.Reverse(s.DNSLists) }, true},
	} {
		if (revision(DNSForward, c.change) != was) != c.follows {
			t.Errorf("%s: the revision follows it is %v", what, !c.follows)
		}
	}
}

// A feed that only an entry that is off names is in no list, so its text starts no Update.
func TestDNSRevisionOfEntryOff(t *testing.T) {
	revision := func(text string) uint64 {
		s, err := Read(json.RawMessage(namesDeclaration))
		if err != nil {
			t.Fatal(err)
		}
		s.DNSLists[0].Entries[0].Enabled, s.DNSFeeds[0].Text = false, text
		content, _ := s.File(nil, DNSForward)
		f, err := ReadFile([]byte(content))
		if err != nil || f.IPLists {
			t.Fatalf("%+v %v", f, err)
		}
		return f.Revision
	}
	if revision("a.example") != revision("b.example") {
		t.Error("the revision follows the feed of an entry that is off")
	}
}

func TestDNSPaths(t *testing.T) {
	s, err := Read(json.RawMessage(namesDeclaration))
	if err != nil {
		t.Fatal(err)
	}
	const p = "/pfblockerng"
	for field, want := range map[string]string{
		"feeds/dnsbl.groups[1].name":              p + "/dnsLists/1/name",
		"feeds/dnsbl.groups[0].entries[2].action": p + "/dnsLists/0/entries/2/action",
		"feeds/dnsbl.feeds[1].text":               p + "/dnsFeeds/1/text",
		"feeds/dnsbl.feeds[1].content":            p + "/dnsFeeds/1/content",
		"feeds/dnsbl.feeds[1].mirrors[2].url":     p + "/dnsFeeds/1/mirrors/2",
		"feeds/dnsbl.feeds[6].text":               p,
		"feeds/dnsbl.groups[3].name":              p,
	} {
		if got := s.path(field); got != want {
			t.Errorf("%s: %s, not %s", field, got, want)
		}
	}
	s.DNSFeeds[5].Headers = []Header{{Name: "X-A"}, {Name: "Host"}}
	if got := s.header(p+"/dnsFeeds/5/credential", "reserved_header", "Host"); got != p+"/dnsFeeds/5/headers/1/name" {
		t.Errorf("a refused header: %s", got)
	}
}

// Each thing that Core alone refuses of a DNS list, as Core says it.
func TestCheckDNSCodes(t *testing.T) {
	c, _ := fake(t, `echo '{"fieldErrors":[{"field":"feeds/dnsbl.feeds[0].text","message":"x","code":"typed_line","params":{"line":2,"value":"no such"}},
		{"field":"feeds/dnsbl.feeds[1].text","message":"x","code":"typed_regex","params":{"line":1,"detail":"missing )"}},
		{"field":"feeds/dnsbl.groups[0].entries[1].action","message":"x","code":"no_aaaa_source"},
		{"field":"feeds/dnsbl.feeds[4].text","message":"x","code":"no_aaaa_line","params":{"line":3,"value":"*.x.example"}}]}'; exit 1`)
	r, err := c.Check(t.Context(), json.RawMessage(namesDeclaration), nil)
	if err != nil || r == nil {
		t.Fatal(r, err)
	}
	want := []Problem{
		{"/pfblockerng/dnsFeeds/0/text", msg.New(typedDNSLine).With(map[string]any{"line": 2, "value": "no such"})},
		{"/pfblockerng/dnsFeeds/1/text", msg.New(typedRegex).With(map[string]any{"line": 1, "detail": "missing )"})},
		{"/pfblockerng/dnsLists/0/entries/1/action", msg.New(typedNoAAAA)},
		{"/pfblockerng/dnsFeeds/4/text", msg.New(typedNoAAAALine).With(map[string]any{"line": 3, "value": "*.x.example"})},
	}
	if !reflect.DeepEqual(r.Problems, want) {
		t.Errorf("%+v", r.Problems)
	}
}

// The Core named by PFB_CORE takes the DNS lists, makes them in an Update, and refuses what the declaration's check leaves to it.
func TestRealCoreDNSLists(t *testing.T) {
	program := os.Getenv("PFB_CORE")
	if program == "" {
		t.Skip("PFB_CORE names no Core")
	}
	c := Checker{Program: program, File: "/nowhere/settings.json"}
	// Core makes a combined list also while no IP list is on.
	r, err := c.Check(t.Context(), json.RawMessage(namesDeclaration), nil)
	if err != nil || len(r.Problems) != 0 || !slices.Equal(r.Sets, []Set{{"pfB_Deny_Aggregated_v4", 4, "combined:deny"}, {"pfB_Deny_Aggregated_v6", 6, "combined:deny"}}) {
		t.Fatalf("%+v %v", r, err)
	}
	s, err := Read(json.RawMessage(namesDeclaration))
	if err != nil {
		t.Fatal(err)
	}
	core := updatedCore(t, program, s, nil)
	if failures, err := core.Failures(t.Context()); err != nil || len(failures) != 0 {
		t.Errorf("%+v %v", failures, err)
	}
	// What pfB-DNS blocks by, which Core makes only when it answers DNS and a DNS list is on.
	for _, feed := range []string{"Ads", "Patterns", "Zones", "Allowed", "Four"} {
		if made, err := filepath.Glob(filepath.Join(filepath.Dir(core.Socket), "resources", "dnsbl~feed-"+feed+"*")); err != nil || len(made) == 0 {
			t.Errorf("the feed %s was not made: %v", feed, err)
		}
	}
	for _, wrong := range []struct {
		from, to, path string
		key            msg.Key
	}{
		{`ads.example\n"},`, `ads.example\nno such\n"},`, "/dnsFeeds/0/text", typedDNSLine},
		{`"^track[0-9]+\\.\n"`, `"track("`, "/dnsFeeds/1/text", typedRegex},
		{`v4only.example`, `||v4only.example^`, "/dnsFeeds/4/text", typedNoAAAALine},
		{dnsEntry(2, DNSDeny), dnsEntry(2, DNSNoAAAA), "/dnsLists/0/entries/1/action", typedNoAAAA},
		{`"name":"Ads","kind"`, `"name":"Ads","script":"dnsbl_pre_none.star","kind"`, "/dnsFeeds/0/script", scriptMissing},
	} {
		changed := strings.Replace(namesDeclaration, wrong.from, wrong.to, 1)
		if changed == namesDeclaration {
			t.Fatalf("%s is not there", wrong.from)
		}
		r, err := c.Check(t.Context(), json.RawMessage(changed), nil)
		if err != nil || r == nil || len(r.Problems) != 1 || r.Problems[0].Path != "/pfblockerng"+wrong.path || r.Problems[0].Message.Key != wrong.key {
			t.Errorf("%s: %+v %v", wrong.key, r, err)
		}
	}
}

// The credentials and scripts of a feed of a DNS list are Core's as those of an IP list's are, and an Update follows them.
func TestDNSFeedCredentialsAndScripts(t *testing.T) {
	const d = `{"pfblockerng":{"dnsFeeds":[{"id":"1","name":"a","kind":"download","source":"https://x.example/{key}","state":"enabled","credential":"fcr_1","script":"lsc_1"}],
		"dnsLists":[{"id":"dnl_1","name":"A","enabled":true,"entries":[{"kind":"feed","ref":"1","enabled":true,"action":"deny"}]}],
		"credentials":[{"id":"fcr_1","name":"mine","secrets":{"key":{"secret":"k","version":"1"}}}],
		"scripts":[{"id":"lsc_1","name":"dnsbl_pre_mine.star","content":"first"}]}}`
	file := func(d string) (*Settings, uint64) {
		s, err := Read(json.RawMessage(d))
		if err != nil {
			t.Fatal(err)
		}
		content, _ := s.File(nil, DNSForward)
		f, err := ReadFile([]byte(content))
		if err != nil {
			t.Fatal(err)
		}
		return s, f.Revision
	}
	s, was := file(d)
	doc := s.document(func(string) string { return "" }, DNSForward)
	if f := doc["feeds/dnsbl"]["feeds"].([]any)[0].(map[string]any); f["credential"] != "mine" || f["preScript"] != "dnsbl_pre_mine.star" {
		t.Errorf("%v", f)
	}
	if len(doc["credentials"]["sets"].([]any)) != 1 || len(s.Refs()) != 1 {
		t.Errorf("%v %v", doc["credentials"], s.Refs())
	}
	for _, change := range [][2]string{{`"first"`, `"second"`}, {`"version":"1"`, `"version":"2"`}} {
		if _, now := file(strings.Replace(d, change[0], change[1], 1)); now == was {
			t.Errorf("the revision does not follow %s", change[0])
		}
	}
}

// What failed of TOP1M is one failure, and none once TOP1M is off.
func TestTop1MFailures(t *testing.T) {
	s := read(t)
	s.DNSLists = []DNSList{{Enabled: true}}
	failures := []Failure{{"dnsbl/top1m", 1, msg.New(failedTop1M)}, {"extra/top1m", 1, msg.New(failedTop1MStatus)}}
	yes, no := true, false
	for name, c := range map[string]struct {
		settings bool
		policies []Policy
		want     int
	}{
		"on": {true, nil, 1}, "off": {false, nil, 0}, "on in a policy": {false, []Policy{{Enabled: true, Top1M: &yes}}, 1},
		"in no policy that is on": {false, []Policy{{Top1M: &yes}, {Enabled: true, Top1M: &no}, {Enabled: true}}, 0},
	} {
		s.DNSSettings.Top1M, s.Policies = c.settings, c.policies
		if failed := s.Failed(failures); len(failed) != c.want || c.want == 1 && failed[0].Reason.Key != failedTop1MStatus {
			t.Errorf("%s: %+v", name, failed)
		}
	}
}

// What failed of the DNS lists is not shown once none is on and no setting blocks by itself.
func TestDNSFailuresOfWhatWasOn(t *testing.T) {
	s := read(t)
	if failed := s.Failed([]Failure{{"dnsbl/snapshot", 1, msg.New(failedDNSLists)}, {"extra/top1m", 1, msg.New(failedTop1M)}, {"feed/dnsbl:" + feedID(1), 1, msg.New(failedOther)}}); len(failed) != 0 {
		t.Errorf("%+v", failed)
	}
	// A setting that blocks by itself has the lists made too.
	s.DNSSettings.SafeSearch = true
	if failed := s.Failed([]Failure{{"dnsbl/snapshot", 1, msg.New(failedDNSLists)}}); len(failed) != 1 || failed[0].Family != StatusFamilyDNS {
		t.Errorf("%+v", failed)
	}
}

// Each DNS setting that blocks by itself has Core run, and no other one does.
func TestDNSSettingsThatBlock(t *testing.T) {
	c, _ := fake(t, "echo '{}'")
	for fields, blocks := range map[string]bool{`"tldAllow":true`: true, `"idn":"confusable"`: true, `"safeSearch":true`: true, `"youtube":"moderate"`: true, `"blockDoh":true`: true, `"top1m":true`: false} {
		// The last of two fields with one name counts.
		d := json.RawMessage(`{"pfblockerng":{"dnsSettings":{"idn":"off","youtube":"off",` + fields + `}}}`)
		s, err := Read(d)
		if err != nil || (s != nil) != blocks {
			t.Errorf("%s: %v %v", fields, s, err)
		}
		// Whatever reads the settings has a report to go with them.
		if r, err := c.Check(t.Context(), d, nil); err != nil || (r != nil) != blocks {
			t.Errorf("%s: %v %v", fields, r, err)
		}
	}
	s := read(t)
	s.DNSSettings.IDN, s.DNSSettings.YouTube, s.DNSSettings.DoHServers = "confusable", "moderate", []string{"dns.google", "dns.quad9.net"}
	doc := s.document(func(string) string { return "" }, DNSForward)
	if doc["dns"]["idnMode"] != "confusable" || doc["policy/dnsbl"]["safeSearchYoutube"] != "Moderate" ||
		!reflect.DeepEqual(doc["policy/dnsbl"]["safeSearchDohList"], items("host", []string{"=dns.google", "=dns.quad9.net"})) {
		t.Errorf("%v %v", doc["dns"]["idnMode"], doc["policy/dnsbl"])
	}
}

// An IP list counts as on by its own switch, in either family, whatever the DNS lists are.
func TestReadFileIPLists(t *testing.T) {
	for _, family := range []string{"ipv4", "ipv6"} {
		for _, on := range []bool{true, false} {
			s := read(t)
			s.DNSSettings.SafeSearch = true
			s.IPLists = []IPList{{Name: "A", Family: family, Action: "deny", Enabled: on}}
			content, _ := s.File(nil, DNSForward)
			if f, err := ReadFile([]byte(content)); err != nil || f.IPLists != on || !f.Lists {
				t.Errorf("%s, on is %v: %+v %v", family, on, f, err)
			}
		}
	}
}

// settingsDeclaration has each DNS setting that blocks by itself, no list, and each other one away from Core's default.
const settingsDeclaration = `{"dns":{"localDomain":"home.lan"},"pfblockerng":{"dnsSettings":{"response":"nxdomain","wildcard":true,"wildcardExclusions":["co.example"],
	"tldAllow":true,"tlds":["org","com"],"top1m":false,"top1mSource":"majestic","top1mCount":50,"top1mTlds":["net"],"idn":"all","idnMalicious":false,"idnSuspicious":true,
	"cnameValidation":true,"safeSearch":true,"youtube":"strict","blockDoh":true,"parsing":"lenient","shortRegex":true,"sharedSuffixes":false,"allowSharedSuffixes":true,
	"feedsAtPublicSuffixes":"apex","feedsAtSharedSuffixes":"ignore","categories":"weekly"}}}`

func TestDNSSettingsDocument(t *testing.T) {
	s, err := Read(json.RawMessage(settingsDeclaration))
	if err != nil || s == nil {
		t.Fatal("settings that block by themselves need no list", err)
	}
	s.DNSSettings.Top1M = true
	s.DNSLists = []DNSList{{Name: "Own", Response: "nodata", Top1M: true}, {Name: "As_set"}}
	doc := s.document(func(string) string { return "" }, DNSForward)
	tlds := func(names ...string) []any { return items("tld", names) }
	for projection, fields := range map[string]map[string]any{
		"dns": {"tldWildcard": true, "pslIncludePrivate": false, "pslAllowPrivate": true, "pslFeedPrivatePolicy": "ignore", "pslFeedIcannPolicy": "apex",
			"idnMode": "on", "idnBlockMalicious": false, "idnEscalateSuspicious": true, "cnameValidation": true, "regexCap": true},
		"policy/dnsbl": {"enabled": true, "blockResponse": "nxdomain", "tldExclusions": items("domain", []string{"co.example"}), "tldAllow": true,
			"tldAllowGtld": tlds("arpa", "com", "lan", "org"), "top1m": true, "top1mCount": 50, "top1mInclusions": tlds("net"),
			"safeSearch": true, "safeSearchYoutube": "Strict", "safeSearchDoh": true, "safeSearchDohList": items("host", []string{"*"})},
		"ingest": {"dnsblParseMode": "lenient"},
		"extras": {"top1mProvider": "majestic"},
	} {
		for name, want := range fields {
			if got := doc[projection][name]; !reflect.DeepEqual(got, want) {
				t.Errorf("%s.%s: %v, not %v", projection, name, got, want)
			}
		}
	}
	for i, want := range []map[string]any{{"blockResponse": "nodata", "top1mFilter": true}, {"blockResponse": "nxdomain", "top1mFilter": false}} {
		if g := doc["policy/dnsbl"]["groups"].([]any)[i].(map[string]any); g["blockResponse"] != want["blockResponse"] || g["top1mFilter"] != want["top1mFilter"] {
			t.Errorf("list %d: %v", i, g)
		}
	}
	content, _ := s.File(nil, DNSForward)
	if f, err := ReadFile([]byte(content)); err != nil || !f.Lists || f.IPLists {
		t.Errorf("%+v %v", f, err)
	}
}

// The Core named by PFB_CORE refuses a long expression of a Custom List only while the settings limit their length.
func TestRealCoreRegexLength(t *testing.T) {
	program := os.Getenv("PFB_CORE")
	if program == "" {
		t.Skip("PFB_CORE names no Core")
	}
	feed := `"pfblockerng":{"dnsFeeds":[{"id":"` + feedID(1) + `","name":"Long","kind":"custom","content":"regex","text":"\n` + strings.Repeat("a", 201) + `"}],`
	declaration := strings.Replace(settingsDeclaration, `"pfblockerng":{`, feed, 1)
	for limit, want := range map[string][]Problem{`"shortRegex":true`: {{"/pfblockerng/dnsFeeds/0/text", msg.New(typedRegexLong).With(map[string]any{"line": 2, "max": 200})}}, `"shortRegex":false`: nil} {
		r, err := Checker{Program: program, File: "/nowhere/settings.json"}.Check(t.Context(), json.RawMessage(strings.Replace(declaration, `"shortRegex":true`, limit, 1)), nil)
		if err != nil || !reflect.DeepEqual(r.Problems, want) {
			t.Errorf("%s: %+v %v", limit, r, err)
		}
	}
}

// The Core named by PFB_CORE takes the settings, and with no list on makes what they say: the search sites, and every DNS over
// HTTPS server that it knows, or the ones named.
func TestRealCoreDNSSettings(t *testing.T) {
	program := os.Getenv("PFB_CORE")
	if program == "" {
		t.Skip("PFB_CORE names no Core")
	}
	for _, c := range []struct {
		servers string
		others  bool
	}{{``, true}, {`"dohServers":["cloudflare-dns.com"],`, false}} {
		declaration := strings.Replace(settingsDeclaration, `"parsing"`, c.servers+`"parsing"`, 1)
		r, err := Checker{Program: program, File: "/nowhere/settings.json"}.Check(t.Context(), json.RawMessage(declaration), nil)
		if err != nil || r == nil || len(r.Problems) != 0 {
			t.Fatalf("%+v %v", r, err)
		}
		s, err := Read(json.RawMessage(declaration))
		if err != nil {
			t.Fatal(err)
		}
		core := updatedCore(t, program, s, nil)
		if failures, err := core.Failures(t.Context()); err != nil || len(failures) != 0 {
			t.Errorf("%+v %v", failures, err)
		}
		var made string
		files, _ := filepath.Glob(filepath.Join(filepath.Dir(core.Socket), "resources", "dnsbl~safesearch*"))
		for _, file := range files {
			b, err := os.ReadFile(file)
			if err != nil {
				t.Fatal(err)
			}
			made += string(b)
		}
		if !strings.Contains(made, `"www.google.com"`) || !strings.Contains(made, `"cloudflare-dns.com"`) ||
			strings.Contains(made, `"security.cloudflare-dns.com"`) != c.others || strings.Contains(made, `"dns.google"`) != c.others {
			t.Errorf("with %q, Core made %d files: %.600s", c.servers, len(files), made)
		}
	}
}

// categoriesDeclaration has categories in a list that is on, one of them switched off there, and in one that is off.
const categoriesDeclaration = `{"pfblockerng":{"dnsSettings":{"response":"null","top1mSource":"tranco","top1mCount":1000,"idn":"off","youtube":"off","parsing":"ports",
	"feedsAtPublicSuffixes":"honor","feedsAtSharedSuffixes":"honor","categories":"weekly"},"dnsLists":[
	{"id":"dnl_1","name":"Adults","enabled":true,"entries":[{"kind":"category","ref":"ut1/mixed_adult","enabled":true,"action":"deny"},
		{"kind":"category","ref":"ut1/gone","enabled":true,"action":"deny"},{"kind":"category","ref":"ut1/games","enabled":false,"action":"deny"}]},
	{"id":"dnl_2","name":"Off","entries":[{"kind":"category","ref":"ut1/press","enabled":true,"action":"deny"}]}]}}`

// Core gets the archive of the categories only while a list that is on uses one.
func TestCategories(t *testing.T) {
	s, err := Read(json.RawMessage(categoriesDeclaration))
	if err != nil {
		t.Fatal(err)
	}
	for on, frequency := range map[bool]string{true: "Weekly", false: "Never"} {
		s.DNSLists[0].Enabled = on
		schedule := s.document(func(string) string { return "" }, DNSForward)["schedule"]
		providers := []any{}
		if on {
			providers = append(providers, map[string]any{"id": "ut1", "title": "UT1", "feed": "https://dsi.ut-capitole.fr/blacklists/download/blacklists.tar.gz", "selected": true, "username": "", "password": ""})
		}
		if !reflect.DeepEqual(schedule["categoryProviders"], providers) || schedule["categoryUpdates"] != on || schedule["categoryFrequency"] != frequency {
			t.Errorf("%v: %v", on, schedule)
		}
	}
	// A feed is no category, and without DNS settings the archive is downloaded every day.
	for kind, frequency := range map[string]string{"feed": "Never", "category": "EveryDay"} {
		fresh, err := Read(json.RawMessage(`{"pfblockerng":{"dnsLists":[{"id":"dnl_1","name":"One","enabled":true,"entries":[{"kind":"` + kind + `","ref":"ut1/adult","enabled":true,"action":"deny"}]}]}}`))
		if err != nil {
			t.Fatal(err)
		}
		if schedule := fresh.document(func(string) string { return "" }, DNSForward)["schedule"]; schedule["categoryFrequency"] != frequency {
			t.Errorf("%s: %v", kind, schedule)
		}
	}
	// The categories that failed alike are one failure, and nothing is said of those that no list uses.
	s.DNSLists[0].Enabled = true
	failures := []Failure{{"feed/dnsbl:category-ut1-mixed_adult", 2, msg.New(failedCategoryNone)}, {"feed/dnsbl:category-ut1-gone", 1, msg.New(failedCategoryNone)},
		{"feed/dnsbl:category-ut1-games", 1, msg.New(failedCategoryNone)}, {"feed/dnsbl:category-ut1-press", 1, msg.New(failedCategoryNone)}, {"extra/blacklist/ut1", 3, msg.New(failedCategories)}}
	want := []ListFailure{{Kind: FailedCategory, Family: StatusFamilyDNS, Refs: []string{"ut1/mixed_adult", "ut1/gone"}, Since: 1, Reason: msg.New(failedCategoryNone).With(map[string]any{"count": 2})},
		{Kind: FailedShared, Family: StatusFamilyDNS, Since: 3, Reason: msg.New(failedCategories)}}
	if failed := s.Failed(failures); !reflect.DeepEqual(failed, want) {
		t.Errorf("%+v", failed)
	}
	// The download of before, while the lists block by a setting alone.
	s.DNSLists, s.DNSSettings.TLDAllow = nil, true
	if failed := s.Failed(failures); len(failed) != 0 {
		t.Errorf("%+v", failed)
	}
}

// The Core named by PFB_CORE blocks the names of a category that its provider has, says which one it does not have, and refuses No AAAA
// for one.
func TestRealCoreCategories(t *testing.T) {
	program := os.Getenv("PFB_CORE")
	if program == "" {
		t.Skip("PFB_CORE names no Core")
	}
	c := Checker{Program: program, File: "/nowhere/settings.json"}
	if r, err := c.Check(t.Context(), json.RawMessage(categoriesDeclaration), nil); err != nil || len(r.Problems) != 0 {
		t.Fatalf("%+v %v", r, err)
	}
	r, err := c.Check(t.Context(), json.RawMessage(strings.Replace(categoriesDeclaration, `"deny"`, `"noAaaa"`, 1)), nil)
	if err != nil || len(r.Problems) != 1 || r.Problems[0].Path != "/pfblockerng/dnsLists/0/entries/0/action" || r.Problems[0].Message.Key != typedNoAAAA {
		t.Errorf("%+v %v", r, err)
	}
	s, err := Read(json.RawMessage(categoriesDeclaration))
	if err != nil {
		t.Fatal(err)
	}
	s.DNSSettings.Categories = "never" // an Update that Core starts by itself meanwhile would get the real archive
	core := updatedCore(t, program, s, map[string]string{"ut1/mixed_adult": "adult.example\n"})
	failures, err := core.Failures(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if failed := s.Failed(failures); len(failed) != 1 || !slices.Equal(failed[0].Refs, []string{"ut1/gone"}) || failed[0].Reason.Key != failedCategoryNone {
		t.Errorf("%+v", failed)
	}
	made, _ := filepath.Glob(filepath.Join(filepath.Dir(core.Socket), "resources", "dnsbl~feed-UT1_mixed_adult*"))
	if len(made) != 1 {
		t.Fatalf("the category was made as %v", made)
	}
	if names, err := os.ReadFile(made[0]); err != nil || !strings.Contains(string(names), "adult.example") {
		t.Errorf("%s %v", names, err)
	}
}

// cloudflareDeclaration has the source of TOP1M that needs a token.
var cloudflareDeclaration = strings.Replace(settingsDeclaration, `"top1mSource":"majestic"`, `"top1mSource":"cloudflare","cloudflareToken":{"secret":"cf"}`, 1)

// Core gets the token of Cloudflare, which the content that may be shown hides.
func TestCloudflareToken(t *testing.T) {
	s, err := Read(json.RawMessage(cloudflareDeclaration))
	if err != nil {
		t.Fatal(err)
	}
	if ref := s.Refs()["/pfblockerng/dnsSettings/cloudflareToken"]; ref.Secret != "cf" {
		t.Errorf("%+v", s.Refs())
	}
	content, shown := s.File(map[string]secret.SecretValue{"cf": "radar-token"}, DNSForward)
	if !strings.Contains(content, `"top1mToken": "radar-token"`) || !strings.Contains(content, `"top1mProvider": "cloudflare"`) || strings.Contains(shown, "radar-token") {
		t.Errorf("%s", shown)
	}
}

// The Core named by PFB_CORE takes the token, and refuses one with an invisible character at its field.
func TestRealCoreCloudflareToken(t *testing.T) {
	program := os.Getenv("PFB_CORE")
	if program == "" {
		t.Skip("PFB_CORE names no Core")
	}
	declaration := json.RawMessage(cloudflareDeclaration)
	for token, want := range map[secret.SecretValue][]Problem{"radar-token": nil, "a\u200bb": {{"/pfblockerng/dnsSettings/cloudflareToken", msg.New(characters)}}} {
		r, err := Checker{Program: program, File: "/nowhere/settings.json"}.Check(t.Context(), declaration, map[string]secret.SecretValue{"cf": token})
		if err != nil || !reflect.DeepEqual(r.Problems, want) {
			t.Errorf("%q: %+v %v", string(token), r, err)
		}
	}
}

// The Core named by PFB_CORE marks the lines of a Custom List that its save refuses, by the saved lists that hold it, and no other.
func TestRealCoreLines(t *testing.T) {
	program := os.Getenv("PFB_CORE")
	if program == "" {
		t.Skip("PFB_CORE names no Core")
	}
	const id, other = "00000000-0000-4000-8000-000000000011", "00000000-0000-4000-8000-000000000012"
	saved := json.RawMessage(`{"pfblockerng":{"dnsSettings":{"response":"null","top1mSource":"tranco","top1mCount":1000,"idn":"off","youtube":"off","parsing":"ports","shortRegex":true,
		"feedsAtPublicSuffixes":"honor","feedsAtSharedSuffixes":"honor","categories":"daily"},
		"ipLists":[{"id":"ipl_deny","name":"Block","enabled":true,"family":"ipv4","action":"deny","inbound":{},"entries":[{"kind":"country","ref":"BR","enabled":true}]},
			{"id":"ipl_exempt","name":"Open","enabled":true,"family":"ipv4","action":"exempt","entries":[]}],
		"dnsLists":[{"id":"dnl_deny","name":"Names","enabled":true,"entries":[{"kind":"feed","ref":"` + other + `","enabled":true,"action":"noAaaa"}]},
			{"id":"dnl_mixed","name":"Mixed","enabled":true,"entries":[{"kind":"feed","ref":"` + id + `","enabled":true,"action":"noAaaa"}]}]}}`)
	long := "^" + strings.Repeat("a", 201)
	for name, c := range map[string]struct {
		family, content, text string
		lists                 []string
		want                  map[int]msg.Key
	}{
		"addresses":                {"ipv4", "", "# mine\n192.0.2.1\n\nno such\n192.0.2.0/24 # net\n2001:db8::1\nhost.example", []string{"ipl_deny"}, map[int]msg.Key{4: typedLine, 6: typedOtherFamily}},
		"a wide network":           {"ipv4", "", "0.0.0.0/1", []string{"ipl_deny"}, map[int]msg.Key{}},
		"a wide network, exempt":   {"ipv4", "", "0.0.0.0/1", []string{"ipl_exempt"}, map[int]msg.Key{1: typedExemptSize}},
		"in no list":               {"ipv6", "", "2001:db8::/32\nno such", nil, map[int]msg.Key{2: typedLine}},
		"a list of another family": {"ipv6", "", "::/1", []string{"ipl_exempt"}, map[int]msg.Key{}},
		"a mixed list of names": {"dns", "domains", "example.com\n.example.net\n||ads.example^\n@@||ok.example^$important\n/^ads[0-9]+\\./\n# note\nno such name", []string{"dnl_deny"},
			map[int]msg.Key{7: typedDNSLine}},
		"a rule where No AAAA stands": {"dns", "domains", "example.com\n||*.ads.example^", []string{"dnl_mixed"}, map[int]msg.Key{2: typedNoAAAALine}},
		"regular expressions":         {"dns", "regex", "^ads[0-9]+\\.\n(\n" + long, nil, map[int]msg.Key{2: typedRegex, 3: typedRegexLong}},
		"top-level domains":           {"dns", "tlds", "zip\na b", nil, map[int]msg.Key{2: typedDNSLine}},
		"nothing":                     {"dns", "domains", "", nil, map[int]msg.Key{}},
	} {
		t.Run(name, func(t *testing.T) {
			feed, ok := CustomSource(id, c.family, c.content, c.text)
			if !ok {
				t.Fatal("no Custom Source")
			}
			lines, err := Checker{Program: program, File: "/nowhere/settings.json"}.Lines(t.Context(), saved, feed, c.lists)
			got := map[int]msg.Key{}
			for _, l := range lines {
				got[l.Line] = l.Reason.Key
			}
			if err != nil || !maps.Equal(got, c.want) {
				t.Errorf("%v %v, not %v", got, err, c.want)
			}
		})
	}
}

// A text in force that did not change is no longer refused, as in a save: an older Core took it.
func TestRealCoreLinesInForce(t *testing.T) {
	program := os.Getenv("PFB_CORE")
	if program == "" {
		t.Skip("PFB_CORE names no Core")
	}
	const id, text = "00000000-0000-4000-8000-000000000011", "example.com\nno such name"
	s, err := Read(json.RawMessage(`{"pfblockerng":{"dnsFeeds":[{"id":"` + id + `","name":"Mine","kind":"custom","content":"domains","text":` + strconv.Quote(text) + `}],
		"dnsLists":[{"id":"dnl_1","name":"Names","enabled":true,"entries":[{"kind":"feed","ref":"` + id + `","enabled":true,"action":"deny"}]}]}}`))
	if err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(t.TempDir(), "settings.json")
	content, _ := s.File(nil, DNSOff)
	if err := os.WriteFile(file, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	for in, want := range map[string]int{text: 0, text + " more": 1} {
		feed, _ := CustomSource(id, "dns", "domains", in)
		lines, err := Checker{Program: program, File: file}.Lines(t.Context(), json.RawMessage("{}"), feed, nil)
		if err != nil || len(lines) != want {
			t.Errorf("%q: %+v %v", in, lines, err)
		}
	}
}
