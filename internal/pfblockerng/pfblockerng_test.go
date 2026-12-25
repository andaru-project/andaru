package pfblockerng

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/andaru-project/andaru/internal/msg"
	"github.com/andaru-project/andaru/internal/secret"
)

// declaration has each kind of list and feed, with a list in between that is of the other family.
const declaration = `{"links":[],"pfblockerng":{"ipLists":[
	{"id":"ipl_1","name":"Abuse","enabled":true,"family":"ipv4","action":"deny","inbound":{},"outbound":{"ports":["tcp/443"]},
	 "update":{"every":"daily","at":{"weekday":3,"hour":4,"minute":45}},"downloadFrom":"192.0.2.9",
	 "entries":"198.51.100.0/24\n","suppressionLimit":20,"countries":["BR","DE"],"feeds":[
		{"name":"basic","source":"https://x.example/{token}","format":"auto","state":"enabled","credential":"fcr_2","userField":"user","passwordField":"token"},
		{"name":"header","source":"https://y.example/a","format":"regex","state":"flex","script":"ip_pre_pfB_AWS_EU.star","credential":"fcr_2","headers":[{"name":"X-Key","value":"k {token}"}]},
		{"name":"ftp","source":"ftp://z.example/a","format":"auto","state":"hold","credential":"fcr_2","userField":"user","passwordField":"token"},
		{"name":"sync","source":"rsync://z.example/a","format":"rsync","state":"enabled"}]},
	{"id":"ipl_2","name":"Abuse","enabled":true,"family":"ipv6","action":"alias","update":{"every":"never"},"entries":"2001:db8::/32\n","countries":["BR","XK"]},
	{"id":"ipl_3","name":"Off","enabled":false,"family":"ipv4","action":"permit","inbound":{},"update":{"every":"12h","at":{"weekday":7,"hour":0,"minute":0}},"killStates":false,
	 "feeds":[{"name":"as","source":"AS64500","format":"asn","state":"enabled"}]}],
	"credentials":[{"id":"fcr_1","name":"unused","secrets":{"user":{"secret":"other"}}},
		{"id":"fcr_2","name":"used","secrets":{"user":{"secret":"fu","version":"3"},"token":{"secret":"ft","version":"4"}}}],
	"ipSettings":{"place":"ownFirst","combined":["deny"],"scheduledUpdates":true,"updateAt":{"weekday":1,"hour":2,"minute":15},
		"applyWindow":"01:00-05:00","maxFailures":3,"checkText":true,"blockPrivateHosts":true,"allowedHosts":["10.0.0.0/8"],
		"proxy":{"url":"http://p.example:3128","username":"u","password":{"secret":"pp"}},"ipinfoToken":{"secret":"it"},"maxmind":{"account":"123456","licenseKey":{"secret":"mk"}},
		"suppression":true,"suppressed":[{"address":"192.0.2.7","description":"office"},{"address":"2001:DB8::/48"},{"address":"2001:db8:1::5"},{"address":"10.1.2.3/8"}],
		"suppressionLimitV4":16,"suppressionLimitV6":48,"reputation":{"max":true,"maxLimit":5,"dMax":true,"dMaxLimit":10,"pMax":false,"pMaxLimit":50,"excludedCountries":["DE","NL"]},"killStates":true}}}`

var secrets = map[string]secret.SecretValue{"fu": "some/one", "ft": "s3cret-token", "pp": "proxy-pass", "it": "ipinfo-token", "mk": "maxmind_key", "other": "unused-value"}

func read(t *testing.T) *Settings {
	t.Helper()
	s, err := Read(json.RawMessage(declaration))
	if err != nil || s == nil {
		t.Fatal(s, err)
	}
	return s
}

func TestFileGolden(t *testing.T) {
	content, shown := read(t).File(secrets)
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
	if strings.Count(shown, "<redacted>") != 5 { // the two fields, the proxy's password, the token and the license key; ftp's two are escaped
		t.Errorf("%d redacted:\n%s", strings.Count(shown, "<redacted>"), shown)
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
		content, shown := s.File(secrets)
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
	for what, change := range map[string][2]string{"a secret's version": {`"ft","version":"4"`, `"ft","version":"5"`}, "another secret": {`"secret":"ft"`, `"secret":"other"`}, "an entry": {"198.51.100.0", "198.51.101.0"}} {
		if revision(strings.Replace(declaration, change[0], change[1], 1), secrets) == was {
			t.Errorf("the revision does not follow %s", what)
		}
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
	want := &IPSettings{Place: "listsFirst", ScheduledUpdates: true, UpdateAt: Slot{Weekday: 7}, BlockPrivateHosts: true, Suppression: true,
		SuppressionLimitV4: 8, SuppressionLimitV6: 32}
	if err != nil || !reflect.DeepEqual(s.IPSettings, want) {
		t.Fatalf("%+v %v", s, err)
	}
}

// Each switch of suppression and reputation reaches Core as it is set, off as well as on.
func TestSuppressionAndReputation(t *testing.T) {
	d := strings.Replace(declaration, `"suppression":true`, `"suppression":false`, 1)
	d = strings.Replace(d, `"max":true,"maxLimit":5,"dMax":true,"dMaxLimit":10,"pMax":false,"pMaxLimit":50,"excludedCountries":["DE","NL"]},"killStates":true`,
		`"max":false,"maxLimit":5,"dMax":false,"dMaxLimit":10,"pMax":true,"pMaxLimit":20},"killStates":false`, 1)
	s, err := Read(json.RawMessage(d))
	if err != nil {
		t.Fatal(err)
	}
	content, _ := s.File(nil)
	var out struct {
		Projections struct {
			Ingest struct{ Values map[string]any }
			IP     struct{ Values map[string]any } `json:"policy/ip"`
		}
	}
	if err := json.Unmarshal([]byte(content), &out); err != nil {
		t.Fatal(err)
	}
	if v := out.Projections.Ingest.Values; v["suppression"] != false {
		t.Errorf("ingest: %v", v)
	}
	if v := out.Projections.IP.Values; v["max"] != false || v["dMax"] != false || !reflect.DeepEqual(v["countryWhitelist"], []any{}) || v["pMax"] != true || v["pMaxLimit"] != 20.0 || v["killStates"] != false {
		t.Errorf("policy/ip: %v", v)
	}
}

// Another format or source of a feed needs another download. A list that is off has nothing to download.
func TestSources(t *testing.T) {
	sources := func(list, feed string) map[string]string {
		s, err := section(json.RawMessage(`{"pfblockerng":{"ipLists":[{"enabled":` + list + `,"family":"ipv6","feeds":[{"name":"a",` + feed + `}]}]}}`))
		if err != nil {
			t.Fatal(err)
		}
		return s.Sources()
	}
	was := sources("true", `"format":"auto","source":"x"`)["ipv6:a_v6"]
	if was == "" || sources("true", `"format":"auto","source":"x","state":"hold"`)["ipv6:a_v6"] != was {
		t.Error("the same source reads as another one")
	}
	for _, feed := range []string{`"format":"regex","source":"x"`, `"format":"auto","source":"y"`} {
		if sources("true", feed)["ipv6:a_v6"] == was {
			t.Errorf("%s reads as the same source", feed)
		}
	}
	// A header may choose what the server answers: its name and its value are part of the source.
	headed := sources("true", `"format":"auto","source":"x","headers":[{"name":"Accept","value":"text/plain"}]`)["ipv6:a_v6"]
	for _, headers := range []string{`[]`, `[{"name":"Accept","value":"text/csv"}]`, `[{"name":"Range","value":"text/plain"}]`,
		`[{"name":"Accept","value":"text/plain"},{"name":"X","value":"y"}]`, `[{"name":"Accept text/plain","value":""}]`} {
		if sources("true", `"format":"auto","source":"x","headers":`+headers)["ipv6:a_v6"] == headed {
			t.Errorf("headers %s read as the same source", headers)
		}
	}
	// A country comes from the country data, whatever changes in the settings.
	s, err := section(json.RawMessage(`{"pfblockerng":{"ipLists":[{"name":"L","enabled":true,"family":"ipv4","countries":["DE"]}]}}`))
	if err != nil || len(s.Sources()) != 0 {
		t.Errorf("a country has a source to download again: %v %v", s.Sources(), err)
	}
	if len(sources("false", `"source":"x"`)) != 0 || len(sources("true", `"source":"x","state":"disabled"`)) != 0 {
		t.Error("a list or a feed that is off has sources")
	}
}

// A secret that is part of a feed's address or of a header may choose what it gets. One it only signs in with does not.
func TestSourcesOfCredentials(t *testing.T) {
	source := func(feed, version string) string {
		s, err := section(json.RawMessage(`{"pfblockerng":{"ipLists":[{"enabled":true,"family":"ipv4","feeds":[{"name":"a","credential":"crd_1",` + feed + `}]}],
			"credentials":[{"id":"crd_1","secrets":{"key":{"secret":"k","version":"` + version + `"},"user":{"secret":"u","version":"1"}}},
				{"id":"crd_2","secrets":{"key":{"secret":"other","version":"1"}}}]}}`))
		if err != nil {
			t.Fatal(err)
		}
		return s.Sources()["ipv4:a_v4"]
	}
	for feed, want := range map[string]bool{
		`"source":"https://x.example/{key}/list"`:                                             true,
		`"source":"https://x.example/","headers":[{"name":"X-Key","value":"v {key}"}]`:        true,
		`"source":"https://x.example/","userField":"user","passwordField":"key"`:              false,
		`"source":"https://x.example/{user}","headers":[{"name":"X-Key","value":"keys key"}]`: false,
	} {
		if got := source(feed, "1") != source(feed, "2"); got != want {
			t.Errorf("%s: another source %v", feed, got)
		}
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
		"feeds/ipv4.groups[1].name":                         p + "/ipLists/2/name",
		"feeds/ipv6.groups[0].customList":                   p + "/ipLists/1/entries",
		"feeds/ipv4.groups[0].feeds[2].url":                 p + "/ipLists/0/feeds/2/source",
		"feeds/ipv4.groups[0].feeds[1].headers[0].value":    p + "/ipLists/0/feeds/1/headers/0",
		"feeds/ipv4.groups[0].feeds":                        p + "/ipLists/0/feeds",
		"feeds/ipv4.groups[7].name":                         p,
		"feeds/ipv4.groups":                                 p,
		"schedule.groups[1].minute":                         p + "/ipLists/2/update/at",
		"schedule.minute":                                   p + "/ipSettings/updateAt/minute",
		"ingest.feedHostAllowlist[0].cidr":                  p + "/ipSettings/allowedHosts/0",
		"ingest.proxyUrl":                                   p + "/ipSettings/proxy/url",
		"extras.ipinfoToken":                                p + "/ipSettings/ipinfoToken",
		"credentials.sets[0].values[0].value":               p + "/credentials/1/secrets/token",
		"credentials.sets[4].values[0].value":               p,
		"policy/ip.dMax":                                    p + "/ipSettings/reputation/dMax",
		"policy/ip.dMaxLimit":                               p + "/ipSettings/reputation/dMaxLimit",
		"policy/ip.countryWhitelist[1].code":                p + "/ipSettings/reputation/excludedCountries/1",
		"extras.maxmindAccount":                             p + "/ipSettings/maxmind/account",
		"extras.maxmindKey":                                 p + "/ipSettings/maxmind/licenseKey",
		"feeds/ipv4.groups[0].feeds[4].url":                 p + "/ipLists/0/countries/0",
		"feeds/ipv4.groups[0].feeds[5].header":              p + "/ipLists/0/countries/1",
		"feeds/ipv4.groups[0].feeds[6].header":              p + "/ipLists/0/countries",
		"feeds/ipv6.groups[0].feeds[0]":                     p + "/ipLists/1/countries/0",
		"policy/ip.dedup":                                   p,
		"policy/ip.max":                                     p + "/ipSettings/reputation/max",
		"policy/ip.maxLimit":                                p + "/ipSettings/reputation/maxLimit",
		"policy/ip.killStates":                              p + "/ipSettings/killStates",
		"policy/ip.pMaxLimit":                               p + "/ipSettings/reputation/pMaxLimit",
		"ingest.suppressionCidrV6":                          p + "/ipSettings/suppressionLimitV6",
		"ingest.suppression":                                p + "/ipSettings/suppression",
		"ingest.suppressionCidrV4":                          p + "/ipSettings/suppressionLimitV4",
		"feeds/ipv4.groups[0].suppressionCidr":              p + "/ipLists/0/suppressionLimit",
		"feeds/ipv4.groups[1].statesRemoval":                p + "/ipLists/2/killStates",
		"something":                                         p,
		"":                                                  p,
		"feeds/ipv4.groups[99999999999999999999].feeds[0].": p,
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
		c.Program: "#!/bin/sh\nPATH=/usr/bin:/bin\necho \"$*\" >" + root + "/args\ncat \"$3\" >" + root + "/current\ncat >" + root + "/document\n" + script + "\n"} {
		if err := os.WriteFile(path, []byte(text), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	return c, root
}

const withScripts = `{"pfblockerng":{"ipLists":[{"id":"ipl_1","name":"Mine","enabled":true,"family":"ipv4","action":"alias","update":{"every":"daily"},
	"entries":"192.0.2.1","feeds":[{"name":"a","script":"lsc_1","source":"https://x.example/","format":"auto","state":"enabled","credential":"crd_1","userField":"key"}]}],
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
		content, _ := s.File(nil)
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
}

const withHooks = `{"pfblockerng":{"ipLists":[{"id":"ipl_1","name":"Mine","enabled":true,"family":"ipv4","action":"alias","update":{"every":"daily"},"entries":"192.0.2.1"}],
	"hooks":[{"id":"hok_2","name":"hook_post_b.star","description":"after","content":"def hook(ctx):\n    pass\n","timeout":60,"enabled":false},
		{"id":"hok_1","name":"hook_pre_a.star","content":"load('hook_post_b.star', b='hook')\n# this is not for a list\ndef hook(ctx):\n    http.get('https://x.example/')\n","timeout":5,"enabled":true}]}}`

// The hooks are rows of Core's document in their order, each at the point in time its name says. A hook changes nothing
// that an Update makes, so the revision, by which the engine tells whether the lists are made from the settings, does not
// follow them: Core reads the rows and the files at each Update.
func TestHooks(t *testing.T) {
	file := func(declaration string) (rows []map[string]any, revision uint64) {
		t.Helper()
		s, err := Read(json.RawMessage(declaration))
		if err != nil {
			t.Fatal(err)
		}
		content, _ := s.File(nil)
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
	r, err := c.Check(t.Context(), json.RawMessage(strings.Replace(withHooks, `"enabled":true,"family"`, `"enabled":false,"family"`, 1)), nil)
	if err != nil || len(r.Problems) != 1 || r.Problems[0].Path != "/pfblockerng/hooks/0/content" {
		t.Fatalf("%+v %v", r, err)
	}
}

// What Core or a script prints is kept up to a limit, and a secret that the limit cuts is not shown.
func TestCheckPrintsTooMuch(t *testing.T) {
	const fill = `i=0; while [ $i -lt 100 ]; do printf '%s' 0123456789012345678901234567890123456789; i=$((i+1)); done`
	c, _ := fake(t, `(`+fill+`; printf '%086d' 0; echo s3cret-token; `+fill+`) >&2; exit 3`)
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
	if args := given("args"); args != "--check-settings --current-settings /dev/fd/3\n" {
		t.Errorf("args %q", args)
	}
	if given("current") != "{}" || given("document") != encode(read(t).document(values(secrets))) {
		t.Error("another document was judged")
	}
	// The settings in force go in as the check takes them, whatever their size.
	content, _ := read(t).File(secrets)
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
	c, root := fake(t, `echo '{"fieldErrors":[{"field":"feeds/ipv4.groups[0].feeds[0].url","message":"no s3cret-token here","code":"from_the_future"},
		{"field":"feeds/ipv4.groups[0].feeds[1].credential","message":"x","code":"reserved_header","params":{"header":"s3cret-token"}},
		{"field":"feeds/ipv4.groups[0].feeds[1].credential","message":"without its param","code":"repeated_header"},
		{"field":"feeds/ipv4.groups[0].feeds[2].url","message":"must match","code":"pattern_mismatch","params":{"pattern":"x"}},
		{"field":"feeds/ipv4.groups[0].feeds[2].header","message":"x","code":"reserved_value","params":{"value":"x"}},
		{"field":"feeds/ipv4.groups[0].feeds[3].preScript","message":"x","code":"pattern_mismatch","params":{"pattern":"x"}},
		{"field":"extras.maxmindKey","message":"must match","code":"pattern_mismatch","params":{"pattern":"x"}},
		{"field":"extras.ipinfoToken","message":"\"ipinfo-token\" is reserved","code":"reserved_value","params":{"value":"ipinfo-token"}}],"faults":["broken"],"sets":[]}'; exit 1`)
	if err := os.WriteFile(filepath.Join(root, "share/feeds.bundle"), []byte("signature\n{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	r, err := c.Check(t.Context(), json.RawMessage(declaration), secrets)
	if err != nil || len(r.Problems) != 10 || len(r.Sets) != 0 {
		t.Fatalf("%+v %v", r, err)
	}
	for i, want := range []struct {
		path string
		key  msg.Key
	}{{"/pfblockerng/ipLists/0/feeds/0/source", refused}, {"/pfblockerng/ipLists/0/feeds/1/credential", headerReserved}, {"/pfblockerng/ipLists/0/feeds/1/credential", refused},
		{"/pfblockerng/ipLists/0/feeds/2/source", characters}, {"/pfblockerng/ipLists/0/feeds/2/name", nameReserved}, {"/pfblockerng/ipLists/0/feeds/3/script", characters}, {"/pfblockerng/ipSettings/maxmind/licenseKey", licenseKey}, {"/pfblockerng/ipSettings/ipinfoToken", refused}, {"/pfblockerng", refused}, {"/pfblockerng/ipLists/0/feeds/1/script", scriptMissing}} {
		if p := r.Problems[i]; p.Path != want.path || p.Message.Key != want.key {
			t.Errorf("%+v", p)
		}
	}
	for i, want := range map[int]string{0: "no *** here", 1: "***", 7: `"***" is reserved`} {
		if p := r.Problems[i].Message.Params; p["detail"] != want && p["header"] != want {
			t.Errorf("%d: %v", i, p)
		}
	}
}

// Each code of Core's check that a saved configuration can end with has its text: a code that loses it fails here.
func TestCheckEveryCode(t *testing.T) {
	codes := []struct {
		code, field, header string
		key                 msg.Key
	}{
		{"api_key_placeholder", "url", "", keyPlaceholder}, {"authorization_and_basic", "url", "", basicAndAuthorization},
		{"credential_field_in_host", "url", "", fieldInHost}, {"credentials_in_url", "url", "", credentialsInSource},
		{"credentials_need_http", "url", "", headersNeedHTTP}, {"credentials_need_scheme", "url", "", schemeRequired},
		{"duplicate_key", "url", "", twice}, {"invalid_header_name", "url", "", headerName}, {"invalid_proxy_url", "url", "", proxyURL},
		{"local_path", "url", "", localSource}, {"pattern_mismatch", "url", "", characters}, {"reserved_group_name", "url", "", nameReserved},
		{"url_required", "url", "", sourceRequired}, {"reserved_value", "header", "", nameReserved},
		{"invalid_header_value", "url", "X-A", headerValue}, {"repeated_header", "url", "X-A", headerTwice}, {"reserved_header", "url", "X-A", headerReserved},
	}
	var errs []string
	for _, c := range codes {
		params := "{}"
		if c.header != "" {
			params = `{"header":"` + c.header + `"}`
		}
		errs = append(errs, `{"field":"feeds/ipv4.groups[0].feeds[0].`+c.field+`","message":"x","code":"`+c.code+`","params":`+params+`}`)
	}
	c, _ := fake(t, `echo '{"fieldErrors":[`+strings.Join(errs, ",")+`],"sets":[]}'; exit 1`)
	r, err := c.Check(t.Context(), json.RawMessage(declaration), secrets)
	if err != nil || len(r.Problems) < len(codes) {
		t.Fatalf("%+v %v", r, err)
	}
	for i, want := range codes {
		if p := r.Problems[i]; p.Message.Key != want.key || want.header != "" && p.Message.Params["header"] != want.header {
			t.Errorf("%s: %+v", want.code, p.Message)
		}
	}
}

// A code that the image's table of countries lacks is refused at its place, also while no list is on.
func TestCheckCountries(t *testing.T) {
	table := filepath.Join(t.TempDir(), "countries.json")
	if err := os.WriteFile(table, []byte(`[[1,"DE","Germany","Europe"],[2,"GB","United Kingdom","Europe"]]`), 0o600); err != nil {
		t.Fatal(err)
	}
	// Off, so Core is not asked: a code is refused all the same.
	d := json.RawMessage(`{"pfblockerng":{"ipLists":[{"id":"ipl_1","name":"A","family":"ipv4","countries":["DE","UK"]}],"ipSettings":{"reputation":{"excludedCountries":["GB","ZZ"]}}}}`)
	c := Checker{Program: "/nowhere/pfb-core", Countries: table}
	r, err := c.Check(t.Context(), d, nil)
	if err != nil || r == nil {
		t.Fatal(r, err)
	}
	got := ""
	for _, p := range r.Problems {
		got += fmt.Sprintln(p.Path, p.Message.Key, p.Message.Params["code"])
	}
	if want := "/pfblockerng/ipLists/0/countries/1 pfblockerng.countryUnknown UK\n/pfblockerng/ipSettings/reputation/excludedCountries/1 pfblockerng.countryUnknown ZZ\n"; got != want {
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
	c.File = "/nowhere/settings.json"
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
	t.Cleanup(func() { _ = core.Wait() }) // t.Context has ended it
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	for client.Version(ctx) != nil {
		if ctx.Err() != nil {
			t.Fatal("Core does not answer")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if catalog, err := client.Catalog(t.Context(), "pt-BR"); err != nil || len(catalog.IPv4) == 0 {
		t.Fatalf("%+v %v", catalog, err)
	}
	for download, want := range map[bool]string{false: "none", true: "scheduled"} {
		if err := client.StartUpdate(t.Context(), download); err != nil {
			t.Fatal(err)
		}
		// Without settings it ends at once, as failed: its worker must not outlive the folder either.
		u, err := client.Update(t.Context())
		for ; err == nil && u.Running && ctx.Err() == nil; u, err = client.Update(t.Context()) {
			time.Sleep(10 * time.Millisecond)
		}
		if err != nil || u.Running || u.Trigger != "manual" || u.ForceParse || u.ForceDownload != want {
			t.Fatalf("%+v %v", u, err)
		}
	}
	// Each thing that a saved configuration can still have wrong, and its text's key.
	declare := func(list, feed, settings string) string {
		return `{"pfblockerng":{"ipLists":[{"id":"ipl_1","name":"` + list + `","enabled":true,"family":"ipv4","action":"alias","update":{"every":"daily"},"feeds":[{"name":"a","format":"auto","state":"enabled",` + feed + `}]}],
			"credentials":[{"id":"crd_1","secrets":{"key":{"secret":"ft"},"user":{"secret":"fu"}}}],
			"ipSettings":{"scheduledUpdates":true,"updateAt":{"weekday":7,"hour":0,"minute":0}` + settings + `}}}`
	}
	const good = `"source":"https://x.example/"`
	header := func(name, value string) string {
		return good + `,"credential":"crd_1","headers":[{"name":"` + name + `","value":"` + value + `"}]`
	}
	for _, wrong := range []struct {
		declaration, path string
		key               msg.Key
	}{
		{declare("DNSBLIP", good, ""), "/ipLists/0/name", nameReserved},
		{declare("Mine", good+`},{"name":"pfB_Top","format":"auto","state":"enabled",`+good, ""), "/ipLists/0/feeds/1/name", nameReserved},
		{declare("Mine", `"source":""`, ""), "/ipLists/0/feeds/0/source", sourceRequired},
		{declare("Mine", `"source":"/etc/passwd"`, ""), "/ipLists/0/feeds/0/source", localSource},
		{declare("Mine", `"source":"https://u:p@x.example/"`, ""), "/ipLists/0/feeds/0/source", credentialsInSource},
		{declare("Mine", `"source":"https://x.example/_API_KEY_"`, ""), "/ipLists/0/feeds/0/source", keyPlaceholder},
		{declare("Mine", `"source":"https://x.example/<a>"`, ""), "/ipLists/0/feeds/0/source", characters},
		{declare("Mine", `"source":"https://{key}.example/","credential":"crd_1"`, ""), "/ipLists/0/feeds/0/credential", fieldInHost},
		{declare("Mine", `"source":"ftp://x.example/","credential":"crd_1","headers":[{"name":"X","value":"y"}]`, ""), "/ipLists/0/feeds/0/credential", headersNeedHTTP},
		{declare("Mine", `"source":"x.example/","credential":"crd_1","userField":"user"`, ""), "/ipLists/0/feeds/0/credential", schemeRequired},
		{declare("Mine", header("X Y", "z"), ""), "/ipLists/0/feeds/0/credential", headerName},
		{declare("Mine", header("Host", "z"), ""), "/ipLists/0/feeds/0/credential", headerReserved},
		{declare("Mine", header(`X","value":"y"},{"name":"x`, "z"), ""), "/ipLists/0/feeds/0/credential", headerTwice},
		{declare("Mine", header(`X","value":"y"},{"name":"X`, "z"), ""), "/ipLists/0/feeds/0/headers/1", twice},
		{declare("Mine", header("X", `z\u0001`), ""), "/ipLists/0/feeds/0/credential", headerValue},
		{declare("Mine", header("Authorization", "z")+`,"userField":"user"`, ""), "/ipLists/0/feeds/0/credential", basicAndAuthorization},
		{declare("Mine", good, `,"allowedHosts":["10.0.0.0/8","10.0.0.0/8"]`), "/ipSettings/allowedHosts/1", twice},
		{declare("Mine", good, `,"proxy":{"url":"http://x"}`), "/ipSettings/proxy/url", proxyURL},
		{declare("Mine", good, `,"maxmind":{"account":"1","licenseKey":{"secret":"ft"}}`), "/ipSettings/maxmind/licenseKey", licenseKey},
	} {
		r, err := c.Check(t.Context(), json.RawMessage(wrong.declaration), secrets)
		if err != nil || len(r.Problems) != 1 || r.Problems[0].Path != "/pfblockerng"+wrong.path || r.Problems[0].Message.Key != wrong.key {
			t.Errorf("%s: %+v %v", wrong.key, r, err)
		}
	}
}

// Each country of a list is a feed of it that the administrator never sees, after the feeds and under a name that no other
// list has.
func TestCountries(t *testing.T) {
	content, _ := read(t).File(secrets)
	type groups struct {
		Values struct {
			Groups []struct {
				Name  string
				Feeds []map[string]any
			}
		}
	}
	var out struct {
		Projections map[string]json.RawMessage
	}
	var v4 groups
	if err := json.Unmarshal([]byte(content), &out); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(out.Projections["feeds/ipv4"], &v4); err != nil {
		t.Fatal(err)
	}
	feeds := v4.Values.Groups[0].Feeds
	want := map[string]any{"header": "Abuse_country_DE", "state": "enabled", "format": "geoip", "url": "DE", "credentials": "", "credential": "", "basicUser": "", "basicPassword": "", "headers": []any{},
		"preScript": "", "postScript": ""}
	if len(feeds) != 6 || feeds[3]["header"] != "sync" || !reflect.DeepEqual(feeds[5], want) {
		t.Fatalf("%v", feeds)
	}
	if len(v4.Values.Groups[1].Feeds) != 1 {
		t.Errorf("a list without countries: %v", v4.Values.Groups[1].Feeds)
	}
}
