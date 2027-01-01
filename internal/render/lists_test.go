package render

import (
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/andaru-project/andaru/internal/aliasfeed"
	"github.com/andaru-project/andaru/internal/msg"
	"github.com/andaru-project/andaru/internal/pfblockerng"
)

// testLists has each action, direction and family.
func testLists(place ListPlace) *Lists {
	return &Lists{Place: place, Sets: []List{
		{Name: "pfB_Abuse_v4", Family: 4, Action: ListDeny, Inbound: &pfblockerng.ListRule{}, Outbound: &pfblockerng.ListRule{}, ID: "ipl_abuse4"},
		{Name: "pfB_Abuse_v6", Family: 6, Action: ListDeny, Inbound: &pfblockerng.ListRule{}, Outbound: &pfblockerng.ListRule{}, ID: "ipl_abuse6"},
		{Name: "pfB_Office_v4", Family: 4, Action: ListPermit, Inbound: &pfblockerng.ListRule{}, ID: "ipl_office4"},
		{Name: "pfB_Office_v6", Family: 6, Action: ListPermit, Outbound: &pfblockerng.ListRule{}, ID: "ipl_office6"},
		{Name: "pfB_Seen_v4", Family: 4, Action: ListMatch, Inbound: &pfblockerng.ListRule{}, Outbound: &pfblockerng.ListRule{}, ID: "ipl_seen"},
		{Name: "pfB_Mine_v6", Family: 6, Action: ListAlias, Inbound: &pfblockerng.ListRule{}, Outbound: &pfblockerng.ListRule{}, ID: "ipl_mine"},
		{Name: "crowdsec_v4", Family: 4, Action: ListDeny, Inbound: &pfblockerng.ListRule{}, ID: "ipl_crowdsec"},
	}}
}

func listsScript(t *testing.T, name string, lists *Lists) string {
	t.Helper()
	in := fixture(t, name)
	in.Lists = lists
	f, ok := nftFile(t, render(t, in))
	if !ok {
		t.Fatalf("%s rendered no filter", name)
	}
	return f.Content
}

func TestListsGolden(t *testing.T) {
	for golden, c := range map[string]struct {
		fixture string
		place   ListPlace
	}{
		"lists-first":           {"nat-port-forwards", ListsFirst},
		"lists-own-before-deny": {"nat-port-forwards", ListsOwnBeforeDeny},
		"lists-own-first":       {"nat-port-forwards", ListsOwnFirst},
		// Policy-based IPsec: what a tunnel carries does not arrive from the uplink, nor leave by it.
		"lists-ipsec": {"ipsec", ListsFirst},
	} {
		t.Run(golden, func(t *testing.T) {
			matchGolden(t, golden+".nft.golden", listsScript(t, c.fixture, testLists(c.place)))
		})
	}
}

// chainLines are the lines of one chain of a script.
func chainLines(t *testing.T, script, name string) []string {
	t.Helper()
	_, rest, ok := strings.Cut(script, "\tchain "+name+" {\n")
	body, _, ended := strings.Cut(rest, "\n\t}\n")
	if !ok || !ended {
		t.Fatalf("no chain %s in\n%s", name, script)
	}
	return strings.Split(body, "\n")
}

// at is the place of the first line that holds part.
func at(t *testing.T, lines []string, part string) int {
	t.Helper()
	for i, line := range lines {
		if strings.Contains(line, part) {
			return i
		}
	}
	t.Fatalf("no line with %q in\n%s", part, strings.Join(lines, "\n"))
	return 0
}

// The answer to an ACME challenge is accepted ahead of the lists in each place: its servers may be in any country.
func TestListsLeaveACMEOpen(t *testing.T) {
	for _, place := range []ListPlace{ListsFirst, ListsOwnBeforeDeny, ListsOwnFirst} {
		input := chainLines(t, listsScript(t, "filter-acme-http01", testLists(place)), "input")
		if strings.Count(strings.Join(input, "\n"), "tcp dport 8480 accept") != 1 ||
			at(t, input, "tcp dport 8480 accept") > at(t, input, "@pfB_") {
			t.Errorf("%s: the challenge comes after the lists:\n%s", place, strings.Join(input, "\n"))
		}
	}
}

// A Permit list opens what is behind the firewall and never the firewall's own services, in each place, whatever allows
// management: an accept rule for a whole list would open every service of the firewall that the uplink reaches. Deny and
// Match lists are in both chains.
func TestPermitListsLeaveTheFirewallShut(t *testing.T) {
	for _, name := range []string{"filter-two-zones", "filter-management-sources", "filter-management-zones-open", "nat-port-forwards", "ipsec"} {
		for _, place := range []ListPlace{ListsFirst, ListsOwnBeforeDeny, ListsOwnFirst} {
			lists := &Lists{Place: place}
			for _, v := range []int{4, 6} {
				for _, l := range []struct {
					name     string
					action   ListAction
					outbound *pfblockerng.ListRule
				}{
					{"In", ListPermit, nil}, {"Both", ListPermit, &pfblockerng.ListRule{}}, {"Europe", ListPermit, nil}, // Europe is GeoIP's
					{"Deny", ListDeny, nil}, {"Match", ListMatch, nil},
				} {
					lists.Sets = append(lists.Sets, List{Name: fmt.Sprintf("pfB_%s_v%d", l.name, v), Family: v, Action: l.action, Inbound: &pfblockerng.ListRule{}, Outbound: l.outbound})
				}
			}
			script := listsScript(t, name, lists)
			input, forward := strings.Join(chainLines(t, script, "input"), "\n"), strings.Join(chainLines(t, script, "forward"), "\n")
			for _, l := range lists.Sets {
				in, through := strings.Contains(input, "saddr @"+l.Name+" "), strings.Contains(forward, "saddr @"+l.Name+" ")
				if in != (l.Action != ListPermit) || !through {
					t.Errorf("%s, %s: %s in the input chain: %v, in the forward chain: %v", name, place, l.Name, in, through)
				}
			}
		}
	}
}

// No list comes before a line that decides about management, its allowed sources and recovery included, and each comes
// after the marks of policy-based IPsec that its own match reads.
func TestListsComeAfterManagement(t *testing.T) {
	for _, name := range []string{"filter-two-zones", "filter-management-sources", "filter-management-everywhere", "filter-management-ipsec",
		"filter-management-zones", "filter-management-zones-ipsec", "filter-management-zones-open", "filter-recovery"} {
		for _, place := range []ListPlace{ListsFirst, ListsOwnBeforeDeny, ListsOwnFirst} {
			script := listsScript(t, name, testLists(place))
			input := chainLines(t, script, "input")
			first := at(t, input, "@pfB_")
			for i, line := range input {
				if i > first && (strings.Contains(line, "8443") || strings.Contains(line, "@recovery") || strings.Contains(line, "@mgmt_")) {
					t.Errorf("%s, %s: a list comes before management's %q", name, place, line)
				}
			}
			if !strings.Contains(script, "0x20000000") {
				continue
			}
			for _, chain := range []string{"input", "forward", "output"} {
				lines := chainLines(t, script, chain)
				list := at(t, lines, "@pfB_")
				for i, line := range lines {
					if i > list && strings.Contains(line, "meta mark set meta mark |") {
						t.Errorf("%s, %s: %s reads the IPsec marks before %q sets them", name, place, chain, line)
					}
				}
			}
		}
	}
}

// Without lists the filter is the one it was, and an empty choice of them adds nothing.
func TestNoLists(t *testing.T) {
	for _, name := range []string{"filter-acme-http01", "ipsec"} {
		if listsScript(t, name, &Lists{Place: ListsOwnFirst}) != listsScript(t, name, nil) {
			t.Errorf("%s: lists without a set changed the filter", name)
		}
	}
}

func TestListsRefused(t *testing.T) {
	ok := List{Name: "pfB_Abuse_v4", Family: 4, Action: ListDeny}
	named := func(name string, family int) Lists {
		return Lists{Place: ListsFirst, Sets: []List{{Name: name, Family: family, Action: ListDeny}}}
	}
	for name, lists := range map[string]Lists{
		"no place":              {Sets: []List{ok}},
		"no action":             {Place: ListsFirst, Sets: []List{{Name: ok.Name, Family: 4}}},
		"twice":                 {Place: ListsFirst, Sets: []List{ok, ok}},
		"another family":        named("pfB_Abuse_v4", 6),
		"no family in it":       named("pfB_Abuse", 4),
		"no name":               named("pfB__v", 4),
		"only its family":       named("pfB_v4", 4),
		"too long":              named("pfB_"+strings.Repeat("a", 25)+"_v4", 4),
		"another letter":        named("pfB_Abusé_v4", 4),
		"a script":              named("pfB_a { }; flush ruleset; _v4", 4),
		"a line after":          named("pfB_Abuse_v4\n", 4),
		"one of Andaru's":       named("uplinks", 4),
		"CrowdSec of no family": named("crowdsec", 4),
	} {
		in := fixture(t, "filter-two-zones")
		in.Lists = &lists
		if _, err := Network(in); err == nil {
			t.Errorf("%s: rendered", name)
		}
	}
	longest := named("pfB_"+strings.Repeat("a", 24)+"_v6", 6)
	listsScript(t, "filter-two-zones", &longest)
}

// listsFixture is a fixture's input with pfBlockerNG's section, and what Core's check would say of it.
func listsFixture(t *testing.T, name, section string, sets ...pfblockerng.Set) Input {
	t.Helper()
	in := fixture(t, name)
	var d map[string]json.RawMessage
	if err := json.Unmarshal(in.Declaration, &d); err != nil {
		t.Fatal(err)
	}
	d["pfblockerng"] = json.RawMessage(section)
	raw, err := json.Marshal(d)
	if err != nil {
		t.Fatal(err)
	}
	in.Declaration = raw
	in.Lists = ListsOf(raw, &pfblockerng.Report{Sets: sets}, nil)
	in.Secrets["FEED"] = "feed-secret"
	return in
}

const wanZone = "zon_00000001-0000-4000-8000-000000000001"

// The options of each direction's rule: its interfaces, the other side's addresses and the ports.
func TestListOptions(t *testing.T) {
	in := listsFixture(t, "filter-two-zones", `{"ipLists":[
		{"id":"ipl_1","name":"Deny","enabled":true,"family":"ipv4","action":"deny","log":true,"inbound":{"zones":["`+wanZone+`"],"addresses":["192.0.2.7","192.0.2.0/28","2001:db8::1"],"ports":["tcp/443","icmp"]},
		 "outbound":{"addresses":["10.0.0.0/8","10.9.0.1"],"not":true,"ports":["tcp/80","udp/53"]}},
		{"id":"ipl_2","name":"Permit","enabled":true,"family":"ipv6","action":"permit","log":false,"outbound":{"addresses":["10.0.0.1"],"not":true,"ports":["icmp","icmpv6"]}},
		{"id":"ipl_3","name":"Mine","enabled":true,"family":"ipv4","action":"alias"},
		{"id":"ipl_4","name":"Off","enabled":false,"family":"ipv4","action":"deny","inbound":{}},
		{"id":"ipl_5","name":"Open","enabled":true,"family":"ipv4","action":"exempt"}],
		"ipSettings":{"place":"ownFirst","combined":["deny"]}}`,
		pfblockerng.Set{Name: "pfB_Deny_Aggregated_v4", Family: 4, List: "combined:deny"}, pfblockerng.Set{Name: "pfB_Deny_v4", Family: 4, List: "ipl_1"},
		pfblockerng.Set{Name: "pfB_Permit_v6", Family: 6, List: "ipl_2"}, pfblockerng.Set{Name: "pfB_Mine_v4", Family: 4, List: "ipl_3"})
	var d map[string]json.RawMessage
	if err := json.Unmarshal(in.Declaration, &d); err != nil {
		t.Fatal(err)
	}
	d["rules"] = json.RawMessage(`[{"id":"rul_1","name":"own","enabled":true,"action":"drop","from":{"zones":[],"addresses":["ipl_3"]},"to":{"zones":[],"addresses":["combined:deny"]},"ports":[]}]`)
	raw, err := json.Marshal(d)
	if err != nil {
		t.Fatal(err)
	}
	in.Declaration = raw
	result := render(t, in)
	f, ok := nftFile(t, result)
	if !ok || in.Lists.Place != ListsOwnFirst {
		t.Fatalf("no filter: %+v", result.Findings)
	}
	matchGolden(t, "lists-options.nft.golden", f.Content)
}

func TestListsSettingsFile(t *testing.T) {
	const section = `{"ipLists":[{"id":"ipl_1","name":"Deny","enabled":true,"family":"ipv4","action":"deny","inbound":{},
		"entries":[{"kind":"feed","ref":"00000000-0000-4000-8000-000000000001","enabled":true}]}],"ipFeeds":[{"id":"00000000-0000-4000-8000-000000000001","name":"f","family":"ipv4","kind":"download","source":"https://x.example/{k}","format":"auto","state":"enabled","update":{"every":"daily"},"credential":"fcr_1"}],"credentials":[{"id":"fcr_1","secrets":{"k":{"secret":"FEED"}}}]}`
	set := pfblockerng.Set{Name: "pfB_Deny_v4", Family: 4, List: "ipl_1"}
	in := listsFixture(t, "filter-two-zones", section, set)
	result := render(t, in)
	i := slices.IndexFunc(result.Files, func(f File) bool { return f.Path == pfblockerng.SettingsFile })
	if i < 0 || !result.Realizable {
		t.Fatalf("%+v", result.Findings)
	}
	if f := result.Files[i]; !f.Secret || f.Mode != "0640" || f.Owner != "root:pfb-core" || strings.Contains(f.Content, "feed-secret") || !strings.Contains(f.Real(), "feed-secret") {
		t.Errorf("%+v", f)
	}
	// Each hook is a file of its own beside the settings, which Core reads and cannot change. None while no list is on.
	hooks := listsFixture(t, "filter-two-zones", strings.Replace(section, `"credentials"`, `"hooks":[{"id":"hok_1","name":"hook_pre_a.star","content":"def hook(ctx):\n    pass\n","timeout":5,"enabled":false}],"credentials"`, 1), set)
	if f := render(t, hooks).Files; !slices.ContainsFunc(f, func(f File) bool {
		return f.Path == pfblockerng.HookDir+"/hook_pre_a.star" && f.Mode == "0640" && f.Owner == "root:pfb-core" && !f.Secret && f.Content == "def hook(ctx):\n    pass\n"
	}) {
		t.Errorf("%+v", f)
	}
	hooks = listsFixture(t, "filter-two-zones", strings.Replace(section, `"credentials"`, `"hooks":[{"id":"hok_1","name":"hook_pre_a.star","content":"x","timeout":5,"enabled":true}],"credentials"`, 1))
	hooks.Declaration = json.RawMessage(strings.Replace(string(hooks.Declaration), `"enabled":true,"family"`, `"enabled":false,"family"`, 1))
	if f := render(t, hooks).Files; slices.ContainsFunc(f, func(f File) bool { return strings.HasPrefix(f.Path, "/run/pfblockerng/") }) {
		t.Errorf("no list is on: %+v", f)
	}
	finding := func(name string, in Input, code, path string) {
		t.Helper()
		r := render(t, in)
		if r.Realizable || !slices.ContainsFunc(r.Findings, func(f Finding) bool { return f.Code == code && f.Path == path && f.Severity == "error" }) {
			t.Errorf("%s: %+v", name, r.Findings)
		}
	}
	unchecked := in
	unchecked.Lists = nil
	finding("not checked", unchecked, "LISTS_UNCHECKED", "/pfblockerng")
	refused := in
	refused.Lists = ListsOf(in.Declaration, &pfblockerng.Report{Problems: []pfblockerng.Problem{{Path: "/pfblockerng/ipLists/0/name", Message: msg.New(listsUnchecked)}}}, nil)
	finding("refused", refused, "LISTS_REFUSED", "/pfblockerng/ipLists/0/name")
	failed := in
	failed.Lists = ListsOf(in.Declaration, nil, errors.New("no program"))
	finding("the check failed", failed, "LISTS_REFUSED", "/pfblockerng")
	unset := listsFixture(t, "filter-two-zones", section, set)
	delete(unset.Secrets, "FEED")
	finding("no secret", unset, "SECRET_UNRESOLVED", "/pfblockerng/credentials/0/secrets/k")
	open := listsFixture(t, "bridge", section, set)
	finding("no management segment", open, "MANAGEMENT_REQUIRED", "/management")
}

// A DNS list works only while pfB-DNS answers DNS. Without it the configuration still applies, with a warning.
func TestDNSListsWithoutDNS(t *testing.T) {
	for name, c := range map[string]struct {
		fixture string
		enabled bool
		warns   bool
	}{
		"DNS off":              {"nat-port-forwards", true, true},
		"DNS on":               {"services-recursive", true, false},
		"DNS and the list off": {"nat-port-forwards", false, false},
	} {
		in := change(t, fixture(t, c.fixture), func(d map[string]any) {
			d["pfblockerng"] = map[string]any{"dnsLists": []any{map[string]any{"id": "dnl_1", "name": "Off"}, map[string]any{"id": "dnl_2", "name": "Ads", "enabled": c.enabled}}}
		})
		in.Lists = ListsOf(in.Declaration, &pfblockerng.Report{}, nil)
		got := render(t, in)
		i := slices.IndexFunc(got.Findings, func(f Finding) bool { return f.Code == "DNS_LISTS_WITHOUT_DNS" })
		if (i >= 0) != c.warns || c.warns && (got.Findings[i].Severity != "warning" || got.Findings[i].Path != "/pfblockerng/dnsLists/1") {
			t.Errorf("%s: %+v", name, got.Findings)
		}
	}
}

// Core finds what its policies refer to in the platform document. With a policy, every address alias and Schedule is there, as Core
// goes by the policies of its last Update, which may refer to others than those of the configuration.
func TestPolicyReferences(t *testing.T) {
	input := func(policies ...any) Input {
		return change(t, fixture(t, "services-recursive"), func(d map[string]any) {
			d["clock"] = map[string]any{"timeZone": "Europe/Paris"}
			d["aliases"] = map[string]any{"ports": []any{}, "addresses": []any{
				map[string]any{"id": "adr_host", "kind": "host", "address": "192.0.2.9"},
				map[string]any{"id": "adr_group", "kind": "group", "members": []any{"adr_host", "10.0.0.0/8", "192.0.2.4-192.0.2.5", "2001:db8::/64"}},
				map[string]any{"id": "adr_names", "kind": "hostnames", "names": []any{"laptop.example"}},
				map[string]any{"id": "adr_unused", "kind": "host", "address": "192.0.2.10"}}}
			d["schedules"] = []any{map[string]any{"id": "sch_night", "ranges": []any{map[string]any{"weekdays": []any{5, 7}, "start": "22:00", "end": "06:00"}}},
				map[string]any{"id": "sch_unused", "ranges": []any{map[string]any{"weekdays": []any{1}, "start": "08:00", "end": "09:00"}}}}
			d["pfblockerng"] = map[string]any{"dnsSettings": map[string]any{"idn": "off", "youtube": "off", "safeSearch": true},
				"userGroups": []any{map[string]any{"id": "pug_1", "name": "Children", "aliases": []any{"adr_group", "adr_names"}}},
				"policies":   policies}
		})
	}
	file := func(in Input, path string) string {
		t.Helper()
		in.Lists = ListsOf(in.Declaration, &pfblockerng.Report{}, nil)
		got := render(t, in)
		i := slices.IndexFunc(got.Files, func(f File) bool { return f.Path == path })
		if i < 0 {
			t.Fatalf("no %s", path)
		}
		return got.Files[i].Content
	}
	type section struct {
		State     string
		Aliases   map[string][]string
		Schedules map[string][]pfblockerng.PlatformRange
	}
	var d struct {
		Aliases, Schedules section
		AndaruFeeds        map[string]string
	}
	night := map[string]any{"id": "pol_1", "name": "Night", "enabled": true, "userGroups": []any{"pug_1"}, "schedule": "sch_night", "bypass": true}
	document := file(input(night), pfblockerng.PlatformFile)
	if err := json.Unmarshal([]byte(document), &d); err != nil {
		t.Fatal(err)
	}
	if want := map[string][]string{"adr_group": {"192.0.2.9/32", "10.0.0.0/8", "192.0.2.4/31", "2001:db8::/64"}, "adr_names": {}, "adr_host": {"192.0.2.9/32"}, "adr_unused": {"192.0.2.10/32"}}; d.Aliases.State != "loaded" || !reflect.DeepEqual(d.Aliases.Aliases, want) {
		t.Errorf("aliases: %+v", d.Aliases)
	}
	if feeds := d.AndaruFeeds; len(feeds) != 1 || feeds["adr_names"] != aliasfeed.Hash("hostnames", "", []string{"laptop.example"}) {
		t.Errorf("sources: %v", feeds)
	}
	if want := map[string][]pfblockerng.PlatformRange{"sch_night": {{Position: "5", Hour: "22:00-24:00"}, {Position: "6", Hour: "0:00-06:00"}, {Position: "7", Hour: "22:00-24:00"}, {Position: "1", Hour: "0:00-06:00"}}, "sch_unused": {{Position: "1", Hour: "08:00-09:00"}}}; d.Schedules.State != "loaded" || !reflect.DeepEqual(d.Schedules.Schedules, want) {
		t.Errorf("schedules: %+v", d.Schedules)
	}
	if got := file(input(night), pfblockerng.ZoneFile); got != "Europe/Paris\n" {
		t.Errorf("the zone is %q", got)
	}
	if got := file(input(), pfblockerng.PlatformFile); strings.Contains(got, "adr_") || strings.Contains(got, "sch_") {
		t.Errorf("no policy: %s", got)
	}
}

// A policy that blocks by itself warns as a setting does.
func TestPolicyWithoutDNS(t *testing.T) {
	in := listsFixture(t, "nat-port-forwards", `{"policies":[{"id":"pol_1","name":"Off","safeSearch":true},{"id":"pol_2","name":"School","enabled":true,"safeSearch":true}]}`)
	if got := render(t, in); !slices.ContainsFunc(got.Findings, func(f Finding) bool { return f.Code == "DNS_LISTS_WITHOUT_DNS" && f.Path == "/pfblockerng/policies/1" }) {
		t.Errorf("%+v", got.Findings)
	}
}

// A DNS setting that blocks by itself needs no list, and warns without the DNS service as a list does.
func TestDNSSettingsWithoutDNS(t *testing.T) {
	in := listsFixture(t, "nat-port-forwards", `{"dnsSettings":{"idn":"off","youtube":"off","safeSearch":true}}`)
	if got := render(t, in); !slices.ContainsFunc(got.Findings, func(f Finding) bool {
		return f.Code == "DNS_LISTS_WITHOUT_DNS" && f.Path == "/pfblockerng/dnsSettings"
	}) {
		t.Errorf("%+v", got.Findings)
	}
}

// A section with no list that is on renders what no section does.
func TestListsOff(t *testing.T) {
	in := listsFixture(t, "filter-two-zones", `{"ipLists":[{"id":"ipl_1","name":"Deny","enabled":false,"family":"ipv4","action":"deny","inbound":{}}]}`)
	if in.Lists != nil || !reflect.DeepEqual(render(t, in), render(t, fixture(t, "filter-two-zones"))) {
		t.Fatal("lists that are off changed the render")
	}
}

// A list with its log on has each of its lines tell pfBlockerNG's Outpost what was done, by which list and which address
// is in it. The log comes after the match and before the verdict.
func TestListsLog(t *testing.T) {
	lists := testLists(ListsFirst)
	for i := range lists.Sets {
		lists.Sets[i].Log = lists.Sets[i].Name != "pfB_Abuse_v6"
	}
	script := listsScript(t, "nat-port-forwards", lists)
	for chain, want := range map[string][]string{
		"input": {
			`ip saddr @pfB_Seen_v4 log prefix "pfB match pfB_Seen_v4 source ipl_seen" group 2 counter name "pfB_Seen_v4"`,
			`ip saddr @pfB_Abuse_v4 log prefix "pfB block pfB_Abuse_v4 source ipl_abuse4" group 2 counter name "pfB_Abuse_v4" counter goto block_drop comment "list:ipl_abuse4"`,
			`ip saddr @crowdsec_v4 log prefix "pfB block crowdsec_v4 source ipl_crowdsec" group 2 counter name "crowdsec_v4" counter goto block_drop comment "list:ipl_crowdsec"`,
		},
		"forward": {
			`ip daddr @pfB_Seen_v4 log prefix "pfB match pfB_Seen_v4 destination ipl_seen" group 2 counter name "pfB_Seen_v4"`,
			`ip saddr @pfB_Office_v4 log prefix "pfB permit pfB_Office_v4 source ipl_office4" group 2 counter name "pfB_Office_v4" counter accept comment "list:ipl_office4"`,
			`ip6 daddr @pfB_Office_v6 log prefix "pfB permit pfB_Office_v6 destination ipl_office6" group 2 counter name "pfB_Office_v6" counter accept comment "list:ipl_office6"`,
			`ip daddr @pfB_Abuse_v4 meta l4proto tcp log prefix "pfB block pfB_Abuse_v4 destination ipl_abuse4" group 2 counter name "pfB_Abuse_v4" counter goto block_reset comment "list:ipl_abuse4"`,
			`ip daddr @pfB_Abuse_v4 log prefix "pfB block pfB_Abuse_v4 destination ipl_abuse4" group 2 counter name "pfB_Abuse_v4" counter goto block_reject comment "list:ipl_abuse4"`,
		},
		"output": {`ip daddr @pfB_Abuse_v4 log prefix "pfB block pfB_Abuse_v4 destination ipl_abuse4" group 2 counter`},
	} {
		lines := chainLines(t, script, chain)
		for _, line := range want {
			at(t, lines, line)
		}
	}
	if strings.Contains(script, "pfB block pfB_Abuse_v6") {
		t.Error("a list with its log off logs")
	}
	// The kernel keeps 127 bytes of a prefix, with the longest name and ID there are.
	id := "ipl_00000000-0000-4000-8000-000000000001"
	if p := listPrefix(List{Name: "pfB_" + strings.Repeat("a", 24) + "_v4", Action: ListPermit, ID: id}, "daddr"); len(p) > 127 || !strings.HasSuffix(p, " destination "+id) {
		t.Errorf("prefix %q of %d bytes", p, len(p))
	}
}

// With CrowdSec on, the filter has its two sets, which Core's check does not name, and blocks both in each direction, ahead
// of the Deny groups. Core fills them as decisions arrive.
func TestCrowdSecSets(t *testing.T) {
	const crowdsec = `"ipSettings":{"place":"listsFirst","crowdsec":{"enabled":true,"url":"http://crowdsec.example:8080","key":{"secret":"CK"}}}`
	in := listsFixture(t, "filter-two-zones", `{`+crowdsec+`}`)
	both := func(name string, family int) List {
		return List{Name: name, Family: family, Action: ListDeny, Inbound: &pfblockerng.ListRule{}, Outbound: &pfblockerng.ListRule{}, ID: pfblockerng.CrowdSecID}
	}
	if in.Lists == nil || !reflect.DeepEqual(in.Lists.Sets, []List{both("crowdsec_v4", 4), both("crowdsec_v6", 6)}) {
		t.Fatalf("CrowdSec alone: %+v", in.Lists)
	}
	in.Secrets["CK"] = "bouncer-key"
	f, ok := nftFile(t, render(t, in))
	if !ok {
		t.Fatal("no filter")
	}
	for _, line := range []string{
		`set crowdsec_v4 { type ipv4_addr; flags interval; auto-merge; comment "crowdsec"; }`,
		`set crowdsec_v6 { type ipv6_addr; flags interval; auto-merge; comment "crowdsec"; }`,
		`iifname @uplinks ip saddr @crowdsec_v4 counter name "crowdsec_v4" counter goto block_drop comment "list:crowdsec"`,
		`oifname @uplinks ip daddr @crowdsec_v4 counter name "crowdsec_v4" counter goto block_reject comment "list:crowdsec"`,
		`iifname @uplinks ip6 saddr @crowdsec_v6 counter name "crowdsec_v6" counter goto block_drop comment "list:crowdsec"`,
		`oifname @uplinks ip6 daddr @crowdsec_v6 counter name "crowdsec_v6" counter goto block_reject comment "list:crowdsec"`,
	} {
		if !strings.Contains(f.Content, line) {
			t.Errorf("no line %s in\n%s", line, f.Content)
		}
	}
	// CrowdSec's blocks are logged only when its setting says so, as on pfSense.
	if strings.Contains(f.Content, "pfB block crowdsec") {
		t.Errorf("CrowdSec logs without its setting:\n%s", f.Content)
	}
	logged := listsFixture(t, "filter-two-zones", `{`+strings.Replace(crowdsec, `"enabled":true`, `"enabled":true,"log":true`, 1)+`}`)
	logged.Secrets["CK"] = "bouncer-key"
	if f, ok = nftFile(t, render(t, logged)); !ok {
		t.Fatal("CrowdSec with its log on: no filter")
	}
	for _, line := range []string{
		`iifname @uplinks ip saddr @crowdsec_v4 log prefix "pfB block crowdsec_v4 source crowdsec" group 2 counter name "crowdsec_v4" counter goto block_drop comment "list:crowdsec"`,
		`ip6 saddr @crowdsec_v6 log prefix "pfB block crowdsec_v6 source crowdsec" group 2 `,
		`ip daddr @crowdsec_v4 log prefix "pfB block crowdsec_v4 destination crowdsec" group 2 `,
		`ip6 daddr @crowdsec_v6 log prefix "pfB block crowdsec_v6 destination crowdsec" group 2 `,
	} {
		if !strings.Contains(f.Content, line) {
			t.Errorf("CrowdSec with its log on has no %s in\n%s", line, f.Content)
		}
	}
	// Every rule of CrowdSec logs, whatever the family, the direction and the chain.
	if rules, logs := strings.Count(f.Content, `comment "list:crowdsec"`), strings.Count(f.Content, `log prefix "pfB block crowdsec_v`); rules == 0 || rules != logs {
		t.Errorf("%d rules of CrowdSec, %d of them log:\n%s", rules, logs, f.Content)
	}
	const group = `"ipLists":[{"id":"ipl_1","name":"Deny","enabled":true,"family":"ipv4","action":"deny","inbound":{}}]`
	with := listsFixture(t, "filter-two-zones", `{`+group+`,`+crowdsec+`}`, pfblockerng.Set{Name: "pfB_Deny_v4", Family: 4, List: "ipl_1"})
	if names := []string{with.Lists.Sets[0].Name, with.Lists.Sets[1].Name, with.Lists.Sets[2].Name}; !slices.Equal(names, []string{"crowdsec_v4", "crowdsec_v6", "pfB_Deny_v4"}) {
		t.Errorf("order %v", names)
	}
	off := listsFixture(t, "filter-two-zones", `{`+group+`,`+strings.Replace(crowdsec, `"enabled":true`, `"enabled":false`, 1)+`}`, pfblockerng.Set{Name: "pfB_Deny_v4", Family: 4, List: "ipl_1"})
	if len(off.Lists.Sets) != 1 {
		t.Errorf("CrowdSec off: %+v", off.Lists.Sets)
	}
}
