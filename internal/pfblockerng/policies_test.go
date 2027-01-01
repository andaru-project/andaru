package pfblockerng

import (
	"encoding/json"
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"
)

// policiesDeclaration has a policy with all it can say, one that bypasses, one that says no more than its list, and one that is
// off with a group of its own.
var policiesDeclaration = `{"dns":{"localDomain":"lan"},"pfblockerng":{
	"dnsFeeds":[{"id":"` + feedID(1) + `","name":"Typed","kind":"custom","content":"domains","text":"games.example\n"}],
	"dnsLists":[{"id":"dnl_1","name":"Games","enabled":true,"policyOnly":true,"entries":[` + dnsEntry(1, DNSDeny) + `]}],
	"users":[{"id":"pus_1","name":"Ana","identifiers":["192.0.2.10","02:00:00:aa:bb:cc"]},{"id":"pus_2","name":"Ben","identifiers":["192.0.2.11"]}],
	"userGroups":[{"id":"pug_1","name":"Children","users":["pus_1"],"networks":["203.0.113.0/24"],"aliases":["adr_1"]},{"id":"pug_2","name":"Unused","users":["pus_2"],"aliases":["adr_2"]}],
	"policies":[
		{"id":"pol_1","name":"School","enabled":true,"userGroups":["pug_1"],"schedule":"sch_1","dnsLists":["dnl_1"],"response":"nodata","wildcard":true,"wildcardExclusions":["x.example"],
			"tldAllow":true,"tlds":["com"],"top1m":true,"top1mCount":50,"top1mTlds":["net"],"idn":"all","idnMalicious":false,"idnSuspicious":true,"cnameValidation":true,
			"safeSearch":true,"youtube":"strict","blockDoh":true,"dohServers":["dns.google"],"noAaaa":false},
		{"id":"pol_2","name":"Free","enabled":true,"userGroups":["pug_1"],"bypass":true},
		{"id":"pol_3","name":"Plain","enabled":true,"userGroups":["pug_1"],"dnsLists":["dnl_1"],"safeSearch":false},
		{"id":"pol_4","name":"Off","enabled":false,"userGroups":["pug_2"],"schedule":"sch_2","safeSearch":true}]}}`

func TestPoliciesDocument(t *testing.T) {
	s, err := Read(json.RawMessage(policiesDeclaration))
	if err != nil || s == nil {
		t.Fatal(s, err)
	}
	s.DNSSettings.Response = "nxdomain" // the answer of a policy that gives none
	got := s.document(func(string) string { return "" }, DNSForward)["policy/clients"]
	// Ben, whom no policy is for, is there too: Core takes the user whose address fits a client best, and no one else's groups.
	if want := []any{map[string]any{"name": "Ana", "description": "", "identifiers": items("identifier", []string{"192.0.2.10", "02:00:00:aa:bb:cc"})},
		map[string]any{"name": "Ben", "description": "", "identifiers": items("identifier", []string{"192.0.2.11"})}}; !reflect.DeepEqual(got["users"], want) {
		t.Errorf("users: %v", got["users"])
	}
	if want := []any{map[string]any{"id": "pug_1", "name": "Children", "description": "", "users": items("user", []string{"Ana"}), "networks": items("network", []string{"203.0.113.0/24"}),
		"aliases": []any{map[string]any{"alias": "adr_1", "label": ""}}}}; !reflect.DeepEqual(got["userGroups"], want) {
		t.Errorf("groups: %v", got["userGroups"])
	}
	if !reflect.DeepEqual(got["policyOnlyGroups"], items("group", []string{"Games"})) {
		t.Errorf("lists for policies only: %v", got["policyOnlyGroups"])
	}
	policies := got["policies"].([]any)
	if len(policies) != 3 {
		t.Fatalf("%v", policies)
	}
	for i, want := range []map[string]any{
		{"id": "pol_1", "enabled": true, "userGroups": items("group", []string{"pug_1"}), "schedule": "sch_1", "bypassAll": false, "dnsblGroups": items("group", []string{"Games"}), "blockResponse": "nodata",
			"tldWildcard": "on", "tldExclusions": items("domain", []string{"x.example"}), "tldAllow": "on", "tldAllowList": items("tld", []string{"arpa", "com", "lan"}),
			"top1m": "on", "top1mCount": 50, "top1mInclusions": items("tld", []string{"net"}), "idnMode": "on", "idnBlockMalicious": false, "idnEscalateSuspicious": true,
			"cnameValidation": "on", "safeSearch": "on", "safeSearchYoutube": "Strict", "safeSearchDoh": "on", "safeSearchDohList": items("host", []string{`"dns.google"`}), "noAaaa": "off"},
		{"id": "pol_2", "bypassAll": true, "blockResponse": "nxdomain", "safeSearch": "fallthrough", "safeSearchYoutube": "fallthrough"},
		{"id": "pol_3", "schedule": "", "tldWildcard": "fallthrough", "tldAllow": "fallthrough", "tldAllowList": items("tld", nil), "top1m": "fallthrough", "top1mCount": 1000, "idnMode": "fallthrough",
			"idnBlockMalicious": true, "idnEscalateSuspicious": false, "cnameValidation": "fallthrough", "safeSearch": "off", "safeSearchDoh": "fallthrough", "safeSearchDohList": items("host", []string{"."}), "noAaaa": "fallthrough"},
	} {
		for name, value := range want {
			if p := policies[i].(map[string]any); !reflect.DeepEqual(p[name], value) {
				t.Errorf("policy %d, %s: %v, not %v", i, name, p[name], value)
			}
		}
	}
}

// A policy that blocks by itself needs no list on, and an Update takes each change of one that is on.
func TestPoliciesAlone(t *testing.T) {
	declaration := func(policy string) json.RawMessage {
		return json.RawMessage(`{"pfblockerng":{"users":[{"id":"pus_1","name":"Ana","identifiers":["192.0.2.10"]}],"userGroups":[{"id":"pug_1","name":"Children","users":["pus_1"]}],
			"policies":[{"id":"pol_1","name":"School","enabled":true,"userGroups":["pug_1"],` + policy + `}]}}`)
	}
	revision := func(policy string) uint64 {
		t.Helper()
		s, err := Read(declaration(policy))
		if err != nil || s == nil {
			t.Fatalf("%s: %v %v", policy, s, err)
		}
		content, _ := s.File(nil, DNSForward)
		f, err := ReadFile([]byte(content))
		if err != nil || !f.Lists || f.IPLists {
			t.Fatalf("%+v %v", f, err)
		}
		return f.Revision
	}
	if revision(`"safeSearch":true`) == revision(`"safeSearch":true,"youtube":"strict"`) {
		t.Error("a changed policy has the same revision")
	}
	for _, policy := range []string{`"tldAllow":true,"tlds":["com"]`, `"idn":"all"`, `"youtube":"strict"`, `"blockDoh":true`} {
		revision(policy)
	}
	for _, policy := range []string{`"safeSearch":false`, `"idn":"off"`, `"youtube":"off"`} {
		if s, err := Read(declaration(policy)); err != nil || s != nil {
			t.Errorf("a policy that blocks nothing runs Core: %s %v %v", policy, s, err)
		}
	}
}

// The Core named by PFB_CORE takes the policies.
func TestRealCorePolicies(t *testing.T) {
	program := os.Getenv("PFB_CORE")
	if program == "" {
		t.Skip("PFB_CORE names no Core")
	}
	alone := `{"pfblockerng":{"users":[{"id":"pus_1","name":"Ana","identifiers":["192.0.2.10"]}],"userGroups":[{"id":"pug_1","name":"Children","users":["pus_1"]}],
		"policies":[{"id":"pol_1","name":"School","enabled":true,"userGroups":["pug_1"],"safeSearch":true}]}}`
	for _, declaration := range []string{policiesDeclaration, alone} {
		r, err := Checker{Program: program, File: "/nowhere/settings.json"}.Check(t.Context(), json.RawMessage(declaration), nil)
		if err != nil || r == nil || len(r.Problems) != 0 {
			t.Fatalf("%+v %v", r, err)
		}
	}
	s, err := Read(json.RawMessage(strings.Replace(policiesDeclaration, `"top1m":true`, `"top1m":false`, 1))) // which would download it
	if err != nil {
		t.Fatal(err)
	}
	core := updatedCore(t, program, s, nil)
	if failures, err := core.Failures(t.Context()); err != nil || len(failures) != 0 {
		t.Errorf("%+v %v", failures, err)
	}
}

func TestNetworks(t *testing.T) {
	got := Networks([]string{"192.0.2.1", "10.0.0.0/8", "192.0.2.4-192.0.2.6", "2001:db8::1", "nothing"})
	if !slices.Equal(got, []string{"192.0.2.1/32", "10.0.0.0/8", "192.0.2.4/31", "192.0.2.6/32", "2001:db8::1/128"}) {
		t.Error(got)
	}
}

// What a source fills is not in a generation's document, and what is placed has its members and no word of Andaru's own.
func TestPlacedAliases(t *testing.T) {
	base := Platform{Aliases: map[string]Alias{"adr_1": {Networks: []string{"192.0.2.0/24"}}, "adr_2": {Feed: "abc"}},
		Schedules: map[string][]PlatformRange{"sch_1": ScheduleRanges([]int{7}, "22:00", "06:00")}}.Document()
	placed, err := Placed(base, nil, nil, func(alias, source string) []string { return []string{"198.51.100.1", alias + source} })
	if err != nil || strings.Contains(string(placed), "andaru") {
		t.Fatalf("%s %v", placed, err)
	}
	var d document
	if err := json.Unmarshal(placed, &d); err != nil {
		t.Fatal(err)
	}
	if d.Aliases.State != sectionLoaded || !reflect.DeepEqual(d.Aliases.Aliases, map[string][]string{"adr_1": {"192.0.2.0/24"}, "adr_2": {"198.51.100.1/32"}}) {
		t.Errorf("%+v", d.Aliases)
	}
	if want := []PlatformRange{{Position: "7", Hour: "22:00-24:00"}, {Position: "1", Hour: "0:00-06:00"}}; d.Schedules.State != sectionLoaded || !reflect.DeepEqual(d.Schedules.Schedules["sch_1"], want) {
		t.Errorf("%+v", d.Schedules)
	}
}
