package config

import (
	"bytes"
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/andaru-project/andaru/internal/msg"
)

const (
	pfbUser1   = "pus_00000000-0000-4000-8000-000000000001"
	pfbUser2   = "pus_00000000-0000-4000-8000-000000000002"
	pfbGroup1  = "pug_00000000-0000-4000-8000-000000000001"
	pfbGroup2  = "pug_00000000-0000-4000-8000-000000000002"
	pfbPolicy1 = "pol_00000000-0000-4000-8000-000000000001"
	pfbPolicy2 = "pol_00000000-0000-4000-8000-000000000002"
	pfbNight   = "sch_00000000-0000-4000-8000-000000000001"
	pfbNAS     = "adr_00000000-0000-4000-8000-0000000000aa"
)

func pfbUserMap(fields map[string]any) map[string]any {
	return with(map[string]any{"id": pfbUser1, "name": "Ana", "identifiers": []any{"192.0.2.10"}}, fields)
}

func pfbGroupMap(fields map[string]any) map[string]any {
	return with(map[string]any{"id": pfbGroup1, "name": "Children", "users": []any{pfbUser1}}, fields)
}

func pfbPolicyMap(fields map[string]any) map[string]any {
	return with(map[string]any{"id": pfbPolicy1, "name": "School", "enabled": true, "userGroups": []any{pfbGroup1}, "safeSearch": true}, fields)
}

// pfbPolicyFixture is pfbDNSFixture with a user, a group, policies, a DNS list that is on and one that is off, a Schedule and an alias.
func pfbPolicyFixture(t *testing.T, policies ...any) map[string]any {
	t.Helper()
	d := pfbDNSFixture(t, []any{pfbNamesMap(nil)}, pfbDNSListMap(map[string]any{"policyOnly": true}), pfbDNSListMap(map[string]any{"id": pfbDNSList2, "name": "Off", "enabled": false}))
	section := d["pfblockerng"].(map[string]any)
	section["users"], section["userGroups"], section["policies"] = []any{pfbUserMap(nil)}, []any{pfbGroupMap(nil)}, append([]any{}, policies...)
	d["schedules"] = []any{map[string]any{"id": pfbNight, "name": "Night", "ranges": []any{map[string]any{"weekdays": []any{1}, "start": "22:00", "end": "06:00"}}}}
	d["aliases"] = map[string]any{"addresses": []any{map[string]any{"id": pfbNAS, "name": "nas", "kind": "host", "address": "192.0.2.20"}}, "ports": []any{}}
	return d
}

func TestPfBlockerNGPoliciesAccepted(t *testing.T) {
	d := pfbPolicyFixture(t,
		pfbPolicyMap(map[string]any{"id": pfbPolicy2, "name": "First", "schedule": pfbNight, "dnsLists": []any{pfbDNSList1}, "safeSearch": nil, "noAaaa": false}),
		pfbPolicyMap(map[string]any{"bypass": true, "safeSearch": nil, "userGroups": []any{pfbGroup2}}),
		// One that is off keeps no list on, and its group may be empty.
		pfbPolicyMap(map[string]any{"id": "pol_00000000-0000-4000-8000-000000000003", "name": "Later", "enabled": false, "dnsLists": []any{pfbDNSList2}, "userGroups": []any{"pug_00000000-0000-4000-8000-000000000003"}}))
	section := d["pfblockerng"].(map[string]any)
	section["users"] = []any{pfbUserMap(map[string]any{"id": pfbUser2, "name": "Ben", "identifiers": []any{"02-00-00-AA-BB-CC"}}),
		pfbUserMap(map[string]any{"identifiers": []any{"192.0.2.10/32", "2001:DB8:0::1", "198.51.100.7/24"}})}
	section["userGroups"] = []any{pfbGroupMap(map[string]any{"id": "pug_00000000-0000-4000-8000-000000000003", "name": "Empty", "users": nil}),
		pfbGroupMap(map[string]any{"id": pfbGroup2, "name": "Guests", "users": nil, "networks": []any{"203.0.113.9/24"}, "aliases": []any{pfbNAS}}), pfbGroupMap(nil)}
	got := accepted(t, d).PfBlockerNG
	if got.Users[0].ID != pfbUser1 || !slices.Equal(got.Users[0].Identifiers, []string{"192.0.2.10", "2001:db8::1", "198.51.100.0/24"}) || got.Users[1].Identifiers[0] != "02:00:00:aa:bb:cc" {
		t.Errorf("users: %+v", got.Users)
	}
	if got.UserGroups[0].ID != pfbGroup1 || got.UserGroups[1].Networks[0] != "203.0.113.0/24" {
		t.Errorf("groups: %+v", got.UserGroups)
	}
	if got.Policies[0].ID != pfbPolicy2 || got.Policies[0].NoAAAA == nil || got.Policies[0].SafeSearch != nil || !got.Policies[1].Bypass || !got.DNSLists[0].PolicyOnly {
		t.Errorf("policies are in another order or say something else: %+v", got.Policies)
	}
}

func TestPfBlockerNGPoliciesRefused(t *testing.T) {
	const user, group, policy = "/pfblockerng/users/0", "/pfblockerng/userGroups/0", "/pfblockerng/policies/0"
	other := "00000000-0000-4000-8000-0000000000ff"
	for name, c := range map[string]struct {
		user, group, policy map[string]any
		path                string
		key                 msg.Key
	}{
		"no identifier":               {user: map[string]any{"identifiers": []any{}}, path: user + "/identifiers"},
		"a name as identifier":        {user: map[string]any{"identifiers": []any{"laptop"}}, path: user + "/identifiers/0", key: pfblockerngIdentifierExpected},
		"an address with a zone":      {user: map[string]any{"identifiers": []any{"fe80::1%eth0"}}, path: user + "/identifiers/0", key: pfblockerngIdentifierExpected},
		"a multicast MAC address":     {user: map[string]any{"identifiers": []any{"01:00:5e:00:00:01"}}, path: user + "/identifiers/0", key: pfblockerngIdentifierExpected},
		"one identifier in two forms": {user: map[string]any{"identifiers": []any{"192.0.2.10", "192.0.2.10/32"}}, path: user + "/identifiers/1", key: pfblockerngIdentifierTaken},
		"a user not there":            {group: map[string]any{"users": []any{"pus_" + other}}, path: group + "/users/0", key: pfblockerngUserUnknown},
		"an alias not there":          {group: map[string]any{"aliases": []any{"adr_" + other}}, path: group + "/aliases/0", key: pfblockerngAliasUnknown},
		"a MAC address as network":    {group: map[string]any{"networks": []any{"02:00:00:aa:bb:cc"}}, path: group + "/networks/0", key: pfblockerngHostsExpected},
		"a network twice":             {group: map[string]any{"networks": []any{"10.0.0.0/8", "10.1.0.0/8"}}, path: group + "/networks/1", key: pfblockerngNetworkTwice},
		"an empty group":              {group: map[string]any{"users": nil}, path: policy + "/userGroups/0", key: pfblockerngPolicyGroupEmpty},
		"no group":                    {policy: map[string]any{"userGroups": []any{}}, path: policy + "/userGroups"},
		"a group not there":           {policy: map[string]any{"userGroups": []any{"pug_" + other}}, path: policy + "/userGroups/0", key: pfblockerngUserGroupUnknown},
		"a schedule not there":        {policy: map[string]any{"schedule": "sch_" + other}, path: policy + "/schedule", key: policyScheduleMissing},
		"a list not there":            {policy: map[string]any{"dnsLists": []any{"dnl_" + other}}, path: policy + "/dnsLists/0", key: pfblockerngPolicyListUnknown},
		"a list that is off":          {policy: map[string]any{"dnsLists": []any{pfbDNSList2}}, path: policy + "/dnsLists/0", key: pfblockerngPolicyListOff},
		"Core's own name":             {policy: map[string]any{"name": "Baseline"}, path: policy + "/name", key: pfblockerngNameBaseline},
		"Core's own name, otherwise":  {policy: map[string]any{"name": "basel\u0131ne"}, path: policy + "/name", key: pfblockerngNameBaseline},
		"CNAME Validation alone":      {policy: map[string]any{"safeSearch": nil, "cnameValidation": true}, path: policy + "/dnsLists", key: pfblockerngPolicyEmpty},
		"nothing to do":               {policy: map[string]any{"safeSearch": nil, "response": "nodata"}, path: policy + "/dnsLists", key: pfblockerngPolicyEmpty},
		"bypass and more":             {policy: map[string]any{"bypass": true}, path: policy + "/bypass", key: pfblockerngPolicyBypassAlone},
		"bypass and an answer":        {policy: map[string]any{"bypass": true, "safeSearch": nil, "response": "nodata"}, path: policy + "/bypass", key: pfblockerngPolicyBypassAlone},
		"bypass and wildcard":         {policy: map[string]any{"bypass": true, "safeSearch": nil, "wildcard": true}, path: policy + "/bypass", key: pfblockerngPolicyBypassAlone},
		"bypass and CNAME":            {policy: map[string]any{"bypass": true, "safeSearch": nil, "cnameValidation": true}, path: policy + "/bypass", key: pfblockerngPolicyBypassAlone},
		"TLD Allow of nothing":        {policy: map[string]any{"tldAllow": true}, path: policy + "/tlds", key: pfblockerngTLDsEmpty},
		"TOP1M of nothing":            {policy: map[string]any{"top1m": true}, path: policy + "/top1mTlds", key: pfblockerngTop1MTLDsEmpty},
		"No AAAA on":                  {policy: map[string]any{"noAaaa": true}, path: policy + "/noAaaa"},
	} {
		t.Run(name, func(t *testing.T) {
			d := pfbPolicyFixture(t, pfbPolicyMap(c.policy))
			section := d["pfblockerng"].(map[string]any)
			section["users"], section["userGroups"] = []any{pfbUserMap(c.user)}, []any{pfbGroupMap(c.group)}
			refusedKey(t, d, c.path, c.key)
		})
	}
	d := pfbPolicyFixture(t, pfbPolicyMap(nil), pfbPolicyMap(map[string]any{"id": pfbPolicy2, "name": "SCHOOL"}))
	refusedKey(t, d, "/pfblockerng/policies/1/name", fieldNameTaken)
	d = pfbPolicyFixture(t)
	section := d["pfblockerng"].(map[string]any)
	section["users"] = []any{pfbUserMap(nil), pfbUserMap(map[string]any{"id": pfbUser2, "name": "ana"})}
	section["userGroups"] = []any{pfbGroupMap(nil), pfbGroupMap(map[string]any{"id": pfbGroup2, "name": "CHILDREN"})}
	refusedKey(t, d, "/pfblockerng/users/1/identifiers/0", pfblockerngIdentifierTaken)
	refusedKey(t, d, "/pfblockerng/users/1/name", fieldNameTaken)
	refusedKey(t, d, "/pfblockerng/userGroups/1/name", fieldNameTaken)
}

// A name or an address that another has is refused at the change that gives it, whichever of the two comes first.
func TestPfBlockerNGTakenByAnother(t *testing.T) {
	s := seededState(t)
	d := accepted(t, pfbPolicyFixture(t, pfbPolicyMap(nil), pfbPolicyMap(map[string]any{"id": pfbPolicy2, "name": "Guests"})))
	p := &s.Config.PfBlockerNG
	*p = d.PfBlockerNG
	p.Users = append(p.Users, pfbUser{identity: identity{ID: pfbUser2, Name: "Ben"}, Identifiers: []string{"192.0.2.11"}})
	p.UserGroups = append(p.UserGroups, pfbUserGroup{identity: identity{ID: pfbGroup2, Name: "Visitors"}, Users: []string{pfbUser2}})
	p.DNSLists[1].Name = "Zeta"
	for _, key := range []objectKey{{CollectionPfBlockerNGUsers, pfbUser1}, {CollectionPfBlockerNGUserGroups, pfbGroup1}, {CollectionPfBlockerNGPolicies, pfbPolicy1}, {CollectionPfBlockerNGDNSLists, pfbDNSList1}} {
		s.Versions[key] = objectVersion{Version: "1"}
	}
	list := pfbDNSListMap(map[string]any{"policyOnly": true, "name": "Zeta"})
	for name, c := range map[string]struct {
		collection Collection
		value      map[string]any
		path       string
		key        msg.Key
	}{
		"a user's name":    {CollectionPfBlockerNGUsers, pfbUserMap(map[string]any{"name": "BEN"}), "/name", fieldNameTaken},
		"a user's address": {CollectionPfBlockerNGUsers, pfbUserMap(map[string]any{"identifiers": []any{"192.0.2.10", "192.0.2.11/32"}}), "/identifiers/1", pfblockerngIdentifierTaken},
		"a group's name":   {CollectionPfBlockerNGUserGroups, pfbGroupMap(map[string]any{"name": "visitors"}), "/name", fieldNameTaken},
		"a policy's name":  {CollectionPfBlockerNGPolicies, pfbPolicyMap(map[string]any{"name": "Guests"}), "/name", fieldNameTaken},
		"a list's name":    {CollectionPfBlockerNGDNSLists, list, "/name", fieldNameTaken},
	} {
		id := c.value["id"].(string)
		raw, err := json.Marshal(with(c.value, map[string]any{"id": nil}))
		if err != nil {
			t.Fatal(err)
		}
		_, err = run(t, &s, `{"operations":[{"op":"replace","collection":"`+string(c.collection)+`","id":"`+id+`","expectedVersion":"1","value":`+string(raw)+`}]}`)
		f, _ := err.(*Fault)
		if f == nil || len(f.Details) != 1 || f.Details[0].Path != "/operations/0/value"+c.path || f.Details[0].Key != string(c.key) {
			t.Errorf("%s: %s", name, faultText(err))
		} else if c.key == pfblockerngIdentifierTaken && f.Details[0].Params["user"] != "Ben" {
			t.Errorf("%s: %v", name, f.Details[0].Params)
		}
	}
}

// A change set makes a policy with all that it refers to at once, in order, and what is in use stays.
func TestPfBlockerNGPolicyChanges(t *testing.T) {
	s := seededState(t)
	op := func(collection Collection, localID, more string, value map[string]any) string {
		raw, err := json.Marshal(with(value, map[string]any{"id": nil}))
		if err != nil {
			t.Fatal(err)
		}
		return `{"op":"create","collection":"` + string(collection) + `","localId":"` + localID + `",` + more + `"value":` + string(raw) + `}`
	}
	p := mustRun(t, &s, `{"operations":[`+strings.Join([]string{
		op(CollectionSchedules, "s", "", map[string]any{"name": "Night", "ranges": []any{map[string]any{"weekdays": []any{1}, "start": "22:00", "end": "06:00"}}}),
		op(CollectionAddressAliases, "n", "", map[string]any{"name": "nas", "kind": "host", "address": "192.0.2.20"}),
		op(CollectionPfBlockerNGDNSFeeds, "f", "", pfbNamesMap(nil)),
		op(CollectionPfBlockerNGDNSLists, "l", "", pfbDNSListMap(map[string]any{"entries": []any{pfbDNSEntryMap("@f", "deny")}})),
		op(CollectionPfBlockerNGUsers, "u", "", pfbUserMap(nil)),
		op(CollectionPfBlockerNGUserGroups, "g", "", pfbGroupMap(map[string]any{"users": []any{"@u"}, "aliases": []any{"@n"}})),
		op(CollectionPfBlockerNGPolicies, "p", "", pfbPolicyMap(map[string]any{"userGroups": []any{"@g"}, "dnsLists": []any{"@l"}, "schedule": "@s"})),
	}, ",")+`]}`)
	made, saved := p.Created, s.Config.PfBlockerNG
	if !strings.HasPrefix(made["u"], "pus_") || !strings.HasPrefix(made["g"], "pug_") || !strings.HasPrefix(made["p"], "pol_") || saved.UserGroups[0].Users[0] != made["u"] || saved.UserGroups[0].Aliases[0] != made["n"] ||
		saved.Policies[0].UserGroups[0] != made["g"] || saved.Policies[0].DNSLists[0] != made["l"] || saved.Policies[0].Schedule != made["s"] {
		t.Fatalf("%+v %+v", made, saved)
	}
	first := mustRun(t, &s, `{"operations":[`+op(CollectionPfBlockerNGPolicies, "b", `"before":"`+made["p"]+`",`, pfbPolicyMap(map[string]any{"name": "First", "userGroups": []any{made["g"]}}))+`]}`).Created["b"]
	if ids := orderedIDs(&s.Config, CollectionPfBlockerNGPolicies); !slices.Equal(ids, []string{first, made["p"]}) {
		t.Fatalf("%v", ids)
	}
	snap, err := publicSnapshot(s)
	if err != nil || !bytes.Contains(snap.Value, []byte(`"policies":[{"id":"`+first)) || !bytes.Contains(snap.Value, []byte(`"users":[{`)) || !bytes.Contains(snap.Value, []byte(`"userGroups":[{`)) {
		t.Fatalf("%s %v", snap.Value, err)
	}
	remove := func(collection Collection, id string) string {
		return `{"operations":[{"op":"delete","collection":"` + string(collection) + `","id":"` + id + `","expectedVersion":"` + string(versionOf(&s, objectKey{collection, id}).Version) + `"}]}`
	}
	for _, c := range []struct {
		collection Collection
		id         string
		key        msg.Key
		name       string
	}{
		{CollectionPfBlockerNGUsers, made["u"], pfblockerngUsedByUserGroup, "Children"},
		{CollectionAddressAliases, made["n"], pfblockerngUsedByUserGroup, "Children"},
		{CollectionPfBlockerNGUserGroups, made["g"], pfblockerngUsedByPolicy, "First"},
		{CollectionPfBlockerNGDNSLists, made["l"], pfblockerngUsedByPolicy, "School"},
		{CollectionSchedules, made["s"], pfblockerngUsedByPolicy, "School"},
	} {
		if _, err := run(t, &s, remove(c.collection, c.id)); !strings.Contains(faultText(err), string(c.key)) || !strings.Contains(faultText(err), c.name) {
			t.Errorf("%s: %s", c.collection, faultText(err))
		}
	}
	// A list that is turned off, and a group that loses its last member, say which policy needs them.
	replace := func(collection Collection, id string, value map[string]any) string {
		raw, err := json.Marshal(with(value, map[string]any{"id": nil}))
		if err != nil {
			t.Fatal(err)
		}
		return `{"operations":[{"op":"replace","collection":"` + string(collection) + `","id":"` + id + `","expectedVersion":"` + string(versionOf(&s, objectKey{collection, id}).Version) + `","value":` + string(raw) + `}]}`
	}
	if _, err := run(t, &s, replace(CollectionPfBlockerNGDNSLists, made["l"], pfbDNSListMap(map[string]any{"enabled": false, "entries": nil}))); !strings.Contains(faultText(err), string(pfblockerngPolicyListOff)) {
		t.Errorf("a list turned off: %s", faultText(err))
	}
	if _, err := run(t, &s, replace(CollectionPfBlockerNGUserGroups, made["g"], pfbGroupMap(map[string]any{"users": nil}))); !strings.Contains(faultText(err), string(pfblockerngPolicyGroupEmpty)) {
		t.Errorf("a group without members: %s", faultText(err))
	}
}

// A policy that blocks by itself runs Core with no list on, and its Schedule and the time zone wait for an apply with it.
func TestPfBlockerNGPoliciesRealized(t *testing.T) {
	view := func(policy map[string]any, zone, end string) []byte {
		raw, err := json.Marshal(map[string]any{"clock": map[string]any{"timeZone": zone},
			"schedules":   []any{map[string]any{"id": pfbNight, "name": "Night", "ranges": []any{map[string]any{"weekdays": []any{1}, "start": "22:00", "end": end}}}},
			"pfblockerng": map[string]any{"users": []any{pfbUserMap(nil)}, "userGroups": []any{pfbGroupMap(nil)}, "policies": []any{pfbPolicyMap(policy)}}})
		if err != nil {
			t.Fatal(err)
		}
		return realized(raw)
	}
	night := map[string]any{"schedule": pfbNight}
	base := view(night, "Europe/Paris", "06:00")
	if bytes.Equal(base, view(night, "Europe/Paris", "07:00")) || bytes.Equal(base, view(night, "Europe/Rome", "06:00")) || bytes.Equal(view(nil, "Europe/Paris", "06:00"), view(nil, "Europe/Rome", "06:00")) {
		t.Error("a change of the times or the zone waits for no apply")
	}
	if !bytes.Equal(base, view(with(night, map[string]any{"description": "x"}), "Europe/Paris", "06:00")) || !bytes.Equal(view(nil, "UTC", "06:00"), view(nil, "UTC", "07:00")) {
		t.Error("a description, or a Schedule that nothing uses, waits for an apply")
	}
	listed := func(end string) []byte {
		raw, err := json.Marshal(map[string]any{"schedules": []any{map[string]any{"id": pfbNight, "ranges": []any{map[string]any{"weekdays": []any{1}, "start": "22:00", "end": end}}}},
			"pfblockerng": map[string]any{"dnsLists": []any{map[string]any{"enabled": true}}, "policies": []any{pfbPolicyMap(map[string]any{"enabled": false, "schedule": pfbNight})}}})
		if err != nil {
			t.Fatal(err)
		}
		return realized(raw)
	}
	if !bytes.Equal(listed("06:00"), listed("07:00")) {
		t.Error("the Schedule of a policy that is off waits for an apply")
	}
	if on := (&pfbSettings{Policies: []pfbPolicy{{Enabled: true, YouTube: "strict"}}}); !on.realized() {
		t.Error("the secrets that Core holds for a policy alone count as unused")
	}
	for name, off := range map[string]map[string]any{"off": {"enabled": false}, "no blocking": {"safeSearch": false}} {
		if !bytes.Equal(view(off, "Europe/Paris", "06:00"), realized(json.RawMessage(`{}`))) {
			t.Errorf("%s: Core runs", name)
		}
	}
	for name, on := range map[string]map[string]any{"TLD Allow": {"tldAllow": true, "tlds": []any{"com"}}, "IDN": {"idn": "all"}, "YouTube": {"youtube": "strict"}, "DNS over HTTPS": {"blockDoh": true}} {
		if bytes.Equal(view(with(on, map[string]any{"safeSearch": nil}), "UTC", "06:00"), realized(json.RawMessage(`{}`))) {
			t.Errorf("%s: Core does not run", name)
		}
	}
}
