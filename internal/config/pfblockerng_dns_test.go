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
	pfbDNSList1 = "dnl_00000000-0000-4000-8000-000000000001"
	pfbDNSList2 = "dnl_00000000-0000-4000-8000-000000000002"
	pfbNames    = "00000000-0000-4000-8000-000000000021"
	pfbTyped    = "00000000-0000-4000-8000-000000000022"
)

func pfbDNSEntryMap(ref, action string) map[string]any {
	return map[string]any{"kind": "feed", "ref": ref, "enabled": true, "action": action}
}

func pfbDNSListMap(fields map[string]any) map[string]any {
	return with(map[string]any{"id": pfbDNSList1, "name": "Ads", "enabled": true, "entries": []any{pfbDNSEntryMap(pfbNames, "deny")}}, fields)
}

func pfbNamesMap(fields map[string]any) map[string]any {
	return with(map[string]any{"id": pfbNames, "name": "Names", "kind": "download", "source": "https://lists.example.com/names.txt", "format": "auto",
		"state": "enabled", "update": map[string]any{"every": "daily"}}, fields)
}

// pfbTypedMap is a Custom List of a DNS list.
func pfbTypedMap(fields map[string]any) map[string]any {
	return with(map[string]any{"id": pfbTyped, "name": "Typed", "kind": "custom", "content": "domains", "text": "ads.example\n"}, fields)
}

// pfbDNSFixture is pfbFixture with DNS lists alone, and their feeds.
func pfbDNSFixture(t *testing.T, feeds []any, lists ...any) map[string]any {
	t.Helper()
	d := pfbFixture(t)
	section := d["pfblockerng"].(map[string]any)
	section["dnsFeeds"], section["dnsLists"] = feeds, append([]any{}, lists...)
	return d
}

func TestPfBlockerNGDNSAccepted(t *testing.T) {
	feeds := []any{pfbTypedMap(nil), pfbNamesMap(map[string]any{"credential": pfbCreds, "passwordField": "token", "script": "dnsbl_pre_pfB_PhishTank.star"})}
	got := accepted(t, pfbDNSFixture(t, feeds,
		pfbDNSListMap(map[string]any{"id": pfbDNSList2, "name": strings.Repeat("a", 64), "entries": []any{pfbDNSEntryMap(pfbTyped, "noAaaa"), pfbDNSEntryMap(pfbNames, "permit")}}),
		// One feed may be in several lists, and a list that is off may be empty.
		pfbDNSListMap(nil), pfbDNSListMap(map[string]any{"id": "dnl_00000000-0000-4000-8000-000000000003", "name": "Off", "enabled": false, "entries": nil}))).PfBlockerNG
	if len(got.DNSLists) != 3 || got.DNSLists[0].ID != pfbDNSList2 || got.DNSLists[0].Entries[0] != (pfbDNSEntry{"feed", pfbTyped, true, "noAaaa"}) {
		t.Fatalf("the lists or their entries are in another order: %+v", got.DNSLists)
	}
	if len(got.DNSFeeds) != 2 || got.DNSFeeds[0].ID != pfbNames || got.DNSFeeds[1].Content != "domains" || got.DNSFeeds[0].Family != "" {
		t.Fatalf("%+v", got.DNSFeeds)
	}
	// Core runs for a DNS list alone, and gets the credentials of its feeds.
	if refs := got.realizedSecrets(); len(refs) != 2 || refs[0].path[:len("/pfblockerng/credentials/0/")] != "/pfblockerng/credentials/0/" {
		t.Fatalf("%+v", refs)
	}
}

func TestPfBlockerNGDNSRefused(t *testing.T) {
	const list, feed = "/pfblockerng/dnsLists/0", "/pfblockerng/dnsFeeds/0"
	good := []any{pfbNamesMap(nil)}
	entries := func(e ...any) []any { return []any{pfbDNSListMap(map[string]any{"entries": append([]any{}, e...)})} }
	only := func(fields map[string]any) []any { return []any{pfbDNSListMap(fields)} }
	for name, c := range map[string]struct {
		feeds, lists []any
		path         string
		key          msg.Key
	}{
		"a name with a hyphen":       {good, only(map[string]any{"name": "a-b"}), list + "/name", ""},
		"a name too long":            {good, only(map[string]any{"name": strings.Repeat("a", 65)}), list + "/name", ""},
		"a family":                   {good, only(map[string]any{"family": "ipv4"}), list + "/family", ""},
		"on and empty":               {good, entries(), list + "/entries", pfblockerngDNSListEmpty},
		"on with its entry off":      {good, entries(with(pfbDNSEntryMap(pfbNames, "deny"), map[string]any{"enabled": false})), list + "/entries", pfblockerngDNSListEmpty},
		"a feed twice":               {good, entries(pfbDNSEntryMap(pfbNames, "deny"), pfbDNSEntryMap(pfbNames, "permit")), list + "/entries/1/ref", pfblockerngEntryTwice},
		"a feed that is not there":   {good, entries(pfbDNSEntryMap(pfbTyped, "deny")), list + "/entries/0/ref", pfblockerngFeedUnknown},
		"a feed of IP lists":         {good, entries(pfbDNSEntryMap(pfbFeed4, "deny")), list + "/entries/0/ref", pfblockerngFeedUnknown},
		"Core's word for an action":  {good, entries(pfbDNSEntryMap(pfbNames, "noaaaa")), list + "/entries/0/action", ""},
		"a country":                  {good, entries(map[string]any{"kind": "country", "ref": "NL", "enabled": true, "action": "deny"}), list + "/entries/0/kind", ""},
		"two lists of a name":        {good, []any{pfbDNSListMap(nil), pfbDNSListMap(map[string]any{"id": pfbDNSList2})}, "/pfblockerng/dnsLists/1/name", ""},
		"two feeds of a name":        {[]any{pfbNamesMap(nil), pfbNamesMap(map[string]any{"id": pfbFeed4})}, nil, "/pfblockerng/dnsFeeds/1/name", ""},
		"a feed that is 0":           {[]any{pfbNamesMap(map[string]any{"name": "0"})}, nil, feed + "/name", ""},
		"a feed name too long":       {[]any{pfbNamesMap(map[string]any{"name": strings.Repeat("a", 118)})}, nil, feed + "/name", ""},
		"a feed with a family":       {[]any{pfbNamesMap(map[string]any{"family": "ipv4"})}, nil, feed + "/family", ""},
		"a download with content":    {[]any{pfbNamesMap(map[string]any{"content": "domains"})}, nil, feed + "/content", ""},
		"a regex format":             {[]any{pfbNamesMap(map[string]any{"format": "regex"})}, nil, feed + "/format", ""},
		"a Custom List without one":  {[]any{pfbTypedMap(map[string]any{"content": nil})}, nil, feed, ""},
		"a Custom List with updates": {[]any{pfbTypedMap(map[string]any{"update": map[string]any{"every": "1h"}})}, nil, feed + "/update", ""},
		"unknown credentials":        {[]any{pfbNamesMap(map[string]any{"credential": "fcr_00000000-0000-4000-8000-0000000000ff", "userField": "user"})}, nil, feed + "/credential", pfblockerngCredentialUnknown},
	} {
		t.Run(name, func(t *testing.T) { refusedKey(t, pfbDNSFixture(t, c.feeds, c.lists...), c.path, c.key) })
	}
	// Core has the scripts of the two kinds of feed apart.
	refusedKey(t, pfbDNSFixture(t, []any{pfbNamesMap(map[string]any{"script": pfbPre})}), feed+"/script", pfblockerngScriptKind)
	d := pfbFixture(t)
	d["pfblockerng"].(map[string]any)["ipFeeds"] = []any{pfbFeedMap(map[string]any{"script": "dnsbl_pre_pfB_PhishTank.star"})}
	refusedKey(t, d, "/pfblockerng/ipFeeds/0/script", pfblockerngScriptKind)
	d = pfbFixture(t)
	d["pfblockerng"].(map[string]any)["scripts"].([]any)[0].(map[string]any)["name"] = "dnsbl_pre_PFB_mine.star"
	_, err := decodeMap(t, d)
	if ve, _ := err.(validationError); !slices.ContainsFunc(ve, func(f FieldError) bool { return f.Key == string(pfblockerngScriptReserved) }) {
		t.Fatalf("a script with a name that Core keeps: %v", err)
	}
}

// A batch makes a DNS list with a feed of its own, in a place of the order, and neither the feed nor its credentials go while they
// are used.
func TestPfBlockerNGDNSChanges(t *testing.T) {
	s := seededState(t)
	value := func(v map[string]any) string {
		delete(v, "id")
		raw, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return string(raw)
	}
	catalogFeed, err := json.Marshal(pfbNamesMap(nil))
	if err != nil {
		t.Fatal(err)
	}
	p := mustRun(t, &s, `{"operations":[
		{"op":"create","collection":"pfblockerng.credentials","localId":"c","value":{"name":"acct","secrets":{"token":{"secret":"ft","set":"hunter2","expectedVersion":"0"}}}},
		{"op":"create","collection":"pfblockerng.dnsFeeds","value":`+string(catalogFeed)+`},
		{"op":"create","collection":"pfblockerng.dnsFeeds","localId":"f","value":`+value(pfbNamesMap(map[string]any{"name": "Own", "credential": "@c", "passwordField": "token"}))+`},
		{"op":"create","collection":"pfblockerng.dnsLists","localId":"a","value":`+value(pfbDNSListMap(map[string]any{"entries": []any{pfbDNSEntryMap("@f", "deny")}}))+`}]}`)
	a, own, creds := p.Created["a"], p.Created["f"], p.Created["c"]
	saved := s.Config.PfBlockerNG
	if !strings.HasPrefix(a, "dnl_") || saved.DNSLists[0].Entries[0].Ref != own || len(saved.DNSFeeds) != 2 || !slices.ContainsFunc(saved.DNSFeeds, func(f pfbFeed) bool { return f.ID == own && f.Credential == creds }) ||
		!slices.ContainsFunc(saved.DNSFeeds, func(f pfbFeed) bool { return f.ID == pfbNames }) {
		t.Fatalf("%+v %+v", p.Created, saved)
	}
	p = mustRun(t, &s, `{"operations":[{"op":"create","collection":"pfblockerng.dnsLists","localId":"b","before":"`+a+`","value":`+value(pfbDNSListMap(map[string]any{"name": "First"}))+`}]}`)
	if ids := orderedIDs(&s.Config, CollectionPfBlockerNGDNSLists); !slices.Equal(ids, []string{p.Created["b"], a}) {
		t.Fatalf("%v", ids)
	}
	snap, err := publicSnapshot(s)
	if err != nil || !bytes.Contains(snap.Value, []byte(`"dnsLists":[{"id":"`+p.Created["b"])) || !bytes.Contains(snap.Value, []byte(`"dnsFeeds":[`)) || bytes.Contains(snap.Value, []byte("hunter2")) {
		t.Fatalf("%s %v", snap.Value, err)
	}
	remove := func(collection Collection, id string) string {
		return `{"operations":[{"op":"delete","collection":"` + string(collection) + `","id":"` + id + `","expectedVersion":"` + string(versionOf(&s, objectKey{collection, id}).Version) + `"}]}`
	}
	if _, err := run(t, &s, remove(CollectionPfBlockerNGDNSFeeds, own)); !strings.Contains(faultText(err), string(pfblockerngUsedByList)) || !strings.Contains(faultText(err), "Ads") {
		t.Fatalf("a feed in a list: %s", faultText(err))
	}
	if _, err := run(t, &s, remove(CollectionPfBlockerNGCredentials, creds)); !strings.Contains(faultText(err), string(pfblockerngUsedByFeed)) || !strings.Contains(faultText(err), "Own") {
		t.Fatalf("credentials of a feed: %s", faultText(err))
	}
}

// What a DNS list is made from waits for an apply while one is on, a description never.
func TestPfBlockerNGDNSRealized(t *testing.T) {
	view := func(enabled bool, description, text string) []byte {
		raw, err := json.Marshal(map[string]any{"pfblockerng": map[string]any{
			"dnsFeeds": []any{pfbTypedMap(map[string]any{"description": description, "text": text})},
			"dnsLists": []any{pfbDNSListMap(map[string]any{"enabled": enabled, "description": description})}}})
		if err != nil {
			t.Fatal(err)
		}
		return realized(raw)
	}
	if !bytes.Equal(view(true, "a", "x.example"), view(true, "b", "x.example")) {
		t.Error("a description waits for an apply")
	}
	if bytes.Equal(view(true, "", "x.example"), view(true, "", "y.example")) || bytes.Equal(view(true, "", ""), view(false, "", "")) {
		t.Error("a change waits for no apply")
	}
	if !bytes.Equal(view(false, "", ""), realized(json.RawMessage(`{}`))) {
		t.Error("a list that is off is realized")
	}
}
