package pfblockerng

import (
	"encoding/json"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"testing"
)

// writeBundle places a bundle with a catalog and its texts by locale.
func writeBundle(t *testing.T, catalog, texts string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "feeds.bundle")
	if err := os.WriteFile(path, []byte("c2lnbmF0dXJl\n"+`{"format":1,"version":"v2026-12-23.2.1115aa8","catalog":`+catalog+`,"categories":`+categoriesSample+`,"scripts":{},"texts":`+texts+`}`), 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

const categoriesSample = `{"ip": [{"id": "cat.ip.malware", "label": {"i18n": "malware.label"}, "description": {"i18n": "malware.about"}}],
  "dnsbl": [{"id": "cat.dnsbl.ads", "label": {"i18n": "ads.label"}, "description": {"i18n": "ads.about"}}]}`

const catalogSample = `{
  "description": "pfBlockerNG IPv4/IPv6/DNSBL Feeds",
  "credentials": {
    "bambenek": {"label": {"i18n": "credentials.bambenek.label"}, "register": "mailto:sales@example.com?Subject=Access",
      "fields": {"username": {"label": {"i18n": "credentials.bambenek.username.label"}, "secret": false},
                 "password": {"label": {"i18n": "credentials.bambenek.password.label"}, "secret": true}}},
    "dnsbl_only": {"label": {"i18n": "credentials.dnsbl.label"}, "register": "javascript:alert(1)", "fields": {"key": {"label": {"i18n": "x"}}}}
  },
  "ipv4": {
    "PRI1": {"action": "block", "cron": "01hour", "feeds": [
      {"id": "feodo", "feed": "Feodo Tracker", "website": "https://feodotracker.abuse.ch/", "url": "https://feodotracker.abuse.ch/recommended.txt", "mirrors": ["https://m.example/feodo.txt"], "header": "Feodo",
       "categories": ["cat.ip.malware"], "method": "automatic", "first_published": "< 2020-11-15", "first_published_url": "https://example.com/commit", "update_frequency": "PT5M",
       "license": "CC0-1.0", "license_url": "https://abuse.ch/terms-of-use/", "commercial_use": "yes", "languages": ["de"], "included_in": ["feodo_all"], "info": [{"i18n": "active"}, {"i18n": "mistakes", "warning": true}],
       "alternate": [
        {"id": "feodo_all", "url": "https://feodotracker.abuse.ch/all.txt", "header": "Feodo_all"},
        {"id": "feodo_30", "feed": "Feodo Tracker (30 Days)", "url": "https://feodotracker.abuse.ch/30.txt", "header": "Feodo_30", "status": "experimental", "website": "https://30.example/", "method": "curated", "commercial_use": "no", "languages": ["fr"], "update_frequency": "P1D", "license": "MIT", "first_published": "2021", "info": [{"i18n": "month"}], "categories": ["cat.ip.other"]}]},
      {"id": "gone", "status": "discontinued", "feed": "Gone", "url": "https://gone.example/", "header": "Gone", "credential": "gone", "alternate": [{"id": "gone_too", "url": "https://gone.example/2", "header": "Gone_2"}]},
      {"id": "odd", "feed": "Odd", "website": "javascript:alert(1)", "method": "unknown", "first_published": "unknown", "first_published_url": "javascript:alert(1)", "update_frequency": "unknown", "license": "unknown", "license_url": "javascript:alert(1)", "commercial_use": "unknown", "url": "http://example.com/plain.txt", "header": "Plain"}
    ]},
    "HoneyPot": {"action": "block", "cron": "fortnightly", "feeds": [
      {"id": "honeypot", "url": "https://www.projecthoneypot.org/list_of_ips.php?rss=1", "script": "ip_pre_pfB_ProjectHoneyPot.star", "header": "HoneyPot_IPs"}
    ]},
    "Empty": {"action": "block", "feeds": []}
  },
  "ipv6": {
    "VPN_6": {"status": "discontinued", "action": "deny", "cron": "Weekly", "feeds": [{"id": "vpn", "feed": "VPN", "url": "https://example.com/vpn.txt", "header": "VPNv6"}]},
    "DNS_6": {"action": "permit", "cron": "EveryDay", "feeds": [{"id": "dns", "feed": "Public DNS", "url": "https://public-dns.info/", "header": "DNS6", "headers": {"X-Key": "{api_token}"}, "credential": "bambenek", "basic": ["username", "password"]}]}
  },
  "dnsbl": {"EasyList": {"action": "block", "cron": "EveryDay", "feeds": [{"id": "easylist", "feed": "EasyList", "url": "https://example.com/easylist.txt", "header": "EasyList", "credential": "dnsbl_only", "categories": ["cat.dnsbl.ads"]}]}}
}`

func TestCatalogKeepsWhatThePageShows(t *testing.T) {
	path := writeBundle(t, catalogSample, `{"en": {"ads.label": "Ads"}, "pt_BR": {"ads.label": "Anúncios"}}`)
	got, err := ReadCatalog(path)
	if err != nil {
		t.Fatal(err)
	}
	text := func(key string) catalogText { return catalogText{key} }
	feodo := CatalogFeed{
		ID: "feodo", Name: "Feodo Tracker", ShortName: "Feodo", Categories: []string{"cat.ip.malware"}, Every: "1h", Website: "https://feodotracker.abuse.ch/",
		Info: []catalogInfo{{text("active"), false}, {text("mistakes"), true}}, IncludedIn: []string{"feodo_all"},
		Method: "automatic", FirstPublished: "< 2020-11-15", FirstPublishedURL: "https://example.com/commit", UpdateFrequency: "PT5M", License: "CC0-1.0",
		LicenseURL: "https://abuse.ch/terms-of-use/", CommercialUse: "yes", Languages: []string{"de"}, Source: "https://feodotracker.abuse.ch/recommended.txt", Mirrors: []string{"https://m.example/feodo.txt"},
	}
	// An alternative has what its feed says where it says nothing, but not what the feed is included in, nor its mirrors.
	all := feodo
	all.ID, all.ShortName, all.AlternativeOf, all.IncludedIn, all.Source, all.Mirrors = "feodo_all", "Feodo_all", "feodo", nil, "https://feodotracker.abuse.ch/all.txt", nil
	// What it does say counts, and the feed's links do not go with it.
	month := all
	month.ID, month.Name, month.ShortName, month.Source, month.Experimental = "feodo_30", "Feodo Tracker (30 Days)", "Feodo_30", "https://feodotracker.abuse.ch/30.txt", true
	month.UpdateFrequency, month.Every, month.License, month.LicenseURL = "P1D", "daily", "MIT", ""
	month.FirstPublished, month.FirstPublishedURL, month.Info, month.Categories = "2021", "", []catalogInfo{{text("month"), false}}, []string{"cat.ip.other"}
	month.Website, month.Method, month.CommercialUse, month.Languages = "https://30.example/", "curated", "no", []string{"fr"}
	none := []string{}
	want := &Catalog{
		Version: "v2026-12-23.2.1115aa8",
		Categories: catalogCategories{
			IP:    []CatalogCategory{{"cat.ip.malware", text("malware.label"), text("malware.about")}},
			DNSBL: []CatalogCategory{{"cat.dnsbl.ads", text("ads.label"), text("ads.about")}},
		},
		IPv4: []CatalogFeed{
			feodo, all, month,
			{ID: "gone", Name: "Gone", ShortName: "Gone", Categories: none, Discontinued: true, Every: "1h", Source: "https://gone.example/", Credential: "gone"},
			{ID: "gone_too", Name: "Gone", ShortName: "Gone_2", AlternativeOf: "gone", Categories: none, Discontinued: true, Every: "1h", Source: "https://gone.example/2"},
			{ID: "odd", Name: "Odd", ShortName: "Plain", Categories: none, Every: "1h", Source: "http://example.com/plain.txt"},
			{ID: "honeypot", Name: "HoneyPot_IPs", ShortName: "HoneyPot_IPs", Categories: none, Source: "https://www.projecthoneypot.org/list_of_ips.php?rss=1", Script: "ip_pre_pfB_ProjectHoneyPot.star"},
		},
		IPv6: []CatalogFeed{
			{ID: "vpn", Name: "VPN", ShortName: "VPNv6", Categories: none, Discontinued: true, Every: "weekly", Source: "https://example.com/vpn.txt"},
			{ID: "dns", Name: "Public DNS", ShortName: "DNS6", Categories: none, Permit: true, Every: "daily", Source: "https://public-dns.info/",
				Credential: "bambenek", UserField: "username", PasswordField: "password", Headers: []Header{{Name: "X-Key", Value: "{api_token}"}}},
		},
		DNSBL: []CatalogFeed{{ID: "easylist", Name: "EasyList", ShortName: "EasyList", Categories: []string{"cat.dnsbl.ads"}, Every: "daily", Source: "https://example.com/easylist.txt", Credential: "dnsbl_only"}},
		Credentials: map[string]CatalogCredentials{
			"bambenek": {Label: text("credentials.bambenek.label"), Register: "mailto:sales@example.com?Subject=Access",
				Fields: []CatalogField{{"username", text("credentials.bambenek.username.label")}, {"password", text("credentials.bambenek.password.label")}}},
			"dnsbl_only": {Label: text("credentials.dnsbl.label"), Fields: []CatalogField{{"key", text("x")}}},
		},
		I18n: map[string]map[string]string{"en": {"ads.label": "Ads"}, "pt-BR": {"ads.label": "Anúncios"}},
	}
	if !reflect.DeepEqual(got, want) {
		g, _ := json.MarshalIndent(got, "", " ")
		w, _ := json.MarshalIndent(want, "", " ")
		t.Errorf("catalog:\n%s\nwant:\n%s", g, w)
	}
}

// A feed is updated as often as its group says, and less often when its provider says so.
func TestCatalogFrequency(t *testing.T) {
	for _, c := range []struct{ cron, stated, want string }{
		{"01hour", "", "1h"}, {"01hour", "irregular", "1h"}, {"01hour", "PT30M", "1h"}, {"01hour", "PT3H", "3h"}, {"01hour", "PT5H", "4h"}, {"02hours", "PT1H", "2h"},
		{"EveryDay", "PT12H", "daily"}, {"EveryDay", "P1M", "weekly"}, {"04hours", "P1D", "daily"}, {"04hours", "P2W", "weekly"}, {"Weekly", "P1D", "weekly"},
		{"01hour", "P1Y", "1h"}, {"fortnightly", "P1D", ""}, {"Never", "P1D", "never"}, {"Weekly", "P99M", "weekly"},
	} {
		if got := updateEvery(c.cron, c.stated); got != c.want {
			t.Errorf("%s, updated %s: %q, not %q", c.cron, c.stated, got, c.want)
		}
	}
}

func TestCatalogThatDoesNotRead(t *testing.T) {
	if _, err := ReadCatalog(filepath.Join(t.TempDir(), "feeds.bundle")); err == nil {
		t.Error("a missing catalog read")
	}
	for name, body := range map[string]string{
		"not json":           "<html>",
		"no object":          `[1, 2]`,
		"a family no object": `{"ipv4": [], "ipv6": {}}`,
		"a feed of odd form": `{"ipv4": {"PRI1": {"action": "block", "feeds": [{"feed": 7}]}}}`,
		"an unknown action":  `{"ipv4": {"PRI1": {"action": "alias", "feeds": [{"feed": "X", "url": "https://example.com/a.txt", "header": "A"}]}}}`,
		"a group of null":    `{"ipv4": {"PRI1": null}}`,
	} {
		if _, err := ReadCatalog(writeBundle(t, body, "{}")); err == nil {
			t.Errorf("%s: read", name)
		}
	}
	// Without categories, no feed has a place on the page.
	some := []CatalogCategory{{ID: "cat.ip.malware"}}
	for _, c := range []catalogCategories{{IP: some}, {DNSBL: some}} {
		if _, err := newCatalog([]byte(catalogSample), c, nil); err == nil {
			t.Errorf("with the categories %+v alone: read", c)
		}
	}
}

// TestShippedCatalog reads the feeds bundle of the pfBlockerNG that the image is built with, where the image's build runs it
// (PFBLOCKERNG_BUNDLE names the file).
func TestShippedCatalog(t *testing.T) {
	path := os.Getenv("PFBLOCKERNG_BUNDLE")
	if path == "" {
		t.Skip("PFBLOCKERNG_BUNDLE names no feeds bundle")
	}
	c, err := ReadCatalog(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(c.Credentials) == 0 {
		t.Fatal("no credentials")
	}
	text := func(of string, key catalogText) {
		t.Helper()
		if c.I18n["en"][key.I18n] == "" {
			t.Errorf("%s: no English for %q", of, key.I18n)
		}
	}
	// The form of a feed's ID in the configuration, where no two feeds of any kind share one.
	seen := map[string]bool{}
	uuid := regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)
	for kind, of := range map[string]struct {
		feeds      []CatalogFeed
		categories []CatalogCategory
	}{"IPv4": {c.IPv4, c.Categories.IP}, "IPv6": {c.IPv6, c.Categories.IP}, "DNSBL": {c.DNSBL, c.Categories.DNSBL}} {
		if len(of.feeds) == 0 {
			t.Errorf("no %s feeds", kind)
		}
		for _, category := range of.categories {
			text(category.ID, category.Label)
			text(category.ID, category.Description)
		}
		for _, f := range of.feeds {
			if f.Name == "" || f.ShortName == "" || f.Source == "" || !uuid.MatchString(f.ID) || seen[f.ID] {
				t.Errorf("a %s feed without a name, source or ID of its own: %+v", kind, f)
			}
			seen[f.ID] = true
			// An interval that Andaru does not know would make a daily feed.
			if f.Every == "" {
				t.Errorf("%s: an interval Andaru does not know", f.Name)
			}
			for _, i := range f.Info {
				text(f.Name, i.Text)
			}
			if f.Discontinued {
				continue
			}
			// The page shows a feed in its categories only.
			if !slices.ContainsFunc(of.categories, func(category CatalogCategory) bool { return slices.Contains(f.Categories, category.ID) }) {
				t.Errorf("%s: in no category that the catalog has: %q", f.Name, f.Categories)
			}
			if _, ok := c.Credentials[f.Credential]; f.Credential != "" && !ok {
				t.Errorf("%s: no credentials %q in the catalog", f.Name, f.Credential)
			}
		}
	}
	for id, set := range c.Credentials {
		text(id, set.Label)
		for _, f := range set.Fields {
			text(id, f.Label)
		}
	}
	if b, err := readBundle(path); err != nil || b.Scripts["ip_pre_pfB_AWS_EU.star"] == "" {
		t.Errorf("no ip_pre_pfB_AWS_EU.star in the list scripts %q: %v", slices.Sorted(maps.Keys(b.Scripts)), err)
	}
}

// The table of countries is Core's own file: [GeoNames ID, code, name, continent] each. Only codes and continents are read.
func TestReadCountries(t *testing.T) {
	path := filepath.Join(t.TempDir(), "countries.json")
	write := func(text string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := ReadCountries(path); err == nil {
		t.Error("a table that is not there read")
	}
	write(`[[1,"RW","Rwanda","Africa"],[2,"AQ","Antarctica","Antarctica"],[3,"JP","Japan","Asia"],[4,"XK","Kosovo","Europe"],
		[5,"US","United States","North America"],[6,"NZ","New Zealand","Oceania"],[7,"BR","Brazil","South America"]]`)
	if got, err := ReadCountries(path); err != nil || !slices.Equal(got, []Country{{"RW", "africa"}, {"AQ", "antarctica"}, {"JP", "asia"}, {"XK", "europe"},
		{"US", "northAmerica"}, {"NZ", "oceania"}, {"BR", "southAmerica"}}) {
		t.Fatalf("%v %v", got, err)
	}
	for _, text := range []string{`{}`, `[]`, `[[1,"RW","Rwanda"]]`, `[[1,"rw","Rwanda","Africa"]]`, `[[1,"RW","Rwanda","Atlantis"]]`, `[[1,2,"Rwanda","Africa"]]`} {
		write(text)
		if got, err := ReadCountries(path); err == nil {
			t.Errorf("%s read as %v", text, got)
		}
	}
}

// TestShippedDoHServers reads the list of DNS over HTTPS servers beside the bundle that PFBLOCKERNG_BUNDLE names.
func TestShippedDoHServers(t *testing.T) {
	bundle := os.Getenv("PFBLOCKERNG_BUNDLE")
	if bundle == "" {
		t.Skip("PFBLOCKERNG_BUNDLE names no bundle")
	}
	got, err := ReadDoHServers(filepath.Join(filepath.Dir(bundle), filepath.Base(DoHServersFile)))
	if err != nil || len(got) < 100 || !slices.Contains(got, "dns.google") {
		t.Fatalf("%d servers: %v", len(got), err)
	}
	// The pattern of pfbDomain in the configuration's schema, which takes a chosen one.
	name := regexp.MustCompile(`^[a-z0-9_-]+(\.[a-z0-9_-]+)*$`)
	for _, server := range got {
		if !name.MatchString(server) {
			t.Errorf("%q cannot be chosen", server)
		}
	}
}

// TestShippedCountries reads the table of countries that the image takes from pfBlockerNG, where the image's build
// runs it (PFBLOCKERNG_COUNTRIES names the file).
func TestShippedCountries(t *testing.T) {
	path := os.Getenv("PFBLOCKERNG_COUNTRIES")
	if path == "" {
		t.Skip("PFBLOCKERNG_COUNTRIES names no table")
	}
	got, err := ReadCountries(path)
	if err != nil || len(got) < 200 || !slices.Contains(got, Country{"XK", "europe"}) {
		t.Fatalf("%d countries: %v", len(got), err)
	}
}
