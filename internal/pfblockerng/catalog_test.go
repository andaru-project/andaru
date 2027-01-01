package pfblockerng

import (
	"encoding/json"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"testing"
)

// writeBundle places a bundle with a catalog and its texts by locale.
func writeBundle(t *testing.T, catalog, texts string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "feeds.bundle")
	if err := os.WriteFile(path, []byte("c2lnbmF0dXJl\n"+`{"format":1,"version":"v2026-12-23.2.1115aa8","catalog":`+catalog+`,"scripts":{},"texts":`+texts+`}`), 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

const catalogSample = `{
  "description": "pfBlockerNG IPv4/IPv6/DNSBL Feeds",
  "credentials": {
    "qfeeds": {"label": {"i18n": "credentials.qfeeds.label"}, "register": "https://tip.qfeeds.com/",
      "fields": {"api_token": {"label": {"i18n": "credentials.qfeeds.api_token.label"}, "secret": true}}},
    "bambenek": {"label": {"i18n": "credentials.bambenek.label"}, "register": "mailto:sales@example.com?Subject=Access",
      "fields": {"username": {"label": {"i18n": "credentials.bambenek.username.label"}, "secret": false},
                 "password": {"label": {"i18n": "credentials.bambenek.password.label"}, "secret": true}}},
    "dnsbl_only": {"label": {"i18n": "credentials.dnsbl.label"}, "fields": {"key": {"label": {"i18n": "x"}}}}
  },
  "ipv4": {
    "PRI1": {"info": [{"i18n": "pri1.info"}, {"i18n": "mistakes", "warning": true}], "description": {"i18n": "pri1"}, "action": "block", "cron": "01hour", "feeds": [
      {"id": "00000000-0000-4000-8000-000000000001", "feed": "Abuse Feodo Tracker", "website": "https://feodotracker.abuse.ch/", "url": "https://feodotracker.abuse.ch/downloads/ipblocklist_recommended.txt", "header": "Abuse_Feodo_C2",
       "alternate": [{"id": "00000000-0000-4000-8000-000000000002", "url": "https://feodotracker.abuse.ch/downloads/ipblocklist.txt", "header": "Abuse_Feodo_C2_med", "info": [{"i18n": "medium"}]}]},
      {"status": "discontinued", "feed": "Abuse Ransomware Tracker", "url": "https://ransomwaretracker.abuse.ch/downloads/RW_IPBL.txt", "header": "Abuse_IPBL", "credential": "gone"},
      {"feed": "Internet Storm Center", "website": "https://isc.sans.edu/", "url": "https://isc.sans.edu/block.txt", "header": "ISC_Block"},
      {"feed": "Q-Feeds", "url": "https://api.qfeeds.com/api?feed_type=malware_ip&api_token={api_token}", "credential": "qfeeds", "header": "QFeeds_Malware_IP"},
      {"feed": "Odd website", "website": "javascript:alert(1)", "url": "http://example.com/plain.txt", "header": "Plain"}
    ]},
    "PRI3": {"action": "block", "cron": "EveryDay", "feeds": [
      {"feed": "Bambenek Consulting", "url": "https://faf.bambenekconsulting.com/feeds/dga/c2-ipmasterlist-high.txt", "credential": "bambenek", "basic": ["username", "password"], "header": "BBC_C2"}
    ]},
    "HoneyPot": {"action": "block", "cron": "fortnightly", "feeds": [
      {"feed": "Project HoneyPot", "url": "https://www.projecthoneypot.org/list_of_ips.php?rss=1", "script": "ip_pre_pfB_ProjectHoneyPot.star", "header": "HoneyPot_IPs"}
    ]},
    "Empty": {"action": "block", "feeds": []}
  },
  "ipv6": {
    "VPN_6": {"status": "discontinued", "action": "block", "cron": "Weekly", "feeds": [{"feed": "Ejrv VPN", "url": "https://example.com/vpn-ipv6.txt", "header": "Ejrv_VPNv6"}]},
    "DNS_6": {"action": "permit", "cron": "EveryDay", "feeds": [{"feed": "Public DNS", "url": "https://public-dns.info/nameservers.txt", "header": "Public_DNS6", "headers": {"X-Key": "{api_token}"}, "credential": "qfeeds"}]}
  },
  "dnsbl": {"EasyList": {"action": "unbound", "feeds": [{"feed": "EasyList", "url": "https://example.com/easylist.txt", "header": "EasyList", "credential": "dnsbl_only"}]}}
}`

func TestCatalogKeepsWhatThePageShows(t *testing.T) {
	path := writeBundle(t, catalogSample, `{"en": {"credentials.qfeeds.label": "Q-Feeds", "credentials.qfeeds.api_token.label": "API token"},
		"pt_BR": {"credentials.qfeeds.api_token.label": "Token da API"}}`)
	c, err := ReadCatalog(path)
	if err != nil {
		t.Fatal(err)
	}
	got, _ := json.MarshalIndent(c, "", " ")
	want := `{
 "ipv4": [
  {
   "name": "PRI1",
   "description": {
    "i18n": "pri1"
   },
   "info": [
    {
     "text": {
      "i18n": "pri1.info"
     }
    },
    {
     "text": {
      "i18n": "mistakes"
     },
     "warning": true
    }
   ],
   "action": "deny",
   "every": "1h",
   "feeds": [
    {
     "provider": "Abuse Feodo Tracker",
     "website": "https://feodotracker.abuse.ch/",
     "variants": [
      {
       "id": "00000000-0000-4000-8000-000000000001",
       "name": "Abuse_Feodo_C2",
       "source": "https://feodotracker.abuse.ch/downloads/ipblocklist_recommended.txt"
      },
      {
       "id": "00000000-0000-4000-8000-000000000002",
       "name": "Abuse_Feodo_C2_med",
       "info": [
        {
         "text": {
          "i18n": "medium"
         }
        }
       ],
       "source": "https://feodotracker.abuse.ch/downloads/ipblocklist.txt"
      }
     ]
    },
    {
     "provider": "Abuse Ransomware Tracker",
     "discontinued": true,
     "variants": [
      {
       "id": "",
       "name": "Abuse_IPBL",
       "source": "https://ransomwaretracker.abuse.ch/downloads/RW_IPBL.txt",
       "credential": "gone"
      }
     ]
    },
    {
     "provider": "Internet Storm Center",
     "website": "https://isc.sans.edu/",
     "variants": [
      {
       "id": "",
       "name": "ISC_Block",
       "source": "https://isc.sans.edu/block.txt"
      }
     ]
    },
    {
     "provider": "Q-Feeds",
     "variants": [
      {
       "id": "",
       "name": "QFeeds_Malware_IP",
       "source": "https://api.qfeeds.com/api?feed_type=malware_ip\u0026api_token={api_token}",
       "credential": "qfeeds"
      }
     ]
    },
    {
     "provider": "Odd website",
     "variants": [
      {
       "id": "",
       "name": "Plain",
       "source": "http://example.com/plain.txt"
      }
     ]
    }
   ]
  },
  {
   "name": "PRI3",
   "description": {
    "i18n": ""
   },
   "action": "deny",
   "every": "daily",
   "feeds": [
    {
     "provider": "Bambenek Consulting",
     "variants": [
      {
       "id": "",
       "name": "BBC_C2",
       "source": "https://faf.bambenekconsulting.com/feeds/dga/c2-ipmasterlist-high.txt",
       "credential": "bambenek",
       "userField": "username",
       "passwordField": "password"
      }
     ]
    }
   ]
  },
  {
   "name": "HoneyPot",
   "description": {
    "i18n": ""
   },
   "action": "deny",
   "feeds": [
    {
     "provider": "Project HoneyPot",
     "variants": [
      {
       "id": "",
       "name": "HoneyPot_IPs",
       "source": "https://www.projecthoneypot.org/list_of_ips.php?rss=1",
       "script": "ip_pre_pfB_ProjectHoneyPot.star"
      }
     ]
    }
   ]
  }
 ],
 "ipv6": [
  {
   "name": "VPN_6",
   "description": {
    "i18n": ""
   },
   "action": "deny",
   "every": "weekly",
   "discontinued": true,
   "feeds": [
    {
     "provider": "Ejrv VPN",
     "discontinued": true,
     "variants": [
      {
       "id": "",
       "name": "Ejrv_VPNv6",
       "source": "https://example.com/vpn-ipv6.txt"
      }
     ]
    }
   ]
  },
  {
   "name": "DNS_6",
   "description": {
    "i18n": ""
   },
   "action": "permit",
   "every": "daily",
   "feeds": [
    {
     "provider": "Public DNS",
     "variants": [
      {
       "id": "",
       "name": "Public_DNS6",
       "source": "https://public-dns.info/nameservers.txt",
       "credential": "qfeeds",
       "headers": [
        {
         "name": "X-Key",
         "value": "{api_token}"
        }
       ]
      }
     ]
    }
   ]
  }
 ],
 "credentials": {
  "bambenek": {
   "label": {
    "i18n": "credentials.bambenek.label"
   },
   "register": "mailto:sales@example.com?Subject=Access",
   "fields": [
    {
     "id": "username",
     "label": {
      "i18n": "credentials.bambenek.username.label"
     }
    },
    {
     "id": "password",
     "label": {
      "i18n": "credentials.bambenek.password.label"
     }
    }
   ]
  },
  "qfeeds": {
   "label": {
    "i18n": "credentials.qfeeds.label"
   },
   "register": "https://tip.qfeeds.com/",
   "fields": [
    {
     "id": "api_token",
     "label": {
      "i18n": "credentials.qfeeds.api_token.label"
     }
    }
   ]
  }
 },
 "i18n": {
  "en": {
   "credentials.qfeeds.api_token.label": "API token",
   "credentials.qfeeds.label": "Q-Feeds"
  },
  "pt-BR": {
   "credentials.qfeeds.api_token.label": "Token da API"
  }
 }
}`
	if string(got) != want {
		t.Errorf("catalog:\n%s\nwant:\n%s", got, want)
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
	if len(c.IPv4) == 0 || len(c.IPv6) == 0 || len(c.Credentials) == 0 {
		t.Fatalf("groups %d and %d, credentials %d", len(c.IPv4), len(c.IPv6), len(c.Credentials))
	}
	text := func(of string, key catalogText) {
		t.Helper()
		if c.I18n["en"][key.I18n] == "" {
			t.Errorf("%s: no English for %q", of, key.I18n)
		}
	}
	// The form of a feed's ID in the configuration.
	uuid, seen := regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`), map[string]bool{}
	for _, g := range slices.Concat(c.IPv4, c.IPv6) {
		// Every group updates at an interval Andaru knows: a lost one would draft a daily list.
		if g.Every == "" {
			t.Errorf("%s: an interval Andaru does not know", g.Name)
		}
		text(g.Name, g.Description)
		for _, i := range g.Info {
			text(g.Name, i.Text)
		}
		for _, f := range g.Feeds {
			for _, v := range f.Variants {
				if f.Provider == "" || v.Name == "" || v.Source == "" || !uuid.MatchString(v.ID) || seen[v.ID] {
					t.Errorf("%s: a feed without a provider, name, source or ID of its own: %+v", g.Name, v)
				}
				seen[v.ID] = true
				for _, i := range v.Info {
					text(v.Name, i.Text)
				}
				if _, ok := c.Credentials[v.Credential]; v.Credential != "" && !f.Discontinued && !ok {
					t.Errorf("%s: no credentials %q in the catalog", v.Name, v.Credential)
				}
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

// Core's list of DNS over HTTPS servers has one in each line.
func TestReadDoHServers(t *testing.T) {
	path := filepath.Join(t.TempDir(), "doh.conf")
	if _, err := ReadDoHServers(path); err == nil {
		t.Error("a list that is not there read")
	}
	for text, want := range map[string][]string{
		"local-zone: \"dns.google\" always_nxdomain\nlocal-zone: \"1dot1dot1dot1.cloudflare-dns.com\" always_nxdomain\n": {"1dot1dot1dot1.cloudflare-dns.com", "dns.google"},
		"": nil,
		"local-zone: \"dns.google\" always_nxdomain\ndns.quad9.net\n": nil,
		"local-data: \"dns.google A 192.0.2.1\"\n":                    nil,
	} {
		if err := os.WriteFile(path, []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
		if got, err := ReadDoHServers(path); !slices.Equal(got, want) || (err == nil) != (want != nil) {
			t.Errorf("%q: %v %v", text, got, err)
		}
	}
}

// TestShippedDoHServers reads the list that the image takes from pfBlockerNG, where the image's build runs it
// (PFBLOCKERNG_DOH names the file).
func TestShippedDoHServers(t *testing.T) {
	path := os.Getenv("PFBLOCKERNG_DOH")
	if path == "" {
		t.Skip("PFBLOCKERNG_DOH names no list")
	}
	got, err := ReadDoHServers(path)
	if err != nil || len(got) < 100 || !slices.Contains(got, "dns.google") {
		t.Fatalf("%d servers: %v", len(got), err)
	}
}
