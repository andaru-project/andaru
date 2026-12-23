package pfblockerng

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

// writeCatalog places a catalog and its catalogs of texts in a folder of their own, as the image has them.
func writeCatalog(t *testing.T, catalog string, texts map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "feeds.json"), []byte(catalog), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(dir, "i18n"), 0o755); err != nil {
		t.Fatal(err)
	}
	for name, body := range texts {
		if err := os.WriteFile(filepath.Join(dir, "i18n", name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return filepath.Join(dir, "feeds.json")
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
    "PRI1": {"info": "English", "description": "English", "action": "block", "cron": "01hour", "feeds": [
      {"feed": "Abuse Feodo Tracker", "website": "https://feodotracker.abuse.ch/", "url": "https://feodotracker.abuse.ch/downloads/ipblocklist_recommended.txt", "header": "Abuse_Feodo_C2",
       "alternate": [{"url": "https://feodotracker.abuse.ch/downloads/ipblocklist.txt", "header": "Abuse_Feodo_C2_med", "info": "Medium"}]},
      {"status": "discontinued", "feed": "Abuse Ransomware Tracker", "url": "https://ransomwaretracker.abuse.ch/downloads/RW_IPBL.txt", "header": "Abuse_IPBL"},
      {"feed": "Internet Storm Center", "website": "https://isc.sans.edu/", "url": "https://isc.sans.edu/block.txt", "past_urls": ["https://isc.sans.edu/api/sources/attacks/1000/1?text"], "header": "ISC_Block"},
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
	path := writeCatalog(t, catalogSample, map[string]string{
		"en.json":    `{"credentials.qfeeds.label": "Q-Feeds", "credentials.qfeeds.api_token.label": "API token"}`,
		"pt_BR.json": `{"credentials.qfeeds.api_token.label": "Token da API"}`,
	})
	c, err := ReadCatalog(path)
	if err != nil {
		t.Fatal(err)
	}
	got, _ := json.MarshalIndent(c, "", " ")
	want := `{
 "ipv4": [
  {
   "name": "PRI1",
   "action": "deny",
   "every": "1h",
   "feeds": [
    {
     "provider": "Abuse Feodo Tracker",
     "website": "https://feodotracker.abuse.ch/",
     "variants": [
      {
       "name": "Abuse_Feodo_C2",
       "source": "https://feodotracker.abuse.ch/downloads/ipblocklist_recommended.txt"
      },
      {
       "name": "Abuse_Feodo_C2_med",
       "source": "https://feodotracker.abuse.ch/downloads/ipblocklist.txt"
      }
     ]
    },
    {
     "provider": "Abuse Ransomware Tracker",
     "discontinued": true,
     "variants": [
      {
       "name": "Abuse_IPBL",
       "source": "https://ransomwaretracker.abuse.ch/downloads/RW_IPBL.txt"
      }
     ]
    },
    {
     "provider": "Internet Storm Center",
     "website": "https://isc.sans.edu/",
     "variants": [
      {
       "name": "ISC_Block",
       "source": "https://isc.sans.edu/block.txt",
       "pastSources": [
        "https://isc.sans.edu/api/sources/attacks/1000/1?text"
       ]
      }
     ]
    },
    {
     "provider": "Q-Feeds",
     "variants": [
      {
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
       "name": "Plain",
       "source": "http://example.com/plain.txt"
      }
     ]
    }
   ]
  },
  {
   "name": "PRI3",
   "action": "deny",
   "every": "daily",
   "feeds": [
    {
     "provider": "Bambenek Consulting",
     "variants": [
      {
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
   "action": "deny",
   "feeds": [
    {
     "provider": "Project HoneyPot",
     "variants": [
      {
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
   "action": "deny",
   "every": "weekly",
   "discontinued": true,
   "feeds": [
    {
     "provider": "Ejrv VPN",
     "discontinued": true,
     "variants": [
      {
       "name": "Ejrv_VPNv6",
       "source": "https://example.com/vpn-ipv6.txt"
      }
     ]
    }
   ]
  },
  {
   "name": "DNS_6",
   "action": "permit",
   "every": "daily",
   "feeds": [
    {
     "provider": "Public DNS",
     "variants": [
      {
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
  "pt_BR": {
   "credentials.qfeeds.api_token.label": "Token da API"
  }
 }
}`
	if string(got) != want {
		t.Errorf("catalog:\n%s\nwant:\n%s", got, want)
	}
}

func TestCatalogThatDoesNotRead(t *testing.T) {
	if _, err := ReadCatalog(filepath.Join(t.TempDir(), "feeds.json")); err == nil {
		t.Error("a missing catalog read")
	}
	for name, body := range map[string]string{
		"not json":            "<html>",
		"no object":           `[1, 2]`,
		"a family no object":  `{"ipv4": [], "ipv6": {}}`,
		"a feed of odd form":  `{"ipv4": {"PRI1": {"action": "block", "feeds": [{"feed": 7}]}}}`,
		"an unknown action":   `{"ipv4": {"PRI1": {"action": "alias", "feeds": [{"feed": "X", "url": "https://example.com/a.txt", "header": "A"}]}}}`,
		"a group of null":     `{"ipv4": {"PRI1": null}}`,
		"unknown credentials": `{"ipv4": {"PRI1": {"action": "block", "feeds": [{"feed": "X", "url": "https://example.com/x?k={key}", "header": "X", "credential": "nobody"}]}}}`,
	} {
		if _, err := ReadCatalog(writeCatalog(t, body, nil)); err == nil {
			t.Errorf("%s: read", name)
		}
	}
	if _, err := ReadCatalog(writeCatalog(t, `{}`, map[string]string{"de.json": "not json"})); err == nil {
		t.Error("a catalog of texts that is no JSON read")
	}
}

// TestPinnedCatalog reads the catalog that the image takes from the pinned pfBlockerNG, where the image's build runs it
// (PFBLOCKERNG_CATALOG names the file).
func TestPinnedCatalog(t *testing.T) {
	path := os.Getenv("PFBLOCKERNG_CATALOG")
	if path == "" {
		t.Skip("PFBLOCKERNG_CATALOG names no catalog")
	}
	c, err := ReadCatalog(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(c.IPv4) == 0 || len(c.IPv6) == 0 || len(c.Credentials) == 0 {
		t.Fatalf("groups %d and %d, credentials %d", len(c.IPv4), len(c.IPv6), len(c.Credentials))
	}
	for _, g := range slices.Concat(c.IPv4, c.IPv6) {
		// Every pinned group updates at an interval Andaru knows: a lost one would draft a daily list.
		if g.Every == "" {
			t.Errorf("%s: an interval Andaru does not know", g.Name)
		}
		for _, f := range g.Feeds {
			for _, v := range f.Variants {
				if f.Provider == "" || v.Name == "" || v.Source == "" {
					t.Errorf("%s: a feed without a provider, name or source: %+v", g.Name, v)
				}
			}
		}
	}
	for id, set := range c.Credentials {
		for _, key := range append([]string{set.Label.I18n}, func() (keys []string) {
			for _, f := range set.Fields {
				keys = append(keys, f.Label.I18n)
			}
			return keys
		}()...) {
			if c.I18n["en"][key] == "" {
				t.Errorf("credentials %s: no English for %q", id, key)
			}
		}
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

// TestPinnedCountries reads the table of countries that the image takes from the pinned pfBlockerNG, where the image's build
// runs it (PFBLOCKERNG_COUNTRIES names the file).
func TestPinnedCountries(t *testing.T) {
	path := os.Getenv("PFBLOCKERNG_COUNTRIES")
	if path == "" {
		t.Skip("PFBLOCKERNG_COUNTRIES names no table")
	}
	got, err := ReadCountries(path)
	if err != nil || len(got) < 200 || !slices.Contains(got, Country{"XK", "europe"}) {
		t.Fatalf("%d countries: %v", len(got), err)
	}
}
