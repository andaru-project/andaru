package pfblockerng

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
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
    "odd": {"label": "plain text", "register": "javascript:alert(1)", "fields": {"bad field": {"label": {"i18n": "x"}}}}
  },
  "ipv4": {
    "PRI1": {"info": "English", "description": "English", "action": "block", "cron": "01hour", "feeds": [
      {"feed": "Abuse Feodo Tracker", "website": "https://feodotracker.abuse.ch/", "url": "https://feodotracker.abuse.ch/downloads/ipblocklist_recommended.txt", "header": "Abuse_Feodo_C2",
       "alternate": [{"url": "https://feodotracker.abuse.ch/downloads/ipblocklist.txt", "header": "Abuse_Feodo_C2_med", "info": "Medium"}]},
      {"status": "discontinued", "feed": "Abuse Ransomware Tracker", "url": "https://ransomwaretracker.abuse.ch/downloads/RW_IPBL.txt", "header": "Abuse_IPBL"},
      {"feed": "Internet Storm Center", "website": "https://isc.sans.edu/", "url": "https://isc.sans.edu/block.txt", "past_urls": ["https://isc.sans.edu/api/sources/attacks/1000/1?text", 7], "header": "ISC_Block"},
      {"feed": "Q-Feeds", "url": "https://api.qfeeds.com/api?feed_type=malware_ip&api_token={api_token}", "credential": "qfeeds", "header": "QFeeds_Malware_IP"},
      {"feed": "Unknown set", "url": "https://example.com/x?k={key}", "credential": "nobody", "header": "Nobody"},
      {"feed": "Not a feed name", "url": "https://example.com/y.txt", "header": "has space"},
      {"feed": "Not a web address", "url": "ftp://example.com/z.txt", "header": "FTP"},
      {"feed": "Odd website", "website": "javascript:alert(1)", "url": "http://example.com/plain.txt", "header": "Plain"}
    ]},
    "PRI3": {"action": "block", "cron": "EveryDay", "feeds": [
      {"feed": "Bambenek Consulting", "url": "https://faf.bambenekconsulting.com/feeds/dga/c2-ipmasterlist-high.txt", "credential": "bambenek", "basic": ["username", "password"], "header": "BBC_C2",
       "alternate": [{"url": "https://faf.bambenekconsulting.com/feeds/dga/c2-ipmasterlist.txt", "credential": "bambenek", "basic": ["username", "nope"], "header": "BBC_C2_Agr"}]}
    ]},
    "HoneyPot": {"action": "block", "cron": "fortnightly", "feeds": [
      {"feed": "Project HoneyPot", "url": "https://www.projecthoneypot.org/list_of_ips.php?rss=1", "script": "ip_pre_pfB_ProjectHoneyPot.star", "header": "HoneyPot_IPs"},
      {"feed": "Project HoneyPot", "url": "https://www.projecthoneypot.org/list_of_ips.php?t=b&rss=1", "script": "../../bin/sh", "header": "HoneyPot_Bad"}
    ]},
    "Way_too_long_a_name_for_a_list": {"action": "block", "feeds": [{"feed": "X", "url": "https://example.com/a.txt", "header": "A"}]},
    "Odd_action": {"action": "alias", "feeds": [{"feed": "X", "url": "https://example.com/a.txt", "header": "A"}]},
    "Empty": {"action": "block", "feeds": []},
    "NoFeeds": {"action": "block"}
  },
  "ipv6": {
    "VPN_6": {"status": "discontinued", "action": "block", "cron": "Weekly", "feeds": [{"feed": "Ejrv VPN", "url": "https://example.com/vpn-ipv6.txt", "header": "Ejrv_VPNv6"}]},
    "DNS_6": {"action": "permit", "cron": "EveryDay", "feeds": [{"feed": "Public DNS", "url": "https://public-dns.info/nameservers.txt", "header": "Public_DNS6", "headers": {"X-Key": "{api_token}"}, "credential": "qfeeds"}]},
    "CC_6": {"action": "deny", "cron": "Weekly", "feeds": [{"feed": "SixInt", "url": "https://example.com/cc.txt.gz", "header": "CC6"}]}
  },
  "dnsbl": {"EasyList": {"action": "unbound", "feeds": [{"feed": "EasyList", "url": "https://example.com/easylist.txt", "header": "EasyList"}]}}
}`

func TestCatalogKeepsWhatThePageShows(t *testing.T) {
	path := writeCatalog(t, catalogSample, map[string]string{
		"en.json":    `{"credentials.qfeeds.label": "Q-Feeds", "credentials.qfeeds.api_token.label": "API token", "unused": "x", "number": 7}`,
		"pt_BR.json": `{"credentials.qfeeds.api_token.label": "Token da API"}`,
		"x.json":     `{"credentials.qfeeds.label": "not a locale"}`,
		"de.json":    `not json`,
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
  },
  {
   "name": "CC_6",
   "action": "deny",
   "every": "weekly",
   "feeds": [
    {
     "provider": "SixInt",
     "variants": [
      {
       "name": "CC6",
       "source": "https://example.com/cc.txt.gz"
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
     "id": "password",
     "label": {
      "i18n": "credentials.bambenek.password.label"
     }
    },
    {
     "id": "username",
     "label": {
      "i18n": "credentials.bambenek.username.label"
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
		"not json":  "<html>",
		"no object": `[1, 2]`,
		"too large": `{"ipv4": {}, "pad": "` + strings.Repeat("x", catalogLimit) + `"}`,
	} {
		if _, err := ReadCatalog(writeCatalog(t, body, nil)); err == nil {
			t.Errorf("%s: read", name)
		}
	}
	// Families that are no objects, and no folder of texts, leave an empty catalog.
	c, err := ReadCatalog(writeCatalog(t, `{"ipv4": [], "ipv6": "x", "credentials": 3}`, nil))
	if err != nil {
		t.Fatal(err)
	}
	got, _ := json.Marshal(c)
	if string(got) != `{"ipv4":[],"ipv6":[],"credentials":{},"i18n":{}}` {
		t.Errorf("odd families: %s", got)
	}
}
