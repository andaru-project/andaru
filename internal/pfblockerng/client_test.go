package pfblockerng_test

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/andaru-project/andaru/internal/pfblockerng"
	"github.com/andaru-project/andaru/internal/pfblockerng/pfbtest"
)

func TestClientUpdate(t *testing.T) {
	core := pfbtest.New(t)
	c := pfblockerng.Client{Socket: core.Socket}
	if u, err := c.Update(t.Context()); err != nil || u != (pfblockerng.UpdateState{}) {
		t.Fatalf("%+v %v", u, err)
	}
	for _, download := range pfblockerng.Downloads {
		for parse, suffix := range map[bool]string{false: "", true: " parse"} {
			core.Running = false
			if err := c.StartUpdate(t.Context(), parse, download); err != nil || core.Took() != "manual both "+download+suffix {
				t.Fatalf("%v %v: %v", parse, download, err)
			}
		}
	}
	if err := c.StartUpdate(t.Context(), false, pfblockerng.DownloadNone); !errors.Is(err, pfblockerng.Conflict) {
		t.Fatalf("while one runs: %v", err)
	}
	core.Running = false
	core.Update = map[string]any{"trigger": "scheduled", "scope": "both", "forceParse": true, "forceDownload": "none", "startedAt": 100, "finishedAt": 130, "result": "failed"}
	if u, err := c.Update(t.Context()); err != nil || u != (pfblockerng.UpdateState{Trigger: "scheduled", Scope: pfblockerng.UpdateBoth, ForceParse: true, ForceDownload: "none", Started: 100, Finished: 130, Result: pfblockerng.Failed}) {
		t.Fatalf("%+v %v", u, err)
	}
	core.Pending = true
	if u, err := c.Update(t.Context()); err != nil || !u.PendingApply || u.Running {
		t.Fatalf("%+v %v", u, err)
	}
	core.NextDue, core.Checked = 900, map[string]int64{"ipv4:a_v4": 7}
	if next, checked, err := c.Schedule(t.Context()); err != nil || next != 900 || checked["ipv4:a_v4"] != 7 {
		t.Fatalf("%d %v %v", next, checked, err)
	}
}

// Whatever Core answers, its words are in no error: they may quote settings that hold credentials.
func TestClientErrors(t *testing.T) {
	core := pfbtest.New(t)
	c := pfblockerng.Client{Socket: core.Socket}
	for name, set := range map[string]func(){
		"refused":       func() { core.Refuse["GetUpdate"] = "internal" },
		"does not read": func() { core.Answer["GetUpdate"] = `{"running":"hunter2"}` },
		"empty":         func() { core.Answer["GetUpdate"] = `{}` },
		"null":          func() { core.Answer["GetUpdate"] = `null` },
		"too long":      func() { core.Answer["GetUpdate"] = strings.Repeat("hunter2", 20<<20) /* over 128 MiB */ },
	} {
		set()
		if _, err := c.Update(t.Context()); err == nil || strings.Contains(err.Error(), "hunter2") {
			t.Errorf("%s: %v", name, err)
		}
		clear(core.Refuse)
		clear(core.Answer)
	}
	core.Stop()
	if err := c.Version(t.Context()); err == nil {
		t.Error("a Core that does not run answers")
	}
}

func TestClientSyncScripts(t *testing.T) {
	core := pfbtest.New(t)
	c := pfblockerng.Client{Socket: core.Socket}
	core.BuiltIn = []string{"ip_pre_pfB_AWS_EU.star"}
	core.Scripts = map[string]string{"ip_pre_same.star": "same", "ip_pre_old.star": "old", "ip_pre_gone.star": "gone"}
	want := []pfblockerng.Script{{Name: "ip_pre_same.star", Content: "same"}, {Name: "ip_pre_old.star", Content: "new"}, {Name: "ip_pre_new.star", Content: "first"}, {Name: "ip_pre_pfB_AWS_EU.star", Content: "mine"}}
	if err := c.SyncScripts(t.Context(), want); err != nil {
		t.Fatal(err)
	}
	if took := core.Took(); took != "delete ip_pre_gone.star, save ip_pre_new.star, save ip_pre_old.star" || core.Scripts["ip_pre_old.star"] != "new" {
		t.Fatalf("%s: %v", took, core.Scripts)
	}
	if err := c.SyncScripts(t.Context(), want); err != nil || core.Took() != "" {
		t.Fatalf("again: %v", err)
	}
}

// Core's failures in Andaru's names. Its message is in none, nor a param of another type or name.
func TestClientFailures(t *testing.T) {
	const feed, off, unused = "00000000-0000-4000-8000-00000000000a", "00000000-0000-4000-8000-00000000000b", "00000000-0000-4000-8000-00000000000c"
	const names = "00000000-0000-4000-8000-00000000000d"
	core := pfbtest.New(t)
	c := pfblockerng.Client{Socket: core.Socket}
	settings, err := pfblockerng.Read(json.RawMessage(`{"pfblockerng":{"ipSettings":{"combined":["deny"]},"dnsSettings":{"top1m":true},"ipLists":[
		{"id":"ipl_4","name":"Bad","enabled":true,"family":"ipv4","entries":[{"kind":"country","ref":"DE","enabled":true},{"kind":"feed","ref":"` + feed + `","enabled":true},
			{"kind":"asn","ref":"AS64500","enabled":true},{"kind":"feed","ref":"` + off + `","enabled":false}]},
		{"id":"ipl_6","name":"Bad","enabled":true,"family":"ipv6"},{"id":"ipl_7","name":"Off","family":"ipv4","entries":[{"kind":"feed","ref":"` + unused + `","enabled":true}]}],
		"ipFeeds":[{"id":"` + feed + `","name":"a","family":"ipv4"},{"id":"` + off + `","name":"off","family":"ipv4"},{"id":"` + unused + `","name":"z","family":"ipv4"}],
		"dnsLists":[{"id":"dnl_1","name":"Ads","enabled":true,"entries":[{"kind":"feed","ref":"` + names + `","enabled":true,"action":"deny"},{"kind":"category","ref":"ut1/adult","enabled":true,"action":"deny"},{"kind":"feed","ref":"` + off + `","enabled":false,"action":"deny"}]},
			{"id":"dnl_2","name":"Off","entries":[{"kind":"feed","ref":"` + unused + `","enabled":true,"action":"deny"}]}],
		"dnsFeeds":[{"id":"` + names + `","name":"n"},{"id":"` + off + `","name":"off"},{"id":"` + unused + `","name":"z"}]}}`))
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range []struct {
		resource, code string
		params         map[string]any
		want           string // "" is none
	}{
		{"feed/ipv4:" + feed, "http_status", map[string]any{"status": 404, "text": "hunter2"}, "feed a ipv4: The server sent no list. It answered with HTTP status 404."},
		{"feed/ipv4:" + feed, "http_status", map[string]any{"status": "hunter2"}, "feed a ipv4: The download failed. For a feed on this firewall itself, the file may be missing. System › Logs may say why."},
		{"feed/ipv4:" + feed, "http_status", map[string]any{"status": 404.5}, "feed a ipv4: The download failed. For a feed on this firewall itself, the file may be missing. System › Logs may say why."},
		{"feed/ipv4:" + feed, "http_status", map[string]any{"status": 99}, "feed a ipv4: The download failed. For a feed on this firewall itself, the file may be missing. System › Logs may say why."},
		{"feed/ipv4:" + feed, "http_status", map[string]any{"status": 999}, "feed a ipv4: The server sent no list. It answered with HTTP status 999."},
		{"feed/ipv4:" + feed, "http_status", map[string]any{"status": 1000}, "feed a ipv4: The download failed. For a feed on this firewall itself, the file may be missing. System › Logs may say why."},
		{"feed/ipv4:" + feed, "reputation_not_recorded", nil, "feed a ipv4: pfBlockerNG could not use one of its files or folders on this firewall. The disk may be full. System › Logs may say why."},
		{"feed/ipv4:" + feed, "et_reprocess_failed", nil, "feed a ipv4: pfBlockerNG could not use one of its files or folders on this firewall. The disk may be full. System › Logs may say why."},
		{"feed/ipv4:" + feed, "http_status", map[string]any{"status": -404}, "feed a ipv4: The download failed. For a feed on this firewall itself, the file may be missing. System › Logs may say why."},
		{"feed/ipv4:" + feed, "feed_fetch_failed", nil, "feed a ipv4: The download failed. For a feed on this firewall itself, the file may be missing. System › Logs may say why."},
		{"feed/ipv4:" + feed, "converter_script_needed", map[string]any{"kind": "json"}, "feed a ipv4: The download is JSON, not a plain list. Choose a script for the feed that reads it, or use an address that has the list as plain text."},
		{"feed/ipv4:" + feed, "converter_script_needed", map[string]any{"kind": "html"}, "feed a ipv4: The download is HTML, not a plain list. Choose a script for the feed that reads it, or use an address that has the list as plain text."},
		{"feed/ipv4:" + feed, "converter_script_needed", map[string]any{"kind": "xml"}, "feed a ipv4: The download is XML, not a plain list. Choose a script for the feed that reads it, or use an address that has the list as plain text."},
		{"feed/ipv4:" + feed, "converter_script_needed", map[string]any{"kind": "hunter2"}, "feed a ipv4: pfBlockerNG could not update it. System › Logs may say why."},
		{"feed/ipv4:" + feed, "no_usable_entry", map[string]any{"lines": 1, "skipped": 0}, "feed a ipv4: The download has no entry that pfBlockerNG can use. It could not read 1 line."},
		{"feed/ipv4:" + feed, "no_usable_entry", map[string]any{"lines": 1200, "skipped": 7}, "feed a ipv4: The download has no entry that pfBlockerNG can use. It could not read 1200 lines. Strict parsing of domains kept nothing from 7 of them."},
		{"feed/ipv4:" + feed, "no_usable_entry", map[string]any{"lines": 1, "skipped": 1}, "feed a ipv4: The download has no entry that pfBlockerNG can use. It could not read 1 line, from which strict parsing of domains kept nothing."},
		{"feed/ipv4:" + feed, "no_usable_entry", map[string]any{"lines": 3}, "feed a ipv4: The download has no entry that pfBlockerNG can use. It could not read 3 lines."},
		{"feed/ipv4:" + feed, "no_usable_entry", map[string]any{"lines": 3, "skipped": "7"}, "feed a ipv4: pfBlockerNG could not read the download as a list of addresses."},
		{"feed/ipv4:" + feed, "no_usable_entry", map[string]any{"lines": 3, "skipped": 0.5}, "feed a ipv4: pfBlockerNG could not read the download as a list of addresses."},
		{"feed/ipv4:" + feed, "no_usable_entry", map[string]any{"lines": 3, "skipped": 4}, "feed a ipv4: pfBlockerNG could not read the download as a list of addresses."},
		{"feed/ipv4:" + feed, "no_usable_entry", map[string]any{"lines": -3}, "feed a ipv4: pfBlockerNG could not read the download as a list of addresses."},
		{"feed/ipv4:" + feed, "no_usable_entry", map[string]any{"lines": 1e12}, "feed a ipv4: pfBlockerNG could not read the download as a list of addresses."},
		{"feed/ipv4:" + feed, "no_usable_entry", map[string]any{"lines": 0}, "feed a ipv4: pfBlockerNG could not read the download as a list of addresses."},
		{"feed/ipv4:" + feed, "from_the_future", nil, "feed a ipv4: pfBlockerNG could not update it. System › Logs may say why."},
		{"feed/ipv4:" + feed, "whois_partial", nil, "feed a ipv4: A domain name could not be resolved. The addresses that it had stay in use, if there were any."},
		{"feed/ipv4:" + feed, "names_unanswered", nil, "feed a ipv4: A domain name could not be resolved. The addresses that it had stay in use, if there were any."},
		{"feed/ipv4:" + feed, "list_script_refused", map[string]any{"slot": "pre", "script": "x"}, "feed a ipv4: The script of the feed could not be used, so the feed was not updated."},
		{"feed/ipv4:" + feed, "script_failed", nil, "feed a ipv4: The script of the feed failed on the download. System › Logs may say why."},
		{"ip-set/Bad/ipv6", "set_not_applied", nil, "list Bad ipv6: The firewall did not confirm that it took the new list, so it is not known which entries are in force. System › Logs may say why."},
		{"ip-aggregate/deny/ipv6", "set_not_applied", nil, "combined deny ipv6: The firewall did not confirm that it took the new list, so it is not known which entries are in force. System › Logs may say why."},
		{"ip-set/feeds", "feed_lists_not_kept", nil, "shared  : pfBlockerNG could not use one of its files or folders on this firewall. The disk may be full. System › Logs may say why."},
		{"feed/ipv4:country-DE", "country_not_in_data", nil, "country [DE] ipv4: There is no data for this country. Country data comes from MaxMind, with the access set in pfBlockerNG › IP › GeoIP."},
		{"feed/ipv4:country-DE", "ip_parse_failed", nil, "country [DE] ipv4: pfBlockerNG could not read the download as a list of addresses."},
		{"feed/ipv4:asn-AS64500", "asn_not_in_data", nil, "asn [AS64500] ipv4: The data of AS numbers does not have this one. Check the number, or remove it from its groups."},
		{"feed/ipv4:asn-AS64500", "asn_data_missing", nil, "asn [AS64500] ipv4: There is no data of AS numbers. It comes from IPinfo, with the token set in pfBlockerNG › IP › GeoIP."},
		{"extra/asn/asn.mmdb", "http_status", map[string]any{"status": 401}, "shared  : The token for the AS number data was refused. Check it in pfBlockerNG › IP › GeoIP. After a change, this stays until the next download. Any data already here stays in use."},
		{"extra/asn/asn.mmdb", "http_status", map[string]any{"status": 503}, "shared  : The AS number data could not be downloaded: its source answered with HTTP status 503. Any data already here stays in use."},
		{"extra/asn/asn.mmdb", "extra_failed", nil, "shared  : The AS number data could not be downloaded or read. Any data already here stays in use. System › Logs may say why."},
		{"ip-set/Bad/ipv6", "country_set_empty", map[string]any{"provider": "ip2location"}, "list Bad ipv6: This group is empty: the data of IP2Location has no addresses for the countries in it."},
		{"ip-set/Bad/ipv6", "country_set_empty", map[string]any{"provider": "hunter2"}, "list Bad ipv6: pfBlockerNG could not update it. System › Logs may say why."},
		{"feed/ipv6:country-DE", "country_not_in_data", nil, ""}, {"feed/ipv4:country-NL", "country_not_in_data", nil, ""}, {"feed/ipv6:" + feed, "http_status", nil, ""},
		{"extra/geoip/GeoLite2-Country-CSV.zip", "http_status", map[string]any{"status": 401}, "shared  : MaxMind refused the access saved for it. Check it in pfBlockerNG › IP › GeoIP. After a change, this stays until the next download. Any country data already here stays in use."},
		{"extra/geoip/GeoLite2-Country.tar.gz", "http_status", map[string]any{"status": 429}, "shared  : The country data could not be downloaded: MaxMind answered with HTTP status 429. Any country data already here stays in use."},
		{"extra/geoip/GeoLite2-Country.tar.gz", "extra_failed", nil, "shared  : The country data could not be downloaded or read. Any country data already here stays in use. System › Logs may say why."},
		{"extra/geoip/countries", "country_conversion_failed", nil, "shared  : The country data could not be downloaded or read. Any country data already here stays in use. System › Logs may say why."},
		{"extra/geoip/GeoLite2-Country.tar.gz", "http_status", map[string]any{"status": 403}, "shared  : MaxMind refused the access saved for it. Check it in pfBlockerNG › IP › GeoIP. After a change, this stays until the next download. Any country data already here stays in use."},
		{"extra/geoip", "country_data_old", nil, "shared  : The country data has had no successful check since 1970-01-01. System › Logs may say why. The data here stays in use."},
		{"extra/geoip", "country_data_old", map[string]any{"reason": "extra_failed"}, "shared  : The country data has had no successful check since 1970-01-01. System › Logs may say why. The data here stays in use."},
		{"extra/geoip", "country_data_old", map[string]any{"reason": "http_status", "status": 401}, "shared  : The country data has had no successful check since 1970-01-01. MaxMind refuses the access saved for it. Correct it on pfBlockerNG › IP › GeoIP, and apply the change. It is used at the next daily check at the latest. The data here stays in use."},
		{"extra/geoip", "country_data_old", map[string]any{"reason": "http_status", "status": 403}, "shared  : The country data has had no successful check since 1970-01-01. MaxMind refuses the access saved for it. Correct it on pfBlockerNG › IP › GeoIP, and apply the change. It is used at the next daily check at the latest. The data here stays in use."},
		{"extra/geoip", "country_data_old", map[string]any{"reason": "http_status", "status": 503}, "shared  : The country data has had no successful check since 1970-01-01. MaxMind answers with HTTP status 503. The data here stays in use."},
		{"extra/geoip", "country_data_old", map[string]any{"reason": "http_status", "status": "hunter2"}, "shared  : The country data has had no successful check since 1970-01-01. System › Logs may say why. The data here stays in use."},
		{"extra/geoip", "country_data_old", map[string]any{"reason": "country_conversion_failed"}, "shared  : The country lists could not be made from new country data since 1970-01-01. pfBlockerNG tries again each day. System › Logs may say why. The lists here stay in use."},
		{"extra/geoip", "country_data_old", map[string]any{"reason": "token_missing", "provider": "ipinfo"}, "shared  : The country data has had no successful check since 1970-01-01, because no IPinfo token is saved. Enter it on pfBlockerNG › IP › GeoIP, and apply the change. The data here stays in use."},
		{"geoip", "country_lookup_failed", nil, "shared  : The country database cannot be opened. Until it can, dMax blocks no whole /24, and Max blocks no whole /24 while countries are excluded on IP › Reputation. System › Logs may say why."},
		{"geoip", "country_database_missing", nil, "shared  : There is no country database. It comes from MaxMind, with the access set in pfBlockerNG › IP › GeoIP. Until it is there, dMax blocks no whole /24, and Max blocks no whole /24 while countries are excluded on IP › Reputation."},
		{"feed/ipv4:" + feed, "bind_address_family_missing", nil, "feed a ipv4: The feed's Download from address has the wrong kind of address for this feed: IPv4 where the server or the proxy has only IPv6, or the other way around. Enter one of the other kind, or leave it empty."},
		{"ip-holes", "ip_unlocks_unreadable", nil, "shared  : Some of the unlocked addresses could not be read, so they are blocked again. If you still need them, unlock them again on pfBlockerNG › IP."},
		{"feed/dnsbl:" + names, "http_status", map[string]any{"status": 404}, "feed n dns: The server sent no list. It answered with HTTP status 404."},
		{"feed/dnsbl:" + names, "dnsbl_parse_failed", nil, "feed n dns: pfBlockerNG could not use one of its files or folders on this firewall. The disk may be full. System › Logs may say why."},
		{"feed/dnsbl:" + names, "converter_script_needed", map[string]any{"kind": "csv", "script": "hunter2"}, "feed n dns: The download is CSV, not a plain list. Choose a script for the feed that reads it, or use an address that has the list as plain text."},
		{"dnsbl/feeds", "feed_lists_not_kept", nil, "shared  dns: pfBlockerNG could not use one of its files or folders on this firewall. The disk may be full. System › Logs may say why."},
		{"feed/dnsbl:" + names, "no_usable_entry", map[string]any{"lines": 0}, "feed n dns: pfBlockerNG could not read the download as a list of domains."},
		{"feed/dnsbl:" + names, "feed_waits_for_ram", nil, "feed n dns: The new list does not fit in memory beside the others. The feed's last list stays in use, if it has one. Turn off a large feed, or give the firewall more memory."},
		{"feed/dnsbl:" + names, "regex_cap_exceeded", nil, "feed n dns: The list has more regular expressions, or larger ones, than pfBlockerNG allows for one feed. Either its last list stays in use, or the new one is used without its regular expressions. Shorten the list, or use another one."},
		{"dnsbl/snapshot", "dnsbl_snapshot_failed", nil, "shared  dns: The new DNS lists could not be put in use. If there are earlier ones, they stay in use. The lists may be too large for the memory of this firewall. System › Logs may say why."},
		{"extra/top1m", "http_status", map[string]any{"status": 503}, "shared  dns: The list of the most visited domains (TOP1M) could not be downloaded: its server answered with HTTP status 503. If there is an earlier one, it stays in use. If not, no change to a group or a DNS setting takes effect until the download works or TOP1M is turned off."},
		{"extra/top1m", "http_status", map[string]any{"status": 401}, "shared  dns: The list of the most visited domains (TOP1M) could not be downloaded: its server answered with HTTP status 401. If it comes from Cloudflare Radar, check the token on pfBlockerNG › DNS › Settings. If there is an earlier one, it stays in use. If not, no change to a group or a DNS setting takes effect until the download works or TOP1M is turned off."},
		{"extra/top1m", "extra_failed", nil, "shared  dns: The list of the most visited domains (TOP1M) could not be downloaded or prepared. If there is an earlier one, it stays in use. If not, no change to a group or a DNS setting takes effect until that works or TOP1M is turned off. System › Logs may say why."},
		{"feed/dnsbl:category-ut1-adult", "category_not_in_data", nil, "category [ut1/adult] dns: The category blacklists do not have this category. Remove it from its groups."},
		{"extra/blacklist/ut1", "http_status", map[string]any{"status": 503}, "shared  dns: The category blacklists could not be downloaded or unpacked. If there are none yet, the categories have no effect until the download works. Any already here stay in use. System › Logs may say why."},
		{"extra/blacklist/ut1", "blacklist_not_archive", nil, "shared  dns: The category blacklists could not be downloaded or unpacked. If there are none yet, the categories have no effect until the download works. Any already here stay in use. System › Logs may say why."},
		{"dnsbl/top1m", "top1m_whitelist_failed", nil, "shared  dns: The list of the most visited domains (TOP1M) could not be downloaded or prepared. If there is an earlier one, it stays in use. If not, no change to a group or a DNS setting takes effect until that works or TOP1M is turned off. System › Logs may say why."},
		{"feed/dnsbl:" + off, "curl_incomplete", nil, ""}, {"feed/dnsbl:" + unused, "curl_incomplete", nil, ""}, {"feed/dnsbl:" + feed, "curl_incomplete", nil, ""},
		{"feed/dnsbl:" + names, "regex_feed_heavy", nil, ""}, {"dnsbl/safesearch", "safesearch_row_refused", nil, ""},
		{"feed/ipv4:" + off, "curl_incomplete", nil, ""}, {"feed/ipv4:" + unused, "curl_incomplete", nil, ""}, {"ip-set/Gone/ipv4", "set_not_applied", nil, ""},
		{"ip-aggregate/permit/ipv4", "set_not_applied", nil, ""}, {"ip-set/Bad/ipv4", "member_refused", nil, ""}, {"feed/ipv4:" + feed, "rows_left_out", nil, ""},
	} {
		core.Mu.Lock()
		core.Failures = []map[string]any{{"resource": f.resource, "stage": "download", "code": f.code, "params": f.params, "message": "hunter2", "since": 100}}
		core.Mu.Unlock()
		failures, err := c.Failures(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		got := ""
		for _, l := range settings.Failed(failures) {
			what := l.Name
			if len(l.Refs) > 0 {
				what = fmt.Sprint(l.Refs)
			}
			got += fmt.Sprintf("%s %s %s: %v", l.Kind, what, l.Family, l.Reason)
			if l.Since != 100 {
				t.Errorf("since %d", l.Since)
			}
		}
		if got != f.want {
			t.Errorf("%s %s:\n%s, want\n%s", f.resource, f.code, got, f.want)
		}
	}
}

// A text names the source that it is about: the one that the settings have, or the one that failed.
func TestClientFailuresNameTheSource(t *testing.T) {
	core := pfbtest.New(t)
	settings, err := pfblockerng.Read(json.RawMessage(`{"pfblockerng":{"ipLists":[{"id":"ipl_1","name":"One","enabled":true,"family":"ipv4","entries":[{"kind":"country","ref":"XK","enabled":true}]}],
		"ipSettings":{"countrySource":"ip2location","asnSource":"ip2location"}}}`))
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range []struct {
		resource, code string
		params         map[string]any
		want           string
	}{
		{"feed/ipv4:country-XK", "country_not_in_data", nil, "IP2Location"}, {"geoip", "country_database_missing", nil, "IP2Location"},
		// What failed of a source that the settings had before is not the new one's: its file names it, or Core does.
		{"extra/geoip/GeoLite2-Country.tar.gz", "http_status", map[string]any{"status": 401}, "MaxMind"},
		{"extra/geoip/ipinfo_lite.mmdb", "http_status", map[string]any{"status": 503}, "IPinfo"},
		{"extra/geoip/ip2location_lite.mmdb", "http_status", map[string]any{"status": 401}, "IP2Location"},
		{"extra/geoip", "country_data_old", map[string]any{"reason": "http_status", "status": 401, "provider": "ipinfo"}, "IPinfo"},
		{"extra/geoip", "country_data_old", map[string]any{"reason": "http_status", "status": 503}, "MaxMind"},
	} {
		core.Mu.Lock()
		core.Failures = []map[string]any{{"resource": f.resource, "stage": "download", "code": f.code, "params": f.params, "since": 1}}
		core.Mu.Unlock()
		failures, err := pfblockerng.Client{Socket: core.Socket}.Failures(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		if got := settings.Failed(failures); len(got) != 1 || got[0].Reason.Params["source"] != f.want {
			t.Errorf("%s %s: %+v, not of %s", f.resource, f.code, got, f.want)
		}
	}
}

// The countries of a family that failed alike are one failure, as are the files of the country data.
func TestClientFailuresOfCountries(t *testing.T) {
	core := pfbtest.New(t)
	settings, err := pfblockerng.Read(json.RawMessage(`{"pfblockerng":{"ipLists":[
		{"id":"ipl_1","name":"One","enabled":true,"family":"ipv4","entries":[{"kind":"country","ref":"BR","enabled":true},{"kind":"country","ref":"DE","enabled":true},{"kind":"country","ref":"FR","enabled":true},{"kind":"asn","ref":"AS1","enabled":true},{"kind":"asn","ref":"AS2","enabled":true}]},
		{"id":"ipl_2","name":"Two","enabled":true,"family":"ipv4","entries":[{"kind":"country","ref":"DE","enabled":true},{"kind":"asn","ref":"AS2","enabled":true}]},
		{"id":"ipl_3","name":"Six","enabled":true,"family":"ipv6","entries":[{"kind":"country","ref":"DE","enabled":true}]}]}}`))
	if err != nil {
		t.Fatal(err)
	}
	fail := func(resource, code string, since int, status any) map[string]any {
		return map[string]any{"resource": resource, "stage": "download", "code": code, "params": map[string]any{"status": status}, "since": since}
	}
	core.Failures = []map[string]any{
		fail("extra/geoip/GeoLite2-Country-CSV.zip", "http_status", 9, 503), fail("extra/geoip/GeoLite2-Country.tar.gz", "http_status", 8, 503),
		fail("feed/ipv4:country-BR", "country_not_in_data", 7, nil), fail("feed/ipv4:country-DE", "ip_parse_failed", 5, nil),
		fail("feed/ipv4:country-FR", "country_not_in_data", 6, nil), fail("feed/ipv6:country-DE", "country_not_in_data", 4, nil),
		fail("feed/ipv4:asn-AS1", "asn_not_in_data", 3, nil), fail("feed/ipv4:asn-AS2", "asn_not_in_data", 2, nil),
		// A list as a whole for the reason of one of its countries before it.
		fail("ip-set/One/ipv4", "ip_parse_failed", 1, nil), fail("ip-set/Two/ipv4", "ip_parse_failed", 1, nil),
	}
	failures, err := pfblockerng.Client{Socket: core.Socket}.Failures(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	got := ""
	for _, l := range settings.Failed(failures) {
		got += fmt.Sprintf("%s%s%v%d %s %v\n", l.ID, l.Family, l.Refs, l.Since, l.Reason.Key, l.Reason.Params["count"])
	}
	if want := `[]8 pfblockerng.failed.countryStatus <nil>
ipv4[BR FR]6 pfblockerng.failed.countryNoData 2
ipv4[DE]5 pfblockerng.failed.unreadable <nil>
ipv6[DE]4 pfblockerng.failed.countryNoData 1
ipv4[AS1 AS2]2 pfblockerng.failed.asnNoData 2
ipl_1ipv4[]1 pfblockerng.failed.unreadable <nil>
ipl_2ipv4[]1 pfblockerng.failed.unreadable <nil>
`; got != want {
		t.Errorf("got\n%swant\n%s", got, want)
	}
}

// What pfB-DNS does, and whether it follows what it was told: another run of Core read the settings at its start.
func TestClientDNSStatus(t *testing.T) {
	core := pfbtest.New(t)
	c := pfblockerng.Client{Socket: core.Socket}
	told, err := c.SettingsChanged(t.Context())
	if err != nil || told != (pfblockerng.DNSChange{Instance: "one", Generation: 1}) {
		t.Fatalf("%+v %v", told, err)
	}
	status := func(answer string) (pfblockerng.DNSStatus, error) {
		core.Answer["GetDNSStatus"] = answer
		return c.DNSStatus(t.Context())
	}
	for answer, follows := range map[string]bool{
		`{"instance":"one","generation":0,"outcome":{"state":"starting"}}`: false,
		`{"instance":"one","generation":1,"outcome":{"state":"serving"}}`:  true,
		`{"instance":"one","generation":2,"outcome":{"state":"failed"}}`:   true,
		`{"instance":"two","generation":0,"outcome":{"state":"stopped"}}`:  true,
	} {
		if s, err := status(answer); err != nil || s.Follows(told) != follows || !strings.Contains(answer, `"`+string(s.State)+`"`) || s.Listening != nil {
			t.Errorf("%s: %+v %v", answer, s, err)
		}
	}
	s, err := status(`{"instance":"one","generation":1,"outcome":{"state":"serving"},"status":{"listeners":[
		{"transport":"udp","address":"127.0.0.1:53","state":"listening"},{"transport":"udp","address":"192.0.2.1:53","state":"refused","error":"hunter2"},
		{"transport":"tcp","address":"192.0.2.1:53","state":"listening"},{"transport":"udp","address":"[2001:db8::1]:53","state":"refused"}]}}`)
	// On 192.0.2.1 for TCP alone, which is not to serve on it.
	if want := []netip.Addr{netip.MustParseAddr("127.0.0.1")}; err != nil || !slices.Equal(s.Listening, want) {
		t.Errorf("listening %v %v", s.Listening, err)
	}
	for _, answer := range []string{`{}`, `{"outcome":{"state":"hunter2"}}`, `{"outcome":{"state":"serving"},"status":{"listeners":[{"address":"hunter2","state":"refused"}]}}`} {
		if s, err := status(answer); err == nil || strings.Contains(err.Error(), "hunter2") {
			t.Errorf("%s: %+v %v", answer, s, err)
		}
	}
}

// What Core's CrowdSec bouncer does: whether it runs, when it last read the server's decisions and last failed, and how many
// addresses it blocks.
func TestClientCrowdSec(t *testing.T) {
	core := pfbtest.New(t)
	c := pfblockerng.Client{Socket: core.Socket}
	core.Answer["CrowdSecStatus"] = `{"running":false,"status":null}`
	if s, err := c.CrowdSec(t.Context()); err != nil || s != (pfblockerng.CrowdSecStatus{}) {
		t.Errorf("none runs: %+v %v", s, err)
	}
	core.Answer["CrowdSecStatus"] = `{"running":true,"status":{"version":"1","start_time":100,"last_pull":160,"last_error_time":130,"last_error":"connection refused",
		"banned":{"ipv4":{"total":12,"origins":{"crowdsec":12}},"ipv6":{"total":3,"origins":{}}}}}`
	want := pfblockerng.CrowdSecStatus{Running: true, LastPull: 160, LastErrorTime: 130, BannedV4: 12, BannedV6: 3}
	if s, err := c.CrowdSec(t.Context()); err != nil || s != want {
		t.Errorf("%+v %v, not %+v", s, err, want)
	}
	for _, answer := range []string{`{}`, `{"running":true}`, `{"running":"hunter2"}`} {
		core.Answer["CrowdSecStatus"] = answer
		if s, err := c.CrowdSec(t.Context()); err == nil || strings.Contains(err.Error(), "hunter2") {
			t.Errorf("%s: %+v %v", answer, s, err)
		}
	}
}

// Whether Core listens for HAProxy, how many questions it was asked and answered with a refusal, and how many faults its
// connections with HAProxy had. Why it does not listen is Core's text, which stays in its log.
func TestClientSPOA(t *testing.T) {
	core := pfbtest.New(t)
	c := pfblockerng.Client{Socket: core.Socket}
	core.Answer["GetSPOAStatus"] = `{"enabled":true,"listen":"/run/pfblockerng-spoa/spoa.sock","generation":3,"aliases":[],"lookups":40,"blocked":7,"errors":2,"byAlias":{},"byFeed":{}}`
	want := pfblockerng.SPOAStatus{Listening: true, Asked: 40, Refused: 7, Errors: 2}
	if s, err := c.SPOA(t.Context()); err != nil || s != want {
		t.Errorf("%+v %v, not %+v", s, err, want)
	}
	// With CrowdSec alone "enabled" is false, and Core listens all the same.
	core.Answer["GetSPOAStatus"] = `{"enabled":false,"listen":"/run/pfblockerng-spoa/spoa.sock","lookups":1,"blocked":0,"errors":0}`
	if s, err := c.SPOA(t.Context()); err != nil || !s.Listening || s.Asked != 1 {
		t.Errorf("CrowdSec alone: %+v %v", s, err)
	}
	core.Answer["GetSPOAStatus"] = `{"enabled":true,"listen":"","listenError":"hunter2","lookups":0,"blocked":0,"errors":0}`
	if s, err := c.SPOA(t.Context()); err != nil || s != (pfblockerng.SPOAStatus{}) {
		t.Errorf("not listening: %+v %v", s, err)
	}
	for _, answer := range []string{`{}`, `{"listen":7}`, `{"listen":"hunter2","lookups":"x"}`} {
		core.Answer["GetSPOAStatus"] = answer
		if s, err := c.SPOA(t.Context()); err == nil || strings.Contains(err.Error(), "hunter2") {
			t.Errorf("%s: %+v %v", answer, s, err)
		}
	}
}
