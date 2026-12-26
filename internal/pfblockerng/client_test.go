package pfblockerng_test

import (
	"encoding/json"
	"errors"
	"fmt"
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
	if u, err := c.Update(t.Context()); err != nil || u != (pfblockerng.UpdateState{Trigger: "scheduled", ForceParse: true, ForceDownload: "none", Started: 100, Finished: 130, Result: pfblockerng.Failed}) {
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
	core := pfbtest.New(t)
	c := pfblockerng.Client{Socket: core.Socket}
	settings, err := pfblockerng.Read(json.RawMessage(`{"pfblockerng":{"ipSettings":{"combined":["deny"]},"ipLists":[
		{"id":"ipl_4","name":"Bad","enabled":true,"family":"ipv4","countries":["DE","FR"],"feeds":[{"name":"a","state":"enabled"},{"name":"off","state":"disabled"}]},
		{"id":"ipl_6","name":"Bad","enabled":true,"family":"ipv6"},{"id":"ipl_7","name":"Off","family":"ipv4","feeds":[{"name":"z"}]}]}}`))
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range []struct {
		resource, code string
		params         map[string]any
		want           string // "" is none
	}{
		{"feed/ipv4:a_v4", "http_status", map[string]any{"status": 404, "text": "hunter2"}, "ipl_4 Bad ipv4 a: The server sent no list. It answered with HTTP status 404."},
		{"feed/ipv4:a_v4", "http_status", map[string]any{"status": "hunter2"}, "ipl_4 Bad ipv4 a: The download failed. For a feed on this firewall itself, the file may be missing. System › Logs may say why."},
		{"feed/ipv4:a_v4", "http_status", map[string]any{"status": 404.5}, "ipl_4 Bad ipv4 a: The download failed. For a feed on this firewall itself, the file may be missing. System › Logs may say why."},
		{"feed/ipv4:a_v4", "http_status", map[string]any{"status": 99}, "ipl_4 Bad ipv4 a: The download failed. For a feed on this firewall itself, the file may be missing. System › Logs may say why."},
		{"feed/ipv4:a_v4", "http_status", map[string]any{"status": 999}, "ipl_4 Bad ipv4 a: The server sent no list. It answered with HTTP status 999."},
		{"feed/ipv4:a_v4", "http_status", map[string]any{"status": 1000}, "ipl_4 Bad ipv4 a: The download failed. For a feed on this firewall itself, the file may be missing. System › Logs may say why."},
		{"feed/ipv4:a_v4", "reputation_not_recorded", nil, "ipl_4 Bad ipv4 a: pfBlockerNG could not use one of its files or folders on this firewall. The disk may be full. System › Logs may say why."},
		{"feed/ipv4:a_v4", "et_reprocess_failed", nil, "ipl_4 Bad ipv4 a: pfBlockerNG could not use one of its files or folders on this firewall. The disk may be full. System › Logs may say why."},
		{"feed/ipv4:a_v4", "http_status", map[string]any{"status": -404}, "ipl_4 Bad ipv4 a: The download failed. For a feed on this firewall itself, the file may be missing. System › Logs may say why."},
		{"feed/ipv4:a_v4", "feed_fetch_failed", nil, "ipl_4 Bad ipv4 a: The download failed. For a feed on this firewall itself, the file may be missing. System › Logs may say why."},
		{"feed/ipv4:a_v4", "converter_script_needed", map[string]any{"kind": "json"}, "ipl_4 Bad ipv4 a: The download is JSON, not a plain list. Choose a script for the feed that reads it, or use an address that has the list as plain text."},
		{"feed/ipv4:a_v4", "converter_script_needed", map[string]any{"kind": "html"}, "ipl_4 Bad ipv4 a: The download is HTML, not a plain list. Choose a script for the feed that reads it, or use an address that has the list as plain text."},
		{"feed/ipv4:a_v4", "converter_script_needed", map[string]any{"kind": "xml"}, "ipl_4 Bad ipv4 a: The download is XML, not a plain list. Choose a script for the feed that reads it, or use an address that has the list as plain text."},
		{"feed/ipv4:a_v4", "converter_script_needed", map[string]any{"kind": "hunter2"}, "ipl_4 Bad ipv4 a: pfBlockerNG could not update it. System › Logs may say why."},
		{"feed/ipv4:a_v4", "no_usable_entry", map[string]any{"lines": 1, "skipped": 0}, "ipl_4 Bad ipv4 a: The download has no entry that pfBlockerNG can use. It could not read 1 line."},
		{"feed/ipv4:a_v4", "no_usable_entry", map[string]any{"lines": 1200, "skipped": 7}, "ipl_4 Bad ipv4 a: The download has no entry that pfBlockerNG can use. It could not read 1200 lines. Strict parsing of domains kept nothing from 7 of them."},
		{"feed/ipv4:a_v4", "no_usable_entry", map[string]any{"lines": 1, "skipped": 1}, "ipl_4 Bad ipv4 a: The download has no entry that pfBlockerNG can use. It could not read 1 line, from which strict parsing of domains kept nothing."},
		{"feed/ipv4:a_v4", "no_usable_entry", map[string]any{"lines": 3}, "ipl_4 Bad ipv4 a: The download has no entry that pfBlockerNG can use. It could not read 3 lines."},
		{"feed/ipv4:a_v4", "no_usable_entry", map[string]any{"lines": 3, "skipped": "7"}, "ipl_4 Bad ipv4 a: pfBlockerNG could not read the download as a list of addresses."},
		{"feed/ipv4:a_v4", "no_usable_entry", map[string]any{"lines": 3, "skipped": 0.5}, "ipl_4 Bad ipv4 a: pfBlockerNG could not read the download as a list of addresses."},
		{"feed/ipv4:a_v4", "no_usable_entry", map[string]any{"lines": 3, "skipped": 4}, "ipl_4 Bad ipv4 a: pfBlockerNG could not read the download as a list of addresses."},
		{"feed/ipv4:a_v4", "no_usable_entry", map[string]any{"lines": -3}, "ipl_4 Bad ipv4 a: pfBlockerNG could not read the download as a list of addresses."},
		{"feed/ipv4:a_v4", "no_usable_entry", map[string]any{"lines": 1e12}, "ipl_4 Bad ipv4 a: pfBlockerNG could not read the download as a list of addresses."},
		{"feed/ipv4:a_v4", "no_usable_entry", map[string]any{"lines": 0}, "ipl_4 Bad ipv4 a: pfBlockerNG could not read the download as a list of addresses."},
		{"feed/ipv4:a_v4", "from_the_future", nil, "ipl_4 Bad ipv4 a: pfBlockerNG could not update it. System › Logs may say why."},
		{"feed/ipv4:a_v4", "whois_partial", nil, "ipl_4 Bad ipv4 a: Some of the AS numbers or domains could not be resolved to addresses. Only the addresses of the others are used."},
		{"feed/custom:ipv6:Bad", "whois_failed", nil, "ipl_6 Bad ipv6 : None of the AS numbers or domains could be resolved to addresses."},
		{"feed/ipv4:a_v4", "list_script_refused", map[string]any{"slot": "pre", "script": "x"}, "ipl_4 Bad ipv4 a: The script of the feed could not be used, so the feed was not updated."},
		{"feed/ipv4:a_v4", "script_failed", nil, "ipl_4 Bad ipv4 a: The script of the feed failed on the download. System › Logs may say why."},
		{"ip-set/Bad/ipv6", "set_not_applied", nil, "ipl_6 Bad ipv6 : The firewall did not confirm that it took the new list, so it is not known which entries are in force. System › Logs may say why."},
		{"ip-aggregate/deny/ipv6", "set_not_applied", nil, " deny ipv6 : The firewall did not confirm that it took the new list, so it is not known which entries are in force. System › Logs may say why."},
		{"ip-set/feeds", "feed_lists_not_kept", nil, "   : pfBlockerNG could not use one of its files or folders on this firewall. The disk may be full. System › Logs may say why."},
		{"feed/ipv4:Bad_country_DE_v4", "feed_fetch_failed", nil, "ipl_4 Bad ipv4 [DE]: There is no data for this country. Country data comes from MaxMind, with the account ID and license key set in pfBlockerNG › IP › GeoIP."},
		{"feed/ipv4:Bad_country_FR_v4", "ip_parse_failed", nil, "ipl_4 Bad ipv4 [FR]: pfBlockerNG could not read the download as a list of addresses."},
		{"feed/ipv6:Bad_country_DE_v6", "feed_fetch_failed", nil, ""}, {"feed/ipv4:Bad_country_NL_v4", "feed_fetch_failed", nil, ""},
		{"extra/geoip/GeoLite2-Country-CSV.zip", "http_status", map[string]any{"status": 401}, "   : MaxMind refused the account ID or the license key. Check them in pfBlockerNG › IP › GeoIP. Any country data already here stays in use."},
		{"extra/geoip/GeoLite2-Country.tar.gz", "http_status", map[string]any{"status": 429}, "   : The country data could not be downloaded: MaxMind answered with HTTP status 429. Any country data already here stays in use."},
		{"extra/geoip/GeoLite2-Country.tar.gz", "extra_failed", nil, "   : The country data could not be downloaded or read. Any country data already here stays in use. System › Logs may say why."},
		{"extra/geoip/countries", "country_conversion_failed", nil, "   : The country data could not be downloaded or read. Any country data already here stays in use. System › Logs may say why."},
		{"extra/geoip/GeoLite2-Country.tar.gz", "http_status", map[string]any{"status": 403}, "   : MaxMind refused the account ID or the license key. Check them in pfBlockerNG › IP › GeoIP. Any country data already here stays in use."},
		{"extra/geoip", "country_data_old", nil, "   : The country data has had no successful check since 1970-01-01, and MaxMind requires current data. System › Logs may say why. The data here stays in use."},
		{"extra/geoip", "country_data_old", map[string]any{"reason": "extra_failed"}, "   : The country data has had no successful check since 1970-01-01, and MaxMind requires current data. System › Logs may say why. The data here stays in use."},
		{"extra/geoip", "country_data_old", map[string]any{"reason": "http_status", "status": 401}, "   : The country data has had no successful check since 1970-01-01, and MaxMind requires current data. MaxMind refuses the account ID or the license key. Correct them on pfBlockerNG › IP › GeoIP, and apply the change. The next daily check uses them. The data here stays in use."},
		{"extra/geoip", "country_data_old", map[string]any{"reason": "http_status", "status": 403}, "   : The country data has had no successful check since 1970-01-01, and MaxMind requires current data. MaxMind refuses the account ID or the license key. Correct them on pfBlockerNG › IP › GeoIP, and apply the change. The next daily check uses them. The data here stays in use."},
		{"extra/geoip", "country_data_old", map[string]any{"reason": "http_status", "status": 503}, "   : The country data has had no successful check since 1970-01-01, and MaxMind requires current data. MaxMind answers with HTTP status 503. The data here stays in use."},
		{"extra/geoip", "country_data_old", map[string]any{"reason": "http_status", "status": "hunter2"}, "   : The country data has had no successful check since 1970-01-01, and MaxMind requires current data. System › Logs may say why. The data here stays in use."},
		{"extra/geoip", "country_data_old", map[string]any{"reason": "country_conversion_failed"}, "   : The country lists have not been made from new country data since 1970-01-01, and MaxMind requires current data. pfBlockerNG tries again each day. System › Logs may say why. The lists here stay in use."},
		{"geoip", "country_lookup_failed", nil, "   : The country database cannot be opened. Until it can, dMax blocks no whole /24, and Max blocks no whole /24 while countries are excluded on IP › Reputation. System › Logs may say why."},
		{"geoip", "country_database_missing", nil, "   : There is no country database. It comes from MaxMind, with the account ID and license key set in pfBlockerNG › IP › GeoIP. Until it is there, dMax blocks no whole /24, and Max blocks no whole /24 while countries are excluded on IP › Reputation."},
		{"feed/ipv4:a_v4", "bind_address_family_missing", nil, "ipl_4 Bad ipv4 a: The list's Download from address has the wrong kind of address for this feed: IPv4 where the server or the proxy has only IPv6, or the other way around. Enter one of the other kind, or leave it empty."},
		{"dnsbl/ip-holes", "ip_unlocks_unreadable", nil, "   : Some of the unlocked addresses could not be read, so they are blocked again. If you still need them, unlock them again on pfBlockerNG › IP."},
		{"feed/ipv4:off_v4", "curl_incomplete", nil, ""}, {"feed/ipv4:z_v4", "curl_incomplete", nil, ""}, {"ip-set/Gone/ipv4", "set_not_applied", nil, ""},
		{"ip-aggregate/permit/ipv4", "set_not_applied", nil, ""}, {"ip-set/Bad/ipv4", "member_refused", nil, ""}, {"feed/ipv4:a_v4", "rows_left_out", nil, ""},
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
			what := l.Feed
			if len(l.Countries) > 0 {
				what = fmt.Sprint(l.Countries)
			}
			got += fmt.Sprintf("%s %s %s %s: %v", l.ID, l.Name, l.Family, what, l.Reason)
			if l.Since != 100 {
				t.Errorf("since %d", l.Since)
			}
		}
		if got != f.want {
			t.Errorf("%s %s:\n%s, want\n%s", f.resource, f.code, got, f.want)
		}
	}
}

// The countries of a list that failed alike are one failure, as are the files of the country data.
func TestClientFailuresOfCountries(t *testing.T) {
	core := pfbtest.New(t)
	settings, err := pfblockerng.Read(json.RawMessage(`{"pfblockerng":{"ipLists":[
		{"id":"ipl_1","name":"One","enabled":true,"family":"ipv4","countries":["BR","DE","FR"]},{"id":"ipl_2","name":"Two","enabled":true,"family":"ipv4","countries":["DE"]}]}}`))
	if err != nil {
		t.Fatal(err)
	}
	fail := func(resource, code string, since int, status any) map[string]any {
		return map[string]any{"resource": resource, "stage": "download", "code": code, "params": map[string]any{"status": status}, "since": since}
	}
	core.Failures = []map[string]any{
		fail("extra/geoip/GeoLite2-Country-CSV.zip", "http_status", 9, 503), fail("extra/geoip/GeoLite2-Country.tar.gz", "http_status", 8, 503),
		fail("feed/ipv4:One_country_BR_v4", "feed_fetch_failed", 7, nil), fail("feed/ipv4:One_country_DE_v4", "ip_parse_failed", 5, nil),
		fail("feed/ipv4:One_country_FR_v4", "feed_fetch_failed", 6, nil), fail("feed/ipv4:Two_country_DE_v4", "feed_fetch_failed", 4, nil),
		// The list as a whole for the reason of one of its countries before it, and a country for that of its list.
		fail("ip-set/One/ipv4", "ip_parse_failed", 3, nil), fail("ip-set/Two/ipv4", "ip_parse_failed", 2, nil), fail("feed/ipv4:Two_country_DE_v4", "ip_parse_failed", 1, nil),
	}
	failures, err := pfblockerng.Client{Socket: core.Socket}.Failures(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	got := ""
	for _, l := range settings.Failed(failures) {
		got += fmt.Sprintf("%s%v%d %s %v\n", l.ID, l.Countries, l.Since, l.Reason.Key, l.Reason.Params["count"])
	}
	if want := `[]8 pfblockerng.failed.countryStatus <nil>
ipl_1[BR FR]6 pfblockerng.failed.countryNoData 2
ipl_1[DE]5 pfblockerng.failed.unreadable <nil>
ipl_2[DE]4 pfblockerng.failed.countryNoData 1
ipl_1[]3 pfblockerng.failed.unreadable <nil>
ipl_2[]2 pfblockerng.failed.unreadable <nil>
ipl_2[DE]1 pfblockerng.failed.unreadable <nil>
`; got != want {
		t.Errorf("got\n%swant\n%s", got, want)
	}
}
