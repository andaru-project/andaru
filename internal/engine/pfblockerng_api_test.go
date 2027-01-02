package engine

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/andaru-project/andaru/internal/audit"
	"github.com/andaru-project/andaru/internal/authz"
	"github.com/andaru-project/andaru/internal/generation"
	"github.com/andaru-project/andaru/internal/msg"
	"github.com/andaru-project/andaru/internal/pfblockerng"
	"github.com/andaru-project/andaru/internal/pfblockerng/pfbtest"
)

func TestPfbAPI(t *testing.T) {
	b := newPfbBench(t)
	var down []string
	var broken error
	a := &pfbAPI{updates: b.pfbUpdates, down: func(context.Context) ([]string, error) { return down, broken }}
	call := func(method, path, body string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		a.ServeHTTP(w, withActor(httptest.NewRequest(method, path, strings.NewReader(body)), authz.ConfigurationWrite))
		return w
	}
	state := func(want string) {
		t.Helper()
		if w := call(http.MethodGet, pfbStatusPath, ""); w.Code != 200 || strings.TrimSpace(w.Body.String()) != want {
			t.Fatalf("status: %d %s\nwant %s", w.Code, w.Body, want)
		}
	}
	refused := func(status int, code string) {
		t.Helper()
		if w := call(http.MethodPost, pfbUpdatePath, ""); w.Code != status || !strings.Contains(w.Body.String(), `"`+code+`"`) {
			t.Fatalf("update: %d %s", w.Code, w.Body)
		}
	}
	const lists = `"lists":[{"id":"pfl_1","name":"Abuse","family":"ipv4"}],"feeds":[{"id":"` + pfbTestFeed + `","checkedAt":null}],"failures":[]}`
	const ended = `"update":{"trigger":"manual","startedAt":"2026-12-20T10:06:00Z","finishedAt":"2026-12-20T10:06:05Z","result":"success"}`
	b.run.settings.IPLists = append(b.run.settings.IPLists, pfblockerng.IPList{Name: "Off", Family: "ipv4"})
	b.core.NextDue = time.Date(2026, 12, 21, 0, 0, 0, 0, time.UTC).Unix()
	b.core.Checked = map[string]int64{"extra:dcc": time.Date(2026, 12, 20, 3, 0, 0, 0, time.UTC).Unix()}
	// Core does not know of the change before the token is there: no time is promised.
	state(`{"enabled":true,"core":true,"outpost":true,"updating":false,"update":null,"waiting":true,"applyPending":false,"nextUpdate":null,"nextScheduled":"2026-12-21T00:00:00Z","countriesCheckedAt":"2026-12-20T03:00:00Z",` + lists)
	b.after(0, "token 7, settings")
	b.core.Pending = true
	state(`{"enabled":true,"core":true,"outpost":true,"updating":false,"update":null,"waiting":true,"applyPending":false,"nextUpdate":"2026-12-20T10:15:00Z","nextScheduled":"2026-12-21T00:00:00Z","countriesCheckedAt":"2026-12-20T03:00:00Z",` + lists)
	b.clock = b.clock.Add(time.Minute)
	if w := call(http.MethodPost, pfbUpdatePath, ""); w.Code != 202 || b.core.Took() != "manual both none" {
		t.Fatalf("update: %d %s", w.Code, w.Body)
	}
	if s, err := b.status(t.Context(), nil); err != nil || !s.Updating || !s.Waiting || s.NextUpdate != nil {
		t.Fatalf("promises %v while an Update runs: %v", s.NextUpdate, err)
	}
	refused(409, "UPDATE_RUNS")
	b.core.Pending = false
	b.ends(pfblockerng.Succeeded)
	b.core.Checked["ipv4:"+pfbTestFeed] = b.clock.Unix()
	b.core.Refuse["GetSchedule"] = "internal" // no time is known then, which is not that there was no check
	state(`{"enabled":true,"core":false,"outpost":true,"updating":false,` + ended + `,"waiting":false,"applyPending":false,"nextUpdate":null,"nextScheduled":null,"countriesCheckedAt":null,` + lists)
	b.core.Pending = true
	if s, err := b.status(t.Context(), nil); err != nil || !s.Waiting || s.NextUpdate != nil {
		t.Fatalf("promises %v without Core: %v", s.NextUpdate, err)
	}
	b.core.Pending = false
	delete(b.core.Refuse, "GetSchedule")
	down = []string{generation.OutpostUnit}
	state(`{"enabled":true,"core":true,"outpost":false,"updating":false,` + ended + `,"waiting":false,"applyPending":false,"nextUpdate":null,"nextScheduled":"2026-12-21T00:00:00Z","countriesCheckedAt":"2026-12-20T03:00:00Z",` +
		strings.Replace(lists, "null", `"2026-12-20T10:06:05Z"`, 1))

	// A failure of a feed, and one of the whole list, which names no feed.
	b.core.Failures = []map[string]any{{"resource": "feed/ipv4:" + pfbTestFeed, "stage": "download", "code": "http_status", "params": map[string]any{"status": 404}, "message": "hunter2", "since": b.clock.Unix()},
		{"resource": "ip-set/Abuse/ipv4", "stage": "apply", "code": "set_id_taken", "message": "hunter2", "since": b.clock.Unix()}}
	b.restart()
	a.updates = b.pfbUpdates
	if w := call(http.MethodGet, pfbStatusPath, ""); !strings.Contains(w.Body.String(), `"failures":[{"kind":"feed","id":"`+pfbTestFeed+`","name":"a","family":"ipv4","since":"2026-12-20T10:06:05Z","reason":{"message":"The server sent no list. It answered with HTTP status 404.","key":"pfblockerng.failed.httpStatus","params":{"status":404}}},`+
		`{"kind":"list","id":"pfl_1","name":"Abuse","family":"ipv4","since":"2026-12-20T10:06:05Z","reason":{"message":"pfBlockerNG uses this name for a group of its own, so this one is left out. Choose another name.","key":"pfblockerng.failed.nameTaken"}}]`) {
		t.Fatalf("status: %s", w.Body)
	}
	b.core.Failures = nil
	b.restart()
	a.updates = b.pfbUpdates
	b.after(0, "settings")

	for body, want := range map[string]string{"{}": "manual both none", `{"forceParse":true}`: "manual both none parse", `{"forceDownload":"scheduled"}`: "manual both scheduled",
		`{"forceDownload":"feeds"}`: "manual both feeds", `{"forceParse":true,"forceDownload":"all"}`: "manual both all parse"} {
		before := b.core.Update
		if w := call(http.MethodPost, pfbUpdatePath, body); w.Code != 202 || b.core.Took() != want {
			t.Fatalf("%s: %d %s", body, w.Code, w.Body)
		}
		b.core.Running, b.core.Update = false, before
	}
	b.run.pending = true
	b.core.Pending = true
	if s, err := b.status(t.Context(), nil); err != nil || !s.ApplyPending || !s.Waiting || s.NextUpdate != nil {
		t.Fatalf("promises %v before the confirmation: %v", s.NextUpdate, err)
	}
	refused(409, "APPLY_PENDING")
	b.core.Pending = false
	b.run.pending = false
	b.after(0, "")
	b.core.Stop()
	refused(503, "PFBLOCKERNG_UNAVAILABLE")
	state(`{"enabled":true,"core":false,"outpost":false,"updating":false,` + ended + `,"waiting":false,"applyPending":false,"nextUpdate":null,"nextScheduled":null,"countriesCheckedAt":null,` + lists)
	b.set = pfblockerng.FileState{}
	refused(409, "PFBLOCKERNG_OFF")
	state(`{"enabled":false,"core":false,"outpost":false,"updating":false,"update":null,"waiting":false,"applyPending":false,"nextUpdate":null,"nextScheduled":null,"countriesCheckedAt":null,"lists":[],"feeds":[],"failures":[]}`)
	broken = errors.New("no systemd")
	for _, c := range []struct {
		method, path, body string
		status             int
	}{
		{http.MethodGet, pfbStatusPath, "", 503}, {http.MethodGet, pfbStatusPath + "?x=1", "", 400}, {http.MethodPost, pfbStatusPath, "", 405},
		{http.MethodGet, pfbUpdatePath, "", 405}, {http.MethodPost, pfbUpdatePath, `{"forceDownload":"everything"}`, 400}, {http.MethodPost, pfbUpdatePath, `{"forceDownload":""}`, 400},
		{http.MethodPost, pfbUpdatePath, `{"force":true}`, 400}, {http.MethodPost, pfbUpdatePath, `{"forceParse":"yes"}`, 400}, {http.MethodPost, pfbUpdatePath, "[]", 400},
	} {
		if w := call(c.method, c.path, c.body); w.Code != c.status {
			t.Errorf("%s %s: %d %s", c.method, c.path, w.Code, w.Body)
		}
	}
}

// Update now is audited as pfblockerng.update: a success, and a refusal as a failure.
func TestPfbUpdateNowIsAudited(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("audit store requires root")
	}
	stateDir := filepath.Join(t.TempDir(), "state")
	if err := os.Mkdir(stateDir, 0o700); err != nil {
		t.Fatal(err)
	}
	audits, err := audit.Open(t.Context(), stateDir)
	if err != nil {
		t.Fatal(err)
	}
	defer audits.Close()
	a := &pfbAPI{updates: newPfbBench(t).pfbUpdates, audits: audits}
	for range 2 { // the second while the first runs
		a.ServeHTTP(httptest.NewRecorder(), withActor(httptest.NewRequest(http.MethodPost, pfbUpdatePath, nil), authz.ConfigurationWrite))
	}
	events, err := audits.ListEvents(t.Context(), 0, 10)
	if err != nil {
		t.Fatal(err)
	}
	var results []audit.Result
	for _, e := range events {
		if e.Action != audit.ActionPfBlockerNGUpdate {
			t.Fatalf("event %+v", e)
		}
		results = append(results, e.Result)
	}
	if want := []audit.Result{audit.ResultPending, audit.ResultSuccess, audit.ResultPending, audit.ResultFailure}; !slices.Equal(results, want) {
		t.Fatalf("results %v, want %v", results, want)
	}
}

// An unlock is audited with its address and how long, and its early end with the address.
func TestPfbUnlocksAreAudited(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("audit store requires root")
	}
	stateDir := filepath.Join(t.TempDir(), "state")
	if err := os.Mkdir(stateDir, 0o700); err != nil {
		t.Fatal(err)
	}
	audits, err := audit.Open(t.Context(), stateDir)
	if err != nil {
		t.Fatal(err)
	}
	defer audits.Close()
	b, _ := unlockBench(t)
	a := &pfbAPI{updates: b.pfbUpdates, audits: audits}
	for _, r := range []*http.Request{
		httptest.NewRequest(http.MethodPost, pfbUnlocksPath, strings.NewReader(`{"address":"2001:DB8::1","duration":"24h"}`)),
		httptest.NewRequest(http.MethodDelete, pfbUnlockPath+"2001:db8::1", nil), httptest.NewRequest(http.MethodDelete, pfbUnlockPath+"2001:db8::1", nil),
	} {
		a.ServeHTTP(httptest.NewRecorder(), withActor(r, authz.ConfigurationWrite))
	}
	// Core has it and does not answer: whether it is unlocked is not known. A Core that does not run has nothing.
	b.core.Called = func(method string) {
		if method == "SetTemporaryIPUnlocks" {
			panic(http.ErrAbortHandler)
		}
	}
	unlock := func() {
		a.ServeHTTP(httptest.NewRecorder(), withActor(httptest.NewRequest(http.MethodPost, pfbUnlocksPath, strings.NewReader(`{"address":"192.0.2.1","duration":"5m"}`)), authz.ConfigurationApply))
	}
	unlock()
	b.core.Mu.Lock() // the call that broke off did not wait for Core
	b.core.Called = nil
	b.core.Mu.Unlock()
	b.core.Refuse["SetTemporaryIPUnlocks"] = "unavailable" // some of the sets may let it through
	unlock()
	b.core.Refuse["SetTemporaryIPUnlocks"] = "conflict"
	unlock()
	b.core.Stop()
	unlock()
	events, err := audits.ListEvents(t.Context(), 0, 20)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, e := range events {
		if e.Result != audit.ResultPending {
			got = append(got, string(e.Action)+" "+e.Target+" "+string(e.Result))
		}
	}
	if want := []string{"pfblockerng.unlocked 2001:db8::1 24h success", "pfblockerng.locked 2001:db8::1 success", "pfblockerng.locked 2001:db8::1 failure",
		"pfblockerng.unlocked 192.0.2.1 5m unavailable", "pfblockerng.unlocked 192.0.2.1 5m unavailable",
		"pfblockerng.unlocked 192.0.2.1 5m failure", "pfblockerng.unlocked 192.0.2.1 5m failure"}; !slices.Equal(got, want) {
		t.Fatalf("%q", got)
	}
}

// Countries are no feeds: they are shown where they fail only, by their codes.
func TestPfbStatusOfCountries(t *testing.T) {
	b := newPfbBench(t)
	l := &b.run.settings.IPLists[0]
	l.Entries = append(l.Entries, pfblockerng.Entry{Kind: "country", Ref: "BR", Enabled: true}, pfblockerng.Entry{Kind: "country", Ref: "DE", Enabled: true})
	// Nor is a feed shown that no list which is on uses.
	b.run.settings.IPFeeds = append(b.run.settings.IPFeeds, pfblockerng.Feed{ID: "unused"}, pfblockerng.Feed{ID: "entry-off"}, pfblockerng.Feed{ID: "list-off"})
	l.Entries = append(l.Entries, pfblockerng.Entry{Kind: "feed", Ref: "entry-off"})
	b.run.settings.IPLists = append(b.run.settings.IPLists, pfblockerng.IPList{ID: "off", Entries: []pfblockerng.Entry{{Kind: "feed", Ref: "list-off", Enabled: true}}})
	b.core.Failures = []map[string]any{{"resource": "feed/ipv4:country-BR", "stage": "parse", "code": "country_not_in_data", "message": "hunter2", "since": 100},
		{"resource": "feed/ipv4:country-DE", "stage": "parse", "code": "country_not_in_data", "message": "hunter2", "since": 100}}
	s, err := b.status(t.Context(), nil)
	if err != nil || len(s.Feeds) != 1 || s.Feeds[0].ID != pfbTestFeed {
		t.Fatalf("%+v %v", s.Feeds, err)
	}
	if len(s.Failures) != 1 || s.Failures[0].Kind != "country" || !slices.Equal(s.Failures[0].Refs, []string{"BR", "DE"}) || s.Failures[0].Reason.Key != "pfblockerng.failed.countryNoData" {
		t.Fatalf("%+v", s.Failures)
	}
}

// CrowdSec's state is shown while the settings have it on, with or without a list, and never as running when Core does not say.
func TestPfbStatusOfCrowdSec(t *testing.T) {
	b := newPfbBench(t)
	if s, err := b.status(t.Context(), nil); err != nil || s.CrowdSec != nil {
		t.Fatalf("CrowdSec is off: %+v %v", s.CrowdSec, err)
	}
	b.set.CrowdSec = true
	b.core.Answer["CrowdSecStatus"] = `{"running":true,"status":{"last_pull":160,"last_error_time":130,"last_error":"hunter2","banned":{"ipv4":{"total":12},"ipv6":{"total":3}}}}`
	a := &pfbAPI{updates: b.pfbUpdates, down: func(context.Context) ([]string, error) { return nil, nil }}
	w := httptest.NewRecorder()
	a.ServeHTTP(w, withActor(httptest.NewRequest(http.MethodGet, pfbStatusPath, nil), authz.ConfigurationWrite))
	if want := `"crowdsec":{"running":true,"pulledAt":"1970-01-01T00:02:40Z","failedAt":"1970-01-01T00:02:10Z","bannedV4":12,"bannedV6":3}}`; w.Code != 200 || !strings.HasSuffix(strings.TrimSpace(w.Body.String()), want) {
		t.Fatalf("status: %d %s", w.Code, w.Body)
	}
	b.core.Answer["CrowdSecStatus"] = `{"running":false,"status":null}`
	if s, err := b.status(t.Context(), nil); err != nil || s.CrowdSec == nil || s.CrowdSec.Running == nil || *s.CrowdSec.Running || s.CrowdSec.PulledAt != nil {
		t.Fatalf("the bouncer does not run: %+v %v", s.CrowdSec, err)
	}
	// Without a list too.
	b.set.Lists = false
	if s, err := b.status(t.Context(), nil); err != nil || s.Enabled || s.CrowdSec == nil || s.CrowdSec.Running == nil {
		t.Fatalf("CrowdSec alone: %+v %v", s, err)
	}
	b.core.Refuse["CrowdSecStatus"] = "internal"
	if s, err := b.status(t.Context(), nil); err != nil || s.CrowdSec == nil || s.CrowdSec.Running != nil {
		t.Fatalf("Core does not say: %+v %v", s.CrowdSec, err)
	}
}

// An Exempt list has no set, and is in effect as any other: the status has it, and when its feeds were checked.
func TestPfbStatusOfAnExemptList(t *testing.T) {
	b := newPfbBench(t)
	b.run.settings.IPLists[0].Action = "exempt"
	s, err := b.status(t.Context(), nil)
	if err != nil || len(s.Lists) != 1 || s.Lists[0].ID != "pfl_1" || len(s.Feeds) != 1 || s.Feeds[0].ID != pfbTestFeed {
		t.Fatalf("%+v %v", s, err)
	}
}

// The DNS lists that are on and their feeds are beside the IP lists, and so is what failed of them.
func TestPfbStatusOfDNSLists(t *testing.T) {
	b := newPfbBench(t)
	entry := func(ref string) pfblockerng.DNSEntry {
		return pfblockerng.DNSEntry{Kind: "feed", Ref: ref, Enabled: true}
	}
	b.run.settings.DNSSettings = &pfblockerng.DNSSettings{IDN: "off", YouTube: "off"}
	b.run.settings.DNSLists = []pfblockerng.DNSList{{ID: "dnl_1", Name: "Ads", Enabled: true, Entries: []pfblockerng.DNSEntry{entry("names"), {Kind: "feed", Ref: "entry-off"}}}, {ID: "dnl_2", Name: "Off", Entries: []pfblockerng.DNSEntry{entry("unused")}}}
	b.run.settings.DNSFeeds = []pfblockerng.Feed{{ID: "names", Name: "n", Family: "dnsbl"}, {ID: "unused", Family: "dnsbl"}, {ID: "entry-off", Family: "dnsbl"}}
	b.core.Checked = map[string]int64{"dnsbl:names": 200}
	b.core.Failures = []map[string]any{{"resource": "feed/dnsbl:names", "stage": "parse", "code": "dnsbl_parse_failed", "since": 100}, {"resource": "dnsbl/snapshot", "stage": "apply", "code": "dnsbl_snapshot_failed", "since": 100}}
	s, err := b.status(t.Context(), nil)
	if err != nil || len(s.Lists) != 2 || s.Lists[1] != (pfbListView{"dnl_1", "Ads", "dns"}) || len(s.Feeds) != 2 || s.Feeds[1].ID != "names" || s.Feeds[1].CheckedAt == nil || s.Feeds[1].CheckedAt.Unix() != 200 {
		t.Fatalf("%+v %v", s, err)
	}
	if len(s.Failures) != 2 || s.Failures[0].ID != "names" || s.Failures[0].Family != "dns" || s.Failures[1].Kind != "shared" || s.Failures[1].Family != "dns" {
		t.Fatalf("%+v", s.Failures)
	}
}

func TestPfbCountries(t *testing.T) {
	a := &pfbAPI{countries: filepath.Join(t.TempDir(), "countries.json")}
	call := func(method string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		a.ServeHTTP(w, withActor(httptest.NewRequest(method, pfbCountriesPath, nil), authz.ConfigurationRead))
		return w
	}
	if w := call(http.MethodGet); w.Code != 503 || !strings.Contains(w.Body.String(), `"api.pfblockerng.countriesUnavailable"`) {
		t.Fatalf("missing: %d %s", w.Code, w.Body)
	}
	if err := os.WriteFile(a.countries, []byte(`[[831053,"XK","Kosovo","Europe"]]`), 0o644); err != nil {
		t.Fatal(err)
	}
	if w := call(http.MethodGet); w.Code != 200 || strings.TrimSpace(w.Body.String()) != `{"countries":[{"code":"XK","continent":"europe"}]}` {
		t.Fatalf("countries: %d %s", w.Code, w.Body)
	}
	if w := call(http.MethodPost); w.Code != 405 {
		t.Fatalf("post: %d", w.Code)
	}
}

func TestPfbDoHServers(t *testing.T) {
	a := &pfbAPI{dohServers: filepath.Join(t.TempDir(), "doh_servers.txt")}
	call := func(method string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		a.ServeHTTP(w, withActor(httptest.NewRequest(method, pfbDoHServersPath, nil), authz.ConfigurationRead))
		return w
	}
	if w := call(http.MethodGet); w.Code != 503 || !strings.Contains(w.Body.String(), `"api.pfblockerng.dohServersUnavailable"`) {
		t.Fatalf("missing: %d %s", w.Code, w.Body)
	}
	write := func(text string) {
		if err := os.WriteFile(a.dohServers, []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if write("\n"); call(http.MethodGet).Code != 503 {
		t.Fatal("a list without a server is no list")
	}
	write("dns.google\na.example\n")
	if w := call(http.MethodGet); w.Code != 200 || strings.TrimSpace(w.Body.String()) != `{"servers":["a.example","dns.google"]}` {
		t.Fatalf("servers: %d %s", w.Code, w.Body)
	}
	if w := call(http.MethodPost); w.Code != 405 {
		t.Fatalf("post: %d", w.Code)
	}
}

// The catalog of known feeds is the one that Core uses, in the page's language, and the image's while Core does not run or
// gives none.
func TestPfbCatalog(t *testing.T) {
	b := newPfbBench(t)
	const group = `{"ipv4":{"PRI1":{"action":"block","cron":"Weekly","feeds":[{"feed":"%s","url":"https://x.example/","header":"X"}]}},"ipv6":{},"dnsbl":{},"credentials":{}}`
	bundle := filepath.Join(t.TempDir(), "feeds.bundle")
	if err := os.WriteFile(bundle, []byte("signature\n"+`{"catalog":`+strings.Replace(group, "%s", "Shipped", 1)+`,"categories":`+pfbtest.Categories+`,"texts":{"en":{"about":"English"},"pt_BR":{"about":"Português"}}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	a := &pfbAPI{updates: b.pfbUpdates, bundle: bundle}
	answers := func(query string, status int, want ...string) {
		t.Helper()
		w := httptest.NewRecorder()
		a.ServeHTTP(w, httptest.NewRequest(http.MethodGet, pfbCatalogPath+query, nil))
		if w.Code != status {
			t.Fatalf("%s: %d %s", query, w.Code, w.Body)
		}
		for _, text := range want {
			if !strings.Contains(w.Body.String(), text) {
				t.Fatalf("%s: %s\nwant %s", query, w.Body, text)
			}
		}
	}
	const shipped = `"i18n":{"en":{"about":"English"},"pt-BR":{"about":"Português"}}`
	b.core.Catalog = strings.Replace(group, "%s", "Newer", 1)
	answers("?locale=pt-BR", 200, `"name":"Newer"`, `"ipv6":[]`, `"dnsbl":[]`, `"i18n":{"pt-BR":{"about":"in pt-BR"}}`)
	answers("", 200, `{"version":"v2026-12-23.2.1115aa8","categories"`, `"i18n":{"en":{"about":"in en"}}`)
	b.core.Waiting = "v2026-12-31.3.a1f89cb"
	answers("", 200, `{"version":"v2026-12-23.2.1115aa8","waiting":"v2026-12-31.3.a1f89cb","categories"`)
	b.core.Catalog = `{"ipv4":[]}` // of a form that is not known here
	answers("?locale=pt-BR", 200, `"name":"Shipped"`, shipped)
	b.core.Catalog = ""
	answers("?locale=pt-BR", 200, `"name":"Shipped"`, shipped)
	// Core runs without a list too, for DNS or CrowdSec, and may have a newer catalog then.
	b.core.Catalog = strings.Replace(group, "%s", "Newer", 1)
	for _, b.set = range []pfblockerng.FileState{{ServesDNS: true}, {CrowdSec: true}} {
		answers("", 200, `"name":"Newer"`)
	}
	b.core.Called = func(method string) { t.Errorf("%s: nothing is on", method) }
	b.set = pfblockerng.FileState{}
	answers("?locale=pt-BR", 200, `"name":"Shipped"`, shipped)
	for _, query := range []string{"?locale=", "?locale=en&locale=de", "?locale=en&x=1", "?x=1", "?locale=e%22n"} {
		answers(query, 400, "INVALID_REQUEST")
	}
	a.bundle = "/nowhere"
	answers("", 503, "CATALOG_UNAVAILABLE")
	// A catalog of another form is no catalog either, rather than one that lacks a group.
	a.bundle = filepath.Join(t.TempDir(), "other.bundle")
	if err := os.WriteFile(a.bundle, []byte("signature\n"+`{"catalog":{"ipv4":{"TOR":{"action":"redirect","feeds":[]}}},"categories":`+pfbtest.Categories+`,"texts":{}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	answers("", 503, `"api.pfblockerng.catalogUnavailable"`)
	w := httptest.NewRecorder()
	a.ServeHTTP(w, httptest.NewRequest(http.MethodDelete, pfbCatalogPath, nil))
	if w.Code != 405 {
		t.Fatalf("delete: %d", w.Code)
	}
}

// A newer catalog is used once its version is named, which is audited with it.
func TestPfbCatalogAccepted(t *testing.T) {
	var audits *audit.Store
	if os.Geteuid() == 0 { // the store requires root
		stateDir := filepath.Join(t.TempDir(), "state")
		err := os.Mkdir(stateDir, 0o700)
		if err == nil {
			audits, err = audit.Open(t.Context(), stateDir)
		}
		if err != nil {
			t.Fatal(err)
		}
		defer audits.Close()
	}
	b := newPfbBench(t)
	b.core.Waiting = "v2026-12-31.3.a1f89cb"
	a := &pfbAPI{updates: b.pfbUpdates, audits: audits}
	ctx, leave := context.WithCancel(t.Context())
	accept := func(path, body string, status int, want string) {
		t.Helper()
		w := httptest.NewRecorder()
		a.ServeHTTP(w, withActor(httptest.NewRequestWithContext(ctx, http.MethodPost, path, strings.NewReader(body)), authz.ConfigurationApply))
		if w.Code != status || !strings.Contains(w.Body.String(), want) {
			t.Fatalf("%s: %d %s, want %d %s", body, w.Code, w.Body, status, want)
		}
	}
	for _, body := range []string{"", "{}", `{"version":""}`, `{"version":"v1 2"}`, `{"version":"v2026-12-31.3.a1f89cb","x":1}`} {
		accept(pfbCatalogPath, body, 400, `"api.pfblockerng.catalogInvalid"`)
	}
	accept(pfbCatalogPath+"?locale=en", `{"version":"v2026-12-31.3.a1f89cb"}`, 400, "INVALID_REQUEST")
	accept(pfbCatalogPath, `{"version":"v2026-12-30.1.0000000"}`, 409, "CATALOG_NOT_WAITING")
	accept(pfbCatalogPath, `{"version":"v2026-12-31.3.a1f89cb"}`, 200, `{"version":"v2026-12-31.3.a1f89cb"}`)
	if got := b.core.Took(); got != "accept v2026-12-31.3.a1f89cb" {
		t.Fatalf("Core took %q", got)
	}
	accept(pfbCatalogPath, `{"version":"v2026-12-23.2.1115aa8"}`, 200, `{"version":"v2026-12-23.2.1115aa8"}`) // in use already
	b.core.Refuse["AcceptFeedCatalog"] = "internal"                                                           // it may be in use all the same
	accept(pfbCatalogPath, `{"version":"v2026-12-31.3.a1f89cb"}`, 503, "PFBLOCKERNG_UNAVAILABLE")
	delete(b.core.Refuse, "AcceptFeedCatalog")
	b.core.Waiting = "v2027-01-01.1.0000000"
	b.core.Called = func(string) { leave() } // the client is gone before Core answers
	accept(pfbCatalogPath, `{"version":"v2027-01-01.1.0000000"}`, 200, `{"version":"v2027-01-01.1.0000000"}`)
	ctx = t.Context()
	b.core.Stop()
	accept(pfbCatalogPath, `{"version":"v2026-12-31.3.a1f89cb"}`, 503, "PFBLOCKERNG_UNAVAILABLE")
	if audits == nil {
		return
	}
	events, err := audits.ListEvents(t.Context(), 0, 20)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, e := range events {
		if e.Result != audit.ResultPending {
			got = append(got, string(e.Action)+" "+e.Target+" "+string(e.Result))
		}
	}
	if want := []string{"pfblockerng.catalog_accepted v2026-12-30.1.0000000 failure", "pfblockerng.catalog_accepted v2026-12-31.3.a1f89cb success",
		"pfblockerng.catalog_accepted v2026-12-23.2.1115aa8 success",
		"pfblockerng.catalog_accepted v2026-12-31.3.a1f89cb unavailable",
		"pfblockerng.catalog_accepted v2027-01-01.1.0000000 success",
		"pfblockerng.catalog_accepted v2026-12-31.3.a1f89cb unavailable"}; !slices.Equal(got, want) {
		t.Fatalf("audited %q, want %q", got, want)
	}
}

// While the running configuration lets HAProxy ask, the status says whether Core listens and what it answered; Core's
// reason for not listening is not passed on.
func TestPfbStatusOfHAProxy(t *testing.T) {
	b := newPfbBench(t)
	if s, err := b.status(t.Context(), nil); err != nil || s.HAProxy != nil {
		t.Fatalf("off: %+v %v", s.HAProxy, err)
	}
	b.set.HAProxy = true
	b.core.Answer["GetSPOAStatus"] = `{"enabled":true,"listen":"/run/pfblockerng-spoa/spoa.sock","lookups":40,"blocked":7,"errors":2}`
	a := &pfbAPI{updates: b.pfbUpdates, down: func(context.Context) ([]string, error) { return nil, nil }}
	w := httptest.NewRecorder()
	a.ServeHTTP(w, withActor(httptest.NewRequest(http.MethodGet, pfbStatusPath, nil), authz.ConfigurationWrite))
	if want := `"haproxy":{"listening":true,"asked":40,"refused":7,"errors":2}}`; w.Code != 200 || !strings.HasSuffix(strings.TrimSpace(w.Body.String()), want) {
		t.Fatalf("status: %d %s", w.Code, w.Body)
	}
	b.core.Answer["GetSPOAStatus"] = `{"enabled":true,"listen":"","listenError":"hunter2","lookups":0,"blocked":0,"errors":0}`
	w = httptest.NewRecorder()
	a.ServeHTTP(w, withActor(httptest.NewRequest(http.MethodGet, pfbStatusPath, nil), authz.ConfigurationWrite))
	if !strings.Contains(w.Body.String(), `"haproxy":{"listening":false,`) || strings.Contains(w.Body.String(), "hunter2") {
		t.Fatalf("not listening: %s", w.Body)
	}
	// Without a list too, and unknown when Core does not say.
	b.set.Lists, b.set.CrowdSec = false, true
	b.core.Answer["CrowdSecStatus"] = `{"running":false,"status":null}`
	if s, err := b.status(t.Context(), nil); err != nil || s.HAProxy == nil || s.HAProxy.Listening == nil {
		t.Fatalf("CrowdSec alone: %+v %v", s, err)
	}
	b.core.Refuse["GetSPOAStatus"] = "internal"
	if s, err := b.status(t.Context(), nil); err != nil || s.HAProxy == nil || s.HAProxy.Listening != nil {
		t.Fatalf("Core does not say: %+v %v", s.HAProxy, err)
	}
}

func TestPfbTextCheck(t *testing.T) {
	var got pfblockerng.Feed
	var lists []string
	var broken error
	a := &pfbAPI{saved: func(context.Context) (json.RawMessage, error) { return json.RawMessage(`{"saved":1}`), nil },
		lines: func(_ context.Context, saved json.RawMessage, feed pfblockerng.Feed, in []string) ([]pfblockerng.Line, error) {
			if string(saved) != `{"saved":1}` {
				t.Errorf("checked with %s", saved)
			}
			got, lists = feed, in
			return []pfblockerng.Line{{Line: 2, Reason: msg.New("pfblockerng.checkFailed")}}, broken
		}}
	call := func(method, body string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		a.ServeHTTP(w, withActor(httptest.NewRequest(method, pfbTextCheckPath, strings.NewReader(body)), authz.ConfigurationWrite))
		return w
	}
	if w := call(http.MethodPost, `{"id":"f1","family":"dns","content":"domains","text":"a.example\nno such","lists":["l1"]}`); w.Code != 200 || !strings.HasPrefix(w.Body.String(), `{"lines":[{"line":2,"reason":{`) || !strings.Contains(w.Body.String(), `"key":"pfblockerng.checkFailed"`) {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	if got.ID != "f1" || got.Content != "domains" || got.Text != "a.example\nno such" || !slices.Equal(lists, []string{"l1"}) {
		t.Errorf("%+v %v", got, lists)
	}
	if w := call(http.MethodPost, `{"id":"f1","family":"ipv4","text":"`+strings.Repeat(`\n`, maxCheckedText)+`"}`); w.Code != 200 {
		t.Errorf("the longest text: %d %s", w.Code, w.Body)
	}
	for name, body := range map[string]string{
		"no body": "", "no text": `{"id":"f1","family":"ipv4"}`, "no ID": `{"family":"ipv4","text":""}`, "another field": `{"id":"f1","family":"ipv4","text":"","name":"x"}`, "another family": `{"id":"f1","family":"dnsbl","content":"domains","text":""}`,
		"addresses with a content": `{"id":"f1","family":"ipv4","content":"tlds","text":""}`, "names without one": `{"id":"f1","family":"dns","text":""}`,
		"a longer text": `{"id":"f1","family":"ipv4","text":"` + strings.Repeat("a", maxCheckedText+1) + `"}`,
	} {
		if w := call(http.MethodPost, body); w.Code != 400 || !strings.Contains(w.Body.String(), `"api.pfblockerng.textInvalid"`) {
			t.Errorf("%s: %d %s", name, w.Code, w.Body)
		}
	}
	if w := call(http.MethodGet, ""); w.Code != 405 {
		t.Errorf("get: %d", w.Code)
	}
	broken = errors.New("no Core")
	if w := call(http.MethodPost, `{"id":"f1","family":"ipv4","text":"x"}`); w.Code != 503 || strings.Contains(w.Body.String(), "no Core") {
		t.Errorf("no answer: %d %s", w.Code, w.Body)
	}
}

func TestObliviousDNSUpstreamCheck(t *testing.T) {
	core := pfbtest.New(t)
	a := &pfbAPI{updates: &pfbUpdates{core: pfblockerng.Client{Socket: core.Socket}}}
	const method = "CheckUpstreamServers"
	const path = "/api/v1/pfblockerng/upstream-check"
	const pair = `{"host":"dns.example","relay":"https://relay.example/proxy"}`
	const want = `{"row":{"host":"dns.example","relay":"https://relay.example/proxy","transport":"odoh"}}`
	core.Received = func(name string, raw []byte) {
		if name != method || string(raw) != want {
			t.Errorf("Core got %s %s, want %s %s", name, raw, method, want)
		}
	}
	post := func(body string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		a.ServeHTTP(w, withActor(httptest.NewRequest(http.MethodPost, path, strings.NewReader(body)), authz.ConfigurationWrite))
		return w
	}
	core.Answer[method] = `{"servers":[{"addresses":[{"works":true}]}]}`
	if w := post(pair); w.Code != http.StatusOK || strings.TrimSpace(w.Body.String()) != `{"works":true}` {
		t.Fatalf("working pair: %d %s", w.Code, w.Body)
	}
	core.Answer[method] = `{"servers":[{"addresses":[{"works":false,"reason":"ODoH relay: HTTP status 502"}]}]}`
	if w := post(pair); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "ODoH relay: HTTP status 502") {
		t.Errorf("failed relay: %d %s", w.Code, w.Body)
	}
	if w := post(`{"relay":"https://relay.example/proxy"}`); w.Code != http.StatusBadRequest {
		t.Errorf("missing target: %d %s", w.Code, w.Body)
	}
	core.Refuse[method] = "invalid_argument"
	if w := post(pair); w.Code != http.StatusBadRequest {
		t.Errorf("Core refuses a pair: %d %s", w.Code, w.Body)
	}
	core.Stop()
	if w := post(pair); w.Code != http.StatusServiceUnavailable {
		t.Errorf("Core unavailable: %d %s", w.Code, w.Body)
	}
}
