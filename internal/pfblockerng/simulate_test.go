package pfblockerng_test

import (
	"encoding/json"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/andaru-project/andaru/internal/pfblockerng"
	"github.com/andaru-project/andaru/internal/pfblockerng/pfbtest"
)

func startMockCore(t *testing.T, fn func(method string, body map[string]any) string) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "pfbsim")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	sock := filepath.Join(dir, "api.sock")

	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		mu.Lock()
		ans := fn(strings.TrimPrefix(r.URL.Path, "/v1/"), body)
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(ans))
	})}
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = srv.Serve(l)
	}()
	t.Cleanup(func() {
		_ = srv.Close()
		<-done
	})
	return sock
}

func TestLookupListed(t *testing.T) {
	var gotMethod string
	var gotBody map[string]any
	answer := `{
		"addresses": [
			{
				"address": "198.51.100.10",
				"country": "US",
				"asn": "   ASN:  AS64496 | domain:  example.com | name:  Example Net |",
				"unknown": [],
				"sets": [
					{
						"table": "pfB_Block_v4",
						"state": "held",
						"entry": "198.51.100.0/24",
						"feeds": [{"feed": "BadFeed", "entry": "198.51.100.0/24"}],
						"reputation": {"network": "198.51.100.0/24", "feed": "Reputation", "entry": "198.51.100.0/24"}
					},
					{
						"table": "pfB_Open_v4",
						"state": "unlocked",
						"expires": 1797761400,
						"entry": "198.51.100.10"
					},
					{
						"table": "pfB_Exempted_v4",
						"state": "exempt",
						"entry": "198.51.100.10"
					},
					{
						"table": "pfB_New_v4",
						"state": "unknown",
						"reason": "not_applied",
						"pending": true
					},
					{
						"table": "pfB_Future_v4",
						"state": "brand_new_state_from_future_core"
					}
				]
			},
			{
				"address": "1.1.1.1",
				"unknown": ["sets"],
				"sets": []
			}
		]
	}`

	sock := startMockCore(t, func(method string, body map[string]any) string {
		gotMethod, gotBody = method, body
		return answer
	})

	c := pfblockerng.Client{Socket: sock}
	got, err := c.LookupListed(t.Context(), []netip.Addr{
		netip.MustParseAddr("198.51.100.10"),
		netip.MustParseAddr("1.1.1.1"),
	})
	if err != nil {
		t.Fatalf("LookupListed: %v", err)
	}
	if gotMethod != "LookupListed" {
		t.Fatalf("method = %q, want LookupListed", gotMethod)
	}
	if _, hasReqID := gotBody["requestId"]; hasReqID {
		t.Fatalf("LookupListed must not send requestId, got %v", gotBody)
	}
	if len(got) != 2 {
		t.Fatalf("len = %d, want 2", len(got))
	}
	first := got[0]
	if first.Address != netip.MustParseAddr("198.51.100.10") || first.Country != "US" || first.ASN != "AS64496" || first.ASName != "Example Net" || first.SetsUnknown {
		t.Fatalf("unexpected first: %+v", first)
	}
	if len(first.Sets) != 5 {
		t.Fatalf("sets len = %d, want 5", len(first.Sets))
	}
	if first.Sets[0].State != pfblockerng.SetHeld || len(first.Sets[0].Feeds) != 1 || first.Sets[0].Feeds[0].Feed != "BadFeed" || first.Sets[0].Reputation != (pfblockerng.Reputed{Network: "198.51.100.0/24", Feed: "Reputation", Entry: "198.51.100.0/24"}) {
		t.Fatalf("held set mismatch: %+v", first.Sets[0])
	}
	if first.Sets[1].State != pfblockerng.SetUnlocked || first.Sets[1].Expires != 1797761400 || first.Sets[1].Reputation.Network != "" {
		t.Fatalf("unlocked set mismatch: %+v", first.Sets[1])
	}
	if first.Sets[2].State != pfblockerng.SetExempt {
		t.Fatalf("exempt set mismatch: %+v", first.Sets[2])
	}
	if first.Sets[3].State != pfblockerng.SetUnknown || first.Sets[3].Reason != pfblockerng.SetReasonNotApplied || !first.Sets[3].Pending {
		t.Fatalf("unknown/pending set mismatch: %+v", first.Sets[3])
	}
	// Any unrecognized state from Core must become SetUnknown, never held/pass.
	if first.Sets[4].State != pfblockerng.SetUnknown || first.Sets[4].Reason != pfblockerng.SetReasonUnknown {
		t.Fatalf("unrecognized state must map to unknown: %+v", first.Sets[4])
	}
	if !got[1].SetsUnknown {
		t.Fatalf("expected SetsUnknown=true on second address: %+v", got[1])
	}
}

func TestLookupListedErrors(t *testing.T) {
	core := pfbtest.New(t)
	c := pfblockerng.Client{Socket: core.Socket}
	core.Answer["LookupListed"] = `{"addresses":[]}`
	if _, err := c.LookupListed(t.Context(), []netip.Addr{netip.MustParseAddr("1.1.1.1")}); err == nil {
		t.Fatal("expected mismatch error on short addresses array")
	}
	core.Answer["LookupListed"] = `{"addresses":[{"address":"not-an-ip-hunter2"}]}`
	if _, err := c.LookupListed(t.Context(), []netip.Addr{netip.MustParseAddr("1.1.1.1")}); err == nil || strings.Contains(err.Error(), "hunter2") {
		t.Fatalf("expected redacted parse error, got %v", err)
	}
}

func TestSimulateDNS(t *testing.T) {
	var gotBody map[string]any
	var response string
	sock := startMockCore(t, func(_ string, body map[string]any) string {
		gotBody = body
		return response
	})

	c := pfblockerng.Client{Socket: sock}

	// 1. Blocked by DNSBL with withheld address in ip_lists and an unrecognized segment code.
	response = `{
		"input": {"kind": "domain", "target": "ads.example", "qtype": "A"},
		"segments": [
			{"id": "access", "status": "pass", "code": "allowed"},
			{"id": "own_answer", "status": "pass", "code": "none"},
			{"id": "clients", "status": "pass", "code": "policies"},
			{"id": "layers", "status": "blocked", "code": "block", "params": {"policy": "baseline", "rule": "ads.example"}},
			{"id": "resolution", "status": "skipped", "code": "not_needed"},
			{"id": "cname", "status": "skipped", "code": "not_resolved"},
			{"id": "answer", "status": "blocked", "code": "blocked", "details": {"rcode": "NOERROR", "policy": "baseline", "rule": "ads.example", "action": "block"}},
			{"id": "future_segment", "status": "pass", "code": "future_pass"},
			{"id": "layers", "status": "pass", "code": "unrecognized_core_code"},
			{"id": "ip_lists", "status": "blocked", "code": "blocked", "details": [
				{"address": "198.51.100.42", "unknown": [], "sets": [{"table": "pfB_Ads_v4", "state": "held", "entry": "198.51.100.42/32"}]}
			]},
			{"id": "firewall", "status": "unknown", "code": "platform"}
		],
		"changes": [{"layer": "dns", "code": "add_entry", "action": "permit", "list": "fed_1", "group": "Ads", "entry": "ads.example", "policies": ["pol_1"]}]
	}`
	res, err := c.SimulateDNS(t.Context(), pfblockerng.DNSSimulateRequest{
		Target:          "ads.example",
		Client:          netip.MustParseAddr("192.168.1.50"),
		Qtype:           "A",
		ResolveUpstream: true,
	})
	if err != nil {
		t.Fatalf("SimulateDNS: %v", err)
	}
	if _, hasReqID := gotBody["requestId"]; hasReqID {
		t.Fatalf("SimulateTraffic must not send requestId: %v", gotBody)
	}
	change := pfblockerng.Change{Layer: pfblockerng.ChangeDNS, Code: pfblockerng.ChangeAdd, Action: pfblockerng.ChangePermit, List: "fed_1", Group: "Ads", Entry: "ads.example", Policies: []string{"pol_1"}}
	if !reflect.DeepEqual(res.Changes, []pfblockerng.Change{change}) {
		t.Errorf("changes: %+v", res.Changes)
	}
	// Those of an address, which has no step of its own here.
	got, err := c.AddressChanges(t.Context(), netip.MustParseAddr("192.168.1.50"), netip.MustParseAddr("192.0.2.1"))
	if err != nil || !reflect.DeepEqual(got, res.Changes) || gotBody["target"] != "192.0.2.1" || gotBody["client"] != "192.168.1.50" || gotBody["direction"] != "egress" {
		t.Errorf("of an address: %+v %v, asked %v", got, err, gotBody)
	}
	gotBody["resolveUpstream"] = true
	if gotBody["resolveUpstream"] != true {
		t.Fatalf("resolveUpstream = %v, want true", gotBody["resolveUpstream"])
	}
	if !res.Blocked || res.Target != "ads.example" || !res.AddressesKnown {
		t.Fatalf("unexpected res: %+v", res)
	}
	if !slices.Equal(res.Addresses, []netip.Addr{netip.MustParseAddr("198.51.100.42")}) {
		t.Fatalf("addresses = %v", res.Addresses)
	}
	if len(res.Listed) != 1 || len(res.Listed[0].Sets) != 1 || res.Listed[0].Sets[0].State != pfblockerng.SetHeld {
		t.Fatalf("listed = %+v", res.Listed)
	}
	// Unknown segment and unknown code must both map to DNSUnknown (never DNSPass).
	if len(res.Steps) != 9 {
		t.Fatalf("steps len = %d, want 9 (7 known + 2 unknown, skipping ip_lists and firewall)", len(res.Steps))
	}
	if res.Steps[7].Status != pfblockerng.DNSUnknown || res.Steps[7].Code != pfblockerng.DNSCodeUnknown {
		t.Fatalf("unknown segment must map to unknown: %+v", res.Steps[7])
	}
	if res.Steps[8].Status != pfblockerng.DNSUnknown || res.Steps[8].Code != pfblockerng.DNSCodeUnknown {
		t.Fatalf("unknown code must map to unknown: %+v", res.Steps[8])
	}

	// 2. Normal answered query: answer precedes ip_lists, addresses must NOT be duplicated.
	response = `{
		"input": {"kind": "domain", "target": "example.com", "qtype": "A"},
		"segments": [
			{"id": "access", "status": "pass", "code": "allowed"},
			{"id": "answer", "status": "pass", "code": "answered", "details": {"rcode": "NOERROR", "addresses": ["1.1.1.1"]}},
			{"id": "ip_lists", "status": "pass", "code": "no_match", "details": [
				{"address": "1.1.1.1", "unknown": [], "sets": []}
			]},
			{"id": "firewall", "status": "unknown", "code": "platform"}
		]
	}`
	res, err = c.SimulateDNS(t.Context(), pfblockerng.DNSSimulateRequest{
		Target:          "example.com",
		Client:          netip.MustParseAddr("192.168.1.50"),
		Qtype:           "A",
		ResolveUpstream: true,
	})
	if err != nil {
		t.Fatalf("SimulateDNS normal: %v", err)
	}
	if !res.AddressesKnown || !slices.Equal(res.Addresses, []netip.Addr{netip.MustParseAddr("1.1.1.1")}) {
		t.Fatalf("expected single address [1.1.1.1], got %v (known=%v)", res.Addresses, res.AddressesKnown)
	}

	// 3. answer carries sinkhole/redirect IP, but ip_lists says not_resolved: Addresses must stay empty and AddressesKnown=false.
	response = `{
		"input": {"kind": "domain", "target": "example.com", "qtype": "A"},
		"segments": [
			{"id": "access", "status": "pass", "code": "allowed"},
			{"id": "resolution", "status": "skipped", "code": "resolve_off"},
			{"id": "answer", "status": "unknown", "code": "unknown", "params": {"because": "resolution", "state": "stopped"}, "details": {"addresses": ["0.0.0.0"]}},
			{"id": "ip_lists", "status": "unknown", "code": "not_resolved"},
			{"id": "firewall", "status": "unknown", "code": "platform"}
		]
	}`
	res, err = c.SimulateDNS(t.Context(), pfblockerng.DNSSimulateRequest{
		Target:          "example.com",
		Client:          netip.MustParseAddr("192.168.1.50"),
		Qtype:           "A",
		ResolveUpstream: false,
	})
	if err != nil {
		t.Fatalf("SimulateDNS resolveUpstream=false: %v", err)
	}
	if gotBody["resolveUpstream"] != false {
		t.Fatalf("resolveUpstream = %v, want false", gotBody["resolveUpstream"])
	}
	if res.AddressesKnown || len(res.Addresses) != 0 {
		t.Fatalf("not_resolved must clear answer addresses and set AddressesKnown=false: %+v", res)
	}
	ansStep := res.Steps[2]
	if ansStep.Params["because"] != "resolution" || ansStep.Params["state"] != "stopped" {
		t.Fatalf("expected because/state params forwarded, got %+v", ansStep.Params)
	}

	// 4. Malformed ip_lists details must return an error rather than silently yielding empty addresses.
	response = `{
		"input": {"kind": "domain", "target": "example.com", "qtype": "A"},
		"segments": [
			{"id": "answer", "status": "pass", "code": "answered"},
			{"id": "ip_lists", "status": "pass", "code": "no_match", "details": {"unexpected":"object"}}
		]
	}`
	if _, err := c.SimulateDNS(t.Context(), pfblockerng.DNSSimulateRequest{Target: "example.com"}); err == nil {
		t.Fatal("expected error for malformed ip_lists details")
	}

	// 5. Unrecognized ip_lists code or status fails closed (AddressesKnown=false, DNSUnknown step).
	response = `{
		"input": {"kind": "domain", "target": "example.com", "qtype": "A"},
		"segments": [
			{"id": "answer", "status": "pass", "code": "answered", "details": {"addresses": ["1.1.1.1"]}},
			{"id": "ip_lists", "status": "pass", "code": "future_partial", "details": [{"address": "1.1.1.1", "unknown": [], "sets": []}]}
		]
	}`
	res, err = c.SimulateDNS(t.Context(), pfblockerng.DNSSimulateRequest{Target: "example.com"})
	if err != nil {
		t.Fatalf("SimulateDNS unknown ip_lists code: %v", err)
	}
	if res.AddressesKnown || len(res.Addresses) != 0 {
		t.Fatalf("unrecognized ip_lists code must fail closed: %+v", res)
	}
	if !slices.ContainsFunc(res.Steps, func(s pfblockerng.DNSStep) bool {
		return s.ID == pfblockerng.DNSStepUnknown && s.Status == pfblockerng.DNSUnknown && s.Code == pfblockerng.DNSCodeUnknown
	}) {
		t.Fatalf("expected unknown ip_lists step, got %+v", res.Steps)
	}

	// 6. ip_lists with status=unknown and code=no_address must also fail closed.
	response = `{
		"input": {"kind": "domain", "target": "example.com", "qtype": "A"},
		"segments": [
			{"id": "answer", "status": "pass", "code": "answered"},
			{"id": "ip_lists", "status": "unknown", "code": "no_address"}
		]
	}`
	res, err = c.SimulateDNS(t.Context(), pfblockerng.DNSSimulateRequest{Target: "example.com"})
	if err != nil {
		t.Fatalf("SimulateDNS unknown/no_address: %v", err)
	}
	if res.AddressesKnown || !slices.ContainsFunc(res.Steps, func(s pfblockerng.DNSStep) bool { return s.Status == pfblockerng.DNSUnknown }) {
		t.Fatalf("unknown+no_address must fail closed: %+v", res)
	}
}

func TestUnchangedTables(t *testing.T) {
	read := func(raw string) *pfblockerng.Settings {
		t.Helper()
		s, err := pfblockerng.Read(json.RawMessage(raw))
		if err != nil {
			t.Fatalf("Read: %v", err)
		}
		return s
	}

	base := `{
		"pfblockerng": {
			"ipSettings": {"place": "listsFirst", "combined": ["deny"]},
			"credentials": [{"id": "crd_1", "name": "FeedCred", "secrets": {"token": {"secret": "sec_1", "version": "v1"}}}],
			"ipFeeds": [
				{"id": "ipf_a", "name": "FeedA", "family": "ipv4", "kind": "custom", "state": "enabled", "text": "198.51.100.0/24", "credential": "crd_1"},
				{"id": "ipf_b", "name": "FeedB", "family": "ipv4", "kind": "custom", "state": "enabled", "text": "203.0.113.0/24"}
			],
			"ipLists": [
				{"id": "ipl_a", "name": "ListA", "enabled": true, "family": "ipv4", "action": "deny", "inbound": {}, "entries": [{"kind": "feed", "ref": "ipf_a", "enabled": true}]},
				{"id": "ipl_b", "name": "ListB", "enabled": true, "family": "ipv4", "action": "deny", "outbound": {}, "entries": [{"kind": "feed", "ref": "ipf_b", "enabled": true}]},
				{"id": "ipl_c", "name": "AliasC", "enabled": true, "family": "ipv4", "action": "alias", "contents": "deny", "entries": [{"kind": "feed", "ref": "ipf_b", "enabled": true}]}
			]
		}
	}`
	live := read(base)

	// Identical: all tables including combined are unchanged.
	same := live.UnchangedTables(live)
	for _, tbl := range []string{"pfB_ListA_v4", "pfB_ListB_v4", "pfB_AliasC_v4", "pfB_Deny_Aggregated_v4"} {
		if !same[tbl] {
			t.Fatalf("expected %s unchanged when identical, got %v", tbl, same)
		}
	}

	// The switch for CrowdSec's log is the firewall's part: the sets are the same with it on or off. Another server's are not.
	const crowdsec = `"ipSettings": {"crowdsec": {"enabled": true, "url": "http://c.example:8080", "key": {"secret": "ck"}}, `
	withCrowdSec := read(strings.Replace(base, `"ipSettings": {`, crowdsec, 1))
	logged := read(strings.Replace(base, `"ipSettings": {`, strings.Replace(crowdsec, `"enabled": true`, `"enabled": true, "log": true`, 1), 1))
	if !logged.IPSettings.CrowdSec.Log || withCrowdSec.IPSettings.CrowdSec.Log {
		t.Fatalf("the switch is read as %v and %v", logged.IPSettings.CrowdSec.Log, withCrowdSec.IPSettings.CrowdSec.Log)
	}
	for _, got := range []map[string]bool{logged.UnchangedTables(withCrowdSec), withCrowdSec.UnchangedTables(logged)} {
		if !got["crowdsec_v4"] || !got["crowdsec_v6"] {
			t.Fatalf("the switch for the log changes CrowdSec's sets: %v", got)
		}
	}
	httpSettings := strings.Replace(crowdsec, `"key": {"secret": "ck"}`,
		`"key": {"secret": "ck"}, "appsec": {"url": "http://c.example:7422"}, "captcha": {"provider": "turnstile", "siteKey": "site-key", "secret": {"secret": "captcha"}}`, 1)
	withHTTP := strings.Replace(base, `"ipSettings": {`, httpSettings, 1)
	for name, running := range map[string]*pfblockerng.Settings{
		"same HTTP settings": read(withHTTP),
		"no HTTP settings":   withCrowdSec,
	} {
		if got := read(withHTTP).UnchangedTables(running); !got["crowdsec_v4"] || !got["crowdsec_v6"] {
			t.Errorf("%s: HTTP settings changed CrowdSec's IP tables: %v", name, got)
		}
	}
	other := read(strings.Replace(base, `"ipSettings": {`, strings.Replace(crowdsec, "c.example", "d.example", 1), 1))
	if got := other.UnchangedTables(withCrowdSec); got["crowdsec_v4"] || got["crowdsec_v6"] {
		t.Fatalf("another CrowdSec server has the same sets: %v", got)
	}

	// Changing credential secret version of FeedA invalidates ListA, later non-alias ListB, and combined deny,
	// while leaving independent AliasC (which only uses FeedB) unchanged.
	credChanged := read(strings.ReplaceAll(base, `"version": "v1"`, `"version": "v2"`))
	got := credChanged.UnchangedTables(live)
	if got["pfB_ListA_v4"] || got["pfB_ListB_v4"] || got["pfB_Deny_Aggregated_v4"] {
		t.Fatalf("cred version change on ListA must invalidate ListA, ListB, and combined: %v", got)
	}
	if !got["pfB_AliasC_v4"] {
		t.Fatalf("independent AliasC should stay unchanged: %v", got)
	}

	// Adding an enabled Starlark hook invalidates every table.
	hookAdded := read(strings.Replace(base, `"ipFeeds":`, `"hooks": [{"name":"hook_post_test.star","content":"x=1","timeout":10,"enabled":true}], "ipFeeds":`, 1))
	if got := hookAdded.UnchangedTables(live); len(got) != 0 {
		t.Fatalf("enabled hook change must invalidate all tables, got %v", got)
	}

	// Changing a global ingest field (blockPrivateHosts) invalidates every table.
	ingestChanged := read(strings.Replace(base, `"combined": ["deny"]`, `"combined": ["deny"], "blockPrivateHosts": true`, 1))
	if got := ingestChanged.UnchangedTables(live); len(got) != 0 {
		t.Fatalf("ingest change must invalidate all tables, got %v", got)
	}
}

func TestCombinedTable(t *testing.T) {
	if got := pfblockerng.CombinedTable("deny", 4); got != "pfB_Deny_Aggregated_v4" {
		t.Fatalf("got %q", got)
	}
	if got := pfblockerng.CombinedTable("permit", 6); got != "pfB_Permit_Aggregated_v6" {
		t.Fatalf("got %q", got)
	}
	if got := pfblockerng.CombinedTable("bogus", 4); got != "" {
		t.Fatalf("got %q", got)
	}
}
