package pfblockerng_test

import (
	"encoding/json"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/andaru-project/andaru/internal/pfblockerng"
	"github.com/andaru-project/andaru/internal/pfblockerng/pfbtest"
)

func TestLookupListed(t *testing.T) {
	dir, err := os.MkdirTemp("", "pfbsim")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	sock := filepath.Join(dir, "api.sock")

	var gotMethod string
	var gotBody map[string]any
	answer := `{
		"addresses": [
			{
				"address": "198.51.100.10",
				"country": "US",
				"asn": "AS64500",
				"unknown": [],
				"sets": [
					{
						"table": "pfB_Block_v4",
						"class": "deny",
						"state": "held",
						"entry": "198.51.100.0/24",
						"generation": "7",
						"feeds": [{"feed": "BadFeed", "kind": "feed", "entry": "198.51.100.0/24"}]
					},
					{
						"table": "pfB_Open_v4",
						"class": "deny",
						"state": "unlocked",
						"expires": 1900000000,
						"entry": "198.51.100.10"
					},
					{
						"table": "pfB_Exempted_v4",
						"class": "deny",
						"state": "exempt",
						"entry": "198.51.100.10"
					},
					{
						"table": "pfB_New_v4",
						"class": "deny",
						"state": "unknown",
						"reason": "not_applied",
						"pending": true
					},
					{
						"table": "pfB_Future_v4",
						"class": "deny",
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

	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotMethod = strings.TrimPrefix(r.URL.Path, "/v1/")
		_ = json.NewDecoder(r.Body).Decode(&gotBody)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(answer))
	})}
	go func() { _ = srv.Serve(l) }()
	t.Cleanup(func() { _ = srv.Close() })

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
	if first.Address != netip.MustParseAddr("198.51.100.10") || first.Country != "US" || first.SetsUnknown {
		t.Fatalf("unexpected first: %+v", first)
	}
	if len(first.Sets) != 5 {
		t.Fatalf("sets len = %d, want 5", len(first.Sets))
	}
	if first.Sets[0].State != pfblockerng.SetHeld || len(first.Sets[0].Feeds) != 1 || first.Sets[0].Feeds[0].Kind != pfblockerng.FeedKindFeed {
		t.Fatalf("held set mismatch: %+v", first.Sets[0])
	}
	if first.Sets[1].State != pfblockerng.SetUnlocked || first.Sets[1].Expires != 1900000000 {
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
	dir, err := os.MkdirTemp("", "pfbsimdns")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	sock := filepath.Join(dir, "api.sock")

	var gotBody map[string]any
	var response string
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotBody = nil
		_ = json.NewDecoder(r.Body).Decode(&gotBody)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(response))
	})}
	go func() { _ = srv.Serve(l) }()
	t.Cleanup(func() { _ = srv.Close() })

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
				{"address": "198.51.100.42", "unknown": [], "sets": [{"table": "pfB_Ads_v4", "class": "deny", "state": "held", "entry": "198.51.100.42/32"}]}
			]},
			{"id": "firewall", "status": "unknown", "code": "platform"}
		]
	}`
	res, err := c.SimulateDNS(t.Context(), pfblockerng.DNSSimulateRequest{
		Target:          "https://ads.example/path",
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

	// 2. resolveUpstream=false -> not_resolved
	response = `{
		"input": {"kind": "domain", "target": "example.com", "qtype": "A"},
		"segments": [
			{"id": "access", "status": "pass", "code": "allowed"},
			{"id": "resolution", "status": "skipped", "code": "resolve_off"},
			{"id": "answer", "status": "unknown", "code": "unknown", "params": {"because": "resolution"}},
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
		t.Fatalf("expected unknown addresses when not_resolved: %+v", res)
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
