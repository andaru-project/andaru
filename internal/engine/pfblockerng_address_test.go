package engine

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/andaru-project/andaru/internal/authz"
)

func TestPfbAddress(t *testing.T) {
	b, call := unlockBench(t)
	asks := ""
	b.core.Called = func(method string) { asks += method + " " }
	answers := func(method, address string, status int, want string) {
		t.Helper()
		if w := call(method, pfbAddressPath+address, ""); w.Code != status || !strings.Contains(strings.TrimSpace(w.Body.String()), want) {
			t.Errorf("%s %s: %d %s\nwant %d %s", method, address, w.Code, w.Body, status, want)
		}
	}
	// The combined set is no group, and neither is one of which the running configuration knows nothing.
	b.core.Answer["LookupListed"] = `{"addresses":[{"address":"192.0.2.1","country":"NL","asn":"   ASN:  AS64496 | domain:  example.com | name:  Example Net |","unknown":[],"sets":[
		{"table":"pfB_Own_v4","state":"unlocked","expires":1797761400,"pending":true,"entry":"192.0.2.1","feeds":[]},
		{"table":"pfB_Deny_Aggregated_v4","state":"held","entry":"192.0.2.0/24","feeds":[]},
		{"table":"pfB_Gone_v4","state":"held","entry":"192.0.2.0/24","feeds":[]},
		{"table":"pfB_Ads_v4","state":"held","entry":"192.0.2.0/24","feeds":[{"feed":"ET_Block_v4","kind":"feed","entry":"192.0.2.0/25"},{"feed":"country_NL_v4","kind":"geoip","entry":"192.0.2.0/24"}]}]}]}`
	answers("GET", "192.0.2.1", 200, `{"enabled":true,"known":true,"country":"NL","asn":"AS64496","asName":"Example Net","groups":[`+
		`{"id":"ipl_1","name":"Ads","action":"deny","state":"held","pending":false,"feeds":[{"feed":"ET_Block_v4","entry":"192.0.2.0/25"},{"feed":"country_NL_v4","entry":"192.0.2.0/24"}]},`+
		`{"id":"ipl_2","name":"Own","action":"deny","state":"unlocked","unlockedUntil":"2026-12-20T10:10:00Z","pending":true,"feeds":[]}]}`)
	if asks != "LookupListed " {
		t.Errorf("Core was asked %s, want the lookup alone", asks)
	}

	// The set has the /24 that Reputation blocks, or what an Exempt group leaves of it, by a feed that need not list the address. The feed that does is named, if there is one.
	for reputed, feeds := range map[string]string{
		`"feed":"Reputation","entry":"192.0.2.0/24"`: ``,
		`"feed":"Own_v4","entry":"192.0.2.1"`:        `{"feed":"Own_v4","entry":"192.0.2.1"}`,
	} {
		b.core.Answer["LookupListed"] = `{"addresses":[{"address":"192.0.2.1","unknown":[],"sets":[{"table":"pfB_Ads_v4","state":"held","entry":"192.0.2.0/24",
			"reputation":{"network":"192.0.2.0/24",` + reputed + `},"feeds":[{"feed":"ET_Block_v4","entry":"192.0.2.0/25"}]}]}]}`
		answers("GET", "192.0.2.1", 200, `"feeds":[`+feeds+`],"reputation":"192.0.2.0/24"}]`)
	}

	// CrowdSec's sets are no group, and say so by themselves while they have the address.
	b.core.Answer["LookupListed"] = `{"addresses":[{"address":"192.0.2.1","unknown":[],"sets":[{"table":"crowdsec_v4","class":"crowdsec","state":"held","entry":"192.0.2.0/25","feeds":[]}]}]}`
	answers("GET", "192.0.2.1", 200, `{"enabled":true,"known":true,"country":"","asn":"","asName":"","crowdSec":"192.0.2.0/25","groups":[]}`)
	b.core.Answer["LookupListed"] = `{"addresses":[{"address":"192.0.2.1","unknown":[],"sets":[{"table":"crowdsec_v4","class":"crowdsec","state":"unknown","reason":"not_loaded","feeds":[]}]}]}`
	answers("GET", "192.0.2.1", 200, `{"enabled":true,"known":true,"country":"","asn":"","asName":"","groups":[]}`)

	// What Core cannot tell is not "in no group".
	b.core.Answer["LookupListed"] = `{"addresses":[{"address":"192.0.2.1","country":"","asn":"","unknown":["sets"],"sets":[]}]}`
	answers("GET", "192.0.2.1", 200, `{"enabled":true,"known":false,"country":"","asn":"","asName":"","groups":[]}`)
	b.core.Answer["LookupListed"] = `{"addresses":[{"address":"192.0.2.1","unknown":[],"sets":[{"table":"pfB_Ads_v4","state":"unknown","reason":"not_applied"}]}]}`
	answers("GET", "192.0.2.1", 200, `"groups":[{"id":"ipl_1","name":"Ads","action":"deny","state":"unknown","pending":false,"feeds":[]}]`)
	// Nor is a running configuration that does not say which groups there are.
	settings := b.run.settings
	b.run.settings = nil
	answers("GET", "192.0.2.1", 200, `{"enabled":true,"known":false,"country":"","asn":"","asName":"","groups":[]}`)
	b.run.settings = settings
	b.core.Refuse["LookupListed"] = "unavailable"
	answers("GET", "192.0.2.1", 503, `"PFBLOCKERNG_UNAVAILABLE"`)

	for _, bad := range []string{"", "192.0.2.0/24", "example.com", "fe80::1%25eth0", "::ffff:192.0.2.1"} {
		answers("GET", bad, 404, `"NOT_FOUND"`)
	}
	answers("POST", "192.0.2.1", 405, "")

	// Core need not run while no group is on.
	b.set.IPLists = false
	asks = ""
	answers("GET", "192.0.2.1", 200, `{"enabled":false,"known":false,"country":"","asn":"","asName":"","groups":[]}`)
	if asks != "" {
		t.Errorf("with no group on, Core was asked %s", asks)
	}
}

// An account that may read the configuration gets an answer, for an address with colons too.
func TestPfbAddressRoute(t *testing.T) {
	b, _ := unlockBench(t)
	h := newHandlerWithDeps(handlerDeps{pfbAPI: &pfbAPI{updates: b.pfbUpdates}})
	w := httptest.NewRecorder()
	b.core.Answer["LookupListed"] = `{"addresses":[{"address":"2001:db8::1","unknown":[],"sets":[]}]}`
	h.ServeHTTP(w, withActor(httptest.NewRequest(http.MethodGet, pfbAddressPath+"2001:db8::1", nil), authz.ConfigurationRead))
	if w.Code != 200 {
		t.Errorf("%d %s", w.Code, w.Body)
	}
}
