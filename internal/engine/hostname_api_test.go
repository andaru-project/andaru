package engine

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/andaru-project/andaru/internal/config"
)

func TestValidateHostnameAndHandler(t *testing.T) {
	got, err := ValidateHostname("  Andaru-Edge01  ")
	if err != nil || got != "andaru-edge01" {
		t.Fatalf("ValidateHostname: got %q (%v)", got, err)
	}
	for _, bad := range []string{"", "-edge", "edge-", "edge.local", "bad host", strings.Repeat("a", 64)} {
		if _, err := ValidateHostname(bad); err == nil {
			t.Fatalf("expected invalid hostname for %q", bad)
		}
	}

	var applied string
	h := newHostnameHandler(func(_ context.Context, name string) error {
		applied = name
		return nil
	})

	req := httptest.NewRequest(http.MethodPost, "/api/v1/system/hostname", strings.NewReader(`{"hostname":"Edge-GW"}`))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || applied != "edge-gw" {
		t.Fatalf("POST hostname: code=%d applied=%q body=%s", rec.Code, applied, rec.Body.String())
	}
	var reply map[string]string
	if err := json.Unmarshal(rec.Body.Bytes(), &reply); err != nil || reply["hostname"] != "edge-gw" {
		t.Fatalf("unexpected reply: %v %s", err, rec.Body.String())
	}

	req = httptest.NewRequest(http.MethodPost, "/api/v1/system/hostname", strings.NewReader(`{"hostname":"bad.name"}`))
	req.Header.Set("Content-Type", "application/json")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("invalid hostname: got %d, want 422", rec.Code)
	}
}

// TestSetupWizardBatchDecodesCleanly verifies the exact JSON shape emitted by web/src/setup.ts
// passes Andaru's real config.DecodeChanges schema and precondition checks.
func TestSetupWizardBatchDecodesCleanly(t *testing.T) {
	batch := `{
		"expectedSavedVersion": "0",
		"operations": [
			{"op":"create","collection":"zones","localId":"lan_zone","value":{"name":"LAN"}},
			{"op":"create","collection":"links","localId":"mgmt_link","value":{"name":"enp1s0","kind":"ethernet","permanentMac":"52:54:00:aa:bb:01","mtu":1500,"enabled":true}},
			{"op":"create","collection":"zones","localId":"wan_zone","value":{"name":"WAN"}},
			{"op":"create","collection":"links","localId":"wan_link","value":{"name":"enp2s0","kind":"ethernet","permanentMac":"52:54:00:aa:bb:02","mtu":1500,"enabled":true}},
			{"op":"create","collection":"segments","localId":"wan_seg","value":{"name":"WAN","link":"@wan_link","zone":"@wan_zone","addressing":{"ipv4":{"mode":"static","addresses":["203.0.113.2/30"],"gateway":"203.0.113.1"},"ipv6":{"mode":"none"}}}},
			{"op":"create","collection":"segments","localId":"mgmt_seg","value":{"name":"Management LAN","link":"@mgmt_link","zone":"@lan_zone","addressing":{"ipv4":{"mode":"static","addresses":["192.168.1.1/24"]},"ipv6":{"mode":"none"}}}},
			{"op":"replace","collection":"management","expectedVersion":"0","value":{"segment":"@mgmt_seg"}},
			{"op":"create","collection":"dhcp","value":{"name":"Management DHCP","segment":"@mgmt_seg","ranges":[{"first":"192.168.1.100","last":"192.168.1.199"}]}},
			{"op":"replace","collection":"dns","expectedVersion":"0","value":{"mode":"forward","upstreams":[{"address":"1.1.1.1","protocol":"do53"}],"segments":["@mgmt_seg"]}},
			{"op":"replace","collection":"nat.outbound","expectedVersion":"0","value":{"mode":"automatic"}},
			{"op":"create","collection":"aliases.ports","localId":"port_https","value":{"name":"HTTPS","protocol":"tcp","ports":["443"]}},
			{"op":"create","collection":"rules","value":{"name":"Allow WebUI on LAN","enabled":true,"action":"accept","from":{"zones":["@lan_zone"],"addresses":[]},"to":{"zones":["zon_firewall"],"addresses":[]},"ports":["@port_https"],"log":false}},
			{"op":"create","collection":"aliases.ports","localId":"port_dns_udp","value":{"name":"DNS (UDP)","protocol":"udp","ports":["53"]}},
			{"op":"create","collection":"aliases.ports","localId":"port_dns_tcp","value":{"name":"DNS (TCP)","protocol":"tcp","ports":["53"]}},
			{"op":"create","collection":"rules","value":{"name":"Allow DNS on LAN","enabled":true,"action":"accept","from":{"zones":["@lan_zone"],"addresses":[]},"to":{"zones":["zon_firewall"],"addresses":[]},"ports":["@port_dns_udp","@port_dns_tcp"],"log":false}},
			{"op":"create","collection":"rules","value":{"name":"Allow LAN to WAN","enabled":true,"action":"accept","from":{"zones":["@lan_zone"],"addresses":[]},"to":{"zones":["@wan_zone"],"addresses":[]},"ports":[],"log":false}}
		]
	}`
	if _, err := config.DecodeChanges([]byte(batch)); err != nil {
		t.Fatalf("DecodeChanges rejected setup wizard batch: %v", err)
	}
}
