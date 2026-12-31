package engine

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/andaru-project/andaru/internal/authz"
	"github.com/andaru-project/andaru/internal/config"
	"github.com/andaru-project/andaru/internal/generation"
	"github.com/andaru-project/andaru/internal/host"
	"github.com/andaru-project/andaru/internal/pfblockerng"
	"github.com/andaru-project/andaru/internal/pfblockerng/pfbtest"
	trafficsim "github.com/andaru-project/andaru/internal/traffic"
)

type fakeTrafficStore struct {
	head     config.Version
	versions map[config.Version]json.RawMessage
}

func (f *fakeTrafficStore) Snapshot(context.Context) (config.SnapshotView, error) {
	return config.SnapshotView{SavedVersion: f.head, Value: f.versions[f.head]}, nil
}

func (f *fakeTrafficStore) Version(_ context.Context, id config.Version) (config.VersionView, error) {
	return config.VersionView{Value: f.versions[id]}, nil
}

func TestTrafficSimulateAPI(t *testing.T) {
	stateDir := filepath.Join(t.TempDir(), "state")
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		t.Fatal(err)
	}
	const segLAN = "seg_00000002-0000-4000-8000-000000000002"
	decl := json.RawMessage(`{
		"links": [
			{"id":"lnk_wan","name":"WAN","kind":"ethernet","mtu":1500,"enabled":true,"permanentMac":"52:54:00:aa:bb:01"},
			{"id":"lnk_lan","name":"LAN","kind":"ethernet","mtu":1500,"enabled":true,"permanentMac":"52:54:00:aa:bb:02"}
		],
		"zones": [
			{"id":"zon_wan","name":"WAN","color":"red"},
			{"id":"zon_lan","name":"LAN","color":"green"}
		],
		"segments": [
			{"id":"seg_wan","name":"WAN","link":"lnk_wan","zone":"zon_wan","addressing":{"ipv4":{"mode":"static","addresses":["203.0.113.2/24"],"gateway":"203.0.113.1"},"ipv6":{"mode":"none"}}},
			{"id":"` + segLAN + `","name":"LAN","link":"lnk_lan","zone":"zon_lan","addressing":{"ipv4":{"mode":"static","addresses":["192.168.1.1/24"]},"ipv6":{"mode":"none"}}}
		],
		"management": {"segment":"` + segLAN + `","allowedSources":[],"ssh":{"enabled":true,"port":22,"passwords":false}},
		"nat": {"outbound":{"mode":"automatic"}},
		"rules": [
			{"id":"rul_out","name":"LAN out","enabled":true,"action":"accept","from":{"zones":["zon_lan"],"addresses":[]},"to":{"zones":["zon_wan"],"addresses":[]},"ports":["tcp/443"],"log":false}
		]
	}`)
	ver := config.Version("1")
	store := &fakeTrafficStore{head: ver, versions: map[config.Version]json.RawMessage{ver: decl}}

	core := pfbtest.New(t)
	h := newHandlerWithDeps(handlerDeps{
		readLinks:  func(context.Context) ([]host.LinkStatus, error) { return nil, nil },
		trafficAPI: &trafficAPI{store: store, stateDir: stateDir, readLinks: func(context.Context) ([]host.LinkStatus, error) { return nil, nil }, core: pfblockerng.Client{Socket: core.Socket}},
	})

	call := func(method, path, body string, caps ...authz.Capability) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		if len(caps) > 0 {
			req = withActor(req, caps...)
		} else {
			req = rootRequest(method, path)
			req.Body = httptest.NewRequest(method, path, strings.NewReader(body)).Body
			req.Header.Set("Content-Type", "application/json")
		}
		h.ServeHTTP(w, req)
		return w
	}

	// 1. Authorization: requires configuration.read (status.read is refused with 403).
	if w := call(http.MethodPost, trafficSimulatePath, `{}`, authz.StatusRead); w.Code != http.StatusForbidden {
		t.Fatalf("status.read should be 403, got %d %s", w.Code, w.Body)
	}

	// 2. Method not allowed (root) / query refused / invalid JSON / unknown field / oversize body.
	if w := call(http.MethodGet, trafficSimulatePath, ""); w.Code != http.StatusMethodNotAllowed || w.Header().Get("Allow") != http.MethodPost {
		t.Fatalf("GET should be 405 Allow: POST, got %d %q", w.Code, w.Header().Get("Allow"))
	}
	if w := call(http.MethodPost, trafficSimulatePath+"?x=1", `{}`, authz.ConfigurationRead); w.Code != http.StatusBadRequest {
		t.Fatalf("query should be 400, got %d", w.Code)
	}
	if w := call(http.MethodPost, trafficSimulatePath, `{"unknown":1}`, authz.ConfigurationRead); w.Code != http.StatusBadRequest {
		t.Fatalf("unknown field should be 400, got %d %s", w.Code, w.Body)
	}
	if w := call(http.MethodPost, trafficSimulatePath, `{"srcIp":"`+strings.Repeat("a", 20<<10)+`"}`, authz.ConfigurationRead); w.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversize body should be 413, got %d", w.Code)
	}

	// 3. Validation error returns 422 with catalogued field error keys.
	wVal := call(http.MethodPost, trafficSimulatePath, `{"ingressSegmentId":"`+segLAN+`","protocol":"tcp","srcIp":"192.168.1.50","destination":"2001:db8::1","dstPort":443}`, authz.ConfigurationRead)
	if wVal.Code != http.StatusUnprocessableEntity || !strings.Contains(wVal.Body.String(), `"api.traffic.field.family"`) {
		t.Fatalf("expected 422 with family key, got %d %s", wVal.Code, wVal.Body)
	}

	// 4. Live mode with no live generation returns 409 NO_LIVE_CONFIGURATION.
	wNoLive := call(http.MethodPost, trafficSimulatePath, `{"mode":"live","ingressSegmentId":"`+segLAN+`","protocol":"tcp","srcIp":"192.168.1.50","destination":"1.1.1.1","dstPort":443}`, authz.ConfigurationRead)
	if wNoLive.Code != http.StatusConflict || !strings.Contains(wNoLive.Body.String(), `"NO_LIVE_CONFIGURATION"`) {
		t.Fatalf("expected 409 NO_LIVE_CONFIGURATION, got %d %s", wNoLive.Code, wNoLive.Body)
	}

	// 5. Saved mode simulation succeeds with 200 and returns structured trace.
	wOK := call(http.MethodPost, trafficSimulatePath, `{"mode":"saved","ingressSegmentId":"`+segLAN+`","protocol":"tcp","srcIp":"192.168.1.50","srcPort":50000,"destination":"1.1.1.1","dstPort":443}`, authz.ConfigurationRead)
	if wOK.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d %s", wOK.Code, wOK.Body)
	}
	var res trafficsim.Response
	if err := json.Unmarshal(wOK.Body.Bytes(), &res); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if res.Verdict != trafficsim.VerdictAccept || res.Chain != trafficsim.ChainForward || res.FinalTuple != "TCP 203.0.113.2:50000 → 1.1.1.1:443" {
		t.Fatalf("unexpected response: %+v", res)
	}

	// 6. Create a live generation pointing to ver, and test live mode + domain query against mock Core.
	genDir := generation.Dir(stateDir)
	if err := os.MkdirAll(filepath.Join(genDir, "1"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(genDir, "pointers.json"), []byte(`{"live":1,"confirmed":1}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(genDir, "1", "manifest.json"), []byte(`{"id":1,"savedVersion":"`+string(ver)+`"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(genDir, "1", "state.json"), []byte(`{"state":"confirmed"}`), 0o600); err != nil {
		t.Fatal(err)
	}

	wLive := call(http.MethodPost, trafficSimulatePath, `{"mode":"live","ingressSegmentId":"`+segLAN+`","protocol":"tcp","srcIp":"192.168.1.50","destination":"1.1.1.1","dstPort":443}`, authz.ConfigurationRead)
	if wLive.Code != http.StatusOK {
		t.Fatalf("live mode expected 200, got %d %s", wLive.Code, wLive.Body)
	}

	// 7. Domain lookup through mock Core (resolveUpstream defaults false, explicit true resolves).
	core.Answer["SimulateTraffic"] = `{
		"input": {"kind": "domain", "target": "example.com", "qtype": "A"},
		"segments": [
			{"id": "access", "status": "pass", "code": "allowed"},
			{"id": "answer", "status": "pass", "code": "answered", "details": {"rcode": "NOERROR", "addresses": ["1.1.1.1"]}},
			{"id": "ip_lists", "status": "pass", "code": "no_match", "details": [{"address": "1.1.1.1", "sets": [], "unknown": []}]},
			{"id": "firewall", "status": "unknown", "code": "platform"}
		]
	}`
	wDom := call(http.MethodPost, trafficSimulatePath, `{"mode":"live","ingressSegmentId":"`+segLAN+`","protocol":"tcp","srcIp":"192.168.1.50","destination":"example.com","dstPort":443,"resolveUpstream":true}`, authz.ConfigurationRead)
	if wDom.Code != http.StatusOK {
		t.Fatalf("domain mode expected 200, got %d %s", wDom.Code, wDom.Body)
	}
	var domRes trafficsim.Response
	if err := json.Unmarshal(wDom.Body.Bytes(), &domRes); err != nil {
		t.Fatalf("decode domain response: %v", err)
	}
	if domRes.TargetKind != trafficsim.TargetDomain || domRes.Verdict != trafficsim.VerdictAccept || domRes.FinalTuple != "TCP 203.0.113.2 → 1.1.1.1:443" {
		t.Fatalf("unexpected domain response: %+v", domRes)
	}

	// 8. When Core is stopped, domain simulation returns 200 with verdict=unknown (never accept).
	core.Stop()
	wCoreDown := call(http.MethodPost, trafficSimulatePath, `{"mode":"live","ingressSegmentId":"`+segLAN+`","protocol":"tcp","srcIp":"192.168.1.50","destination":"example.com","dstPort":443,"resolveUpstream":true}`, authz.ConfigurationRead)
	if wCoreDown.Code != http.StatusOK {
		t.Fatalf("core down expected 200 with unknown verdict, got %d %s", wCoreDown.Code, wCoreDown.Body)
	}
	var downRes trafficsim.Response
	if err := json.Unmarshal(wCoreDown.Body.Bytes(), &downRes); err != nil {
		t.Fatalf("decode down response: %v", err)
	}
	if downRes.Verdict != trafficsim.VerdictUnknown {
		t.Fatalf("expected unknown verdict when Core is down, got %+v", downRes)
	}
}
