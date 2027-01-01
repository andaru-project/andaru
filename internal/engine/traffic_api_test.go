package engine

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/santhosh-tekuri/jsonschema/v6"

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

func TestTrafficSetComparisonRequiresAppliedInputs(t *testing.T) {
	placed := time.Date(2027, time.January, 1, 0, 0, 0, 500, time.UTC)
	valid := pfblockerng.UpdateState{Scope: pfblockerng.UpdateBoth, Trigger: pfblockerng.UpdateManual, Result: pfblockerng.Succeeded, Started: placed.Unix() + 1}
	for name, change := range map[string]func(*pfblockerng.UpdateState){
		"partial":       func(u *pfblockerng.UpdateState) { u.Scope = "dnsbl" },
		"scheduled":     func(u *pfblockerng.UpdateState) { u.Trigger = "scheduled" },
		"still running": func(u *pfblockerng.UpdateState) { u.Running = true },
		"apply pending": func(u *pfblockerng.UpdateState) { u.PendingApply = true },
		"older inputs":  func(u *pfblockerng.UpdateState) { u.Started = placed.Unix() - 1 },
	} {
		t.Run(name, func(t *testing.T) {
			other := valid
			change(&other)
			if updateUsesInstalledInputs(other, placed, placed) {
				t.Fatal("accepted an Update that does not prove which inputs were applied")
			}
		})
	}
	if !updateUsesInstalledInputs(valid, placed, placed) {
		t.Fatal("rejected a full Update of the installed inputs")
	}
	sameSecond := valid
	sameSecond.Started = placed.Unix()
	if !updateUsesInstalledInputs(sameSecond, placed, time.Time{}) || updateUsesInstalledInputs(sameSecond, placed, placed) {
		t.Fatal("same-second ordering is established by the settings token only")
	}
}

func TestTrafficSetComparisonRetainsObservedFullUpdate(t *testing.T) {
	placed := time.Date(2027, time.January, 1, 0, 0, 0, 500, time.UTC)
	inputs := pfbListInputs{token: "revision-one", settingsAt: placed, hooksAt: placed}
	full := pfblockerng.UpdateState{Scope: pfblockerng.UpdateBoth, Trigger: pfblockerng.UpdateManual, Result: pfblockerng.Succeeded, Started: placed.Unix() + 1}
	scheduled := full
	scheduled.Trigger, scheduled.Started = "scheduled", full.Started+1
	var proof pfbListProof
	if proof.reusable(inputs, scheduled) || !proof.reusable(inputs, full) || !proof.reusable(inputs, scheduled) {
		t.Fatal("scheduled work should preserve an observed full rebuild without establishing one")
	}
	for name, change := range map[string]func(*pfbListInputs, *pfblockerng.UpdateState){
		"changed token":    func(i *pfbListInputs, _ *pfblockerng.UpdateState) { i.token = "revision-two" },
		"replaced file":    func(i *pfbListInputs, _ *pfblockerng.UpdateState) { i.settingsAt = placed.Add(time.Second) },
		"changed hook":     func(i *pfbListInputs, _ *pfblockerng.UpdateState) { i.hooksAt = placed.Add(time.Second) },
		"pending settings": func(_ *pfbListInputs, u *pfblockerng.UpdateState) { u.PendingApply = true },
		"running Update":   func(_ *pfbListInputs, u *pfblockerng.UpdateState) { u.Running = true },
		"partial Update":   func(_ *pfbListInputs, u *pfblockerng.UpdateState) { u.Scope = "dnsbl" },
		"failed Update":    func(_ *pfbListInputs, u *pfblockerng.UpdateState) { u.Result = pfblockerng.Failed },
	} {
		t.Run(name, func(t *testing.T) {
			nextInputs, nextUpdate := inputs, scheduled
			change(&nextInputs, &nextUpdate)
			if proof.reusable(nextInputs, nextUpdate) {
				t.Fatal("used old proof for different inputs or an unsettled Update")
			}
		})
	}
}

func (f *fakeTrafficStore) Snapshot(context.Context) (config.SnapshotView, error) {
	return config.SnapshotView{SavedVersion: f.head, Value: f.versions[f.head]}, nil
}

func (f *fakeTrafficStore) Version(_ context.Context, id config.Version) (config.VersionView, error) {
	return config.VersionView{Value: f.versions[id]}, nil
}

func compileTrafficResponseSchema(t *testing.T) *jsonschema.Schema {
	t.Helper()
	compiler := jsonschema.NewCompiler()
	compiler.UseLoader(jsonschema.SchemeURLLoader{})
	doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(openAPIDocument))
	if err != nil {
		t.Fatal(err)
	}
	if err := compiler.AddResource("https://andaru.invalid/api/v1/openapi.json", doc); err != nil {
		t.Fatal(err)
	}
	schema, err := compiler.Compile("https://andaru.invalid/api/v1/openapi.json#/components/schemas/TrafficSimulateResponse")
	if err != nil {
		t.Fatal(err)
	}
	return schema
}

func assertTrafficSchema(t *testing.T, schema *jsonschema.Schema, body []byte) {
	t.Helper()
	v, err := jsonschema.UnmarshalJSON(bytes.NewReader(body))
	if err != nil {
		t.Fatalf("unmarshal response for schema check: %v", err)
	}
	if err := schema.Validate(v); err != nil {
		t.Fatalf("response does not match TrafficSimulateResponse schema: %v\nbody=%s", err, body)
	}
}

func TestTrafficSimulateAPI(t *testing.T) {
	// Isolate host lease/prefix/system paths and clock for determinism.
	oldLeasesRoot, oldPrefixesRoot, oldSystemRoot, oldLeasesNow := leasesRoot, prefixesRoot, systemRoot, leasesNow
	leasesRoot = t.TempDir()
	prefixesRoot = t.TempDir()
	systemRoot = t.TempDir()
	leasesNow = func() time.Time { return time.Date(2026, 12, 31, 12, 0, 0, 0, time.UTC) }
	t.Cleanup(func() {
		leasesRoot, prefixesRoot, systemRoot, leasesNow = oldLeasesRoot, oldPrefixesRoot, oldSystemRoot, oldLeasesNow
	})

	respSchema := compileTrafficResponseSchema(t)

	stateDir := filepath.Join(t.TempDir(), "state")
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		t.Fatal(err)
	}
	const (
		lnkWAN = "lnk_00000001-0000-4000-8000-000000000001"
		lnkLAN = "lnk_00000002-0000-4000-8000-000000000002"
		zonWAN = "zon_00000001-0000-4000-8000-000000000001"
		zonLAN = "zon_00000002-0000-4000-8000-000000000002"
		segWAN = "seg_00000001-0000-4000-8000-000000000001"
		segLAN = "seg_00000002-0000-4000-8000-000000000002"
	)

	// Live version "1" allows LAN->WAN TCP/443 and has an enabled pfBlockerNG list.
	liveDecl := json.RawMessage(`{
		"links": [
			{"id":"` + lnkWAN + `","name":"WAN","kind":"ethernet","mtu":1500,"enabled":true,"permanentMac":"52:54:00:aa:bb:01"},
			{"id":"` + lnkLAN + `","name":"LAN","kind":"ethernet","mtu":1500,"enabled":true,"permanentMac":"52:54:00:aa:bb:02"}
		],
		"zones": [
			{"id":"` + zonWAN + `","name":"WAN","color":"red"},
			{"id":"` + zonLAN + `","name":"LAN","color":"green"}
		],
		"segments": [
			{"id":"` + segWAN + `","name":"WAN","link":"` + lnkWAN + `","zone":"` + zonWAN + `","addressing":{"ipv4":{"mode":"dhcp"},"ipv6":{"mode":"none"}}},
			{"id":"` + segLAN + `","name":"LAN","link":"` + lnkLAN + `","zone":"` + zonLAN + `","addressing":{"ipv4":{"mode":"static","addresses":["192.168.1.1/24"]},"ipv6":{"mode":"none"}}}
		],
		"management": {"segment":"` + segLAN + `","allowedSources":[],"standby":{"address":"192.168.1.2/24","gateway":"192.168.1.1"},"ssh":{"enabled":true,"port":22,"passwords":false}},
		"nat": {"outbound":{"mode":"automatic"}},
		"rules": [
			{"id":"rul_out","name":"LAN out","enabled":true,"action":"accept","from":{"zones":["` + zonLAN + `"],"addresses":[]},"to":{"zones":["` + zonWAN + `"],"addresses":[]},"ports":["tcp/443"],"log":false}
		],
		"pfblockerng": {
			"ipSettings": {"place": "listsFirst"},
			"ipFeeds": [{"id":"ipf_1","name":"Bad","family":"ipv4","kind":"custom","state":"enabled","text":"198.51.100.1"}],
			"ipLists": [{"id":"ipl_1","name":"BadList","enabled":true,"family":"ipv4","action":"deny","outbound":{},"entries":[{"kind":"feed","ref":"ipf_1","enabled":true}]}]
		}
	}`)
	// Saved version "2" drops LAN->WAN TCP/443 (different from live "1"), at the time that leasesNow is set to.
	savedDecl := json.RawMessage(`{
		"links": [
			{"id":"` + lnkWAN + `","name":"WAN","kind":"ethernet","mtu":1500,"enabled":true,"permanentMac":"52:54:00:aa:bb:01"},
			{"id":"` + lnkLAN + `","name":"LAN","kind":"ethernet","mtu":1500,"enabled":true,"permanentMac":"52:54:00:aa:bb:02"}
		],
		"zones": [
			{"id":"` + zonWAN + `","name":"WAN","color":"red"},
			{"id":"` + zonLAN + `","name":"LAN","color":"green"}
		],
		"segments": [
			{"id":"` + segWAN + `","name":"WAN","link":"` + lnkWAN + `","zone":"` + zonWAN + `","addressing":{"ipv4":{"mode":"static","addresses":["203.0.113.2/24"],"gateway":"203.0.113.1"},"ipv6":{"mode":"none"}}},
			{"id":"` + segLAN + `","name":"LAN","link":"` + lnkLAN + `","zone":"` + zonLAN + `","addressing":{"ipv4":{"mode":"static","addresses":["192.168.1.1/24"]},"ipv6":{"mode":"none"}}}
		],
		"management": {"segment":"` + segLAN + `","allowedSources":[],"standby":{"address":"192.168.1.2/24","gateway":"192.168.1.1"},"ssh":{"enabled":true,"port":22,"passwords":false}},
		"nat": {"outbound":{"mode":"automatic"}},
		"rules": [
			{"id":"rul_drop","name":"Block out","enabled":true,"action":"drop","from":{"zones":["` + zonLAN + `"],"addresses":[]},"to":{"zones":["` + zonWAN + `"],"addresses":[]},"ports":["tcp/443"],"log":false,"schedule":"sch_noon"}
		],
		"schedules": [{"id":"sch_noon","name":"Thursday noon","ranges":[{"weekdays":[4],"start":"12:00","end":"12:01"}]}]
	}`)

	verLive := config.Version("1")
	verSaved := config.Version("2")
	store := &fakeTrafficStore{
		head: verSaved,
		versions: map[config.Version]json.RawMessage{
			verLive:  liveDecl,
			verSaved: savedDecl,
		},
	}

	core := pfbtest.New(t)
	core.Answer["GetUpdate"] = `{"running":false,"pendingApply":false}`
	core.Answer["LookupListed"] = `{"addresses":[{"address":"1.1.1.1","sets":[],"unknown":[]}]}`

	waiting := false
	var linksErr error
	liveLinks := []host.LinkStatus{{
		Name:             "eth0",
		LinkType:         "ether",
		PermanentAddress: "52:54:00:aa:bb:01",
		Addresses:        []host.AddressStatus{{Family: "ipv4", Address: "203.0.113.2", PrefixLength: 24, Scope: "global"}},
	}}
	h := newHandlerWithDeps(handlerDeps{
		readLinks: func(context.Context) ([]host.LinkStatus, error) { return liveLinks, linksErr },
		trafficAPI: &trafficAPI{
			store:      store,
			stateDir:   stateDir,
			readLinks:  func(context.Context) ([]host.LinkStatus, error) { return liveLinks, linksErr },
			core:       pfblockerng.Client{Socket: core.Socket},
			pfbWaiting: func() bool { return waiting },
		},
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

	// 2. Method not allowed / query refused / unknown field / oversize body.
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

	// 3. Validation errors return 422 with catalogued field error keys (family + icmpType).
	wVal := call(http.MethodPost, trafficSimulatePath, `{"ingressSegmentId":"`+segLAN+`","protocol":"tcp","srcIp":"192.168.1.50","destination":"2001:db8::1","dstPort":443}`, authz.ConfigurationRead)
	if wVal.Code != http.StatusUnprocessableEntity || !strings.Contains(wVal.Body.String(), `"api.traffic.field.family"`) {
		t.Fatalf("expected 422 with family key, got %d %s", wVal.Code, wVal.Body)
	}
	wICMP := call(http.MethodPost, trafficSimulatePath, `{"ingressSegmentId":"`+segLAN+`","protocol":"icmp","srcIp":"192.168.1.50","destination":"1.1.1.1","icmpType":"not-a-type"}`, authz.ConfigurationRead)
	if wICMP.Code != http.StatusUnprocessableEntity || !strings.Contains(wICMP.Body.String(), `"api.traffic.field.icmpType"`) {
		t.Fatalf("expected 422 with icmpType key, got %d %s", wICMP.Code, wICMP.Body)
	}

	// 4. Live mode with no live generation returns 409 NO_LIVE_CONFIGURATION.
	wNoLive := call(http.MethodPost, trafficSimulatePath, `{"mode":"live","ingressSegmentId":"`+segLAN+`","protocol":"tcp","srcIp":"192.168.1.50","destination":"1.1.1.1","dstPort":443}`, authz.ConfigurationRead)
	if wNoLive.Code != http.StatusConflict || !strings.Contains(wNoLive.Body.String(), `"NO_LIVE_CONFIGURATION"`) {
		t.Fatalf("expected 409 NO_LIVE_CONFIGURATION, got %d %s", wNoLive.Code, wNoLive.Body)
	}

	// 5. Saved mode evaluates savedDecl ("2", which drops TCP/443).
	const savedProbe = `{"mode":"saved","ingressSegmentId":"` + segLAN + `","protocol":"tcp","srcIp":"192.168.1.50","srcPort":50000,"destination":"1.1.1.1","dstPort":443}`
	wSaved := call(http.MethodPost, trafficSimulatePath, savedProbe, authz.ConfigurationRead)
	if wSaved.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d %s", wSaved.Code, wSaved.Body)
	}
	assertTrafficSchema(t, respSchema, wSaved.Body.Bytes())
	var savedRes trafficsim.Response
	if err := json.Unmarshal(wSaved.Body.Bytes(), &savedRes); err != nil {
		t.Fatalf("decode saved response: %v", err)
	}
	if savedRes.Verdict != trafficsim.VerdictDrop || savedRes.Version != string(verSaved) || savedRes.DecidedBy == nil || savedRes.DecidedBy.ID != "rul_drop" {
		t.Fatalf("saved mode must evaluate savedDecl (drop, version %q), got: %+v", verSaved, savedRes)
	}
	if len(savedRes.Changes) != 0 {
		t.Fatal("read-only simulation returned change advice")
	}
	wWriter := call(http.MethodPost, trafficSimulatePath, savedProbe, authz.ConfigurationRead, authz.ConfigurationWrite)
	assertTrafficSchema(t, respSchema, wWriter.Body.Bytes())
	var writerRes trafficsim.Response
	if err := json.Unmarshal(wWriter.Body.Bytes(), &writerRes); err != nil || len(writerRes.Changes) != 1 || writerRes.Changes[0].Destination != "1.1.1.1" {
		t.Fatalf("writer should get a rule for the tested destination: %+v, %v", writerRes, err)
	}

	// 6. Create live generation pointing to verLive ("1", which accepts TCP/443), while saved head stays "2".
	genDir := generation.Dir(stateDir)
	if err := os.MkdirAll(filepath.Join(genDir, "1"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(genDir, "pointers.json"), []byte(`{"live":1,"confirmed":1}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(genDir, "1", "manifest.json"), []byte(`{"id":1,"savedVersion":"`+string(verLive)+`"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(genDir, "1", "state.json"), []byte(`{"state":"confirmed"}`), 0o600); err != nil {
		t.Fatal(err)
	}

	// Live mode must evaluate liveDecl (accept, opposite of savedDecl) AND must NOT emit warning.liveDynamic.
	wLive := call(http.MethodPost, trafficSimulatePath, `{"mode":"live","ingressSegmentId":"`+segLAN+`","protocol":"tcp","srcIp":"192.168.1.50","destination":"1.1.1.1","dstPort":443}`, authz.ConfigurationRead)
	if wLive.Code != http.StatusOK {
		t.Fatalf("live mode expected 200, got %d %s", wLive.Code, wLive.Body)
	}
	assertTrafficSchema(t, respSchema, wLive.Body.Bytes())
	var liveRes trafficsim.Response
	if err := json.Unmarshal(wLive.Body.Bytes(), &liveRes); err != nil {
		t.Fatalf("decode live response: %v", err)
	}
	if liveRes.Version != string(verLive) {
		t.Fatalf("live mode must report evaluated version %q, got %q", verLive, liveRes.Version)
	}
	if liveRes.Verdict != trafficsim.VerdictAccept || liveRes.DecidedBy == nil || liveRes.DecidedBy.ID != "rul_out" {
		t.Fatalf("live mode must evaluate liveDecl (accept), got: %+v", liveRes)
	}
	for _, warn := range liveRes.Warnings {
		if warn.Code == "warning.liveDynamic" {
			t.Fatalf("live mode must not emit warning.liveDynamic when saved draft differs: %+v", liveRes.Warnings)
		}
	}

	// 7. Engine-side pfbWaiting causes live mode to return VerdictUnknown (never accept).
	waiting = true
	wWait := call(http.MethodPost, trafficSimulatePath, `{"mode":"live","ingressSegmentId":"`+segLAN+`","protocol":"tcp","srcIp":"192.168.1.50","destination":"1.1.1.1","dstPort":443}`, authz.ConfigurationRead)
	waiting = false
	if wWait.Code != http.StatusOK {
		t.Fatalf("waiting expected 200, got %d %s", wWait.Code, wWait.Body)
	}
	assertTrafficSchema(t, respSchema, wWait.Body.Bytes())
	var waitRes trafficsim.Response
	if err := json.Unmarshal(wWait.Body.Bytes(), &waitRes); err != nil {
		t.Fatalf("decode wait response: %v", err)
	}
	if waitRes.Verdict != trafficsim.VerdictUnknown {
		t.Fatalf("pfbWaiting must yield unknown, got: %+v", waitRes)
	}

	// 8a. Domain lookup without status.read must NOT leak the live DHCP WAN address.
	core.Answer["SimulateTraffic"] = `{
		"input": {"kind": "domain", "target": "example.com", "qtype": "A"},
		"segments": [
			{"id": "access", "status": "pass", "code": "allowed"},
			{"id": "answer", "status": "pass", "code": "answered", "details": {"rcode": "NOERROR", "addresses": ["1.1.1.1"]}},
			{"id": "ip_lists", "status": "pass", "code": "no_match", "details": [{"address": "1.1.1.1", "sets": [], "unknown": []}]},
			{"id": "firewall", "status": "unknown", "code": "platform"}
		]
	}`
	wDomNoStatus := call(http.MethodPost, trafficSimulatePath, `{"mode":"live","ingressSegmentId":"`+segLAN+`","protocol":"tcp","srcIp":"192.168.1.50","destination":"example.com","dstPort":443,"resolveUpstream":true}`, authz.ConfigurationRead)
	if wDomNoStatus.Code != http.StatusOK {
		t.Fatalf("domain mode (no status.read) expected 200, got %d %s", wDomNoStatus.Code, wDomNoStatus.Body)
	}
	if strings.Contains(wDomNoStatus.Body.String(), "203.0.113.2") {
		t.Fatalf("caller without status.read must not receive live WAN IP: %s", wDomNoStatus.Body)
	}

	// 8b. Domain lookup with configuration.read + status.read gets the live WAN IP in masquerade/finalTuple.
	wDom := call(http.MethodPost, trafficSimulatePath, `{"mode":"live","ingressSegmentId":"`+segLAN+`","protocol":"tcp","srcIp":"192.168.1.50","destination":"example.com","dstPort":443,"resolveUpstream":true}`, authz.ConfigurationRead, authz.StatusRead)
	if wDom.Code != http.StatusOK {
		t.Fatalf("domain mode expected 200, got %d %s", wDom.Code, wDom.Body)
	}
	assertTrafficSchema(t, respSchema, wDom.Body.Bytes())
	var domRes trafficsim.Response
	if err := json.Unmarshal(wDom.Body.Bytes(), &domRes); err != nil {
		t.Fatalf("decode domain response: %v", err)
	}
	if domRes.TargetKind != trafficsim.TargetDomain || domRes.Verdict != trafficsim.VerdictAccept || domRes.FinalTuple != "TCP 203.0.113.2 → 1.1.1.1:443" {
		t.Fatalf("unexpected domain response: %+v", domRes)
	}

	// 9. Failed host link read fails closed with 503 when caller has status.read.
	linksErr = errors.New("ip failed")
	wLinkFail := call(http.MethodPost, trafficSimulatePath, `{"mode":"live","ingressSegmentId":"`+segLAN+`","protocol":"tcp","srcIp":"192.168.1.50","destination":"1.1.1.1","dstPort":443}`, authz.ConfigurationRead, authz.StatusRead)
	linksErr = nil
	if wLinkFail.Code != http.StatusServiceUnavailable {
		t.Fatalf("readLinks error must return 503, got %d %s", wLinkFail.Code, wLinkFail.Body)
	}

	// 10. ListsEmpty marker on systemRoot causes live mode to return VerdictUnknown (never accept).
	listsMarkerDir := filepath.Join(systemRoot, "run", "andaru-boot")
	if err := os.MkdirAll(listsMarkerDir, 0o755); err != nil {
		t.Fatal(err)
	}
	listsMarker := filepath.Join(listsMarkerDir, "lists-empty")
	if err := os.WriteFile(listsMarker, []byte("damaged\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	wEmpty := call(http.MethodPost, trafficSimulatePath, `{"mode":"live","ingressSegmentId":"`+segLAN+`","protocol":"tcp","srcIp":"192.168.1.50","destination":"1.1.1.1","dstPort":443}`, authz.ConfigurationRead)
	if err := os.Remove(listsMarker); err != nil {
		t.Fatal(err)
	}
	if wEmpty.Code != http.StatusOK {
		t.Fatalf("lists-empty expected 200, got %d %s", wEmpty.Code, wEmpty.Body)
	}
	var emptyRes trafficsim.Response
	if err := json.Unmarshal(wEmpty.Body.Bytes(), &emptyRes); err != nil {
		t.Fatalf("decode lists-empty response: %v", err)
	}
	if emptyRes.Verdict != trafficsim.VerdictUnknown {
		t.Fatalf("lists-empty must yield unknown, got: %+v", emptyRes)
	}

	// 11. Standby live generation evaluates the derived standby declaration (never 409 NO_LIVE_CONFIGURATION).
	if err := os.WriteFile(filepath.Join(genDir, "1", "manifest.json"), []byte(`{"id":1,"savedVersion":"`+string(verLive)+`","standby":true}`), 0o600); err != nil {
		t.Fatal(err)
	}
	wStandby := call(http.MethodPost, trafficSimulatePath, `{"mode":"live","ingressSegmentId":"`+segLAN+`","protocol":"tcp","srcIp":"192.168.1.50","destination":"192.168.1.2","dstPort":22}`, authz.ConfigurationRead)
	if wStandby.Code != http.StatusOK {
		t.Fatalf("standby live generation must return 200, got %d %s", wStandby.Code, wStandby.Body)
	}
	assertTrafficSchema(t, respSchema, wStandby.Body.Bytes())
	var standbyRes trafficsim.Response
	if err := json.Unmarshal(wStandby.Body.Bytes(), &standbyRes); err != nil {
		t.Fatalf("decode standby response: %v", err)
	}
	if standbyRes.Verdict != trafficsim.VerdictAccept {
		t.Fatalf("standby SSH to standby address must be accepted, got: %+v", standbyRes)
	}
	// ModeSaved while live is standby derived from the same saved head must still flag savedDiffersFromLive (warning.liveDns).
	oldHead := store.head
	store.head = verLive
	wSavedStandby := call(http.MethodPost, trafficSimulatePath, `{"mode":"saved","ingressSegmentId":"`+segLAN+`","protocol":"tcp","srcIp":"192.168.1.50","destination":"example.com","dstPort":443,"resolveUpstream":true}`, authz.ConfigurationRead)
	store.head = oldHead
	if wSavedStandby.Code != http.StatusOK || !strings.Contains(wSavedStandby.Body.String(), `"warning.liveDns"`) {
		t.Fatalf("saved mode against standby live generation must emit warning.liveDns, got %d %s", wSavedStandby.Code, wSavedStandby.Body)
	}
	if err := os.WriteFile(filepath.Join(genDir, "1", "manifest.json"), []byte(`{"id":1,"savedVersion":"`+string(verLive)+`"}`), 0o600); err != nil {
		t.Fatal(err)
	}

	// 12. When Core is stopped, domain simulation returns 200 with verdict=unknown (never accept).
	core.Stop()
	wCoreDown := call(http.MethodPost, trafficSimulatePath, `{"mode":"live","ingressSegmentId":"`+segLAN+`","protocol":"tcp","srcIp":"192.168.1.50","destination":"example.com","dstPort":443,"resolveUpstream":true}`, authz.ConfigurationRead)
	if wCoreDown.Code != http.StatusOK {
		t.Fatalf("core down expected 200 with unknown verdict, got %d %s", wCoreDown.Code, wCoreDown.Body)
	}
	assertTrafficSchema(t, respSchema, wCoreDown.Body.Bytes())
	var downRes trafficsim.Response
	if err := json.Unmarshal(wCoreDown.Body.Bytes(), &downRes); err != nil {
		t.Fatalf("decode down response: %v", err)
	}
	if downRes.Verdict != trafficsim.VerdictUnknown {
		t.Fatalf("expected unknown verdict when Core is down, got %+v", downRes)
	}
}
