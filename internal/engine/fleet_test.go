// SPDX-License-Identifier: AGPL-3.0-or-later
package engine

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"maps"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/andaru-project/andaru/internal/authz"
	"github.com/andaru-project/andaru/internal/config"
	"github.com/andaru-project/andaru/internal/host"
	npdriver "github.com/andaru-project/andaru/internal/netplane/driver"
	npmodel "github.com/andaru-project/andaru/internal/netplane/model"
	npproxy "github.com/andaru-project/andaru/internal/netplane/proxy"
	"github.com/andaru-project/andaru/internal/netplane/topology"
	"github.com/andaru-project/andaru/internal/netplane/vlanflow"
	"github.com/andaru-project/andaru/internal/render"
)

func TestFleetSecretsEncryptedAtRest(t *testing.T) {
	dir := t.TempDir()
	fs, err := openFleetSecrets(dir)
	if err != nil {
		t.Fatalf("openFleetSecrets: %v", err)
	}
	const secretVal = "super-secret-api-token-999"
	if err := fs.Set("sw-core", map[string]string{"password": secretVal}); err != nil {
		t.Fatalf("Set: %v", err)
	}
	raw, err := os.ReadFile(filepath.Join(dir, "fleet-secrets.enc"))
	if err != nil {
		t.Fatalf("read ciphertext: %v", err)
	}
	if bytes.Contains(raw, []byte(secretVal)) {
		t.Fatal("plaintext secret leaked into fleet-secrets.enc")
	}

	reopened, err := openFleetSecrets(dir)
	if err != nil {
		t.Fatalf("reopen fleetSecrets: %v", err)
	}
	if got := reopened.Get("sw-core")["password"]; got != secretVal {
		t.Fatalf("reopened secret = %q, want %q", got, secretVal)
	}
	if err := reopened.Delete("sw-core"); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	if got := reopened.Get("sw-core"); len(got) != 0 {
		t.Fatalf("expected deleted secrets to be empty, got %v", got)
	}
}

func TestBuildLocalSnapshotMapsHostAndConfig(t *testing.T) {
	const (
		bondID = "lnk_00000000-0000-4000-8000-000000000003"
		vlanID = "lnk_00000000-0000-4000-8000-000000000004"
	)
	names := render.KernelNames([]render.NamedLink{{ID: bondID, Kind: "bond"}, {ID: vlanID, Kind: "vlan", Parent: bondID, VLANID: new(10)}})
	bondKernel, vlanKernel := names[bondID], names[vlanID]

	src := localHostSource{
		Hostname: func() string { return "andaru-gw" },
		ReadLinks: func(context.Context) ([]host.LinkStatus, error) {
			return []host.LinkStatus{
				{IfIndex: 1, Name: "lo", LinkType: "loopback", MTU: 65536, OperState: "UNKNOWN", Flags: []string{"UP", "LOOPBACK"}},
				{IfIndex: 2, Name: "enp1s0", LinkType: "ether", MTU: 1500, OperState: "UP", Flags: []string{"UP", "RUNNING"}, LinkAddress: "00:11:22:33:44:01", PermanentAddress: "00:11:22:33:44:01"},
				{IfIndex: 3, Name: "enp2s0", LinkType: "ether", MTU: 1500, OperState: "UP", Flags: []string{"UP", "RUNNING"}, LinkAddress: "00:11:22:33:44:02", PermanentAddress: "00:11:22:33:44:02"},
				// Virtual links inherit the physical NIC's MAC and must not shadow enp1s0 in hardware MAC lookup.
				{IfIndex: 4, Name: bondKernel, LinkType: "ether", Kind: "bond", MTU: 1500, OperState: "UP", Flags: []string{"UP", "RUNNING"}, LinkAddress: "00:11:22:33:44:01", PermanentAddress: "00:11:22:33:44:01"},
				{IfIndex: 5, Name: vlanKernel, LinkType: "ether", Kind: "vlan", MTU: 1500, OperState: "UP", Flags: []string{"UP", "RUNNING"}, LinkAddress: "00:11:22:33:44:01", PermanentAddress: "00:11:22:33:44:01", Addresses: []host.AddressStatus{
					{Family: "ipv4", Address: "10.10.10.1", PrefixLength: 24, Scope: "global"},
				}},
			}, nil
		},
		ReadConfig: func(context.Context) (config.SnapshotView, error) {
			return config.SnapshotView{
				State:        "saved",
				SavedVersion: "12",
				Value: []byte(`{
					"schemaVersion": 1,
					"links": [
						{"id": "lnk_00000000-0000-4000-8000-000000000001", "name": "uplink-a", "kind": "ethernet", "enabled": true, "permanentMac": "00:11:22:33:44:01"},
						{"id": "lnk_00000000-0000-4000-8000-000000000002", "name": "uplink-b", "kind": "ethernet", "enabled": true, "permanentMac": "00:11:22:33:44:02"},
						{"id": "` + bondID + `", "name": "Core LAG", "kind": "bond", "enabled": true, "members": ["lnk_00000000-0000-4000-8000-000000000001", "lnk_00000000-0000-4000-8000-000000000002"]},
						{"id": "` + vlanID + `", "name": "LAN VLAN 10", "kind": "vlan", "enabled": true, "parent": "` + bondID + `", "vlanId": 10}
					],
					"segments": [
						{"id": "seg_lan", "name": "LAN", "link": "` + vlanID + `", "zone": "zon_lan"}
					],
					"zones": [
						{"id": "zon_lan", "name": "lan"}
					],
					"rules": [{}, {}],
					"nat": {"portForwards": [{}], "oneToOne": []}
				}`),
			}, nil
		},
	}

	snap, err := buildLocalSnapshot(context.Background(), src, time.Date(2026, 11, 24, 0, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatalf("buildLocalSnapshot: %v", err)
	}
	snap.Normalize()
	if len(snap.Devices) != 1 || snap.Devices[0].ID != fleetLocalDeviceID || snap.Devices[0].Name != "andaru-gw" || snap.Devices[0].MgmtIP != "10.10.10.1" {
		t.Fatalf("unexpected local device: %+v", snap.Devices)
	}
	if caps := snap.Devices[0].Capabilities; !slices.Contains(caps, npmodel.CapDiagPing) || !slices.Contains(caps, npmodel.CapDiagTraceroute) {
		t.Fatalf("local device offers no ping or traceroute: %v", caps)
	}
	if len(snap.LagGroups) != 1 || snap.LagGroups[0].Name != bondKernel || !slices.Equal(snap.LagGroups[0].MemberLinks, []string{"enp1s0", "enp2s0"}) {
		t.Fatalf("unexpected lag groups: %+v", snap.LagGroups)
	}
	labels := map[string]string{}
	for _, l := range snap.Links {
		labels[l.IfName] = l.Label
	}
	if want := map[string]string{"enp1s0": "uplink-a", "enp2s0": "uplink-b", bondKernel: "Core LAG", vlanKernel: "LAN VLAN 10"}; !maps.Equal(labels, want) {
		t.Fatalf("link labels = %v, want the saved links' names %v", labels, want)
	}
	foundBondVLAN := false
	for _, l := range snap.Links {
		if l.IfName == bondKernel && slices.Contains(l.TaggedVLANs, 10) {
			foundBondVLAN = true
		}
	}
	if !foundBondVLAN {
		t.Fatalf("expected %s to carry tagged VLAN 10, links = %+v", bondKernel, snap.Links)
	}
	if len(snap.Segments) != 1 || snap.Segments[0].ParentLink != bondKernel || snap.Segments[0].VLANID == nil || *snap.Segments[0].VLANID != 10 || snap.Segments[0].ZoneID != "zon_lan" || len(snap.Segments[0].Addresses) != 1 {
		t.Fatalf("unexpected segments: %+v", snap.Segments)
	}
	if len(snap.Zones) != 1 || !slices.Equal(snap.Zones[0].SegmentIDs, []string{"seg_lan"}) {
		t.Fatalf("unexpected zones: %+v", snap.Zones)
	}
	if len(snap.Firewalls) != 1 || *snap.Firewalls[0].PolicyRuleCount != 2 || *snap.Firewalls[0].NatRuleCount != 1 || snap.Firewalls[0].SavedVersion != "12" {
		t.Fatalf("unexpected firewall state: %+v", snap.Firewalls)
	}
}

func TestFleetAPIAuthzAndTargetLifecycle(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	local := localHostSource{
		Hostname: func() string { return "andaru-box" },
		ReadLinks: func(context.Context) ([]host.LinkStatus, error) {
			return []host.LinkStatus{
				{IfIndex: 2, Name: "eth0", LinkType: "ether", MTU: 1500, OperState: "UP", Flags: []string{"UP", "RUNNING"}, LinkAddress: "00:11:22:33:44:55", Addresses: []host.AddressStatus{
					{Family: "ipv4", Address: "10.0.0.1", PrefixLength: 24, Scope: "global"},
				}},
			}, nil
		},
		ReadConfig: func(context.Context) (config.SnapshotView, error) {
			return config.SnapshotView{
				State:        "saved",
				SavedVersion: "3",
				Value: []byte(`{
					"schemaVersion": 1,
					"links": [
						{"id": "lnk_eth0", "name": "eth0", "kind": "ethernet", "enabled": true},
						{"id": "lnk_v20", "name": "eth0.20", "kind": "vlan", "enabled": true, "parent": "lnk_eth0", "vlanId": 20}
					],
					"segments": [{"id": "seg_iot", "name": "IoT", "link": "lnk_v20", "zone": "zon_iot"}],
					"zones": [{"id": "zon_iot", "name": "iot"}]
				}`),
			}, nil
		},
	}

	fleet, err := openFleetService(ctx, dir, netplaneService(t), local, nil)
	if err != nil {
		t.Fatalf("openFleetService: %v", err)
	}
	defer func() { _ = fleet.Close() }()

	handler := newHandlerWithFleet(local.ReadLinks, http.NotFoundHandler(), nil, nil, fleet)

	withRoot := func(r *http.Request) *http.Request {
		return r.WithContext(context.WithValue(r.Context(), peerKey{}, peerIdentity{uid: 0, verified: true}))
	}
	withCaps := func(r *http.Request, caps ...authz.Capability) *http.Request {
		const testAccountID = "00000000-0000-4000-8000-000000000001"
		return r.WithContext(context.WithValue(r.Context(), authenticatedActorKey{}, requestActor{
			Actor:        authz.Actor{Kind: authz.ActorAccount, ID: testAccountID},
			AccountID:    testAccountID,
			Source:       "127.0.0.1",
			Capabilities: caps,
		}))
	}

	// Read-only actor cannot create targets (403).
	req := withCaps(httptest.NewRequest(http.MethodPost, "/api/v1/fleet/targets", strings.NewReader(`{"id":"sw1","driver":"snmp","endpoint":"192.0.2.10"}`)), authz.StatusRead)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("POST /api/v1/fleet/targets with StatusRead = %d, want 403", rec.Code)
	}

	// No user target may claim the engine's own in-process endpoint.
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, withRoot(httptest.NewRequest(http.MethodPost, "/api/v1/fleet/targets", strings.NewReader(`{"id":"me","driver":"andaru","endpoint":"LOCAL://engine"}`))))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("POST /api/v1/fleet/targets with local://engine = %d, want 400: %s", rec.Code, rec.Body.String())
	}

	// Trigger local host refresh and verify local Andaru appears in topology and VLAN flow.
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, withRoot(httptest.NewRequest(http.MethodPost, "/api/v1/fleet/targets/local/poll", nil)))
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /api/v1/fleet/targets/local/poll = %d: %s", rec.Code, rec.Body.String())
	}

	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, withCaps(httptest.NewRequest(http.MethodGet, "/api/v1/fleet/topology", nil), authz.StatusRead))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/fleet/topology = %d: %s", rec.Code, rec.Body.String())
	}
	var topo topology.Graph
	if err := json.Unmarshal(rec.Body.Bytes(), &topo); err != nil {
		t.Fatalf("decode topology: %v", err)
	}
	if len(topo.Nodes) != 1 || topo.Nodes[0].ID != fleetLocalDeviceID {
		t.Fatalf("expected local device in topology, got %+v", topo.Nodes)
	}

	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, withCaps(httptest.NewRequest(http.MethodGet, "/api/v1/fleet/vlans/flow", nil), authz.StatusRead))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/fleet/vlans/flow = %d: %s", rec.Code, rec.Body.String())
	}
	var flow vlanflow.Flow
	if err := json.Unmarshal(rec.Body.Bytes(), &flow); err != nil {
		t.Fatalf("decode vlanflow: %v", err)
	}
	if len(flow.VLANs) != 1 || flow.VLANs[0].ID != 20 || len(flow.VLANs[0].Gateways) != 1 {
		t.Fatalf("expected VLAN 20 gateway from local Andaru host, got %+v", flow.VLANs)
	}

	// Diagnostics on the local box need configuration.write, and a bad request never reaches a tool.
	for _, tc := range []struct {
		caps []authz.Capability
		body string
		want int
	}{
		{[]authz.Capability{authz.StatusRead}, `{"kind":"ping","device_id":"andaru:local","target":"192.0.2.1"}`, http.StatusForbidden},
		{[]authz.Capability{authz.ConfigurationWrite}, `{"kind":"ping","device_id":"andaru:local","target":"-f"}`, http.StatusBadRequest},
		{[]authz.Capability{authz.ConfigurationWrite}, `{"kind":"ping","device_id":"andaru:local","target":"192.0.2.1","params":{"count":"11"}}`, http.StatusBadRequest},
		{[]authz.Capability{authz.ConfigurationWrite}, `{"kind":"traceroute","device_id":"andaru:local","target":"a.example; reboot"}`, http.StatusBadRequest},
		{[]authz.Capability{authz.ConfigurationWrite}, `{"kind":"cable_test","device_id":"andaru:local","target":"eth0"}`, http.StatusNotImplemented},
	} {
		rec = httptest.NewRecorder()
		handler.ServeHTTP(rec, withCaps(httptest.NewRequest(http.MethodPost, "/api/v1/fleet/diagnostics", strings.NewReader(tc.body)), tc.caps...))
		if rec.Code != tc.want {
			t.Errorf("POST /api/v1/fleet/diagnostics %s with %v = %d, want %d: %s", tc.body, tc.caps, rec.Code, tc.want, rec.Body.String())
		}
	}

	// Upsert a remote target with encrypted credentials and verify secret never leaks in API response.
	const comm = "private-snmp-community-secret"
	payload := `{"id":"sw-lab","name":"Lab Switch","driver":"snmp","endpoint":"192.0.2.20","secrets":{"community":"` + comm + `"}}`
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, withRoot(httptest.NewRequest(http.MethodPost, "/api/v1/fleet/targets", strings.NewReader(payload))))
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /api/v1/fleet/targets = %d: %s", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), comm) {
		t.Fatal("secret leaked in POST /api/v1/fleet/targets response")
	}

	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, withRoot(httptest.NewRequest(http.MethodGet, "/api/v1/fleet/targets", nil)))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"sw-lab"`) || strings.Contains(rec.Body.String(), comm) {
		t.Fatalf("GET /api/v1/fleet/targets = %d: %s", rec.Code, rec.Body.String())
	}

	// Built-in local target cannot be deleted.
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, withRoot(httptest.NewRequest(http.MethodDelete, "/api/v1/fleet/targets/local", nil)))
	if rec.Code != http.StatusConflict {
		t.Fatalf("DELETE /api/v1/fleet/targets/local = %d, want 409", rec.Code)
	}

	// Remote target can be deleted and its secret is removed.
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, withRoot(httptest.NewRequest(http.MethodDelete, "/api/v1/fleet/targets/sw-lab", nil)))
	if rec.Code != http.StatusOK {
		t.Fatalf("DELETE /api/v1/fleet/targets/sw-lab = %d: %s", rec.Code, rec.Body.String())
	}
	if got := fleet.secrets.Get("sw-lab"); len(got) != 0 {
		t.Fatalf("expected sw-lab secret to be deleted, got %v", got)
	}

	// Reject unix:// endpoints, credentials in the endpoint, poll intervals out of range, too long names, and invalid
	// target IDs.
	for _, bad := range []string{
		`{"id":"local-sock","driver":"andaru","endpoint":"unix:///run/andaru/engine.sock"}`,
		`{"id":"fast-poll","driver":"snmp","endpoint":"192.0.2.30","poll_interval":"100ms"}`,
		`{"id":"slow-poll","driver":"snmp","endpoint":"192.0.2.30","poll_interval":"11m","secrets":{"community":"c"}}`,
		`{"id":"bad id?","driver":"snmp","endpoint":"192.0.2.30"}`,
		`{"id":"..","driver":"snmp","endpoint":"192.0.2.30","secrets":{"community":"c"}}`,
		`{"id":"userinfo","driver":"pfsense","endpoint":"https://admin:pw@192.0.2.30","secrets":{"api_key":"k"}}`,
		`{"id":"userinfo","driver":"snmp","endpoint":"pw@192.0.2.30","secrets":{"community":"c"}}`,
		`{"id":"long-name","driver":"snmp","endpoint":"192.0.2.30","secrets":{"community":"c"},"name":"` + strings.Repeat("é", maxFleetTargetName+1) + `"}`,
	} {
		rec = httptest.NewRecorder()
		handler.ServeHTTP(rec, withRoot(httptest.NewRequest(http.MethodPost, "/api/v1/fleet/targets", strings.NewReader(bad))))
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("POST invalid target %s = %d, want 400", bad, rec.Code)
		}
	}

	// Deleting target A must NOT wipe disabled target B, and omitting secrets on update preserves them.
	for _, body := range []string{
		`{"id":"sw-a","driver":"snmp","endpoint":"192.0.2.31","secrets":{"community":"comm-a"}}`,
		`{"id":"sw-b","driver":"snmp","endpoint":"192.0.2.32","enabled":false,"secrets":{"community":"comm-b"}}`,
	} {
		rec = httptest.NewRecorder()
		handler.ServeHTTP(rec, withRoot(httptest.NewRequest(http.MethodPost, "/api/v1/fleet/targets", strings.NewReader(body))))
		if rec.Code != http.StatusOK {
			t.Fatalf("POST target = %d: %s", rec.Code, rec.Body.String())
		}
	}
	// Update sw-b without secrets field: existing secret must be preserved.
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, withRoot(httptest.NewRequest(http.MethodPost, "/api/v1/fleet/targets", strings.NewReader(`{"id":"sw-b","name":"Disabled Switch","driver":"snmp","endpoint":"192.0.2.32","enabled":false}`))))
	if rec.Code != http.StatusOK {
		t.Fatalf("update sw-b without secrets = %d: %s", rec.Code, rec.Body.String())
	}
	if got := fleet.secrets.Get("sw-b")["community"]; got != "comm-b" {
		t.Fatalf("sw-b secret after update = %q, want comm-b", got)
	}
	// A saved target reads as not polled yet: its last error was the replaced configuration's.
	for _, step := range []struct {
		path, body string
		wantError  bool
	}{
		{"/api/v1/fleet/targets", `{"id":"fw","driver":"pfsense","endpoint":"http://127.0.0.1:1","settings":{"allow_insecure_http":true},"secrets":{"api_key":"key-of-fw"}}`, false},
		{"/api/v1/fleet/targets/fw/poll", "", true},
		{"/api/v1/fleet/targets", `{"id":"fw","driver":"pfsense","endpoint":"http://127.0.0.1:1","settings":{"allow_insecure_http":true}}`, false},
	} {
		handler.ServeHTTP(httptest.NewRecorder(), withRoot(httptest.NewRequest(http.MethodPost, step.path, strings.NewReader(step.body))))
		rec = httptest.NewRecorder()
		handler.ServeHTTP(rec, withRoot(httptest.NewRequest(http.MethodGet, "/api/v1/fleet/targets", nil)))
		if got := strings.Contains(rec.Body.String(), `"last_error"`); !strings.Contains(rec.Body.String(), `"fw"`) || got != step.wantError {
			t.Fatalf("after POST %s: last_error listed = %v, want %v: %s", step.path, got, step.wantError, rec.Body.String())
		}
	}
	// Delete sw-a; sw-b must survive in both memory and SQLite.
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, withRoot(httptest.NewRequest(http.MethodDelete, "/api/v1/fleet/targets/sw-a", nil)))
	if rec.Code != http.StatusOK {
		t.Fatalf("DELETE sw-a = %d: %s", rec.Code, rec.Body.String())
	}
	stored, err := fleet.store.ListTargets(ctx)
	if err != nil {
		t.Fatalf("ListTargets: %v", err)
	}
	foundB := false
	for _, st := range stored {
		if st.ID == "sw-b" {
			foundB = true
		}
	}
	if !foundB {
		t.Fatalf("disabled target sw-b was wiped when sw-a was deleted: %+v", stored)
	}

	// Fleet unavailable fallback returns 503 without taking down core engine.
	unavail := newHandlerWithFleet(local.ReadLinks, http.NotFoundHandler(), nil, nil, fleetUnavailableHandler())
	rec = httptest.NewRecorder()
	unavail.ServeHTTP(rec, withRoot(httptest.NewRequest(http.MethodGet, "/api/v1/fleet/topology", nil)))
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("fleet unavailable status = %d, want 503", rec.Code)
	}
}

// netplaneService runs andaru-netplane in the test, and is its socket.
func netplaneService(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "np") // a Unix socket path must stay short
	if err != nil {
		t.Fatal(err)
	}
	socket := filepath.Join(dir, "s")
	l, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	served := make(chan error, 1)
	go func() { served <- npproxy.Serve(ctx, l) }()
	t.Cleanup(func() {
		cancel()
		if err := <-served; err != nil {
			t.Error(err)
		}
		_ = os.RemoveAll(dir)
	})
	return socket
}

// heldDriver answers a poll only once the test releases it.
type heldDriver struct {
	started chan struct{}
	release chan error
}

func (*heldDriver) Kind() string                               { return "held" }
func (*heldDriver) ValidateConfig(npdriver.TargetConfig) error { return nil }
func (d *heldDriver) Poll(_ context.Context, cfg npdriver.TargetConfig) (*npdriver.Snapshot, error) {
	d.started <- struct{}{}
	if err := <-d.release; err != nil {
		return nil, err
	}
	return &npdriver.Snapshot{Inventory: npdriver.Inventory{Devices: []npmodel.Device{{ID: "held-device", TargetID: cfg.ID, Online: true}}}}, nil
}

// A manual poll that ends after its target was changed or removed brings back neither its status nor its devices (#742).
func TestFleetChangeDuringManualPoll(t *testing.T) {
	const disabled = `{"id":"sw","driver":"held","endpoint":"192.0.2.9","enabled":false}`
	const moved = `{"id":"sw","driver":"held","endpoint":"192.0.2.10"}`
	for _, tc := range []struct {
		name, method, path, body string
		pollErr                  error
	}{
		{"disabled, poll fails", http.MethodPost, "/targets", disabled, errors.New("old failure")},
		{"disabled, poll succeeds", http.MethodPost, "/targets", disabled, nil},
		{"moved, poll fails", http.MethodPost, "/targets", moved, errors.New("old failure")},
		{"moved, poll succeeds", http.MethodPost, "/targets", moved, nil},
		{"removed, poll succeeds", http.MethodDelete, "/targets/sw", "", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fleet, err := openFleetService(t.Context(), t.TempDir(), netplaneService(t), localHostSource{}, nil)
			if err != nil {
				t.Fatalf("openFleetService: %v", err)
			}
			defer func() { _ = fleet.Close() }()
			held := &heldDriver{started: make(chan struct{}), release: make(chan error)}
			if err := fleet.reg.Register(held); err != nil {
				t.Fatal(err)
			}
			call := func(method, path, body string) *httptest.ResponseRecorder {
				rec := httptest.NewRecorder()
				fleet.ServeHTTP(rec, httptest.NewRequest(method, fleetAPIPrefix+path, strings.NewReader(body)))
				return rec
			}
			if rec := call(http.MethodPost, "/targets", `{"id":"sw","driver":"held","endpoint":"192.0.2.9"}`); rec.Code != http.StatusOK {
				t.Fatalf("add = %d: %s", rec.Code, rec.Body.String())
			}
			polled := make(chan struct{})
			go func() {
				defer close(polled)
				call(http.MethodPost, "/targets/sw/poll", "")
			}()
			<-held.started
			if rec := call(tc.method, tc.path, tc.body); rec.Code != http.StatusOK {
				t.Fatalf("change = %d: %s", rec.Code, rec.Body.String())
			}
			held.release <- tc.pollErr
			<-polled

			if list := call(http.MethodGet, "/targets", "").Body.String(); strings.Contains(list, `"status"`) {
				t.Errorf("the old poll left a status: %s", list)
			}
			if state := call(http.MethodGet, "/state", "").Body.String(); strings.Contains(state, "held-device") {
				t.Errorf("the old poll stored its device: %s", state)
			}
		})
	}
}

// The built-in target says when this host could not be read, as a polled one does.
func TestFleetLocalStatusShowsFailedRefresh(t *testing.T) {
	var readErr error
	fleet, err := openFleetService(t.Context(), t.TempDir(), netplaneService(t), localHostSource{
		ReadLinks: func(context.Context) ([]host.LinkStatus, error) { return nil, readErr },
	}, nil)
	if err != nil {
		t.Fatalf("openFleetService: %v", err)
	}
	defer func() { _ = fleet.Close() }()
	for _, readErr = range []error{nil, errors.New("netlink refused")} {
		if err := fleet.refreshLocal(t.Context()); (err != nil) != (readErr != nil) {
			t.Fatalf("refreshLocal = %v with links error %v", err, readErr)
		}
		if got := fleet.poller.Status()[fleetLocalTargetID]; (got.ConsecutiveFailures != 0) != (readErr != nil) {
			t.Errorf("status with links error %v = %+v", readErr, got)
		}
	}
}

// A save does not wait for a slow poll of another device, whoever started it.
func TestFleetSaveDoesNotWaitForAPoll(t *testing.T) {
	for _, tc := range []struct{ name, method, path string }{
		{"asked for", http.MethodPost, "/targets/slow/poll"},
		{"started by a read", http.MethodGet, "/state"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			held := &heldDriver{started: make(chan struct{}), release: make(chan error)}
			fleet, call := startedFleet(t, held)
			call(http.MethodPost, "/targets", `{"id":"slow","driver":"held","endpoint":"192.0.2.9"}`)
			polled := make(chan struct{})
			go func() {
				defer close(polled)
				call(tc.method, tc.path, "")
			}()
			<-held.started
			call(http.MethodPost, "/targets", `{"id":"other","driver":"snmp","endpoint":"192.0.2.10","enabled":false,"secrets":{"community":"c"}}`)
			close(held.release)
			<-polled
			if err := fleet.Close(); err != nil {
				t.Error(err)
			}
		})
	}
}

// startedFleet is a running fleet with one more driver, and a way to call its API. The test closes it.
func startedFleet(t *testing.T, drv npdriver.Driver) (*fleetService, func(method, path, body string)) {
	t.Helper()
	return startedFleetIn(t, t.TempDir(), drv)
}

func startedFleetIn(t *testing.T, stateDir string, drv npdriver.Driver) (*fleetService, func(method, path, body string)) {
	t.Helper()
	fleet, err := openFleetService(t.Context(), stateDir, netplaneService(t), localHostSource{
		ReadLinks: func(context.Context) ([]host.LinkStatus, error) { return nil, errors.New("no host here") },
	}, nil)
	if err != nil {
		t.Fatalf("openFleetService: %v", err)
	}
	if err := fleet.reg.Register(drv); err != nil {
		t.Fatal(err)
	}
	fleet.Start(t.Context())
	return fleet, func(method, path, body string) {
		rec := httptest.NewRecorder()
		fleet.ServeHTTP(rec, httptest.NewRequest(method, fleetAPIPrefix+path, strings.NewReader(body)))
		if rec.Code != http.StatusOK && rec.Code != http.StatusNotFound {
			t.Errorf("%s %s = %d: %s", method, path, rec.Code, rec.Body.String())
		}
	}
}

// endlessDriver answers no poll: each ends only when it is canceled.
type endlessDriver struct{ started, ended chan struct{} }

func (*endlessDriver) Kind() string                               { return "endless" }
func (*endlessDriver) ValidateConfig(npdriver.TargetConfig) error { return nil }
func (d *endlessDriver) Poll(ctx context.Context, _ npdriver.TargetConfig) (*npdriver.Snapshot, error) {
	if ctx.Err() == nil {
		d.started <- struct{}{}
		<-ctx.Done()
		d.ended <- struct{}{}
	}
	return nil, ctx.Err()
}

// A poll that a read started ends when its device is changed or removed, and when the engine stops. After a change, a
// read starts one again.
func TestFleetEndsRunningPolls(t *testing.T) {
	const save = `{"id":"sw","driver":"endless","endpoint":"192.0.2.9"}`
	for _, tc := range []struct{ name, method, path, body string }{
		{"changed", http.MethodPost, "/targets", save},
		{"removed", http.MethodDelete, "/targets/sw", ""},
		{"engine stops", "", "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			drv := &endlessDriver{started: make(chan struct{}), ended: make(chan struct{}, 1)}
			fleet, call := startedFleet(t, drv)
			call(http.MethodPost, "/targets", save)
			call(http.MethodGet, "/state", "")
			<-drv.started
			if tc.method != "" {
				call(tc.method, tc.path, tc.body)
				<-drv.ended
				fleet.pollers.Wait()
				call(http.MethodPost, "/targets", save)
				call(http.MethodGet, "/state", "")
				<-drv.started
			}
			if err := fleet.Close(); err != nil {
				t.Error(err)
			}
			if len(drv.ended) != 1 {
				t.Error("the engine stopped before its poll did")
			}
		})
	}
}

// countingDriver counts the polls.
type countingDriver struct{ polls atomic.Int32 }

func (*countingDriver) Kind() string                               { return "counting" }
func (*countingDriver) ValidateConfig(npdriver.TargetConfig) error { return nil }
func (d *countingDriver) Poll(context.Context, npdriver.TargetConfig) (*npdriver.Snapshot, error) {
	d.polls.Add(1)
	return &npdriver.Snapshot{}, nil
}

// Other devices are polled when what was read from them is read, and by nothing else (#749).
func TestFleetPollsOnlyWhenRead(t *testing.T) {
	for _, tc := range []struct {
		method, path, body string
		want               int32
	}{
		{"", "", "", 0}, // started, and nothing asked
		{http.MethodGet, "/state", "", 1},
		{http.MethodGet, "/devices", "", 1},
		{http.MethodGet, "/devices/d", "", 1},
		{http.MethodGet, "/devices/d/links/lan1/samples", "", 1},
		{http.MethodGet, "/topology", "", 1},
		{http.MethodGet, "/vlans/flow", "", 1},
		{http.MethodGet, "/clients", "", 1},
		{http.MethodPost, "/diagnostics", `{"kind":"fdb_lookup","target":"192.0.2.9"}`, 1},
		{http.MethodPost, "/diagnostics", `{"kind":"ping","target":"192.0.2.9","device_id":"d"}`, 0},
		{http.MethodHead, "/state", "", 0},
		{http.MethodGet, "/targets", "", 0},
		{http.MethodGet, "/health", "", 0},
	} {
		t.Run(tc.method+" "+tc.path+tc.body, func(t *testing.T) {
			drv := &countingDriver{}
			fleet, call := startedFleet(t, drv)
			call(http.MethodPost, "/targets", `{"id":"sw","driver":"counting","endpoint":"192.0.2.9"}`)
			if tc.path != "" {
				call(tc.method, tc.path, tc.body)
			}
			if err := fleet.Close(); err != nil { // waits for the polls that were started
				t.Error(err)
			}
			if got := drv.polls.Load(); got != tc.want {
				t.Errorf("%d polls, want %d", got, tc.want)
			}
		})
	}
}

// The devices saved before the engine started are polled too, without a save after it.
func TestFleetPollsSavedDevicesAfterAStart(t *testing.T) {
	stateDir := t.TempDir()
	drv := &endlessDriver{started: make(chan struct{}), ended: make(chan struct{}, 1)}
	fleet, call := startedFleetIn(t, stateDir, drv)
	call(http.MethodPost, "/targets", `{"id":"sw","driver":"endless","endpoint":"192.0.2.9"}`)
	if err := fleet.Close(); err != nil {
		t.Fatal(err)
	}
	fleet, call = startedFleetIn(t, stateDir, drv)
	call(http.MethodGet, "/state", "")
	<-drv.started
	if err := fleet.Close(); err != nil {
		t.Error(err)
	}
}

// Listening to the events is not reading the devices.
func TestFleetEventStreamPollsNothing(t *testing.T) {
	drv := &countingDriver{}
	fleet, call := startedFleet(t, drv)
	call(http.MethodPost, "/targets", `{"id":"sw","driver":"counting","endpoint":"192.0.2.9"}`)
	ctx, hangUp := context.WithCancel(t.Context())
	hangUp()
	fleet.ServeHTTP(httptest.NewRecorder(), httptest.NewRequestWithContext(ctx, http.MethodGet, fleetAPIPrefix+"/events/stream", nil))
	if err := fleet.Close(); err != nil {
		t.Error(err)
	}
	if got := drv.polls.Load(); got != 0 {
		t.Errorf("%d polls, want none", got)
	}
}
