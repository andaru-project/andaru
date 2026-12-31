// SPDX-License-Identifier: AGPL-3.0-or-later
package engine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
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
	"testing/synctest"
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
	"github.com/andaru-project/andaru/internal/secret"
)

// callFleet is a request of root's, with version in If-Match when it is given one.
func callFleet(fleet *fleetService, method, path, body, version string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, fleetAPIPrefix+path, strings.NewReader(body))
	if version != "" {
		r.Header.Set("If-Match", version)
	}
	rec := httptest.NewRecorder()
	fleet.ServeHTTP(rec, r.WithContext(context.WithValue(r.Context(), peerKey{}, peerIdentity{uid: 0, verified: true})))
	return rec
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

	snap, _, err := buildLocalSnapshot(context.Background(), src, time.Date(2026, 11, 24, 0, 0, 0, 0, time.UTC))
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
	dir, devices := t.TempDir(), &memoryDevices{}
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

	fleet := openFleetService(ctx, dir, netplaneService(t), devices, local, nil)
	defer fleet.Close()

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
	req := withCaps(httptest.NewRequest(http.MethodPost, "/api/v1/fleet/targets", strings.NewReader(`{"id":"sw1","driver":"snmp","endpoint":"192.0.2.10","expected_version":"1"}`)), authz.StatusRead)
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

	// Whoever may read the state learns from it alone whether the devices were read, without the right to list the targets.
	fleetState := func() string {
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, withCaps(httptest.NewRequest(http.MethodGet, "/api/v1/fleet/state", nil), authz.StatusRead))
		return rec.Body.String()
	}
	if got := fleetState(); !strings.Contains(got, `"awaiting_first_read":true`) {
		t.Fatalf("state before the host was read = %s", got)
	}

	// Trigger local host refresh and verify local Andaru appears in topology and VLAN flow.
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, withRoot(httptest.NewRequest(http.MethodPost, "/api/v1/fleet/targets/local/poll", nil)))
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /api/v1/fleet/targets/local/poll = %d: %s", rec.Code, rec.Body.String())
	}
	if got := fleetState(); !strings.Contains(got, `"awaiting_first_read":false`) {
		t.Fatalf("state after the host was read = %s", got)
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
	payload := `{"id":"sw-lab","name":"Lab Switch","driver":"snmp","endpoint":"192.0.2.20","expected_version":"0","secrets":{"community":"` + comm + `"}}`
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
	remove := httptest.NewRequest(http.MethodDelete, "/api/v1/fleet/targets/sw-lab", nil)
	remove.Header.Set("If-Match", `"sw-lab.1"`)
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, withRoot(remove))
	if rec.Code != http.StatusOK {
		t.Fatalf("DELETE /api/v1/fleet/targets/sw-lab = %d: %s", rec.Code, rec.Body.String())
	}
	if len(devices.saved) != 0 {
		t.Fatalf("sw-lab stays: %v", devices.saved)
	}

	// Reject unix:// endpoints, credentials in the endpoint, poll intervals out of range, too long names, and invalid
	// target IDs.
	for _, bad := range []string{
		`{"id":"local-sock","driver":"andaru","endpoint":"unix:///run/andaru/engine.sock"}`,
		`{"id":"fast-poll","driver":"snmp","endpoint":"192.0.2.30","poll_interval":"100ms"}`,
		`{"id":"fraction","driver":"snmp","endpoint":"192.0.2.30","poll_interval":"30.5s","secrets":{"community":"c"}}`,
		`{"id":"slow-poll","driver":"snmp","endpoint":"192.0.2.30","poll_interval":"11m","secrets":{"community":"c"}}`,
		`{"id":"bad id?","driver":"snmp","endpoint":"192.0.2.30"}`,
		`{"id":"..","driver":"snmp","endpoint":"192.0.2.30","secrets":{"community":"c"}}`,
		`{"id":"userinfo","driver":"pfsense","endpoint":"https://admin:pw@192.0.2.30","secrets":{"api_key":"k"}}`,
		`{"id":"userinfo","driver":"snmp","endpoint":"pw@192.0.2.30","secrets":{"community":"c"}}`,
		`{"id":"long-name","driver":"snmp","endpoint":"192.0.2.30","secrets":{"community":"c"},"name":"` + strings.Repeat("é", 129) + `"}`,
	} {
		rec = httptest.NewRecorder()
		handler.ServeHTTP(rec, withRoot(httptest.NewRequest(http.MethodPost, "/api/v1/fleet/targets", strings.NewReader(bad))))
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("POST invalid target %s = %d, want 400", bad, rec.Code)
		}
	}

	// A change names the version it was made from: an old form neither undoes a change nor brings a device back, and a
	// refused one changes nothing.
	const add, edit = `{"id":"sw-b","driver":"snmp","endpoint":"192.0.2.32","enabled":false,"expected_version":"0","secrets":{"community":"comm-b"}}`,
		`{"id":"sw-b","name":"Disabled Switch","driver":"snmp","endpoint":"192.0.2.32","enabled":false,"expected_version":"3"}`
	for i, step := range []struct {
		method, path, body, version string
		want                        int
	}{
		{"POST", "/targets", `{"id":"sw-a","driver":"snmp","endpoint":"192.0.2.31","secrets":{"community":"comm-a"}}`, "", 428},
		{"POST", "/targets", add, "", 200},
		{"POST", "/targets", add, "", 412},
		{"POST", "/targets", edit, "", 200}, // without secrets: it keeps those it has
		{"POST", "/targets", edit, "", 412},
		{"DELETE", "/targets/sw-b", "", "", 428},
		{"DELETE", "/targets/sw-b", "", `"sw-b.3"`, 412},
		{"DELETE", "/targets/sw-c", "", `"sw-c.3"`, 404},
	} {
		if rec := callFleet(fleet, step.method, step.path, step.body, step.version); rec.Code != step.want {
			t.Fatalf("step %d: %s %s = %d, want %d: %s", i, step.method, step.path, rec.Code, step.want, rec.Body)
		}
	}
	if got := devices.saved["sw-b"]; got.Name != "Disabled Switch" || got.Secrets["community"] != "comm-b" || got.Version != "4" {
		t.Fatalf("sw-b after its update: %+v", got)
	}
	if list := callFleet(fleet, "GET", "/targets", "", "").Body.String(); !strings.Contains(list, `"version":"4"`) {
		t.Fatalf("the list has no version: %s", list)
	}
	if rec := callFleet(fleet, "DELETE", "/targets/sw-b", "", `"sw-b.4"`); rec.Code != 200 {
		t.Fatalf("DELETE = %d: %s", rec.Code, rec.Body)
	}
	// The driver is not asked about credentials that went with the device: its form is only old.
	if rec := callFleet(fleet, "POST", "/targets", strings.Replace(edit, `"3"`, `"4"`, 1), ""); rec.Code != 412 {
		t.Fatalf("an old edit of a removed device = %d: %s", rec.Code, rec.Body)
	}
	// A save that fails changes nothing that is polled.
	devices.err = errors.New("no space left")
	if rec := callFleet(fleet, "POST", "/targets", add, ""); rec.Code != 503 || len(devices.saved) != 0 || len(fleet.targets) != 0 {
		t.Fatalf("a failed save = %d, saved %v, polled %v", rec.Code, devices.saved, fleet.targets)
	}
	devices.err = nil

	// A changed device reads as not polled yet: its last error was the replaced configuration's.
	fw := func(port, version string) string {
		return `{"id":"fw","driver":"pfsense","endpoint":"http://127.0.0.1:` + port + `","settings":{"allow_insecure_http":true},"expected_version":"` + version + `","secrets":{"api_key":"key-of-fw"}}`
	}
	for _, step := range []struct {
		path, body string
		wantError  bool
	}{
		{"/targets", fw("1", "0"), false},
		{"/targets/fw/poll", "", true},
		{"/targets", fw("2", "6"), false},
	} {
		posted := callFleet(fleet, "POST", step.path, step.body, "")
		list := callFleet(fleet, "GET", "/targets", "", "").Body.String()
		if got := strings.Contains(list, `"last_error"`); !strings.Contains(list, `"fw"`) || got != step.wantError {
			t.Fatalf("after POST %s = %d %s: last_error listed = %v, want %v: %s", step.path, posted.Code, posted.Body, got, step.wantError, list)
		}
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
	const disabled = `{"id":"sw","driver":"held","endpoint":"192.0.2.9","enabled":false,"expected_version":"1"}`
	const moved = `{"id":"sw","driver":"held","endpoint":"192.0.2.10","expected_version":"1"}`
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
			fleet := openFleetService(t.Context(), t.TempDir(), netplaneService(t), &memoryDevices{}, localHostSource{}, nil)
			defer fleet.Close()
			held := &heldDriver{started: make(chan struct{}), release: make(chan error)}
			if err := fleet.reg.Register(held); err != nil {
				t.Fatal(err)
			}
			call := func(method, path, body string) *httptest.ResponseRecorder {
				version := ""
				if method == http.MethodDelete {
					version = `"sw.1"`
				}
				return callFleet(fleet, method, path, body, version)
			}
			if rec := call(http.MethodPost, "/targets", `{"id":"sw","driver":"held","endpoint":"192.0.2.9","expected_version":"0"}`); rec.Code != http.StatusOK {
				t.Fatalf("add = %d: %s", rec.Code, rec.Body.String())
			}
			polled := make(chan *httptest.ResponseRecorder, 1)
			go func() { polled <- call(http.MethodPost, "/targets/sw/poll", "") }()
			<-held.started
			if rec := call(tc.method, tc.path, tc.body); rec.Code != http.StatusOK {
				t.Fatalf("change = %d: %s", rec.Code, rec.Body.String())
			}
			held.release <- tc.pollErr
			if rec := <-polled; rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "TARGET_CHANGED") {
				t.Errorf("the old poll = %d: %s, want TARGET_CHANGED", rec.Code, rec.Body)
			}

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
	fleet := openFleetService(t.Context(), t.TempDir(), netplaneService(t), &memoryDevices{}, localHostSource{
		ReadLinks: func(context.Context) ([]host.LinkStatus, error) { return nil, readErr },
	}, nil)
	defer fleet.Close()
	for _, readErr = range []error{nil, errors.New("netlink refused")} {
		if err := fleet.refreshLocal(t.Context()); (err != nil) != (readErr != nil) {
			t.Fatalf("refreshLocal = %v with links error %v", err, readErr)
		}
		if got := fleet.poller.Status()[fleetLocalTargetID]; (got.ConsecutiveFailures != 0) != (readErr != nil) {
			t.Errorf("status with links error %v = %+v", readErr, got)
		}
	}
	// It stays online, so after a second failure the state says that it was not read.
	for _, want := range []string{`"unread":[]`, `"unread":[{"target_id":"` + fleetLocalTargetID + `","device_ids":["` + fleetLocalDeviceID + `"],"failed":true`} {
		if got := callFleet(fleet, http.MethodGet, "/state", "", "").Body.String(); !strings.Contains(got, want) || !strings.Contains(got, `"online":true`) {
			t.Errorf("state = %s, want %s of an online device", got, want)
		}
		_ = fleet.refreshLocal(t.Context())
	}
}

// When only the configuration cannot be read or decoded, the ports stay current and the state says what is not.
func TestFleetLocalSaysWhenItsConfigurationIsUnreadable(t *testing.T) {
	const good = `{"zones":[{"id":"z1","name":"LAN"}]}`
	for name, broken := range map[string]localHostSource{
		"read": {ReadConfig: func(context.Context) (config.SnapshotView, error) {
			return config.SnapshotView{}, &config.Fault{Code: "STORE_UNAVAILABLE"}
		}},
		"decode": {ReadConfig: func(context.Context) (config.SnapshotView, error) {
			return config.SnapshotView{Value: json.RawMessage(`{"zones":{}}`)}, nil
		}},
	} {
		t.Run(name, func(t *testing.T) {
			var linksErr error
			mtu := 1500
			links := func(context.Context) ([]host.LinkStatus, error) {
				return []host.LinkStatus{{Name: "eth0", LinkType: "ether", MTU: mtu}}, linksErr
			}
			working := localHostSource{ReadLinks: links, ReadConfig: func(context.Context) (config.SnapshotView, error) {
				return config.SnapshotView{Value: json.RawMessage(good)}, nil
			}}
			broken.ReadLinks = links
			fleet := openFleetService(t.Context(), t.TempDir(), netplaneService(t), &memoryDevices{}, working, nil)
			defer fleet.Close()
			check := func(step string, old, partial bool) {
				t.Helper()
				got := callFleet(fleet, http.MethodGet, "/state", "", "").Body.String()
				if strings.Contains(got, `"unread":[]`) == old || strings.Contains(got, `"failed":true,"partial":true`) != partial || !strings.Contains(got, `"name":"LAN"`) {
					t.Errorf("%s: state = %s, want an old reading %v, partial %v, and the zone", step, got, old, partial)
				}
			}
			if err := fleet.refreshLocal(t.Context()); err != nil {
				t.Fatal(err)
			}
			fleet.local, mtu = broken, 9000
			for range 2 { // what the configuration says is missing from the first time on
				if err := fleet.refreshLocal(t.Context()); err == nil {
					t.Error("refreshLocal says nothing of the configuration")
				}
				check("configuration unreadable", true, true)
			}
			if got := callFleet(fleet, http.MethodGet, "/state", "", "").Body.String(); !strings.Contains(got, `"mtu":9000`) {
				t.Errorf("the ports are not current: %s", got)
			}
			if got := fleet.poller.Status()[fleetLocalTargetID].LastError; got == nil || got.Key != configSavedUnavailable {
				t.Errorf("last error = %v", got)
			}
			if rec := callFleet(fleet, http.MethodPost, "/targets/local/poll", "", ""); rec.Code != http.StatusBadGateway || !strings.Contains(rec.Body.String(), "Saved configuration is unavailable") {
				t.Errorf("asked to poll = %d: %s", rec.Code, rec.Body)
			}
			linksErr = errors.New("netlink refused")
			_ = fleet.refreshLocal(t.Context())
			check("nothing readable", true, false)
			fleet.local, linksErr = working, nil
			if err := fleet.refreshLocal(t.Context()); err != nil {
				t.Fatal(err)
			}
			check("readable again", false, false)

			// Without a reading before, one failure is not the last word.
			first := openFleetService(t.Context(), t.TempDir(), netplaneService(t), &memoryDevices{}, broken, nil)
			defer first.Close()
			for _, failed := range []bool{false, true} {
				_ = first.refreshLocal(t.Context())
				want := fmt.Sprintf(`"awaiting_first_read":%v,"unread":[{"target_id":"local","device_ids":["andaru:local"],"failed":%v,`, !failed, failed)
				if got := callFleet(first, http.MethodGet, "/state", "", "").Body.String(); !strings.Contains(got, want) {
					t.Errorf("never read: state = %s, want %s", got, want)
				}
			}
		})
	}
}

// Until the saved devices were read once, this host alone is not the whole network.
func TestFleetIsNotCompleteBeforeTheSavedDevicesWereRead(t *testing.T) {
	devices := &memoryDevices{
		saved:   map[string]config.NetplaneDevice{"sw": {ID: "sw", Driver: "snmp", Endpoint: "192.0.2.7", Version: "1"}},
		readErr: errors.New("the store is busy"),
	}
	fleet := openFleetService(t.Context(), t.TempDir(), "", devices, localHostSource{ReadLinks: func(context.Context) ([]host.LinkStatus, error) { return nil, nil }}, nil)
	defer fleet.Close()
	if err := fleet.refreshLocal(t.Context()); err != nil {
		t.Fatal(err)
	}
	check := func(step string, awaiting bool, unread string, saved int) {
		t.Helper()
		got := callFleet(fleet, http.MethodGet, "/state", "", "").Body.String()
		if want := fmt.Sprintf(`"awaiting_first_read":%v,"unread":%s,`, awaiting, unread); !strings.Contains(got, want) {
			t.Errorf("%s: state = %s, want %s", step, got, want)
		}
		if rec := callFleet(fleet, http.MethodGet, "/devices/snmp:sw", "", ""); rec.Code != saved {
			t.Errorf("%s: a saved device = %d, want %d", step, rec.Code, saved)
		}
		if got := callFleet(fleet, http.MethodGet, "/targets", "", "").Body.String(); strings.Contains(got, `"id":"sw"`) == awaiting {
			t.Errorf("%s: targets = %s, want the saved one %v", step, got, !awaiting)
		}
	}
	const unknown = `[{"target_id":"","device_ids":[],"failed":false}]`
	check("before the saved devices were read", true, unknown, http.StatusServiceUnavailable)
	fleet.catchUp(t.Context())
	check("when they could not be read again", true, unknown, http.StatusServiceUnavailable)
	devices.readErr = nil
	fleet.catchUp(t.Context())
	check("after they were read", false, "[]", http.StatusNotFound)
	devices.readErr = errors.New("the store is busy")
	fleet.catchUp(t.Context()) // those of before stay
	check("when they could not be read later", false, "[]", http.StatusNotFound)
}

// A read that is cancelled in the configuration says nothing about this host.
func TestFleetLocalCancelledReadIsNoFailure(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	fleet := openFleetService(t.Context(), t.TempDir(), netplaneService(t), &memoryDevices{}, localHostSource{
		ReadLinks: func(context.Context) ([]host.LinkStatus, error) { return nil, nil },
		ReadConfig: func(ctx context.Context) (config.SnapshotView, error) {
			cancel()
			return config.SnapshotView{}, ctx.Err()
		},
	}, nil)
	defer fleet.Close()
	if err := fleet.refreshLocal(ctx); !errors.Is(err, context.Canceled) {
		t.Errorf("refreshLocal = %v", err)
	}
	if got, ok := fleet.poller.Status()[fleetLocalTargetID]; ok {
		t.Errorf("status = %+v, want none", got)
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
			fleet.Close()
		})
	}
}

// startedFleet is a running fleet with one more driver, and a way to call its API. The test closes it.
func startedFleet(t *testing.T, drv npdriver.Driver) (*fleetService, func(method, path, body string)) {
	t.Helper()
	return startedFleetWith(t, &memoryDevices{}, drv)
}

func startedFleetWith(t *testing.T, devices fleetDevices, drv npdriver.Driver) (*fleetService, func(method, path, body string)) {
	t.Helper()
	fleet := openFleetService(t.Context(), t.TempDir(), netplaneService(t), devices, localHostSource{
		ReadLinks: func(context.Context) ([]host.LinkStatus, error) { return nil, errors.New("no host here") },
	}, nil)
	if err := fleet.reg.Register(drv); err != nil {
		t.Fatal(err)
	}
	fleet.Start(t.Context())
	return fleet, func(method, path, body string) {
		// A change is made from the current version, as the web form's is.
		version := func(id string) string {
			device, _, err := fleet.savedDevice(t.Context(), id)
			if err != nil {
				t.Error(err)
			}
			return string(device.Version)
		}
		ifMatch := ""
		if id, ok := strings.CutPrefix(body, `{"id":"`); ok {
			id, _, _ = strings.Cut(id, `"`)
			body = `{"expected_version":"` + version(id) + `",` + body[1:]
		} else if method == http.MethodDelete {
			id := strings.TrimPrefix(path, "/targets/")
			ifMatch = `"` + id + "." + version(id) + `"`
		}
		rec := callFleet(fleet, method, path, body, ifMatch)
		if rec.Code != http.StatusOK && rec.Code != http.StatusNotFound && !strings.Contains(rec.Body.String(), "NOT_READ_YET") {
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
		{"changed", http.MethodPost, "/targets", `{"id":"sw","driver":"endless","endpoint":"192.0.2.10"}`},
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
			fleet.Close()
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
		{http.MethodGet, "/topology", "", 1},
		{http.MethodGet, "/vlans/flow", "", 1},
		{http.MethodGet, "/clients", "", 1},
		{http.MethodPost, "/diagnostics", `{"kind":"fdb_lookup","target":"192.0.2.9"}`, 1},
		{http.MethodPost, "/diagnostics", `{"kind":"ping","target":"192.0.2.9","device_id":"d"}`, 1}, // not read yet: asking again finds it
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
			fleet.Close() // waits for the polls that were started
			if got := drv.polls.Load(); got != tc.want {
				t.Errorf("%d polls, want %d", got, tc.want)
			}
		})
	}
}

// The devices saved before the engine started are polled too, without a save after it.
func TestFleetPollsSavedDevicesAfterAStart(t *testing.T) {
	devices := &memoryDevices{}
	drv := &endlessDriver{started: make(chan struct{}), ended: make(chan struct{}, 1)}
	fleet, call := startedFleetWith(t, devices, drv)
	call(http.MethodPost, "/targets", `{"id":"sw","driver":"endless","endpoint":"192.0.2.9"}`)
	fleet.Close()
	fleet, call = startedFleetWith(t, devices, drv)
	call(http.MethodGet, "/state", "")
	<-drv.started
	fleet.Close()
}

// What another save makes of the devices, such as a restore, polls none before the next read, and ends the polls that run
// only when it changed a device.
func TestFleetFollowsWithoutPolling(t *testing.T) {
	devices, drv := &memoryDevices{}, &countingDriver{}
	fleet, call := startedFleetWith(t, devices, drv)
	follow := func(saved map[string]config.NetplaneDevice) context.Context {
		fleet.mutateMu.Lock() // held while the service reads them
		devices.saved = saved
		fleet.mutateMu.Unlock()
		fleet.catchUp(t.Context())
		fleet.pollMu.Lock()
		defer fleet.pollMu.Unlock()
		return fleet.pollCtx
	}
	device := config.NetplaneDevice{ID: "sw", Driver: "counting", Endpoint: "192.0.2.9", Enabled: true, PollInterval: time.Minute, Version: "1"}
	added := follow(map[string]config.NetplaneDevice{"sw": device})
	fleet.pollers.Wait()
	if got := drv.polls.Load(); got != 0 {
		t.Fatalf("%d polls before a read", got)
	}
	call(http.MethodGet, "/state", "")
	fleet.pollers.Wait()
	if got := drv.polls.Load(); got != 1 {
		t.Fatalf("%d polls after a read, want 1", got)
	}
	device.Version = "2" // saved again, as it was
	if again := follow(map[string]config.NetplaneDevice{"sw": device}); again != added || again.Err() != nil {
		t.Error("a save that changed no device ended the polls")
	}
	if removed := follow(nil); removed == added || added.Err() == nil || removed.Err() != nil {
		t.Error("the polls of before a removal go on, or none can start after it")
	}
	call(http.MethodGet, "/state", "")
	fleet.Close()
	if got := drv.polls.Load(); got != 1 {
		t.Errorf("a removed device was polled: %d polls", got)
	}
}

// A driver's setting is saved with the digits it was sent with, also where a float64 would round them.
func TestFleetSavesNumbersAsWritten(t *testing.T) {
	devices := &memoryDevices{}
	fleet, call := startedFleetWith(t, devices, &countingDriver{})
	call(http.MethodPost, "/targets", `{"id":"sw","driver":"counting","endpoint":"192.0.2.9","settings":{"limit":9007199254740993}}`)
	fleet.Close()
	if got := devices.saved["sw"].Settings["limit"]; got != json.Number("9007199254740993") {
		t.Errorf("saved %v", got)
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
	fleet.Close()
	if got := drv.polls.Load(); got != 0 {
		t.Errorf("%d polls, want none", got)
	}
}

// The service follows what other saves, such as a restore, make of the devices. One they did not change keeps its state.
func TestFleetFollowsTheSavedDevices(t *testing.T) {
	devices := &memoryDevices{}
	fleet := openFleetService(t.Context(), t.TempDir(), "", devices, localHostSource{}, nil)
	defer fleet.Close()
	device := func(id, endpoint string) config.NetplaneDevice {
		return config.NetplaneDevice{ID: id, Driver: "snmp", Endpoint: endpoint, Enabled: true, PollInterval: time.Minute, Version: "0"}
	}
	if err := devices.SaveNetplaneDevices(t.Context(), authz.Actor{}, device("same", "a"), device("changed", "b"), device("moved", "b"), device("off", "b"), device("removed", "c"), device("site", "f"), device("driver", "g")); err != nil {
		t.Fatal(err)
	}
	fleet.catchUp(t.Context())
	for _, id := range []string{"same", "changed", "moved", "off", "removed", "site", "driver"} {
		if _, err := fleet.store.SaveSnapshot(&npdriver.Snapshot{TargetID: id, CollectedAt: time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC), Inventory: npdriver.Inventory{Devices: []npmodel.Device{{ID: "seen-by-" + id}}}}); err != nil {
			t.Fatal(err)
		}
	}
	before := maps.Clone(fleet.targets)
	restored := devices.saved["changed"]
	restored.Secrets = map[string]secret.SecretValue{"community": "new"}
	same := devices.saved["same"]
	same.Version = "9" // saved again, as it was
	off := devices.saved["off"]
	off.Enabled = false
	site, driver := devices.saved["site"], devices.saved["driver"]
	site.Settings = map[string]any{"site": "other"} // of the same UniFi controller, which reads other devices
	driver.Driver = "unifi"
	devices.saved = map[string]config.NetplaneDevice{"site": site, "driver": driver, "same": same, "changed": restored, "moved": device("moved", "e"), "off": off, "new": device("new", "d")}
	fleet.catchUp(t.Context())
	if got := fleet.targets; len(got) != 7 || got["same"].Generation != before["same"].Generation || got["same"].Version != "9" ||
		got["changed"].Generation == before["changed"].Generation || got["changed"].ResolvedSecrets["community"] != "new" || got["new"].Endpoint != "d" {
		t.Fatalf("polled %+v, before %+v", got, before)
	}
	// Nothing is shown of a device that is gone or off. Another device may answer at a new address, to another driver or
	// for other settings: what was read before is not shown as its state.
	if state := fleet.store.LoadState(); len(state.Devices) != 2 || slices.ContainsFunc(state.Devices, func(d npmodel.Device) bool { return d.ID != "seen-by-same" && d.ID != "seen-by-changed" }) {
		t.Fatalf("still shown: %+v", state)
	}
}

// Two reads of this host at once could end in the wrong order, the older one last.
func TestFleetReadsThisHostOnceAtATime(t *testing.T) {
	var fleet *fleetService
	reads := 0
	fleet = openFleetService(t.Context(), t.TempDir(), "", &memoryDevices{}, localHostSource{ReadLinks: func(context.Context) ([]host.LinkStatus, error) {
		if reads++; fleet.localMu.TryLock() {
			t.Error("another read of this host could start now")
		}
		return nil, nil
	}}, nil)
	defer fleet.Close()
	if err := fleet.refreshLocal(t.Context()); err != nil || reads != 1 {
		t.Fatal(err, reads)
	}
}

// A save whose devices could not be read is followed later, without another save.
func TestFleetReadsTheDevicesAgain(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		devices := &memoryDevices{readErr: errors.New("the store is busy")}
		fleet := openFleetService(t.Context(), t.TempDir(), "", devices, localHostSource{ReadLinks: func(context.Context) ([]host.LinkStatus, error) { return nil, errors.New("no links") }}, nil)
		defer fleet.Close()
		fleet.Start(t.Context())
		fleet.nudge()
		synctest.Wait()
		fleet.mutateMu.Lock() // held while the service reads them
		devices.readErr = nil
		devices.saved = map[string]config.NetplaneDevice{"sw": {ID: "sw", Driver: "snmp", Endpoint: "192.0.2.7", Version: "1"}}
		fleet.mutateMu.Unlock()
		time.Sleep(fleetLocalInterval)
		synctest.Wait()
		fleet.mu.Lock()
		defer fleet.mu.Unlock()
		if len(fleet.targets) != 1 {
			t.Fatal("the saved device is not followed")
		}
	})
}

// whereDriver keeps where its diagnostics ran, and its devices claim a target version of their own.
type whereDriver struct{ ran []string }

func (*whereDriver) Kind() string                               { return "where" }
func (*whereDriver) ValidateConfig(npdriver.TargetConfig) error { return nil }
func (*whereDriver) Poll(_ context.Context, cfg npdriver.TargetConfig) (*npdriver.Snapshot, error) {
	return &npdriver.Snapshot{Inventory: npdriver.Inventory{Devices: []npmodel.Device{
		{ID: "where:" + cfg.ID, TargetID: cfg.ID, TargetVersion: "claimed", Name: cfg.Name, Online: true},
	}}}, nil
}
func (w *whereDriver) RunDiagnostic(_ context.Context, cfg npdriver.TargetConfig, req npmodel.DiagnosticRequest) (*npmodel.DiagnosticResult, error) {
	w.ran = append(w.ran, cfg.Endpoint)
	return &npmodel.DiagnosticResult{DeviceID: req.DeviceID, OK: true}, nil
}

// A device keeps its ID when its address is changed to another one's: a diagnostic runs on the one that was chosen, or
// not at all.
func TestFleetDiagnosticRunsOnTheChosenDevice(t *testing.T) {
	fleet := openFleetService(t.Context(), t.TempDir(), netplaneService(t), &memoryDevices{}, localHostSource{}, nil)
	defer fleet.Close()
	drv := &whereDriver{}
	if err := fleet.reg.Register(drv); err != nil {
		t.Fatal(err)
	}
	save := func(endpoint string) {
		t.Helper()
		saved, _, err := fleet.savedDevice(t.Context(), "fw")
		if err != nil {
			t.Fatal(err)
		}
		body := `{"id":"fw","name":"Branch","driver":"where","endpoint":"` + endpoint + `","expected_version":"` + string(saved.Version) + `"}`
		if rec := callFleet(fleet, http.MethodPost, "/targets", body, ""); rec.Code != http.StatusOK {
			t.Fatalf("save = %d: %s", rec.Code, rec.Body)
		}
		if rec := callFleet(fleet, http.MethodPost, "/targets/fw/poll", "", ""); rec.Code != http.StatusOK {
			t.Fatalf("poll = %d: %s", rec.Code, rec.Body)
		}
	}
	choose := func() string { return fleet.store.LoadState().Device("where:fw").TargetVersion }
	run := func(version string) (int, string, string) {
		drv.ran = nil
		rec := callFleet(fleet, http.MethodPost, "/diagnostics", `{"kind":"ping","device_id":"where:fw","target_version":"`+version+`","target":"192.0.2.1"}`, "")
		return rec.Code, strings.Join(drv.ran, " "), rec.Body.String()
	}

	save("192.0.2.9")
	first := choose()
	if code, ran, body := run(first); code != http.StatusOK || ran != "192.0.2.9" {
		t.Errorf("chosen and unchanged = %d, ran at %q: %s", code, ran, body)
	}
	save("192.0.2.10")
	for _, version := range []string{first, ""} { // the empty one is of a client that does not say what it chose
		if code, ran, body := run(version); code != http.StatusConflict || !strings.Contains(body, "TARGET_CHANGED") || ran != "" {
			t.Errorf("version %q of a changed device = %d, ran at %q: %s, want TARGET_CHANGED", version, code, ran, body)
		}
	}
	if code, ran, body := run(choose()); code != http.StatusOK || ran != "192.0.2.10" {
		t.Errorf("chosen again = %d, ran at %q: %s", code, ran, body)
	}
}
