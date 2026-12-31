// SPDX-License-Identifier: AGPL-3.0-or-later
package api

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"testing/fstest"
	"testing/synctest"
	"time"

	"github.com/andaru-project/andaru/internal/msg"
	"github.com/andaru-project/andaru/internal/netplane/driver"
	"github.com/andaru-project/andaru/internal/netplane/events"
	"github.com/andaru-project/andaru/internal/netplane/model"
	"github.com/andaru-project/andaru/internal/netplane/poller"
	"github.com/andaru-project/andaru/internal/netplane/store"
)

type apiMockDriver struct{}

func (apiMockDriver) Kind() string                             { return "mock" }
func (apiMockDriver) ValidateConfig(driver.TargetConfig) error { return nil }
func (apiMockDriver) Poll(_ context.Context, cfg driver.TargetConfig) (*driver.Snapshot, error) {
	now := time.Now().UTC()
	return &driver.Snapshot{
		TargetID:    cfg.ID,
		CollectedAt: now,
		Devices: []model.Device{{
			ID: "mock:02:51:0a:00:00:01", Driver: "mock", TargetID: cfg.ID,
			Name: "LG510S", Role: model.RoleSwitch, PrimaryMAC: "02:51:0a:00:00:01",
			Online: true, LastSeen: now, Capabilities: []model.Capability{model.CapLinks, model.CapFDB, model.CapDiagPing},
		}},
		Links: []model.Link{{
			DeviceID: "mock:02:51:0a:00:00:01", Index: 1, IfName: "lan1",
			Media: model.Media25GE, AdminUp: true, LinkUp: true, SpeedMbps: 2500,
			Counters: &model.PortCounters{RxBytes: 4000, TxBytes: 8000},
		}},
		FDB: []model.FdbEntry{{
			DeviceID: "mock:02:51:0a:00:00:01", LinkName: "lan1", MAC: "de:ad:be:ef:00:01", VLAN: 1,
		}},
		Neighbors: []model.NeighborEntry{{
			DeviceID: "mock:02:51:0a:00:00:01", Family: model.IPv4, IP: "192.0.2.55", MAC: "de:ad:be:ef:00:01", State: "reachable",
		}},
		Clients: []model.Client{{
			MAC: "de:ad:be:ef:00:01", IPs: []string{"192.0.2.55"}, Hostname: "nas",
			Online: true, ConnectionType: "wired", AttachedDeviceID: "mock:02:51:0a:00:00:01", AttachedLink: "lan1",
		}},
	}, nil
}

func (apiMockDriver) RunDiagnostic(_ context.Context, cfg driver.TargetConfig, req model.DiagnosticRequest) (*model.DiagnosticResult, error) {
	switch {
	case req.Kind == model.DiagCableTest && req.Target == "echo":
		return nil, fmt.Errorf("%w: login failed for %s", driver.ErrDiagnosticUnsupported, cfg.ResolvedSecrets["password"])
	case req.Kind == model.DiagCableTest:
		return nil, fmt.Errorf("%w: mock", driver.ErrDiagnosticUnsupported)
	case req.Target == "-bad":
		return nil, fmt.Errorf("%w: mock", driver.ErrDiagnosticRequest)
	case req.Target == "busy":
		return nil, fmt.Errorf("%w: mock", driver.ErrDiagnosticBusy)
	case req.Target == "unreachable":
		return nil, errors.New("connection refused")
	case req.Target == "echo":
		return nil, fmt.Errorf("login failed for %s", cfg.ResolvedSecrets["password"])
	case req.Target == "-echo":
		return nil, fmt.Errorf("%w: login failed for %s", driver.ErrDiagnosticRequest, cfg.ResolvedSecrets["password"])
	case req.Target == "result":
		said := "login failed for " + cfg.ResolvedSecrets["password"]
		return &model.DiagnosticResult{Kind: req.Kind, RawOutput: said, Structured: map[string]any{"last": said},
			Error: msg.New(msg.Detail).With(map[string]any{"detail": said})}, nil
	case req.Target == "overflow":
		return &model.DiagnosticResult{Kind: req.Kind, Structured: math.Inf(1)}, nil
	}
	return &model.DiagnosticResult{
		Kind:       req.Kind,
		DeviceID:   req.DeviceID,
		Target:     req.Target,
		OK:         true,
		DurationMs: 7,
		Summary:    msg.New(msg.Detail).With(map[string]any{"detail": "3/3 received"}),
	}, nil
}

// pipes is a listener whose connections the test makes, in memory.
type pipes chan net.Conn

func (p pipes) Accept() (net.Conn, error) {
	if c, ok := <-p; ok {
		return c, nil
	}
	return nil, net.ErrClosed
}
func (p pipes) Close() error { close(p); return nil }
func (pipes) Addr() net.Addr { return &net.TCPAddr{} }

// An answer has its time from when it is ready: a slow device does not use it up.
func TestASlowPollIsAnswered(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		client, conn := net.Pipe()
		defer client.Close()
		l := make(pipes)
		server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			time.Sleep(2 * AnswerTimeout)
			writeJSON(w, http.StatusOK, "read")
		}), WriteTimeout: AnswerTimeout}
		done := make(chan struct{})
		go func() { defer close(done); _ = server.Serve(l) }()
		defer func() { _ = server.Close(); <-done }()
		l <- conn
		if _, err := io.WriteString(client, "POST / HTTP/1.1\r\nHost: localhost\r\n\r\n"); err != nil {
			t.Fatal(err)
		}
		if response, err := http.ReadResponse(bufio.NewReader(client), nil); err != nil || response.StatusCode != http.StatusOK {
			t.Fatalf("%v, %v", response, err)
		}
	})
}

// An event stream outlives the server's write timeout for as long as it is read, and ends once it is not.
func TestEventStreamAndTheWriteTimeout(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		srv, _ := newTestServer(t, "")
		l := make(pipes)
		server := &http.Server{Handler: srv, WriteTimeout: time.Minute}
		done := make(chan struct{})
		go func() { defer close(done); _ = server.Serve(l) }()
		defer func() { _ = server.Close(); <-done }()
		client, conn := net.Pipe()
		defer client.Close()
		l <- conn
		if _, err := io.WriteString(client, "GET /api/v1/events/stream HTTP/1.1\r\nHost: localhost\r\n\r\n"); err != nil {
			t.Fatal(err)
		}
		lines := bufio.NewReader(client)
		if status, err := lines.ReadString('\n'); err != nil || !strings.Contains(status, "200") {
			t.Fatalf("%q, %v", status, err)
		}
		for alive := 0; alive < 20; { // 25 s apart
			line, err := lines.ReadString('\n')
			if err != nil {
				t.Fatalf("after %d keepalives: %v", alive, err)
			}
			if strings.HasPrefix(line, ": keepalive") {
				alive++
			}
		}
		time.Sleep(5 * time.Minute) // on the bubble's clock, reading nothing
		if _, err := io.Copy(io.Discard, lines); err != nil {
			t.Fatal(err)
		}
	})
}

func newTestServer(t *testing.T, token string) (*Server, *events.Bus) {
	t.Helper()
	ctx := context.Background()
	st := store.New()

	reg := driver.NewRegistry()
	_ = reg.Register(apiMockDriver{})
	bus := events.NewBus()
	sched := poller.New(reg, st, bus, slog.New(slog.NewTextHandler(io.Discard, nil)))
	target := driver.TargetConfig{
		ID:              "t1",
		Name:            "Lab Switch",
		Driver:          "mock",
		Endpoint:        "http://192.0.2.10",
		Enabled:         true,
		PollInterval:    15 * time.Second,
		ResolvedSecrets: map[string]string{"password": "never-leak-this-secret"},
	}
	if err := sched.PollOnce(ctx, target); err != nil {
		t.Fatalf("PollOnce: %v", err)
	}

	webFS := fstest.MapFS{
		"index.html": {Data: []byte("<!doctype html><html><head><title>netplane</title></head><body>ok</body></html>")},
		"app.js":     {Data: []byte("console.log('ok');")},
	}

	srv := New(Options{
		Version:           "0.1.0-test",
		Store:             st,
		Registry:          reg,
		Poller:            sched,
		Bus:               bus,
		Targets:           []driver.TargetConfig{target},
		APIToken:          token,
		TrustIngressProxy: true,
		AllowedHosts:      []string{"example.com"}, // httptest.NewRequest's default Host
		TrustedOrigins:    []string{"https://netplane.example"},
		WebFS:             webFS,
		Logger:            slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	return srv, bus
}

func TestAPIEndpointsAndIngressAndAuth(t *testing.T) {
	srv, _ := newTestServer(t, "secret-api-tok")

	// Health is open without token.
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, httptest.NewRequest("GET", "/api/v1/health", nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"status":"ok"`) {
		t.Fatalf("health = %d %s", rec.Code, rec.Body.String())
	}

	// Protected route rejects missing token with 401.
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, httptest.NewRequest("GET", "/api/v1/devices", nil))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", rec.Code)
	}

	// Authorized bearer token succeeds.
	req := httptest.NewRequest("GET", "/api/v1/devices", nil)
	req.Header.Set("Authorization", "Bearer secret-api-tok")
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "LG510S") {
		t.Fatalf("devices = %d %s", rec.Code, rec.Body.String())
	}

	// Untrusted peer sending forged X-Ingress-Path MUST be rejected with 401.
	req = httptest.NewRequest("GET", "/api/hassio_ingress/abc123/api/v1/devices", nil)
	req.RemoteAddr = "198.51.100.9:54321"
	req.Header.Set("X-Ingress-Path", "/api/hassio_ingress/abc123")
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("forged X-Ingress-Path from untrusted IP should return 401, got %d", rec.Code)
	}

	// Loopback peer (e.g. a same-host reverse proxy) is not trusted by default, and a trusted
	// peer must still send a Supervisor-shaped ingress path.
	for _, tc := range []struct{ addr, path string }{
		{"127.0.0.1:40000", "/api/hassio_ingress/abc123"},
		{"[::1]:40000", "/api/hassio_ingress/abc123"},
		{"172.30.32.2:40000", "/x"},
	} {
		req = httptest.NewRequest("GET", "/api/v1/devices", nil)
		req.RemoteAddr = tc.addr
		req.Header.Set("X-Ingress-Path", tc.path)
		rec = httptest.NewRecorder()
		srv.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("ingress bypass from %s with %q should return 401, got %d", tc.addr, tc.path, rec.Code)
		}
	}

	// Health hides per-target status (errors may name internal hosts) from unauthenticated callers.
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, httptest.NewRequest("GET", "/api/v1/health", nil))
	if strings.Contains(rec.Body.String(), `"targets"`) {
		t.Fatalf("unauthenticated health leaked targets: %s", rec.Body.String())
	}
	req = httptest.NewRequest("GET", "/api/v1/health", nil)
	req.Header.Set("Authorization", "Bearer secret-api-tok")
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if !strings.Contains(rec.Body.String(), `"targets"`) {
		t.Fatalf("authenticated health missing targets: %s", rec.Body.String())
	}

	// The trusted ingress proxy counts as authenticated for health too.
	req = httptest.NewRequest("GET", "/api/hassio_ingress/abc123/api/v1/health", nil)
	req.RemoteAddr = "172.30.32.2:40000"
	req.Header.Set("X-Ingress-Path", "/api/hassio_ingress/abc123")
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if !strings.Contains(rec.Body.String(), `"targets"`) {
		t.Fatalf("ingress health missing targets: %s", rec.Body.String())
	}

	// Escaped slashes in a path value still route after the ingress prefix is stripped.
	req = httptest.NewRequest("GET", "/api/hassio_ingress/abc123/api/v1/devices/Gi1%2F0%2F1", nil)
	req.RemoteAddr = "172.30.32.2:40000"
	req.Header.Set("X-Ingress-Path", "/api/hassio_ingress/abc123")
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusNotFound || !strings.Contains(rec.Body.String(), "Gi1/0/1") {
		t.Fatalf("ingress escaped device ID = %d %s", rec.Code, rec.Body.String())
	}

	// Browser UI cookie carries the token; a wrong cookie is rejected.
	for cookie, want := range map[string]int{"secret-api-tok": http.StatusOK, "wrong": http.StatusUnauthorized} {
		req = httptest.NewRequest("GET", "/api/v1/devices", nil)
		req.AddCookie(&http.Cookie{Name: "netplane_token", Value: cookie})
		rec = httptest.NewRecorder()
		srv.ServeHTTP(rec, req)
		if rec.Code != want {
			t.Fatalf("cookie %q: want %d, got %d", cookie, want, rec.Code)
		}
	}

	// Hostile X-Ingress-Path (protocol-relative or URL) MUST be rejected and never injected into <base href>.
	for _, evil := range []string{"//evil.example", "https://evil.example", "/api/../evil"} {
		req = httptest.NewRequest("GET", "/topology", nil)
		req.RemoteAddr = "172.30.32.2:40000"
		req.Header.Set("X-Ingress-Path", evil)
		rec = httptest.NewRecorder()
		srv.ServeHTTP(rec, req)
		if strings.Contains(rec.Body.String(), "evil") || !strings.Contains(rec.Body.String(), `<base href="./">`) {
			t.Fatalf("hostile X-Ingress-Path %q leaked into base href: %s", evil, rec.Body.String())
		}
	}

	// Outside Ingress, the base climbs from a nested route back to the app root; an encoded slash
	// in a device ID is part of one path segment.
	for path, want := range map[string]string{"/": "./", "/vlans/flow": "../", "/devices/a%2Fb": "../", "/devices/a%2fb|c": "../", "/devices/x/": "../../"} {
		rec = httptest.NewRecorder()
		srv.ServeHTTP(rec, httptest.NewRequest("GET", path, nil))
		if !strings.Contains(rec.Body.String(), `<base href="`+want+`">`) {
			t.Fatalf("GET %s: want <base href=%q>, got %s", path, want, rec.Body.String())
		}
	}

	// Trusted Home Assistant Supervisor peer (172.30.32.2) with valid X-Ingress-Path succeeds.
	req = httptest.NewRequest("GET", "/api/hassio_ingress/abc123/api/v1/devices/mock:02:51:0a:00:00:01", nil)
	req.RemoteAddr = "172.30.32.2:40000"
	req.Header.Set("X-Ingress-Path", "/api/hassio_ingress/abc123")
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"if_name":"lan1"`) {
		t.Fatalf("ingress device detail = %d %s", rec.Code, rec.Body.String())
	}

	req = httptest.NewRequest("GET", "/api/hassio_ingress/abc123/topology", nil)
	req.RemoteAddr = "172.30.32.2:40000"
	req.Header.Set("X-Ingress-Path", "/api/hassio_ingress/abc123")
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `<base href="/api/hassio_ingress/abc123/">`) {
		t.Fatalf("ingress SPA = %d %s", rec.Code, rec.Body.String())
	}

	// Targets endpoint MUST NOT leak ResolvedSecrets.
	req = httptest.NewRequest("GET", "/api/v1/targets", nil)
	req.Header.Set("Authorization", "Bearer secret-api-tok")
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), "never-leak-this-secret") {
		t.Fatalf("targets leaked secret or failed: %d %s", rec.Code, rec.Body.String())
	}

	// OpenAPI, state, topology, clients, manual poll.
	for _, path := range []string{
		"/api/v1/openapi.json",
		"/api/v1/state",
		"/api/v1/topology",
		"/api/v1/vlans/flow",
		"/api/v1/clients?online=true&q=nas",
	} {
		r := httptest.NewRequest("GET", path, nil)
		r.Header.Set("Authorization", "Bearer secret-api-tok")
		w := httptest.NewRecorder()
		srv.ServeHTTP(w, r)
		if w.Code != http.StatusOK {
			t.Fatalf("GET %s = %d %s", path, w.Code, w.Body.String())
		}
	}

	// Trigger immediate poll.
	r := httptest.NewRequest("POST", "/api/v1/targets/t1/poll", nil)
	r.Header.Set("Authorization", "Bearer secret-api-tok")
	w := httptest.NewRecorder()
	srv.ServeHTTP(w, r)
	var status poller.TargetStatus
	if err := json.Unmarshal(w.Body.Bytes(), &status); err != nil || w.Code != http.StatusOK || status.TargetID != "t1" || status.LastSuccess.IsZero() {
		t.Fatalf("POST poll = %d %s (%v)", w.Code, w.Body, err)
	}
}

func TestListTargetsSaysHowTheLastPollWent(t *testing.T) {
	srv, _ := newTestServer(t, "")
	srv.SetTargets([]driver.TargetConfig{
		{ID: "good", Driver: "mock", Enabled: true},
		{ID: "bad", Driver: "missing", Enabled: true},
		{ID: "new", Driver: "mock", Enabled: true},
	})
	for id, want := range map[string]int{"good": http.StatusOK, "bad": http.StatusBadGateway} {
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, httptest.NewRequest("POST", "/api/v1/targets/"+id+"/poll", nil))
		if rec.Code != want {
			t.Fatalf("poll %s = %d, want %d: %s", id, rec.Code, want, rec.Body.String())
		}
	}

	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, httptest.NewRequest("GET", "/api/v1/targets", nil))
	var list struct {
		Items []struct {
			ID     string `json:"id"`
			Status *struct {
				LastError *struct {
					Message string `json:"message"`
				} `json:"last_error"`
			} `json:"status"`
		} `json:"items"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &list); err != nil || len(list.Items) != 3 {
		t.Fatalf("GET targets = (%s, %v)", rec.Body.String(), err)
	}
	bad, good, unpolled := list.Items[0], list.Items[1], list.Items[2]
	if bad.Status == nil || bad.Status.LastError == nil || !strings.Contains(bad.Status.LastError.Message, `unknown driver "missing"`) {
		t.Errorf("failed target = %+v, want its last error", bad)
	}
	if good.Status == nil || good.Status.LastError != nil {
		t.Errorf("polled target = %+v, want a status without an error", good)
	}
	if unpolled.Status != nil {
		t.Errorf("unpolled target has status %+v", unpolled.Status)
	}
}

func TestDiagnosticsFdbLookupAndDeviceRPC(t *testing.T) {
	srv, _ := newTestServer(t, "")

	// Cross-vendor built-in fdb_lookup by IP resolves to MAC + switch port.
	body := bytes.NewBufferString(`{"kind":"fdb_lookup","target":"192.0.2.55"}`)
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, httptest.NewRequest("POST", "/api/v1/diagnostics", body))
	if rec.Code != http.StatusOK {
		t.Fatalf("fdb_lookup = %d %s", rec.Code, rec.Body.String())
	}
	var res model.DiagnosticResult
	if err := json.Unmarshal(rec.Body.Bytes(), &res); err != nil || !res.OK || res.Summary.Key != diagnosticFdbMatched {
		t.Fatalf("expected OK fdb_lookup result, got (%+v, %v)", res, err)
	}

	// Device-side ping delegates to DiagnosticDriver.
	body = bytes.NewBufferString(`{"kind":"ping","device_id":"mock:02:51:0a:00:00:01","target":"1.1.1.1"}`)
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, httptest.NewRequest("POST", "/api/v1/diagnostics", body))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "3/3 received") {
		t.Fatalf("ping diag = %d %s", rec.Code, rec.Body.String())
	}

	// Error & edge paths: static asset, unknown API route, 404 device, 404 target, bad JSON, missing fdb_lookup.
	for _, tc := range []struct {
		method, path, body string
		want               int
	}{
		{"GET", "/app.js", "", http.StatusOK},
		{"GET", "/api/v1/nope", "", http.StatusNotFound},
		{"GET", "/api/v1/devices/missing", "", http.StatusNotFound},
		{"POST", "/api/v1/targets/missing/poll", "", http.StatusNotFound},
		{"POST", "/api/v1/diagnostics", `{bad json`, http.StatusBadRequest},
		{"POST", "/api/v1/diagnostics", `{"kind":"ping","target":"1.1.1.1"}`, http.StatusBadRequest},
		{"POST", "/api/v1/diagnostics", `{"kind":"ping","device_id":"missing","target":"1.1.1.1"}`, http.StatusNotFound},
		{"POST", "/api/v1/diagnostics", `{"kind":"fdb_lookup","target":"nas"}`, http.StatusOK},
		{"POST", "/api/v1/diagnostics", `{"kind":"fdb_lookup","target":"00:00:00:00:00:99"}`, http.StatusOK},
		{"POST", "/api/v1/diagnostics", `{"kind":"cable_test","device_id":"mock:02:51:0a:00:00:01","target":"1"}`, http.StatusNotImplemented},
		{"POST", "/api/v1/diagnostics", `{"kind":"mtr","device_id":"mock:02:51:0a:00:00:01","target":"1"}`, http.StatusBadRequest},
		{"POST", "/api/v1/diagnostics", `{"kind":"ping","device_id":"mock:02:51:0a:00:00:01","target":"-bad"}`, http.StatusBadRequest},
		{"POST", "/api/v1/diagnostics", `{"kind":"ping","device_id":"mock:02:51:0a:00:00:01","target":"unreachable"}`, http.StatusBadGateway},
		{"POST", "/api/v1/diagnostics", `{"kind":"ping","device_id":"mock:02:51:0a:00:00:01","target":"busy"}`, http.StatusServiceUnavailable},
		// Results are not kept, so there are none to list.
		{"GET", "/api/v1/diagnostics", "", http.StatusNotFound},
	} {
		var rBody io.Reader
		if tc.body != "" {
			rBody = strings.NewReader(tc.body)
		}
		w := httptest.NewRecorder()
		srv.ServeHTTP(w, httptest.NewRequest(tc.method, tc.path, rBody))
		if w.Code != tc.want {
			t.Errorf("%s %s = %d, want %d (body: %s)", tc.method, tc.path, w.Code, tc.want, w.Body.String())
		}
	}

	// An error names its message in the web UI's catalog; one whose English comes from elsewhere has no key.
	for _, tc := range []struct{ method, path, body, want string }{
		{"GET", "/api/v1/devices/missing", "",
			`{"error":{"code":"NOT_FOUND","message":"device \"missing\" not found","key":"netplane.api.deviceNotFound","params":{"id":"missing"}}}`},
		{"POST", "/api/v1/diagnostics", `{"kind":"ping","target":"1.1.1.1"}`,
			`{"error":{"code":"INVALID_REQUEST","message":"device_id is required for device-side diagnostics","key":"netplane.diagnostics.deviceRequired"}}`},
		{"POST", "/api/v1/diagnostics", `{bad json`,
			`{"error":{"code":"INVALID_JSON","message":"The request is not valid JSON: invalid character 'b' looking for beginning of object key string","key":"netplane.api.jsonInvalid","params":{"detail":"invalid character 'b' looking for beginning of object key string"}}}`},
	} {
		w := httptest.NewRecorder()
		srv.ServeHTTP(w, httptest.NewRequest(tc.method, tc.path, strings.NewReader(tc.body)))
		if got := strings.TrimSpace(w.Body.String()); got != tc.want {
			t.Errorf("%s %s body = %s, want %s", tc.method, tc.path, got, tc.want)
		}
	}
}

// A result that JSON cannot carry (a time that overflowed) is an error, not a 200 with no body.
func TestDiagnosticResultThatDoesNotEncodeIsAnError(t *testing.T) {
	srv, _ := newTestServer(t, "")
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, httptest.NewRequest("POST", "/api/v1/diagnostics", strings.NewReader(`{"kind":"ping","device_id":"mock:02:51:0a:00:00:01","target":"overflow"}`)))
	if rec.Code != http.StatusBadGateway || !strings.Contains(rec.Body.String(), "DIAG_FAILED") {
		t.Fatalf("POST = %d %s", rec.Code, rec.Body.String())
	}
}

// A caller cannot find the credential a character at a time: the start of one stays as it was typed.
func TestDiagnosticResultKeepsACutCredential(t *testing.T) {
	srv, _ := newTestServer(t, "")
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, httptest.NewRequest("POST", "/api/v1/diagnostics", strings.NewReader(`{"kind":"ping","device_id":"mock:02:51:0a:00:00:01","target":"never-leak-th…"}`)))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"never-leak-th…"`) {
		t.Errorf("POST = %d %s", rec.Code, rec.Body.String())
	}
}

// A device can repeat the credential it was sent.
func TestDiagnosticAnswerHoldsNoCredential(t *testing.T) {
	srv, _ := newTestServer(t, "")
	for ask, want := range map[string]int{
		`"kind":"ping","target":"echo"`:       http.StatusBadGateway,
		`"kind":"ping","target":"result"`:     http.StatusOK,
		`"kind":"ping","target":"-echo"`:      http.StatusBadRequest,
		`"kind":"cable_test","target":"echo"`: http.StatusNotImplemented,
	} {
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, httptest.NewRequest("POST", "/api/v1/diagnostics", strings.NewReader(`{"device_id":"mock:02:51:0a:00:00:01",`+ask+`}`)))
		if body := rec.Body.String(); rec.Code != want || !strings.Contains(body, "login failed for") || strings.Contains(body, "never-leak-this-secret") {
			t.Errorf("%s: %d %s", ask, rec.Code, body)
		}
	}
}

// Only a read that is let in counts as one: Home Assistant's, with the token, and its ingress page's.
func TestOnlyAnAllowedReadCounts(t *testing.T) {
	srv, _ := newTestServer(t, "test-token")
	reads := 0
	srv.opts.OnRead = func() { reads++ }
	for _, tc := range []struct {
		name, path, token, from string
		want                    int
	}{
		{"with the token", "/api/v1/state", "test-token", "192.0.2.7:4000", 1},
		{"through ingress", "/api/v1/state", "", "172.30.32.2:4000", 1},
		{"without either", "/api/v1/state", "", "192.0.2.7:4000", 0},
		{"with a wrong token", "/api/v1/state", "wrong", "192.0.2.7:4000", 0},
		{"the health check", "/api/v1/health", "test-token", "192.0.2.7:4000", 0},
		{"the page itself", "/", "test-token", "192.0.2.7:4000", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			reads = 0
			req := httptest.NewRequest(http.MethodGet, tc.path, nil)
			req.RemoteAddr = tc.from
			if tc.name == "through ingress" {
				req.Header.Set("X-Ingress-Path", "/api/hassio_ingress/abc123")
			}
			if tc.token != "" {
				req.Header.Set("Authorization", "Bearer "+tc.token)
			}
			srv.ServeHTTP(httptest.NewRecorder(), req)
			if reads != tc.want {
				t.Errorf("%d reads, want %d", reads, tc.want)
			}
		})
	}
}

func TestSSEEventStream(t *testing.T) {
	srv, bus := newTestServer(t, "")
	ts := httptest.NewServer(srv)
	defer ts.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	req, _ := http.NewRequestWithContext(ctx, "GET", ts.URL+"/api/v1/events/stream", nil)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("connect SSE: %v", err)
	}
	defer resp.Body.Close()

	reader := bufio.NewReader(resp.Body)
	// Read initial ": connected" line.
	line, err := reader.ReadString('\n')
	if err != nil || !strings.Contains(line, "connected") {
		t.Fatalf("initial SSE line = (%q, %v)", line, err)
	}

	// Publish an event and verify it streams through.
	bus.Publish(events.Event{Type: events.LinkDown, Severity: events.SeverityWarn, Summary: msg.New(msg.Detail).With(map[string]any{"detail": "lan1 down"})})

	gotEvent := false
	for i := 0; i < 6; i++ {
		l, err := reader.ReadString('\n')
		if err != nil {
			t.Fatalf("read SSE: %v", err)
		}
		if strings.Contains(l, "lan1 down") {
			gotEvent = true
			break
		}
	}
	if !gotEvent {
		t.Fatal("did not receive published SSE event")
	}
}

func TestFdbLookupComparesIPsByValueAndDisabledPoll(t *testing.T) {
	srv, _ := newTestServer(t, "")
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, httptest.NewRequest("POST", "/api/v1/diagnostics",
		strings.NewReader(`{"kind":"fdb_lookup","target":"::ffff:192.0.2.55"}`)))
	var res model.DiagnosticResult
	if err := json.Unmarshal(rec.Body.Bytes(), &res); err != nil || !res.OK {
		t.Fatalf("fdb_lookup by mapped IP = %d %s", rec.Code, rec.Body.String())
	}

	off := srv.opts.Targets[0]
	off.Enabled = false
	opts := srv.opts
	opts.Targets = []driver.TargetConfig{off}
	rec = httptest.NewRecorder()
	New(opts).ServeHTTP(rec, httptest.NewRequest("POST", "/api/v1/targets/t1/poll", nil))
	if rec.Code != http.StatusConflict {
		t.Fatalf("poll disabled target = %d %s", rec.Code, rec.Body.String())
	}
}

func TestTrustedIngressMappedPrefix(t *testing.T) {
	s := &Server{opts: Options{TrustIngressProxy: true}, trustedIngress: parseTrustedCIDRs([]string{"::ffff:172.30.32.0/120", "::ffff:10.0.0.9"})}
	for addr, want := range map[string]bool{
		"172.30.32.2:1234":       true,
		"[::ffff:172.30.32.7]:1": true,
		"10.0.0.9:1":             true,
		"172.30.33.2:1234":       false,
	} {
		if got := s.isTrustedIngressPeer(addr); got != want {
			t.Errorf("isTrustedIngressPeer(%s) = %v, want %v", addr, got, want)
		}
	}
}

func TestDiagnosticBodyReadTimeout(t *testing.T) {
	old := bodyReadTimeout
	bodyReadTimeout = 100 * time.Millisecond
	t.Cleanup(func() { bodyReadTimeout = old }) // after ts.Close below has stopped every handler
	srv, _ := newTestServer(t, "")
	ts := httptest.NewServer(srv)
	defer ts.Close()

	conn, err := net.Dial("tcp", ts.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	// Complete headers and a valid JSON value, then a stalled remainder of the declared body.
	_, _ = io.WriteString(conn, "POST /api/v1/diagnostics HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\nContent-Length: 100\r\n\r\n{\"kind\":\"fdb_lookup\",\"target\":\"nas\"}")
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second)) // under bodyReadTimeout's default, so a lost override fails
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatalf("no response to a stalled body: %v", err)
	}
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400", resp.StatusCode)
	}
}

func TestBrowserGuards(t *testing.T) {
	open, _ := newTestServer(t, "")
	for host, want := range map[string]int{
		"192.0.2.10:8099": http.StatusOK, "[2001:db8::1]:8099": http.StatusOK, "netplane": http.StatusOK,
		"netplane.lan": http.StatusOK, "nas.home.arpa": http.StatusOK, "Example.COM.": http.StatusOK,
		"NAS.LAN": http.StatusOK, "[2001:db8::1]": http.StatusOK, "netplane.localhost:8099": http.StatusOK,
		"evil.example.net": http.StatusMisdirectedRequest, "": http.StatusMisdirectedRequest,
	} {
		req := httptest.NewRequest("GET", "/api/v1/devices", nil)
		req.Host = host
		rec := httptest.NewRecorder()
		open.ServeHTTP(rec, req)
		if rec.Code != want {
			t.Errorf("token-less Host %q: got %d, want %d", host, rec.Code, want)
		}
	}

	// With a token, public names are fine (DNS rebinding cannot carry the token).
	tok, _ := newTestServer(t, "secret-api-tok")
	req := httptest.NewRequest("GET", "/api/v1/health", nil)
	req.Host = "netplane.example.net"
	rec := httptest.NewRecorder()
	tok.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("public Host with a token: %d", rec.Code)
	}

	// Cross-origin writes are refused, with or without a token.
	type wcase struct{ host, origin, fetchSite string }
	for c, refused := range map[wcase]bool{
		{"192.0.2.10:8099", "http://evil.example", ""}:              true,
		{"192.0.2.10:8099", "null", ""}:                             true,
		{"192.0.2.10", "http://192.0.2.10:8080", ""}:                true, // another port
		{"192.0.2.10:8099", "http://192.0.2.10:8099", "cross-site"}: true,
		{"192.0.2.10:8099", "http://192.0.2.10:8099", ""}:           false,
		{"192.0.2.10:8099", "", ""}:                                 false, // non-browser client
		{"127.0.0.1:8099", "http://evil.example", "same-origin"}:    false,
		{"127.0.0.1:8099", "https://netplane.example", "same-site"}: false, // trusted origin
		{"127.0.0.1:8099", "https://netplane.example", ""}:          false, // trusted, older browser
		{"127.0.0.1:8099", "https://other.example", ""}:             true,
		{"192.0.2.10:80", "http://192.0.2.10", ""}:                  true, // exact Host compare without Sec-Fetch-Site
		{"127.0.0.1:8099", "https://example.com", ""}:               true, // allowed_hosts is not an origin list
	} {
		for _, srv := range []http.Handler{open, tok} {
			req := httptest.NewRequest("POST", "/api/v1/diagnostics", strings.NewReader(`{"kind":"fdb_lookup","target":"192.0.2.55"}`))
			req.Host = c.host
			req.Header.Set("Authorization", "Bearer secret-api-tok")
			if c.origin != "" {
				req.Header.Set("Origin", c.origin)
			}
			if c.fetchSite != "" {
				req.Header.Set("Sec-Fetch-Site", c.fetchSite)
			}
			rec := httptest.NewRecorder()
			srv.ServeHTTP(rec, req)
			if got := rec.Code == http.StatusForbidden; got != refused {
				t.Errorf("POST %+v: got %d", c, rec.Code)
			}
		}
	}

	// The ingress exemption needs the trusted peer and a Supervisor ingress path. Ingress-only, the add-on's mode
	// without a token, refuses anything else, even on a private name, and health shows no targets.
	ingress, _ := newTestServer(t, "")
	ingress.opts.IngressOnly = true
	for _, path := range []string{"/api/v1/devices", "/api/v1/state"} {
		req := httptest.NewRequest("GET", path, nil)
		req.Host = "192.0.2.10:8099"
		req.RemoteAddr = "172.30.32.9:40000" // on the hassio network, not the proxy
		req.Header.Set("X-Ingress-Path", "/api/hassio_ingress/abc")
		rec := httptest.NewRecorder()
		ingress.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Errorf("ingress-only %s from another peer: got %d, want 401", path, rec.Code)
		}
	}
	req = httptest.NewRequest("GET", "/api/v1/health", nil)
	req.Host = "192.0.2.10:8099"
	rec = httptest.NewRecorder()
	ingress.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), "targets") {
		t.Errorf("ingress-only health: %d %s", rec.Code, rec.Body.String())
	}
	for path, want := range map[string]int{"/api/hassio_ingress/abc": http.StatusOK, "": http.StatusMisdirectedRequest} {
		req := httptest.NewRequest("GET", "/api/v1/devices", nil)
		req.Host = "evil.example.net"
		req.RemoteAddr = "172.30.32.2:40000"
		if path != "" {
			req.Header.Set("X-Ingress-Path", path)
		}
		rec := httptest.NewRecorder()
		ingress.ServeHTTP(rec, req)
		if rec.Code != want {
			t.Errorf("trusted peer with ingress path %q: got %d, want %d", path, rec.Code, want)
		}
	}
}

// An answer says whether devices may be missing only because they were not read yet: until each enabled target was read
// once or failed twice, and again after one is added, enabled or changed.
func TestStateSaysWhetherItAwaitsAFirstRead(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		reg := driver.NewRegistry()
		_ = reg.Register(apiMockDriver{})
		st := store.New()
		sched := poller.New(reg, st, nil, slog.New(slog.DiscardHandler))
		srv := New(Options{Store: st, Registry: reg, Poller: sched, SkipBrowserGuards: true})
		good := driver.TargetConfig{ID: "good", Driver: "mock", Enabled: true, PollInterval: 30 * time.Second}
		down := driver.TargetConfig{ID: "down", Driver: "missing", Enabled: true, PollInterval: 30 * time.Second}
		off := driver.TargetConfig{ID: "off", Driver: "mock"}
		var targets []driver.TargetConfig
		set := func(now ...driver.TargetConfig) {
			targets = now
			srv.SetTargets(now)
		}
		check := func(when string, want bool) {
			t.Helper()
			if _, got := readState(t, srv); got != want {
				t.Errorf("%s: awaiting %v, want %v", when, got, want)
			}
		}
		poll := func() {
			sched.PollDue(t.Context(), targets)
			time.Sleep(30 * time.Second)
		}
		check("no target", false)
		set(off)
		check("only a disabled target", false)
		set(good, down, off)
		check("nothing read", true)
		poll()
		check("one read, the other failed once", true)
		poll()
		check("one read, the other failed twice", false)
		good.Generation = sched.Supersede(good.ID)
		set(good, down, off)
		check("a target was changed", true)
		poll()
		check("the changed target was read", false)
		off.Enabled = true
		set(good, down, off)
		check("a target was enabled", true)
		poll()
		check("the enabled target was read", false)
	})
}

// A poll that ends while the answer is made must not give the state of before it as a complete one.
func TestStateOfBeforeAPollIsNotComplete(t *testing.T) {
	reg := driver.NewRegistry()
	_ = reg.Register(apiMockDriver{})
	st := store.New()
	sched := poller.New(reg, st, nil, slog.New(slog.DiscardHandler))
	target := driver.TargetConfig{ID: "sw", Driver: "mock", Enabled: true}
	srv := New(Options{Store: st, Registry: reg, Poller: sched, Targets: []driver.TargetConfig{target}, SkipBrowserGuards: true})
	srv.pollStatus = func() map[string]poller.TargetStatus {
		if err := sched.PollOnce(t.Context(), target); err != nil { // it ends just before the status is read
			t.Error(err)
		}
		return sched.Status()
	}
	if devices, awaiting := readState(t, srv); devices == 0 && !awaiting {
		t.Error("an empty state is given as complete")
	}
}

// A save that lands while the state is loaded takes a device away that is read again only later.
func TestChangeWhileTheStateIsLoaded(t *testing.T) {
	reg := driver.NewRegistry()
	_ = reg.Register(apiMockDriver{})
	target := driver.TargetConfig{ID: "sw", Driver: "mock", Enabled: true}
	for _, tt := range []struct{ method, path, body, want string }{
		{http.MethodGet, "/state", "", `"awaiting_first_read":true`},
		{http.MethodGet, "/devices/d1", "", "NOT_READ_YET"},
		{http.MethodPost, "/diagnostics", `{"kind":"ping","device_id":"d1","target":"192.0.2.1"}`, "NOT_READ_YET"},
		{http.MethodPost, "/diagnostics", `{"kind":"fdb_lookup","target":"02:00:5e:00:53:01"}`, "netplane.api.notReadYet"},
	} {
		st := store.New()
		sched := poller.New(reg, st, nil, slog.New(slog.DiscardHandler))
		srv := New(Options{Store: st, Registry: reg, Poller: sched, Targets: []driver.TargetConfig{target}, SkipBrowserGuards: true})
		if err := sched.PollOnce(t.Context(), target); err != nil {
			t.Fatal(err)
		}
		srv.pollStatus = func() map[string]poller.TargetStatus {
			defer func() { sched.Supersede("sw"); st.DeleteTargets("sw") }() // just after the status is read
			return sched.Status()
		}
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, httptest.NewRequest(tt.method, "/api/v1"+tt.path, strings.NewReader(tt.body)))
		if !strings.Contains(rec.Body.String(), tt.want) {
			t.Errorf("%s %s = %d: %s, want %s", tt.path, tt.body, rec.Code, rec.Body, tt.want)
		}
	}
}

// The state names each enabled target that is still being read for the first time, or whose reading keeps failing, with
// its own devices as they were last read, also when another target reports a newer device under one's ID.
func TestStateNamesUnreadTargets(t *testing.T) {
	st := store.New()
	sched := poller.New(driver.NewRegistry(), st, nil, slog.New(slog.DiscardHandler))
	config := func(id string, enabled bool) driver.TargetConfig {
		return driver.TargetConfig{ID: id, Name: "secret-" + id, Driver: "missing", Enabled: enabled}
	}
	srv := New(Options{Store: st, Poller: sched, SkipBrowserGuards: true, Targets: []driver.TargetConfig{
		config("local", true), config("never", true), config("off", false), config("other", true),
	}})
	read := time.Date(2025, 12, 31, 3, 0, 0, 0, time.UTC)
	for _, d := range []model.Device{
		{TargetID: "local", ID: "shared", LastSeen: read},
		{TargetID: "other", ID: "shared", LastSeen: read.Add(time.Hour)},
	} {
		if err := sched.IngestSnapshot(&driver.Snapshot{TargetID: d.TargetID, Devices: []model.Device{d}}, nil); err != nil {
			t.Fatal(err)
		}
	}
	unread := func() (got []unreadTarget) {
		t.Helper()
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/state", nil))
		var state struct {
			Unread []unreadTarget `json:"unread"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &state); err != nil || strings.Contains(rec.Body.String(), "secret-") {
			t.Fatalf("state = %s, %v", rec.Body, err)
		}
		return state.Unread
	}
	first := unreadTarget{TargetID: "never", DeviceIDs: []string{}}
	if got := unread(); !reflect.DeepEqual(got, []unreadTarget{first}) {
		t.Errorf("before a failure: %+v", got)
	}
	var since [2]time.Time
	for n := range 3 {
		for i, id := range []string{"local", "never"} {
			sched.RecordFailure(config(id, true), errors.New("refused"))
			if n == 0 {
				since[i] = sched.Status()[id].LastAttempt
			}
		}
		want := []unreadTarget{first}
		if n > 0 {
			want = []unreadTarget{
				{TargetID: "local", DeviceIDs: []string{"shared"}, Failed: true, FailingSince: &since[0]},
				{TargetID: "never", DeviceIDs: []string{}, Failed: true, FailingSince: &since[1]},
			}
		}
		if got := unread(); !reflect.DeepEqual(got, want) {
			t.Errorf("after %d failures: %+v, want %+v", n+1, got, want)
		}
	}
	for _, id := range []string{"local", "never"} {
		if err := sched.IngestSnapshot(&driver.Snapshot{TargetID: id}, nil); err != nil {
			t.Fatal(err)
		}
	}
	if got := unread(); got == nil || len(got) != 0 {
		t.Errorf("once all were read: %+v, want an empty list", got)
	}
}

// A poll that ends while the state is made leaves an answer that says its device was read and does not hold it, unless
// what was unread before counts too.
func TestStateNamesATargetReadMeanwhile(t *testing.T) {
	st := store.New()
	sched := poller.New(driver.NewRegistry(), st, nil, slog.New(slog.DiscardHandler))
	srv := New(Options{Store: st, Poller: sched, SkipBrowserGuards: true, Targets: []driver.TargetConfig{{ID: "sw", Driver: "missing", Enabled: true}}})
	asked := 0
	srv.pollStatus = func() map[string]poller.TargetStatus {
		if asked++; asked == 3 { // the first after the state was loaded
			if err := sched.IngestSnapshot(&driver.Snapshot{TargetID: "sw"}, nil); err != nil {
				t.Error(err)
			}
		}
		return sched.Status()
	}
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/state", nil))
	for _, want := range []string{`"awaiting_first_read":true`, `"unread":[{"target_id":"sw","device_ids":[],"failed":false}]`} {
		if !strings.Contains(rec.Body.String(), want) {
			t.Errorf("state = %s, want %s", rec.Body, want)
		}
	}
	if sched.Status()["sw"].LastSuccess.IsZero() {
		t.Error("no poll ended while the state was made")
	}
}

// What a reading lacked while the state was loaded may be missing in it, although a poll has given it since.
func TestStateNamesAPartReadMeanwhile(t *testing.T) {
	st := store.New()
	sched := poller.New(driver.NewRegistry(), st, nil, slog.New(slog.DiscardHandler))
	srv := New(Options{Store: st, Poller: sched, SkipBrowserGuards: true, Targets: []driver.TargetConfig{{ID: "sw", Driver: "missing", Enabled: true}}})
	ingest := func(missing ...driver.Section) {
		if err := sched.IngestSnapshot(&driver.Snapshot{TargetID: "sw", Unavailable: missing}, nil); err != nil {
			t.Error(err)
		}
	}
	ingest()
	ingest(driver.SectionFDB)
	ingest(driver.SectionFDB)
	asked := 0
	srv.pollStatus = func() map[string]poller.TargetStatus {
		if asked++; asked == 3 { // the first after the state was loaded
			ingest()
		}
		return sched.Status()
	}
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/state", nil))
	if want := `"missing_parts":[{"target_id":"sw","parts":["fdb"]}]`; !strings.Contains(rec.Body.String(), want) {
		t.Errorf("state = %s, want %s", rec.Body, want)
	}
	if len(sched.Status()["sw"].MissingParts()) > 0 {
		t.Error("no poll ended while the state was made")
	}
}

// What the last reading lacked, the configuration or one part, is still missing when the target then gives no answer at
// all. After a change of the target, nothing tells what it lacked.
func TestStateNamesAnIncompleteLastReading(t *testing.T) {
	st := store.New()
	sched := poller.New(driver.NewRegistry(), st, nil, slog.New(slog.DiscardHandler))
	local := driver.TargetConfig{ID: "local", Driver: "missing", Enabled: true}
	srv := New(Options{Store: st, Poller: sched, SkipBrowserGuards: true, Targets: []driver.TargetConfig{local}})
	refused := errors.New("refused")
	fail := func() {
		for range 2 {
			sched.RecordFailure(local, refused)
		}
	}
	whole := &driver.Snapshot{TargetID: "local", Devices: []model.Device{{TargetID: "local", ID: "sw"}}}
	for _, step := range []struct {
		do   func()
		want string
	}{
		{func() {
			for range 2 {
				_ = sched.IngestSnapshot(&driver.Snapshot{TargetID: "local"}, refused)
			}
		}, `"failed":true,"partial":true,"failing_since"`},
		{func() { sched.RecordFailure(local, refused) }, `"failed":true,"incomplete":true,`},
		{func() {
			_ = sched.IngestSnapshot(whole, nil)
			fail()
		}, `"device_ids":["sw"],"failed":true,"failing_since"`},
		{func() {
			_ = sched.IngestSnapshot(whole, nil)
			_ = sched.IngestSnapshot(&driver.Snapshot{TargetID: "local", Unavailable: []driver.Section{driver.SectionFDB}}, nil)
			fail()
		}, `"failed":true,"incomplete":true,`},
		{func() {
			_ = sched.IngestSnapshot(whole, nil)
			sched.Supersede("local")
		}, `"device_ids":["sw"],"failed":false,"incomplete":true}`},
		{fail, `"device_ids":["sw"],"failed":true,"incomplete":true,`},
	} {
		step.do()
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/state", nil))
		if !strings.Contains(rec.Body.String(), step.want) {
			t.Errorf("state = %s, want %s", rec.Body, step.want)
		}
	}
}

// A save can drop the status of a poll that has just stored its reading, and a poll of the new configuration can leave
// its own. The answer is then not an empty status, nor the other's.
func TestManualPollOfATargetChangedJustAfter(t *testing.T) {
	for _, readAgain := range []bool{false, true} {
		reg := driver.NewRegistry()
		_ = reg.Register(apiMockDriver{})
		st := store.New()
		sched := poller.New(reg, st, nil, slog.New(slog.DiscardHandler))
		target := driver.TargetConfig{ID: "sw", Driver: "mock", Enabled: true}
		srv := New(Options{Store: st, Registry: reg, Poller: sched, Targets: []driver.TargetConfig{target}, SkipBrowserGuards: true})
		srv.pollStatus = func() map[string]poller.TargetStatus {
			next := target
			next.Generation = sched.Supersede("sw")
			if readAgain {
				srv.SetTargets([]driver.TargetConfig{next})
				if err := sched.PollOnce(t.Context(), next); err != nil {
					t.Error(err)
				}
			}
			return sched.Status()
		}
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/v1/targets/sw/poll", nil))
		if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "TARGET_CHANGED") || !strings.Contains(rec.Body.String(), string(apiTargetChanged)) {
			t.Errorf("read again %v: poll = %d: %s, want TARGET_CHANGED", readAgain, rec.Code, rec.Body)
		}
	}
}

func readState(t *testing.T, srv *Server) (devices int, awaiting bool) {
	t.Helper()
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/state", nil))
	var got struct {
		Devices  []model.Device `json:"devices"`
		Awaiting *bool          `json:"awaiting_first_read"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil || got.Awaiting == nil {
		t.Fatalf("state = %s, %v, want awaiting_first_read", rec.Body, err)
	}
	return len(got.Devices), *got.Awaiting
}

// What asks for one device or client says that it may only not have been read yet, and not that there is none. Asking to
// run something on such a device reads it.
func TestAnswersBeforeTheFirstRead(t *testing.T) {
	const missing, lookup = "missing", `{"kind":"fdb_lookup","target":"02:00:00:00:00:99"}`
	reg := driver.NewRegistry()
	_ = reg.Register(apiMockDriver{})
	st, reads := store.New(), 0
	sched := poller.New(reg, st, nil, slog.New(slog.DiscardHandler))
	target := driver.TargetConfig{ID: "sw", Driver: "mock", Enabled: true}
	srv := New(Options{Store: st, Registry: reg, Poller: sched, Targets: []driver.TargetConfig{target}, SkipBrowserGuards: true, OnRead: func() { reads++ }})
	check := func(code int, key msg.Key, summary msg.Key) {
		t.Helper()
		for i, req := range []*http.Request{
			httptest.NewRequest(http.MethodGet, "/api/v1/devices/"+missing, nil),
			httptest.NewRequest(http.MethodPost, "/api/v1/diagnostics", strings.NewReader(`{"kind":"ping","target":"192.0.2.1","device_id":"`+missing+`"}`)),
		} {
			reads = 0
			rec := httptest.NewRecorder()
			srv.ServeHTTP(rec, req)
			if rec.Code != code || !strings.Contains(rec.Body.String(), `"`+string(key)+`"`) || reads != 1 {
				t.Errorf("request %d = %d %s after %d reads, want %d %s after 1", i, rec.Code, rec.Body, reads, code, key)
			}
		}
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/v1/diagnostics", strings.NewReader(lookup)))
		if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"`+string(summary)+`"`) {
			t.Errorf("lookup = %d %s, want %s", rec.Code, rec.Body, summary)
		}
	}
	check(http.StatusServiceUnavailable, apiNotReadYet, apiNotReadYet)
	if err := sched.PollOnce(t.Context(), target); err != nil {
		t.Fatal(err)
	}
	check(http.StatusNotFound, apiDeviceNotFound, diagnosticFdbNoMatch)
}

type partsDriver struct {
	driver.Driver
	polls int
	err   error
}

func (d *partsDriver) Kind() string                   { return "parts" }
func (d *partsDriver) MinPollInterval() time.Duration { return 0 }
func (d *partsDriver) Poll(_ context.Context, cfg driver.TargetConfig) (*driver.Snapshot, error) {
	d.polls++
	snap := &driver.Snapshot{TargetID: cfg.ID}
	if d.polls > 1 {
		snap.MarkUnavailable(driver.SectionFDB)
	}
	return snap, d.err
}

// The state names the parts of a target that keep failing, but not while the target gives no answer at all.
func TestStateNamesMissingParts(t *testing.T) {
	st, reg, drv := store.New(), driver.NewRegistry(), &partsDriver{}
	if err := reg.Register(drv); err != nil {
		t.Fatal(err)
	}
	sched := poller.New(reg, st, nil, slog.New(slog.DiscardHandler))
	target := driver.TargetConfig{ID: "sw", Name: "office-switch", Driver: "parts", Enabled: true}
	srv := New(Options{Store: st, Poller: sched, Registry: reg, Targets: []driver.TargetConfig{target}, SkipBrowserGuards: true})
	const none = `"missing_parts":[]`
	for n, want := range []string{none, none, `"missing_parts":[{"target_id":"sw","parts":["fdb"]}]`, `"parts":["fdb"]`, `"failed":true,"incomplete":true`} {
		if n == 3 {
			drv.err = errors.New("timeout")
		}
		_ = sched.PollOnce(t.Context(), target)
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/state", nil))
		if !strings.Contains(rec.Body.String(), want) {
			t.Errorf("after poll %d: %s, want %s", n+1, rec.Body, want)
		}
		if n == 4 && !strings.Contains(rec.Body.String(), none) {
			t.Errorf("after poll %d, without an answer: %s, want %s", n+1, rec.Body, none)
		}
		// A look-up without a match says when the address may be in what is missing, also of a target without an answer.
		rec = httptest.NewRecorder()
		srv.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/v1/diagnostics", strings.NewReader(`{"kind":"fdb_lookup","target":"02:00:5e:00:53:01"}`)))
		if got := strings.Contains(rec.Body.String(), `"netplane.diagnostics.fdbNoMatchKnown"`); got != (n >= 2) {
			t.Errorf("look-up after poll %d: %s", n+1, rec.Body)
		}
	}
}

// A look-up without a match says that not everything was read only when what is missing could have held the answer.
func TestLookupNamesWhatIsMissing(t *testing.T) {
	const mac, host = "02:00:5e:00:53:01", "printer"
	for _, tc := range []struct {
		name    string
		part    driver.Section
		partial bool
		byMAC   bool
		byName  bool
	}{
		{"clients", driver.SectionClients, false, true, true},
		{"neighbours", driver.SectionNeighbors, false, false, true},
		{"DHCP leases", driver.SectionDHCP, false, false, true},
		{"VPNs", driver.SectionVPNs, false, false, false},
		{"the configuration of this device", "", true, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			st, reg := store.New(), driver.NewRegistry()
			sched := poller.New(reg, st, nil, slog.New(slog.DiscardHandler))
			srv := New(Options{Store: st, Poller: sched, Registry: reg, Targets: []driver.TargetConfig{{ID: "local", Enabled: true}}, SkipBrowserGuards: true})
			for n := range 3 { // read once, then missing twice
				snap := &driver.Snapshot{TargetID: "local"}
				var missing error
				if tc.partial {
					missing = errors.New("unreadable")
				} else if n > 0 {
					snap.MarkUnavailable(tc.part)
				}
				if err := sched.IngestSnapshot(snap, missing); !errors.Is(err, missing) {
					t.Fatal(err)
				}
			}
			for query, want := range map[string]bool{mac: tc.byMAC, host: tc.byName} {
				rec := httptest.NewRecorder()
				srv.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/v1/diagnostics", strings.NewReader(`{"kind":"fdb_lookup","target":"`+query+`"}`)))
				if got := strings.Contains(rec.Body.String(), `"netplane.diagnostics.fdbNoMatchKnown"`); got != want {
					t.Errorf("%s: %s, want the notice %v", query, rec.Body, want)
				}
			}
		})
	}
}
