package metrics

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strconv"
	"testing"
)

// addonStub is the engine: each add-on metric's endpoint, by addon and name, and the resource figures; err fails
// every lookup.
type addonStub struct {
	targets   map[[2]string]string
	resources string
	err       error
	pfb       string
	pfbErr    error
}

func (s addonStub) Resources(context.Context) ([]byte, error) { return []byte(s.resources), s.err }

func (s addonStub) PfBlockerNG(context.Context) ([]byte, error) { return []byte(s.pfb), s.pfbErr }

func (s addonStub) Metric(_ context.Context, addon, name string) (*url.URL, error) {
	if s.err != nil {
		return nil, s.err
	}
	target, ok := s.targets[[2]string{addon, name}]
	if !ok {
		return nil, errNotFound
	}
	return url.Parse(target)
}

func TestAddonMetricsAreProxied(t *testing.T) {
	var seen *http.Request
	answer := func(w http.ResponseWriter, r *http.Request) {
		seen = r
		w.Header().Set("Content-Type", "text/plain; version=0.0.4")
		_, _ = io.WriteString(w, "up 1\n")
	}
	plain := httptest.NewServer(http.HandlerFunc(answer))
	defer plain.Close()
	secure := httptest.NewTLSServer(http.HandlerFunc(answer)) // self-signed, as an add-on's own endpoint
	defer secure.Close()
	engine := addonStub{targets: map[[2]string]string{
		{"stats", "/"}:   plain.URL + "/metrics",
		{"stats", "dns"}: secure.URL + "/dns?x=1",
	}}
	h := Handler(Config{Auth: Auth{Method: "basic", Username: "prom", Digest: digest("pw")}}, "", engine, quiet)
	header := basic("prom", "pw")
	header.Set("Cookie", "a=b")
	for path, want := range map[string]string{"/addons/stats/metrics": "/metrics?", "/addons/stats/metrics/dns?y=2": "/dns?x=1&y=2", "/addons/stats/metrics?y=2": "/metrics?y=2"} {
		w := get(t, h, "GET", path, header)
		if w.Code != 200 || w.Body.String() != "up 1\n" || w.Header().Get("Content-Type") != "text/plain; version=0.0.4" {
			t.Fatalf("%s: %d %q", path, w.Code, w.Body)
		}
		if got := seen.URL.Path + "?" + seen.URL.RawQuery; got != want || seen.Header.Get("Authorization") != "" || seen.Header.Get("Cookie") != "" {
			t.Fatalf("%s: upstream saw %s %q", path, got, seen.Header)
		}
	}
	if w := get(t, h, "GET", "/addons/stats/metrics", nil); w.Code != 401 {
		t.Fatalf("without the credential: %d", w.Code)
	}
}

func TestAddonMetricsNotFoundAndBadGateway(t *testing.T) {
	closed, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	down := "http://" + closed.Addr().String() + "/metrics"
	closed.Close()
	h := Handler(Config{Auth: Auth{Method: "none"}}, "", addonStub{targets: map[[2]string]string{{"stats", "/"}: down}}, quiet)
	for path, code := range map[string]int{
		"/addons/stats/metrics":       502, // the add-on does not answer
		"/addons/stats/metrics/other": 404,
		"/addons/other/metrics":       404,
	} {
		if w := get(t, h, "GET", path, nil); w.Code != code {
			t.Errorf("%s: %d, want %d", path, w.Code, code)
		}
	}
	h = Handler(Config{Auth: Auth{Method: "none"}}, "", addonStub{err: errors.New("engine down")}, quiet)
	if w := get(t, h, "GET", "/addons/stats/metrics", nil); w.Code != 502 {
		t.Fatalf("engine down: %d", w.Code)
	}
}

// /addons/metrics passes the engine's answer through, behind the credential; 502 when the engine fails.
func TestAddonResources(t *testing.T) {
	const figures = "# TYPE andaru_addon_up gauge\nandaru_addon_up{addon=\"stats\"} 1\n"
	h := Handler(Config{Auth: Auth{Method: "bearer", Digest: digest("tok")}}, "", addonStub{resources: figures}, quiet)
	header := http.Header{"Authorization": {"Bearer tok"}}
	if w := get(t, h, "GET", "/addons/metrics", header); w.Code != 200 || w.Body.String() != figures || w.Header().Get("Content-Type") != "text/plain; version=0.0.4; charset=utf-8" {
		t.Fatalf("served: %d %q %q", w.Code, w.Header(), w.Body)
	}
	if w := get(t, h, "GET", "/addons/metrics", nil); w.Code != 401 {
		t.Fatalf("without the credential: %d", w.Code)
	}
	h = Handler(Config{Auth: Auth{Method: "none"}}, "", addonStub{err: errors.New("engine down")}, quiet)
	if w := get(t, h, "GET", "/addons/metrics", nil); w.Code != 502 {
		t.Fatalf("engine down: %d", w.Code)
	}
}

// /metrics has pfBlockerNG's metrics, after node_exporter's with node metrics on, all in uncompressed text. Without pfBlockerNG
// node_exporter's are served alone, and with nothing to serve the answer is 502.
func TestPfBlockerNG(t *testing.T) {
	const (
		series = "pfblockerng_metrics_source_up{source=\"pfctl\"} 1\n"
		load   = "node_load1 0.5\n"
	)
	node := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Accept") != textFormat || r.Header.Get("Accept-Encoding") != "identity" {
			t.Errorf("node_exporter was asked for %q", r.Header)
		}
		w.Header().Set("Content-Type", textFormat)
		w.Header().Set("Content-Length", strconv.Itoa(len(load)))
		_, _ = io.WriteString(w, load)
	}))
	defer node.Close()
	runs, down := addonStub{pfb: series}, addonStub{pfbErr: errors.New("engine answered 502")}
	for _, c := range []struct {
		node   bool
		engine addonStub
		code   int
		want   string
	}{
		{true, runs, 200, load + series},
		{true, down, 200, load},
		{false, runs, 200, series},
		{false, down, 502, "pfBlockerNG did not answer\n"},
	} {
		// Over a connection: a length that does not fit the answer cuts it there.
		server := httptest.NewServer(Handler(Config{NodeExporter: c.node, Auth: Auth{Method: "bearer", Digest: digest("tok")}}, node.Listener.Addr().String(), c.engine, quiet))
		request, err := http.NewRequestWithContext(t.Context(), http.MethodGet, server.URL+"/metrics", nil)
		if err != nil {
			t.Fatal(err)
		}
		request.Header = http.Header{"Authorization": {"Bearer tok"}, "Accept": {"application/openmetrics-text"}, "Accept-Encoding": {"gzip"}}
		response, err := server.Client().Do(request)
		if err != nil {
			t.Fatal(err)
		}
		body, err := io.ReadAll(response.Body)
		response.Body.Close()
		if err != nil || response.StatusCode != c.code || string(body) != c.want || c.code == 200 && response.Header.Get("Content-Type") != textFormat {
			t.Errorf("node metrics %v, %+v: %d %q %q %v", c.node, c.engine, response.StatusCode, response.Header, body, err)
		}
		if response, err = server.Client().Get(server.URL + "/metrics"); err != nil {
			t.Fatal(err)
		}
		response.Body.Close()
		if response.StatusCode != 401 {
			t.Errorf("without the credential: %d", response.StatusCode)
		}
		server.Close()
	}
}

// The engine client maps the engine's answers: a URL, 404 as not found, anything else as a failure.
func TestEngineClient(t *testing.T) {
	socket := filepath.Join(t.TempDir(), "engine.sock")
	listener, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	resources := 200
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/addon-resources" {
			w.WriteHeader(resources)
			_, _ = io.WriteString(w, "andaru_addon_up{addon=\"stats\"} 1\n")
			return
		}
		switch q := r.URL.Query(); {
		case q.Get("addon") == "stats" && q.Get("name") == "/":
			_, _ = io.WriteString(w, `{"url":"http://127.0.0.1:9200/metrics"}`)
		case q.Get("addon") == "broken":
			w.WriteHeader(500)
		default:
			w.WriteHeader(404)
		}
	}))
	server.Listener = listener
	server.Start()
	defer server.Close()
	e := NewEngineClient(socket)
	if u, err := e.Metric(t.Context(), "stats", "/"); err != nil || u.String() != "http://127.0.0.1:9200/metrics" {
		t.Fatalf("found: %v %v", u, err)
	}
	if _, err := e.Metric(t.Context(), "stats", "dns"); !errors.Is(err, errNotFound) {
		t.Fatalf("not found: %v", err)
	}
	if _, err := e.Metric(t.Context(), "broken", "/"); err == nil || errors.Is(err, errNotFound) {
		t.Fatalf("failure: %v", err)
	}
	if body, err := e.Resources(t.Context()); err != nil || string(body) != "andaru_addon_up{addon=\"stats\"} 1\n" {
		t.Fatalf("resources: %q %v", body, err)
	}
	resources = 500
	if _, err := e.Resources(t.Context()); err == nil {
		t.Fatal("resources: no failure")
	}
}
