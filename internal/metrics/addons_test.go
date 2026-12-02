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
	"testing"
)

// addonStub is the engine: each add-on metric's endpoint, by addon and name, and the index's list; err fails every
// lookup.
type addonStub struct {
	targets map[[2]string]string
	list    []AddonMetric
	err     error
}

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

func (s addonStub) Metrics(context.Context) ([]AddonMetric, error) {
	if s.err != nil {
		return nil, s.err
	}
	return s.list, nil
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
	for path, want := range map[string]string{"/addons/stats/metrics": "/metrics?", "/addons/stats/metrics/dns?y=2": "/dns?x=1&y=2"} {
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
	if w := get(t, h, "GET", "/", nil); w.Code != 200 || w.Body.String() != "Andaru metrics\n" {
		t.Fatalf("index without the engine: %d %q", w.Code, w.Body)
	}
}

func TestIndexListsAddonMetrics(t *testing.T) {
	engine := addonStub{list: []AddonMetric{{Addon: "stats", Name: "/"}, {Addon: "stats", Name: "dns"}}}
	h := Handler(Config{NodeExporter: true, Auth: Auth{Method: "none"}}, "", engine, quiet)
	want := "Andaru metrics\n/metrics  the host's metrics, from node_exporter\n" +
		"/addons/stats/metrics  the default metric of add-on stats\n/addons/stats/metrics/dns  metric dns of add-on stats\n"
	if w := get(t, h, "GET", "/", nil); w.Body.String() != want {
		t.Fatalf("index %q", w.Body)
	}
}

// The engine client maps the engine's answers: a URL, 404 as not found, anything else as a failure.
func TestEngineClient(t *testing.T) {
	socket := filepath.Join(t.TempDir(), "engine.sock")
	listener, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch q := r.URL.Query(); {
		case r.URL.Path == "/addon-metrics":
			_, _ = io.WriteString(w, `[{"addon":"stats","name":"/"}]`)
		case q.Get("addon") == "stats" && q.Get("name") == "/":
			_, _ = io.WriteString(w, `{"addon":"stats","name":"/","url":"http://127.0.0.1:9200/metrics"}`)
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
	if found, err := e.Metrics(t.Context()); err != nil || len(found) != 1 || found[0] != (AddonMetric{Addon: "stats", Name: "/"}) {
		t.Fatalf("list: %v %v", found, err)
	}
}
