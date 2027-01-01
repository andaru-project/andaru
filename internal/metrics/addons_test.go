package metrics

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"testing/synctest"
	"time"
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
		var out bytes.Buffer
		// Over a connection: a length that does not fit the answer cuts it there.
		server := httptest.NewServer(Handler(Config{NodeExporter: c.node, Auth: Auth{Method: "bearer", Digest: digest("tok")}}, node.Listener.Addr().String(), c.engine, slog.New(slog.NewTextHandler(&out, nil))))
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
		if logged := out.Len() > 0; logged != (c.engine.pfbErr != nil) {
			t.Errorf("node metrics %v, %+v: logged %q", c.node, c.engine, &out)
		}
	}
}

// A refusal of node_exporter's stays as it is.
func TestPfBlockerNGNotAfterARefusal(t *testing.T) {
	node := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "missing collector", http.StatusBadRequest)
	}))
	defer node.Close()
	h := Handler(Config{NodeExporter: true, Auth: Auth{Method: "none"}}, node.Listener.Addr().String(), addonStub{pfb: "up 1\n"}, quiet)
	if w := get(t, h, "GET", "/metrics?collect[]=none", nil); w.Code != 400 || w.Body.String() != "missing collector\n" {
		t.Fatalf("%d %q", w.Code, w.Body)
	}
}

// The wait for pfBlockerNG counts from the scrape, not from node_exporter's answer: the scraper waits for both.
func TestPfBlockerNGWaitCountsFromTheScrape(t *testing.T) {
	var asked time.Time
	node := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { asked = time.Now() }))
	defer node.Close()
	called := false
	get(t, nodeProxy(node.Listener.Addr().String(), func(ctx context.Context) ([]byte, error) {
		called = true
		if limit, ok := ctx.Deadline(); !ok || limit.After(asked.Add(pfBlockerNGWait)) {
			t.Errorf("limit %s, node_exporter asked at %s", limit, asked)
		}
		return nil, nil
	}, quiet), "GET", "/metrics", nil)
	if !called {
		t.Error("pfBlockerNG was not asked")
	}
}

// A failure is logged once until it changes or ends, and not when the scraper left.
func TestAFailureIsLoggedOnce(t *testing.T) {
	var out bytes.Buffer
	var failure error
	ask := logged(func(context.Context) ([]byte, error) { return nil, failure }, "pfBlockerNG", slog.New(slog.NewTextHandler(&out, nil)))
	left, leave := context.WithCancel(t.Context())
	leave()
	late, end := context.WithDeadline(t.Context(), time.Unix(0, 0))
	defer end()
	down, slow := errors.New("down"), errors.New("slow")
	for i, step := range []struct {
		ctx   context.Context
		err   error
		lines int
	}{{t.Context(), nil, 0}, {left, down, 0}, {t.Context(), down, 1}, {t.Context(), down, 1}, {t.Context(), slow, 2}, {t.Context(), nil, 2}, {late, slow, 3}} {
		failure = step.err
		if _, err := ask(step.ctx); !errors.Is(err, step.err) {
			t.Fatalf("step %d: %v", i, err)
		}
		if n := strings.Count(out.String(), "\n"); n != step.lines {
			t.Fatalf("step %d: %d lines, not %d: %s", i, n, step.lines, &out)
		}
	}
}

type hung struct{}

func (hung) RoundTrip(r *http.Request) (*http.Response, error) {
	<-r.Context().Done()
	return nil, r.Context().Err()
}

// An engine that hangs is given up, by the bubble's clock, in time for Prometheus's default limit.
func TestAHungEngineIsGivenUp(t *testing.T) {
	e := EngineClient{client: &http.Client{Transport: hung{}}}
	for name, c := range map[string]struct {
		ask  func(context.Context) error
		wait time.Duration
	}{
		"metric":      {func(ctx context.Context) error { _, err := e.Metric(ctx, "stats", "/"); return err }, EngineWait},
		"resources":   {func(ctx context.Context) error { _, err := e.Resources(ctx); return err }, EngineWait},
		"pfBlockerNG": {func(ctx context.Context) error { _, err := e.PfBlockerNG(ctx); return err }, pfBlockerNGWait},
	} {
		synctest.Test(t, func(t *testing.T) {
			start := time.Now()
			ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
			defer cancel()
			if err := c.ask(ctx); !errors.Is(err, context.DeadlineExceeded) || time.Since(start) != c.wait || c.wait >= 10*time.Second {
				t.Errorf("%s: given up after %s: %v", name, time.Since(start), err)
			}
		})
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
