package engine

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/andaru-project/andaru/internal/addon"
	"github.com/andaru-project/andaru/internal/config"
	"github.com/andaru-project/andaru/internal/metrics"
	"github.com/andaru-project/andaru/internal/pfblockerng"
	"github.com/andaru-project/andaru/internal/pfblockerng/pfbtest"
)

func metricsAddonCatalog(t *testing.T) *addon.Catalog {
	t.Helper()
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "stats"), 0o755); err != nil {
		t.Fatal(err)
	}
	manifest := `{
  "manifestVersion": 1,
  "requires": [{"name": "andaru.extension-api", "version": ">=1.0.0 <2.0.0"}],
  "id": "org.andaru.stats", "slug": "stats", "name": "Stats", "description": "Stats add-on", "version": "1.0.0",
  "application": {"name": "Stats", "version": "1.0.0"},
  "permissions": [{"name": "view", "title": "View"}],
  "runtime": {
    "image": "ghcr.io/example/stats@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef", "imageTag": "v1.0.0",
    "network": "host", "profile": "unprivileged"
  },
  "properties": [{"name": "port", "type": "integer", "title": "Port", "default": 9300, "minimum": 1024, "maximum": 65535}],
  "endpoints": [
    {"name": "plain", "protocol": "http", "port": 9200, "exposure": "internal"},
    {"name": "tls", "protocol": "https", "port": 9443, "portSetting": "/port", "exposure": "internal"}
  ],
  "metrics": [
    {"name": "/", "title": "All", "permission": "view", "endpoint": "plain", "path": "/metrics", "format": "prometheus"},
    {"name": "dns", "title": "DNS", "permission": "view", "endpoint": "tls", "path": "/dns/metrics?x=1", "format": "prometheus"}
  ]
}`
	if err := os.WriteFile(filepath.Join(dir, "stats", "manifest.json"), []byte(manifest), 0o644); err != nil {
		t.Fatal(err)
	}
	cat, err := addon.LoadCatalog(dir)
	if err != nil {
		t.Fatal(err)
	}
	return cat
}

// Each lookup reads the live generation: a running add-on's declared metric answers with its loopback endpoint, on the
// port its settings give; anything else is 404. The listener's own client reads the answers.
func TestAddonMetricLookup(t *testing.T) {
	stateDir, cat := t.TempDir(), metricsAddonCatalog(t)
	settings := map[string]any{"port": float64(9301)}
	var catalogErr, settingsErr error
	h := addonMetric(stateDir,
		func(context.Context, config.Version) (*addon.Catalog, error) { return cat, catalogErr },
		func(_ context.Context, v config.Version, id string) (map[string]any, error) {
			if v != "7" || id != "org.andaru.stats" {
				t.Errorf("settings of %s at %s", id, v)
			}
			return settings, settingsErr
		})
	socket := filepath.Join(t.TempDir(), "engine.sock")
	listener, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	resources := addonResources(stateDir, t.TempDir(), func(context.Context, []string) ([]byte, error) { return nil, nil })
	server := httptest.NewUnstartedServer(metricsLookups(h, resources, http.NotFoundHandler()))
	server.Listener = listener
	server.Start()
	defer server.Close()
	client := metrics.NewEngineClient(socket)
	lookup := func(slug, name string) (string, error) {
		u, err := client.Metric(t.Context(), slug, name)
		if err != nil {
			return "", err
		}
		return u.String(), nil
	}
	if _, err := lookup("stats", "/"); err == nil || !strings.Contains(err.Error(), "no such") {
		t.Fatalf("no live generation: %v", err)
	}
	if body, err := client.Resources(t.Context()); err != nil || len(body) != 0 {
		t.Fatalf("resources route: %q %v", body, err)
	}
	seedLiveGeneration(t, stateDir, 1, "7", "stats")
	for name, want := range map[string]string{"/": "http://127.0.0.1:9200/metrics", "dns": "https://127.0.0.1:9301/dns/metrics?x=1"} {
		if got, err := lookup("stats", name); err != nil || got != want {
			t.Errorf("%s: %s %v", name, got, err)
		}
	}
	settings = nil // the port setting left at its default
	if got, err := lookup("stats", "dns"); err != nil || got != "https://127.0.0.1:9300/dns/metrics?x=1" {
		t.Errorf("default port: %s %v", got, err)
	}
	for _, c := range [][2]string{{"stats", "other"}, {"other", "/"}, {"stats", ""}} {
		if _, err := lookup(c[0], c[1]); err == nil || !strings.Contains(err.Error(), "no such") {
			t.Errorf("%v: %v", c, err)
		}
	}
	settingsErr = errors.New("store broken")
	if _, err := lookup("stats", "dns"); err == nil || strings.Contains(err.Error(), "no such") {
		t.Errorf("settings unreadable: %v", err)
	}
	settingsErr = &config.Fault{Code: "NOT_FOUND"} // the version went between the two reads
	if _, err := lookup("stats", "dns"); err == nil || !strings.Contains(err.Error(), "no such") {
		t.Errorf("version gone: %v", err)
	}
	settingsErr, catalogErr = nil, errors.New("store broken")
	if _, err := lookup("stats", "dns"); err == nil || strings.Contains(err.Error(), "no such") {
		t.Errorf("catalog unreadable: %v", err)
	}
	catalogErr = nil
	seedLiveGeneration(t, stateDir, 2, "7") // stopped: the catalog still lists it
	if _, err := lookup("stats", "/"); err == nil || !strings.Contains(err.Error(), "no such") {
		t.Fatalf("not running: %v", err)
	}
}

// The metrics listener gets Core's text as it is while Core runs, and a failure while it does not.
func TestPfbMetrics(t *testing.T) {
	const text = "# TYPE pfblockerng_metrics_source_up gauge\npfblockerng_metrics_source_up{source=\"pfctl\"} 1\n"
	core := pfbtest.New(t)
	core.Answer["GetMetrics"] = text
	server := httptest.NewUnstartedServer(metricsLookups(http.NotFoundHandler(), http.NotFoundHandler(), pfbMetrics(pfblockerng.Client{Socket: core.Socket})))
	socket := filepath.Join(t.TempDir(), "engine.sock")
	listener, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	server.Listener = listener
	server.Start()
	defer server.Close()
	client := metrics.NewEngineClient(socket)
	if got, err := client.PfBlockerNG(t.Context()); err != nil || string(got) != text {
		t.Fatalf("Core runs: %q %v", got, err)
	}
	core.Stop()
	if got, err := client.PfBlockerNG(t.Context()); err == nil {
		t.Fatalf("Core does not run: %q", got)
	}
	core.Start(t)
	if got, err := client.PfBlockerNG(t.Context()); err != nil || string(got) != text {
		t.Fatalf("Core runs again: %q %v", got, err)
	}
}
