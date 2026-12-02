package engine

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/andaru-project/andaru/internal/addon"
	"github.com/andaru-project/andaru/internal/config"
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
// port its settings give; anything else is 404.
func TestAddonMetricsLookup(t *testing.T) {
	stateDir, cat := t.TempDir(), metricsAddonCatalog(t)
	settings := map[string]any{"port": float64(9301)}
	h := addonMetrics{stateDir: stateDir,
		catalog: func(context.Context, config.Version) (*addon.Catalog, error) { return cat, nil },
		settings: func(_ context.Context, v config.Version, id string) (map[string]any, bool, error) {
			if v != "7" || id != "org.andaru.stats" {
				t.Errorf("settings of %s at %s", id, v)
			}
			return settings, true, nil
		}}
	get := func(target string) (int, string) {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest("GET", target, nil))
		return w.Code, w.Body.String()
	}
	if code, _ := get("/addon-metric?addon=stats&name=%2F"); code != http.StatusNotFound {
		t.Fatalf("no live generation: %d", code)
	}
	seedLiveGeneration(t, stateDir, 1, "7", "stats")
	for query, want := range map[string]string{
		"addon=stats&name=%2F": "http://127.0.0.1:9200/metrics",
		"addon=stats&name=dns": "https://127.0.0.1:9301/dns/metrics?x=1",
	} {
		code, body := get("/addon-metric?" + query)
		var got addonMetric
		if err := json.Unmarshal([]byte(body), &got); code != http.StatusOK || err != nil || got.URL != want {
			t.Errorf("%s: %d %s", query, code, body)
		}
	}
	for _, query := range []string{"addon=stats&name=other", "addon=other&name=%2F", "addon=stats"} {
		if code, _ := get("/addon-metric?" + query); code != http.StatusNotFound {
			t.Errorf("%s: %d", query, code)
		}
	}
	if code, body := get("/addon-metrics"); code != http.StatusOK || body != `[{"addon":"stats","name":"/"},{"addon":"stats","name":"dns"}]`+"\n" {
		t.Fatalf("index: %d %s", code, body)
	}
	seedLiveGeneration(t, stateDir, 2, "7") // stopped: the catalog still lists it
	if code, _ := get("/addon-metric?addon=stats&name=%2F"); code != http.StatusNotFound {
		t.Fatalf("not running: %d", code)
	}
	if code, body := get("/addon-metrics"); code != http.StatusOK || body != "[]\n" {
		t.Fatalf("empty index: %d %s", code, body)
	}
}
