package engine

import (
	"cmp"
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/andaru-project/andaru/internal/addon"
	"github.com/andaru-project/andaru/internal/config"
)

// MetricsSocket is where the metrics listener asks the engine about add-on metrics. Its directory comes from
// tmpfiles.d, with the group of the listener's user, metricsUser, which alone may connect.
const (
	MetricsSocket = "/run/andaru-metrics/engine.sock"
	metricsUser   = "andaru-metrics"
)

// addonMetrics answers the metrics listener's lookups, each request on its own: the add-ons the live generation runs,
// their manifests at its saved version, and their settings there. Nothing is mapped ahead of time.
type addonMetrics struct {
	stateDir string
	catalog  catalogAt
	settings func(ctx context.Context, version config.Version, id string) (map[string]any, bool, error)
}

// addonMetric is one declared metric of a running add-on; URL is set by a lookup.
type addonMetric struct {
	Addon string `json:"addon"`
	Name  string `json:"name"`
	URL   string `json:"url,omitempty"`
}

func (a addonMetrics) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	mux := http.NewServeMux()
	// GET /addon-metric?addon=<slug>&name=<name>: the endpoint URL to proxy to, or 404.
	mux.HandleFunc("GET /addon-metric", func(w http.ResponseWriter, r *http.Request) {
		slug, name := r.URL.Query().Get("addon"), r.URL.Query().Get("name")
		manifests, version, err := liveManifests(r.Context(), a.stateDir, a.catalog)
		m := manifests[slug]
		if err != nil || m == nil {
			a.fail(w, r, err)
			return
		}
		i := slices.IndexFunc(m.Metrics, func(s addon.MetricSpec) bool { return s.Name == name })
		if i < 0 {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		target, err := a.target(r.Context(), version, m, m.Metrics[i])
		if err != nil {
			a.fail(w, r, err)
			return
		}
		writeJSON(w, r, http.StatusOK, addonMetric{Addon: slug, Name: name, URL: target.String()})
	})
	// GET /addon-metrics: every declared metric of the running add-ons, for the listener's index.
	mux.HandleFunc("GET /addon-metrics", func(w http.ResponseWriter, r *http.Request) {
		manifests, _, err := liveManifests(r.Context(), a.stateDir, a.catalog)
		if err != nil {
			a.fail(w, r, err)
			return
		}
		out := []addonMetric{}
		for slug, m := range manifests {
			for _, s := range m.Metrics {
				out = append(out, addonMetric{Addon: slug, Name: s.Name})
			}
		}
		slices.SortFunc(out, func(x, y addonMetric) int {
			return cmp.Or(strings.Compare(x.Addon, y.Addon), strings.Compare(x.Name, y.Name))
		})
		writeJSON(w, r, http.StatusOK, out)
	})
	mux.ServeHTTP(w, r)
}

// fail is a lookup that found nothing (err nil) or could not read (err set).
func (a addonMetrics) fail(w http.ResponseWriter, r *http.Request, err error) {
	if err == nil {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	slog.ErrorContext(r.Context(), "metrics lookup", "error", err)
	w.WriteHeader(http.StatusInternalServerError)
}

// target is where metric s answers: its endpoint on loopback, on the port the add-on's settings at version give it.
func (a addonMetrics) target(ctx context.Context, version config.Version, m *addon.Manifest, s addon.MetricSpec) (*url.URL, error) {
	i := slices.IndexFunc(m.Endpoints, func(e addon.EndpointSpec) bool { return e.Name == s.Endpoint })
	if i < 0 {
		return nil, errors.New("metric " + s.Name + " of " + m.Slug + " names no endpoint") // the manifest's check refuses it
	}
	settings, _, err := a.settings(ctx, version, m.ID)
	if err != nil {
		return nil, err
	}
	port, _ := m.EndpointPort(s.Endpoint, settings)
	return url.Parse(m.Endpoints[i].Protocol + "://127.0.0.1:" + strconv.Itoa(port) + s.Path)
}
