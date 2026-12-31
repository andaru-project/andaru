package engine

import (
	"context"
	"log/slog"
	"net/http"
	"slices"
	"strconv"

	"github.com/andaru-project/andaru/internal/addon"
	"github.com/andaru-project/andaru/internal/config"
	"github.com/andaru-project/andaru/internal/metrics"
	"github.com/andaru-project/andaru/internal/pfblockerng"
)

// metricsUser is the metrics listener's user, which alone may use metrics.EngineSocket; its group owns the socket.
const metricsUser = "andaru-metrics"

// addonMetric answers the metrics listener's GET /addon-metric?addon=<slug>&name=<name> with where that metric of a
// running add-on answers, or 404. Each request is looked up on its own: the add-on the live generation runs, its
// manifest at the generation's saved version, and its settings there. Nothing is mapped ahead of time.
func addonMetric(stateDir string, catalog catalogAt, settings func(context.Context, config.Version, string) (map[string]any, error)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		slug, name := r.URL.Query().Get("addon"), r.URL.Query().Get("name")
		m, version, err := liveManifest(r.Context(), stateDir, catalog, slug)
		if err != nil {
			slog.ErrorContext(r.Context(), "metrics lookup", "addon", slug, "error", err)
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		j, i := -1, -1
		if m != nil {
			j = slices.IndexFunc(m.Metrics, func(s addon.MetricSpec) bool { return s.Name == name })
		}
		// A metric's endpoint is one the manifest declares, internal, http or https (its validation).
		if j >= 0 {
			i = slices.IndexFunc(m.Endpoints, func(e addon.EndpointSpec) bool { return e.Name == m.Metrics[j].Endpoint })
		}
		if i < 0 {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		values, err := settings(r.Context(), version, m.ID)
		if versionGone(err) {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		if err != nil {
			slog.ErrorContext(r.Context(), "metrics lookup", "addon", slug, "error", err)
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		metric := m.Metrics[j]
		port, _ := m.EndpointPort(metric.Endpoint, values)
		writeJSON(w, r, http.StatusOK, metrics.Target{URL: m.Endpoints[i].Protocol + "://127.0.0.1:" + strconv.Itoa(port) + metric.Path})
	}
}

// pfbMetrics answers the metrics listener's GET /pfblockerng-metrics with what Core answers now, or 502.
func pfbMetrics(core pfblockerng.Client) http.HandlerFunc {
	var failed lastError
	return func(w http.ResponseWriter, r *http.Request) {
		text, err := core.Metrics(r.Context())
		if failed.news(err) {
			slog.ErrorContext(r.Context(), "pfBlockerNG's metrics cannot be read", "error", err)
		}
		if err != nil {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		_, _ = w.Write(text)
	}
}

// metricsLookups are the routes the metrics listener's EngineClient asks for.
func metricsLookups(metric, resources, pfb http.Handler) *http.ServeMux {
	mux := http.NewServeMux()
	mux.Handle("GET /addon-metric", metric)
	mux.Handle("GET /addon-resources", resources)
	mux.Handle("GET /pfblockerng-metrics", pfb)
	return mux
}
