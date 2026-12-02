package metrics

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"time"
)

// EngineSocket is where the engine answers the listener's lookups.
const EngineSocket = "/run/andaru-metrics/engine.sock"

// defaultMetric is the reserved name of an add-on's default metric, served at /addons/<slug>/metrics.
const defaultMetric = "/"

// errNotFound is a lookup for an add-on that does not run, or a metric it does not declare.
var errNotFound = errors.New("no such add-on metric")

// AddonMetric is one declared metric of a running add-on.
type AddonMetric struct {
	Addon string `json:"addon"`
	Name  string `json:"name"`
	URL   string `json:"url,omitempty"`
}

// Engine is what the listener asks the engine, on each request: nothing is kept between requests.
type Engine interface {
	// Metric is where add-on's metric name answers, or errNotFound.
	Metric(ctx context.Context, addon, name string) (*url.URL, error)
	// Metrics are the declared metrics of the running add-ons.
	Metrics(ctx context.Context) ([]AddonMetric, error)
}

// EngineClient asks the engine over its Unix socket.
type EngineClient struct{ client *http.Client }

// NewEngineClient dials socket for each lookup.
func NewEngineClient(socket string) EngineClient {
	return EngineClient{client: &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", socket)
		},
	}}}
}

func (e EngineClient) get(ctx context.Context, target string, into any) error {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://engine"+target, nil)
	if err != nil {
		return err
	}
	response, err := e.client.Do(request)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	switch response.StatusCode {
	case http.StatusOK:
		return json.NewDecoder(response.Body).Decode(into)
	case http.StatusNotFound:
		return errNotFound
	}
	return fmt.Errorf("engine answered %s", response.Status)
}

// Metric asks the engine where add-on's metric name answers.
func (e EngineClient) Metric(ctx context.Context, addon, name string) (*url.URL, error) {
	var found AddonMetric
	if err := e.get(ctx, "/addon-metric?"+url.Values{"addon": {addon}, "name": {name}}.Encode(), &found); err != nil {
		return nil, err
	}
	return url.Parse(found.URL)
}

// Metrics asks the engine for the running add-ons' metrics.
func (e EngineClient) Metrics(ctx context.Context) ([]AddonMetric, error) {
	var found []AddonMetric
	return found, e.get(ctx, "/addon-metrics", &found)
}

// addonPath is where the listener serves an add-on's metric.
func addonPath(m AddonMetric) string {
	if m.Name == defaultMetric {
		return "/addons/" + m.Addon + "/metrics"
	}
	return "/addons/" + m.Addon + "/metrics/" + m.Name
}

// addonProxy proxies an add-on's metric to the endpoint the engine names for it, looked up for each request.
func addonProxy(engine Engine, log *slog.Logger) http.Handler {
	// An add-on's own loopback endpoint: an https one usually has a self-signed certificate.
	transport := &http.Transport{
		DialContext:           (&net.Dialer{Timeout: 5 * time.Second}).DialContext,
		ResponseHeaderTimeout: 30 * time.Second,
		TLSClientConfig:       &tls.Config{InsecureSkipVerify: true}, //nolint:gosec // the add-on's loopback endpoint
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		slug, name := r.PathValue("slug"), r.PathValue("name")
		if name == "" {
			name = defaultMetric
		}
		target, err := engine.Metric(r.Context(), slug, name)
		if errors.Is(err, errNotFound) {
			http.NotFound(w, r)
			return
		}
		if err != nil {
			log.Warn("andaru-metrics: engine lookup failed", "addon", slug, "metric", name, "error", err)
			http.Error(w, "the engine did not answer", http.StatusBadGateway)
			return
		}
		proxy := &httputil.ReverseProxy{
			Rewrite: func(p *httputil.ProxyRequest) {
				out := *target
				if q := p.In.URL.RawQuery; q != "" {
					out.RawQuery = joinQuery(out.RawQuery, q)
				}
				p.Out.URL, p.Out.Host = &out, ""
				p.Out.Header.Del("Authorization")
				p.Out.Header.Del("Cookie")
			},
			Transport:     transport,
			FlushInterval: -1,
			ErrorHandler: func(w http.ResponseWriter, _ *http.Request, err error) {
				log.Warn("andaru-metrics: add-on did not answer", "addon", slug, "metric", name, "error", err)
				http.Error(w, "the add-on did not answer", http.StatusBadGateway)
			},
		}
		proxy.ServeHTTP(w, r)
	})
}

func joinQuery(a, b string) string {
	if a == "" {
		return b
	}
	return a + "&" + b
}
