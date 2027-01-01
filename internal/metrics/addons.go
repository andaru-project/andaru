package metrics

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"sync/atomic"
	"time"
)

// EngineSocket is where the engine tells the listener where an add-on's metric answers, and gives it the figures it
// reads itself.
const EngineSocket = "/run/andaru-metrics/engine.sock"

// defaultMetric is the reserved name of an add-on's default metric (addon.DefaultMetric), served at
// /addons/<slug>/metrics.
const defaultMetric = "/"

// errNotFound is a lookup for an add-on that does not run, or a metric it does not declare.
var errNotFound = errors.New("no such add-on metric")

// Target is the engine's answer to a lookup: where the metric answers.
type Target struct {
	URL string `json:"url"`
}

// Engine is what the listener asks the engine, on each request: nothing is kept between requests.
type Engine interface {
	// Metric is where add-on's metric name answers, or errNotFound.
	Metric(ctx context.Context, addon, name string) (*url.URL, error)
	// Resources is the running add-ons' resource metrics, in Prometheus text format.
	Resources(ctx context.Context) ([]byte, error)
	// PfBlockerNG is pfBlockerNG's metrics, in the same format.
	PfBlockerNG(ctx context.Context) ([]byte, error)
}

// textFormat is the content type of the Prometheus text format.
const textFormat = "text/plain; version=0.0.4; charset=utf-8"

// EngineClient asks the engine over its Unix socket.
type EngineClient struct{ client *http.Client }

// EngineWait is how long the listener waits for the engine's answer.
const EngineWait = 5 * time.Second

// pfBlockerNGWait is EngineWait for pfBlockerNG's metrics. Its Core gives each of its sources 5 s, and the whole scrape has to
// end within the 10 s that Prometheus waits by default.
const pfBlockerNGWait = 8 * time.Second

// NewEngineClient dials socket for each lookup.
func NewEngineClient(socket string) EngineClient {
	return EngineClient{client: &http.Client{Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", socket)
		},
	}}}
}

// Metric asks the engine where add-on's metric name answers.
func (e EngineClient) Metric(ctx context.Context, addon, name string) (*url.URL, error) {
	ctx, cancel := context.WithTimeout(ctx, EngineWait)
	defer cancel()
	query := url.Values{"addon": {addon}, "name": {name}}.Encode()
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://engine/addon-metric?"+query, nil)
	if err != nil {
		return nil, err
	}
	response, err := e.client.Do(request)
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	switch response.StatusCode {
	case http.StatusOK:
		var found Target
		if err := json.NewDecoder(response.Body).Decode(&found); err != nil {
			return nil, err
		}
		return url.Parse(found.URL)
	case http.StatusNotFound:
		return nil, errNotFound
	}
	return nil, fmt.Errorf("engine answered %s", response.Status)
}

// Resources asks the engine for the add-ons' resource metrics.
func (e EngineClient) Resources(ctx context.Context) ([]byte, error) {
	return e.figures(ctx, "/addon-resources", EngineWait)
}

// PfBlockerNG asks the engine for pfBlockerNG's metrics.
func (e EngineClient) PfBlockerNG(ctx context.Context) ([]byte, error) {
	return e.figures(ctx, "/pfblockerng-metrics", pfBlockerNGWait)
}

func (e EngineClient) figures(ctx context.Context, path string, wait time.Duration) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, wait)
	defer cancel()
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://engine"+path, nil)
	if err != nil {
		return nil, err
	}
	response, err := e.client.Do(request)
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("engine answered %s", response.Status)
	}
	return io.ReadAll(response.Body)
}

// logged is ask, whose error is logged when it is not the one before: a scrape repeats it every few seconds, and pfBlockerNG
// does not run at all on a box without lists and DNS.
func logged(ask func(context.Context) ([]byte, error), who string, log *slog.Logger) func(context.Context) ([]byte, error) {
	var last atomic.Value
	last.Store("")
	return func(ctx context.Context) ([]byte, error) {
		text, err := ask(ctx)
		if errors.Is(ctx.Err(), context.Canceled) { // the scraper left
			return text, err
		}
		failure := ""
		if err != nil {
			failure = err.Error()
		}
		if last.Swap(failure) != failure && err != nil {
			log.Warn("andaru-metrics: "+who+" did not answer", "error", err)
		}
		return text, err
	}
}

// figures serves the metrics that ask gets from the engine; 502 when who does not answer.
func figures(ask func(context.Context) ([]byte, error), who string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := ask(r.Context())
		if err != nil {
			http.Error(w, who+" did not answer", http.StatusBadGateway)
			return
		}
		w.Header().Set("Content-Type", textFormat)
		_, _ = w.Write(body)
	})
}

// addonProxy proxies an add-on's metric to the endpoint the engine names for it, looked up for each request.
func addonProxy(engine Engine, log *slog.Logger) http.Handler {
	// An add-on's own loopback endpoint: an https one usually has a self-signed certificate.
	transport := proxyTransport()
	transport.TLSClientConfig = &tls.Config{InsecureSkipVerify: true} //nolint:gosec // the add-on's loopback endpoint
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
		if q := r.URL.RawQuery; q != "" && target.RawQuery != "" {
			target.RawQuery += "&" + q
		} else if q != "" {
			target.RawQuery = q
		}
		proxy(target, transport, "the add-on", log).ServeHTTP(w, r)
	})
}
