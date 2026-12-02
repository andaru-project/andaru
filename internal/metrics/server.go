package metrics

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// NodeExporter is where node_exporter answers, on loopback only.
const NodeExporter = "127.0.0.1:9199"

const realm = `realm="Andaru metrics"`

// Run listens on the configured port, on every address of both families, and serves until ctx ends.
func Run(ctx context.Context, config Config, log *slog.Logger) error {
	listener, err := net.Listen("tcp", ":"+strconv.Itoa(config.Port))
	if err != nil {
		return err
	}
	log.Info("andaru-metrics: listening", "port", config.Port, "tls", config.TLS, "auth", config.Auth.Method, "nodeExporter", config.NodeExporter)
	return serve(ctx, listener, config, Handler(config, NodeExporter, NewEngineClient(EngineSocket), log))
}

func serve(ctx context.Context, listener net.Listener, config Config, handler http.Handler) error {
	defer listener.Close()
	server := &http.Server{Handler: handler, ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 60 * time.Second}
	if config.TLS {
		if config.Certificate == nil {
			return errors.New("TLS without a certificate")
		}
		// The certificate is loaded once: cert-sync restarts the unit when it is renewed.
		server.TLSConfig = &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{*config.Certificate}}
		listener = tls.NewListener(listener, server.TLSConfig)
	}
	done := make(chan error, 1)
	go func() { done <- server.Serve(listener) }()
	var err error
	select {
	case err = <-done:
	case <-ctx.Done():
		shutdown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		err = server.Shutdown(shutdown)
		cancel()
		if err != nil {
			_ = server.Close()
		}
		serveErr := <-done
		if err == nil {
			err = serveErr
		}
	}
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

// Handler answers GET and HEAD on /; with node metrics on, /metrics, proxied to nodeExporter (host:port); and the
// running add-ons' metrics, which engine names on each request. Every path asks for the configured credential.
func Handler(config Config, nodeExporter string, engine Engine, log *slog.Logger) http.Handler {
	// A GET pattern also answers HEAD; other methods get 405 with Allow.
	mux := http.NewServeMux()
	index := "Andaru metrics\n"
	if config.NodeExporter {
		mux.Handle("GET /metrics", nodeProxy(nodeExporter, log))
		index += "/metrics  the host's metrics, from node_exporter\n"
	}
	addons := addonProxy(engine, log)
	mux.Handle("GET /addons/{slug}/metrics", addons)
	mux.Handle("GET /addons/{slug}/metrics/{name}", addons)
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) {
		body := index
		// The add-ons that run now; without the engine, the index lists the rest.
		if found, err := engine.Metrics(r.Context()); err == nil {
			for _, m := range found {
				what := "metric " + m.Name
				if m.Name == defaultMetric {
					what = "the default metric"
				}
				body += addonPath(m) + "  " + what + " of add-on " + m.Addon + "\n"
			}
		} else {
			log.Warn("andaru-metrics: engine lookup failed", "error", err)
		}
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = w.Write([]byte(body))
	})
	return authenticate(config.Auth, mux)
}

func nodeProxy(address string, log *slog.Logger) http.Handler {
	return &httputil.ReverseProxy{
		Rewrite: func(r *httputil.ProxyRequest) {
			r.Out.URL = &url.URL{Scheme: "http", Host: address, Path: "/metrics", RawQuery: r.In.URL.RawQuery}
			r.Out.Host = ""
			r.Out.Header.Del("Authorization")
			r.Out.Header.Del("Cookie")
		},
		Transport: &http.Transport{
			DialContext:           (&net.Dialer{Timeout: 5 * time.Second}).DialContext,
			ResponseHeaderTimeout: 30 * time.Second,
		},
		FlushInterval: -1,
		ErrorHandler: func(w http.ResponseWriter, _ *http.Request, err error) {
			log.Warn("andaru-metrics: node_exporter did not answer", "error", err)
			http.Error(w, "node_exporter did not answer", http.StatusBadGateway)
		},
	}
}

func authenticate(auth Auth, next http.Handler) http.Handler {
	if auth.Method == "none" {
		return next
	}
	// LoadConfig has checked the digest.
	digest, _ := decodeDigest(auth.Digest)
	username := sha256.Sum256([]byte(auth.Username))
	challenge := "Basic " + realm
	if auth.Method == "bearer" {
		challenge = "Bearer " + realm
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var ok bool
		if auth.Method == "basic" {
			user, password, given := r.BasicAuth()
			gotUser, gotPassword := sha256.Sum256([]byte(user)), sha256.Sum256([]byte(password))
			// Both compared every time: a wrong username takes as long as a wrong password.
			userOK := subtle.ConstantTimeCompare(gotUser[:], username[:])
			passwordOK := subtle.ConstantTimeCompare(gotPassword[:], digest[:])
			ok = given && userOK&passwordOK == 1
		} else {
			scheme, token, given := strings.Cut(r.Header.Get("Authorization"), " ")
			got := sha256.Sum256([]byte(strings.TrimLeft(token, " ")))
			ok = given && strings.EqualFold(scheme, "Bearer") && subtle.ConstantTimeCompare(got[:], digest[:]) == 1
		}
		if !ok {
			w.Header().Set("WWW-Authenticate", challenge)
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		next.ServeHTTP(w, r)
	})
}
