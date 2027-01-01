package metrics

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"errors"
	"io"
	"log/slog"
	"maps"
	"net"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/net/netutil"
)

// NodeExporter is where node_exporter answers, on loopback only.
const NodeExporter = "127.0.0.1:9199"

// maxConnections is how many connections each address serves at once; the next ones wait to be accepted.
const maxConnections = 128

// requestLimit bounds a whole request, and its answer. It leaves room for the slowest scrape: 45 s until its answer
// begins, of the engine's (EngineWait) and of proxyTransport's limits.
const requestLimit = time.Minute

// connectLimit bounds the connection to an exporter, and then its TLS handshake.
const connectLimit = 5 * time.Second

// refusalInterval is the least time between two log lines of refused credentials.
const refusalInterval = time.Minute

const realm = `realm="Andaru metrics"`

// followInterval is how often Run looks for addresses that came or went, as of a DHCP lease or of a virtual address
// that moved to this box.
const followInterval = 5 * time.Second

// Run serves on the configured interfaces' addresses and the configured addresses, following them, until ctx ends.
func Run(ctx context.Context, config Config, log *slog.Logger) error {
	tick := time.NewTicker(followInterval)
	defer tick.Stop()
	log.Info("andaru-metrics: serving", "interfaces", config.Interfaces, "addresses", config.Addresses, "port", config.Port, "tls", config.TLS, "access", config.Auth.Method, "nodeExporter", config.NodeExporter)
	return serve(ctx, config, func() ([]netip.Addr, error) { return listenAddresses(config) }, tick.C,
		Handler(config, NodeExporter, NewEngineClient(EngineSocket), log), log)
}

// listenAddresses are config's addresses and those its interfaces hold now, IPv6 link-local ones left out: they take a
// zone, and no scrape URL names them.
func listenAddresses(config Config) ([]netip.Addr, error) {
	out := slices.Clone(config.Addresses)
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	for _, ifc := range ifaces {
		if !slices.Contains(config.Interfaces, ifc.Name) {
			continue
		}
		held, err := ifc.Addrs()
		if err != nil {
			return nil, err
		}
		for _, h := range held {
			if p, err := netip.ParsePrefix(h.String()); err == nil && !(p.Addr().Is6() && p.Addr().IsLinkLocalUnicast()) {
				out = append(out, p.Addr())
			}
		}
	}
	return out, nil
}

// serve listens on config's port at what addresses returns, asked again at each tick: a listener closes when its
// address goes, and the connections it took stay open. At the first look an error ends it, which fails the apply that set
// it (#605); later, addresses that cannot be read change nothing, and one that cannot be taken is tried at each look.
func serve(ctx context.Context, config Config, addresses func() ([]netip.Addr, error), tick <-chan time.Time, handler http.Handler, log *slog.Logger) error {
	server := newServer(handler)
	var secure *tls.Config // nil: plain HTTP. Not server.TLSConfig, which Serve sets when it is nil
	defer server.Close()
	if config.TLS {
		if config.Certificate == nil {
			return errors.New("TLS without a certificate")
		}
		// The certificate is loaded once: cert-sync restarts the unit when it is renewed.
		secure = &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{*config.Certificate}}
	}
	failed := make(chan error, 1)
	open := map[netip.Addr]net.Listener{}
	// Logged once, not at each look.
	unread, refused := false, map[netip.Addr]bool{}
	for first := true; ; first = false {
		want, err := addresses()
		if err != nil {
			if first {
				return err
			}
			if !unread {
				log.Error("andaru-metrics: the addresses cannot be read; nothing changes until they can", "error", err)
			}
			want = slices.Collect(maps.Keys(open))
		}
		unread = err != nil
		for a, l := range open {
			if !slices.Contains(want, a) {
				log.Info("andaru-metrics: no longer listening", "address", a)
				_ = l.Close()
				delete(open, a)
			}
		}
		for _, a := range want {
			if open[a] != nil {
				continue
			}
			listener, err := net.Listen("tcp", netip.AddrPortFrom(a, uint16(config.Port)).String())
			if errors.Is(err, syscall.EADDRNOTAVAIL) {
				continue // not this box's now, or an IPv6 address not ready: the next look tries again
			} else if err != nil {
				if first {
					return err
				}
				if !refused[a] {
					log.Error("andaru-metrics: cannot listen, trying again", "address", a, "error", err)
				}
				refused[a] = true
				continue
			}
			delete(refused, a)
			log.Info("andaru-metrics: listening", "address", a)
			open[a] = listener
			go func() {
				if err := serveOn(server, listener, secure); !errors.Is(err, http.ErrServerClosed) && !errors.Is(err, net.ErrClosed) {
					select {
					case failed <- err:
					default:
					}
				}
			}()
		}
		select {
		case <-tick:
		case err := <-failed:
			return err
		case <-ctx.Done():
			stop(server, log)
			return nil
		}
	}
}

func newServer(handler http.Handler) *http.Server {
	return &http.Server{
		// The timeouts below end no request that waits for its exporter.
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			ctx, cancel := context.WithTimeout(r.Context(), requestLimit)
			defer cancel()
			handler.ServeHTTP(w, r.WithContext(ctx))
		}),
		ReadHeaderTimeout:            10 * time.Second,
		ReadTimeout:                  requestLimit,
		WriteTimeout:                 requestLimit,
		IdleTimeout:                  60 * time.Second,
		MaxHeaderBytes:               32 << 10,
		DisableGeneralOptionsHandler: true, // else OPTIONS * is answered without the credential
	}
}

// serveOn answers the connections of l until it closes, over TLS when secure is set.
func serveOn(server *http.Server, l net.Listener, secure *tls.Config) error {
	l = netutil.LimitListener(l, maxConnections)
	if secure != nil {
		l = tls.NewListener(l, secure) // outermost: net/http looks for a *tls.Conn
	}
	return server.Serve(l)
}

// stop waits a moment for the requests that are being answered, and ends the connections that are open after it.
func stop(server *http.Server, log *slog.Logger) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	// net.ErrClosed: it closed again a listener whose address has just gone. It has waited all the same.
	if err := server.Shutdown(ctx); err != nil && !errors.Is(err, net.ErrClosed) {
		log.Warn("andaru-metrics: ending the connections that are still open", "error", err)
		_ = server.Close()
	}
}

// Handler answers GET and HEAD on /; /metrics, which is pfBlockerNG's metrics, after those of nodeExporter (host:port) with
// node metrics on; and the running add-ons' metrics, which engine names on each request. Every path asks for
// the configured credential.
func Handler(config Config, nodeExporter string, engine Engine, log *slog.Logger) http.Handler {
	// A GET pattern also answers HEAD; other methods get 405 with Allow.
	mux := http.NewServeMux()
	index := "Andaru metrics\n"
	pfb := logged(engine.PfBlockerNG, "pfBlockerNG", log)
	if config.NodeExporter {
		mux.Handle("GET /metrics", nodeProxy(nodeExporter, pfb, log))
		index += "/metrics  the host's metrics, from node_exporter, and pfBlockerNG's\n"
	} else {
		mux.Handle("GET /metrics", figures(pfb, "pfBlockerNG"))
		index += "/metrics  pfBlockerNG's metrics\n"
	}
	addons := addonProxy(engine, log)
	mux.Handle("GET /addons/{slug}/metrics", addons)
	mux.Handle("GET /addons/{slug}/metrics/{name}", addons)
	index += "/addons/SLUG/metrics[/NAME]  a running add-on's metrics, its default one without NAME\n"
	mux.Handle("GET /addons/metrics", figures(logged(engine.Resources, "the engine", log), "the engine"))
	index += "/addons/metrics  every add-on's CPU, memory, I/O, pressure, task and network figures\n"
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = w.Write([]byte(index))
	})
	return authenticate(config.Auth, mux, log)
}

// nodeProxy proxies to node_exporter at address, keeping the request's query (collect[] filters), and adds what pfb
// answers, pfBlockerNG's metrics, to its answer. When pfBlockerNG has not answered pfBlockerNGWait after the scrape came,
// node_exporter's are served alone: its systemd collector says whether the service runs.
func nodeProxy(address string, pfb func(context.Context) ([]byte, error), log *slog.Logger) http.Handler {
	transport := proxyTransport()
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		limit := time.Now().Add(pfBlockerNGWait) // node_exporter's time counts too: the scraper waits for both
		target := &url.URL{Scheme: "http", Host: address, Path: "/metrics", RawQuery: r.URL.RawQuery}
		p := proxy(target, transport, "node_exporter", log)
		rewrite := p.Rewrite
		p.Rewrite = func(r *httputil.ProxyRequest) {
			rewrite(r)
			// Text can be added only to an answer in the text format that is not compressed.
			r.Out.Header.Set("Accept", textFormat)
			r.Out.Header.Set("Accept-Encoding", "identity")
		}
		p.ModifyResponse = func(node *http.Response) error {
			if node.StatusCode != http.StatusOK {
				return nil
			}
			ctx, cancel := context.WithDeadline(r.Context(), limit)
			defer cancel()
			text, err := pfb(ctx)
			if err != nil {
				return nil
			}
			node.Body = struct {
				io.Reader
				io.Closer
			}{io.MultiReader(node.Body, bytes.NewReader(text)), node.Body}
			node.Header.Del("Content-Length")
			return nil
		}
		p.ServeHTTP(w, r)
	})
}

func proxyTransport() *http.Transport {
	return &http.Transport{
		DialContext:           (&net.Dialer{Timeout: connectLimit}).DialContext,
		TLSHandshakeTimeout:   connectLimit,
		ResponseHeaderTimeout: 30 * time.Second,
	}
}

// proxy streams target's answer, without the scraper's credential; 502 when who does not answer.
func proxy(target *url.URL, transport http.RoundTripper, who string, log *slog.Logger) *httputil.ReverseProxy {
	return &httputil.ReverseProxy{
		Rewrite: func(r *httputil.ProxyRequest) {
			r.Out.URL, r.Out.Host = target, ""
			r.Out.Header.Del("Authorization")
			r.Out.Header.Del("Cookie")
			// An upgraded connection would escape the server's limits.
			r.Out.Header.Del("Connection")
			r.Out.Header.Del("Upgrade")
		},
		Transport:     transport,
		FlushInterval: -1,
		ErrorHandler: func(w http.ResponseWriter, _ *http.Request, err error) {
			log.Warn("andaru-metrics: "+who+" did not answer", "url", target.Redacted(), "error", err)
			http.Error(w, who+" did not answer", http.StatusBadGateway)
		},
	}
}

func authenticate(auth Auth, next http.Handler, log *slog.Logger) http.Handler {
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
	refusals := refusalLog{log: log}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var ok bool
		if auth.Method == "basic" {
			user, password, given := r.BasicAuth()
			password = strings.TrimSpace(password) // as the saved one is
			gotUser, gotPassword := sha256.Sum256([]byte(user)), sha256.Sum256([]byte(password))
			// Both compared every time: a wrong username takes as long as a wrong password.
			userOK := subtle.ConstantTimeCompare(gotUser[:], username[:])
			passwordOK := subtle.ConstantTimeCompare(gotPassword[:], digest[:])
			ok = given && password != "" && userOK&passwordOK == 1
		} else {
			scheme, token, given := strings.Cut(r.Header.Get("Authorization"), " ")
			token = strings.TrimSpace(token)
			got := sha256.Sum256([]byte(token))
			ok = given && token != "" && strings.EqualFold(scheme, "Bearer") && subtle.ConstantTimeCompare(got[:], digest[:]) == 1
		}
		if !ok {
			if r.Header.Get("Authorization") != "" { // without one, nothing was tried
				refusals.add(r.RemoteAddr)
			}
			w.Header().Set("WWW-Authenticate", challenge)
			// Else a client without the credential could keep one of maxConnections, also by a body it never sends.
			w.Header().Set("Connection", "close")
			_ = http.NewResponseController(w).SetReadDeadline(time.Now())
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// refusalLog logs a wrong credential, at most once in refusalInterval, with the number of those since the line before that
// it did not log. Whoever sends them must not fill the journal. It never logs what was sent, as people type a password in
// the field for the username.
type refusalLog struct {
	log *slog.Logger

	mu       sync.Mutex
	logged   time.Time // the last line
	unlogged int       // refused since
}

func (l *refusalLog) add(remote string) {
	client, _, _ := net.SplitHostPort(remote)
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	if now.Sub(l.logged) < refusalInterval {
		l.unlogged++
		return
	}
	l.log.Warn("andaru-metrics: refused a wrong credential", "client", client, "unlogged_before", l.unlogged)
	l.logged, l.unlogged = now, 0
}
