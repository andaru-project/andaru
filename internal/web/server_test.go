package web

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"golang.org/x/net/http2"

	"github.com/andaru-project/andaru/internal/engine"
	"github.com/andaru-project/andaru/internal/pki"
)

func TestProxyOverwritesSourceAndIdentityMetadata(t *testing.T) {
	backendPath := filepath.Join(t.TempDir(), "engine.sock")
	listener, err := net.Listen("unix", backendPath)
	if err != nil {
		t.Fatal(err)
	}
	seen := make(chan *http.Request, 1)
	server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		clone := r.Clone(context.Background())
		clone.Header = r.Header.Clone()
		seen <- clone
		_, _ = io.WriteString(w, `{"ok":true}`)
	})}
	go func() { _ = server.Serve(listener) }()
	t.Cleanup(func() { _ = server.Close(); _ = listener.Close() })
	assets := t.TempDir()
	if err = os.WriteFile(filepath.Join(assets, "index.html"), []byte("INDEX"), 0600); err != nil {
		t.Fatal(err)
	}
	handler, err := newHandler(backendPath, assets, map[string]struct{}{"https://router.example": {}}, map[string]struct{}{"router.example": {}}, context.Background())
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodGet, "https://router.example/api/v1/status/links", nil)
	request.Host = "router.example"
	request.RemoteAddr = "192.0.2.44:4242"
	request.Header.Set(engine.WebSourceHeader, "198.51.100.9")
	request.Header.Set("Forwarded", "for=198.51.100.10")
	request.Header.Set("X-User", "root")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("proxy status=%d body=%s", response.Code, response.Body)
	}
	proxied := <-seen
	if proxied.Header.Get(engine.WebSourceHeader) != "192.0.2.44" || proxied.Header.Get("Forwarded") != "" || proxied.Header.Get("X-User") != "" {
		t.Fatalf("untrusted metadata reached backend: %+v", proxied.Header)
	}
}

func TestPublicHostOriginHeadersAndStaticFallback(t *testing.T) {
	assets := t.TempDir()
	if err := os.WriteFile(filepath.Join(assets, "index.html"), []byte("INDEX"), 0600); err != nil {
		t.Fatal(err)
	}
	handler, err := newHandler(filepath.Join(t.TempDir(), "missing.sock"), assets, map[string]struct{}{"https://router.example": {}}, map[string]struct{}{"router.example": {}}, context.Background())
	if err != nil {
		t.Fatal(err)
	}
	badHost := httptest.NewRequest(http.MethodGet, "https://evil.example/", nil)
	badHost.Host = "evil.example"
	badHost.RemoteAddr = "192.0.2.1:1"
	badResponse := httptest.NewRecorder()
	handler.ServeHTTP(badResponse, badHost)
	if badResponse.Code != http.StatusMisdirectedRequest {
		t.Fatalf("bad Host status=%d", badResponse.Code)
	}
	for _, path := range []string{"/api/v1/session", "/api/v1/session/oidc"} {
		for _, origin := range []string{"", "https://evil.example"} {
			badOrigin := httptest.NewRequest(http.MethodPost, "https://router.example"+path, nil)
			badOrigin.RemoteAddr = "192.0.2.1:1"
			if origin != "" {
				badOrigin.Header.Set("Origin", origin)
			}
			originResponse := httptest.NewRecorder()
			handler.ServeHTTP(originResponse, badOrigin)
			if originResponse.Code != http.StatusForbidden {
				t.Fatalf("%s from Origin %q: status=%d", path, origin, originResponse.Code)
			}
		}
	}
	page := httptest.NewRequest(http.MethodGet, "https://router.example/users", nil)
	page.Host = "router.example"
	page.RemoteAddr = "192.0.2.1:1"
	pageResponse := httptest.NewRecorder()
	handler.ServeHTTP(pageResponse, page)
	if pageResponse.Code != http.StatusOK || pageResponse.Body.String() != "INDEX" || pageResponse.Header().Get("Content-Security-Policy") == "" || pageResponse.Header().Get("Strict-Transport-Security") == "" {
		t.Fatalf("static fallback status=%d headers=%v body=%q", pageResponse.Code, pageResponse.Header(), pageResponse.Body.String())
	}
}

// The provider's logout reaches the engine without an Origin; nothing that carries a session, or begins one, does, and
// the Host is checked as everywhere.
func TestProviderLogoutNeedsNoOrigin(t *testing.T) {
	assets := t.TempDir()
	if err := os.WriteFile(filepath.Join(assets, "index.html"), []byte("INDEX"), 0600); err != nil {
		t.Fatal(err)
	}
	backendPath := filepath.Join(t.TempDir(), "engine.sock")
	listener, err := net.Listen("unix", backendPath)
	if err != nil {
		t.Fatal(err)
	}
	const form = "logout_token=x"
	reached := ""
	server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		reached = r.Method + " " + r.URL.Path + " " + string(body) + " " + r.Header.Get(engine.WebSourceHeader) + " " + fmt.Sprint(r.Header["Origin"])
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusBadRequest)
	})}
	go func() { _ = server.Serve(listener) }()
	t.Cleanup(func() { _ = server.Close() })
	handler, err := newHandler(backendPath, assets, map[string]struct{}{"https://router.example": {}}, map[string]struct{}{"router.example": {}}, context.Background())
	if err != nil {
		t.Fatal(err)
	}
	const path = "/api/v1/session/oidc/logout"
	for _, tc := range []struct {
		name, host, path string
		cookie           bool
		origin           []string
		status           int
	}{
		{"a provider", "router.example", path, false, nil, http.StatusBadRequest},
		{"a page, which the engine refuses by its Origin", "router.example", path, false, []string{"null"}, http.StatusBadRequest},
		{"with a session", "router.example", path, true, nil, http.StatusForbidden},
		{"another host", "evil.example", path, false, nil, http.StatusMisdirectedRequest},
		{"a sign-in", "router.example", "/api/v1/session/oidc", false, nil, http.StatusForbidden},
	} {
		reached = ""
		request := httptest.NewRequest(http.MethodPost, "https://"+tc.host+tc.path, strings.NewReader(form))
		request.RemoteAddr = "192.0.2.53:4242"
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		if tc.origin != nil {
			request.Header["Origin"] = tc.origin
		}
		if tc.cookie {
			request.AddCookie(&http.Cookie{Name: "__Host-andaru_session", Value: "a.b"})
		}
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		want := ""
		if tc.status == http.StatusBadRequest {
			want = "POST " + path + " " + form + " 192.0.2.53 " + fmt.Sprint(tc.origin)
		}
		if response.Code != tc.status || reached != want {
			t.Errorf("%s: %d, the engine got %q", tc.name, response.Code, reached)
		}
		if want != "" && (response.Body.Len() != 0 || response.Header().Get("Cache-Control") != "no-store") {
			t.Errorf("%s: answer %v %q", tc.name, response.Header(), response.Body)
		}
	}
}

// Each page gets a fresh nonce in the build's placeholder's place, and its policy allows styles carrying it.
func TestPageNonce(t *testing.T) {
	assets := t.TempDir()
	if err := os.WriteFile(filepath.Join(assets, "index.html"), []byte(`<meta property="csp-nonce" nonce="ANDARU_CSP_NONCE">`), 0600); err != nil {
		t.Fatal(err)
	}
	handler, err := newHandler(filepath.Join(t.TempDir(), "missing.sock"), assets, map[string]struct{}{"https://router.example": {}}, map[string]struct{}{"router.example": {}}, context.Background())
	if err != nil {
		t.Fatal(err)
	}
	// Two pages' worth of fixed bytes: each page reads its own 16.
	source := bytes.NewReader(append(bytes.Repeat([]byte{0x01}, 16), bytes.Repeat([]byte{0xfe}, 16)...))
	original := nonceSource
	nonceSource = source
	t.Cleanup(func() { nonceSource = original })
	for _, page := range []struct{ target, nonce string }{{"/", "AQEBAQEBAQEBAQEBAQEBAQ=="}, {"/dashboard", "/v7+/v7+/v7+/v7+/v7+/g=="}} {
		request := httptest.NewRequest(http.MethodGet, "https://router.example"+page.target, nil)
		request.Host = "router.example"
		request.RemoteAddr = "192.0.2.1:1"
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		if response.Code != http.StatusOK || response.Body.String() != `<meta property="csp-nonce" nonce="`+page.nonce+`">` {
			t.Fatalf("%s status=%d body=%q", page.target, response.Code, response.Body.String())
		}
		csp := response.Header().Values("Content-Security-Policy")
		if len(csp) != 1 || !strings.Contains(csp[0], "; style-src 'self' 'nonce-"+page.nonce+"';") || response.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("%s headers=%v", page.target, response.Header())
		}
	}
	if source.Len() != 0 {
		t.Fatalf("%d nonce bytes left unread", source.Len())
	}
}

func TestWebConfigurationRefusesDefaultsAndWildcards(t *testing.T) {
	base := Config{
		ListenAddresses: []string{"192.0.2.1:8443"}, TLSCertificate: "/etc/andaru/tls.crt", TLSKey: "/etc/andaru/tls.key",
		Origins: []string{"https://router.example:8443"}, BackendSocket: "/run/andaru-web/engine.sock", AssetsDirectory: "/usr/share/andaru/web",
	}
	if _, _, err := validateConfig(base); err != nil {
		t.Fatal(err)
	}
	for _, listen := range []string{"", ":8443", "0.0.0.0:8443", "[::]:8443", "router.example:8443"} {
		candidate := base
		candidate.ListenAddresses = []string{"192.0.2.1:8443", listen}
		if _, _, err := validateConfig(candidate); err == nil {
			t.Fatalf("wildcard/default listen %q accepted", listen)
		}
	}
	candidate := base
	candidate.ListenAddresses = nil
	if _, _, err := validateConfig(candidate); err == nil {
		t.Fatal("no listen address accepted")
	}
	candidate = base
	candidate.Origins = nil
	if _, _, err := validateConfig(candidate); err == nil {
		t.Fatal("missing management origin accepted")
	}
}

// memListener hands out connections in memory: in a synctest bubble, their waits and deadlines run on its clock, and a
// connection's writes wait until its peer reads, as a socket's do once its buffers are full.
type memListener struct {
	conns chan net.Conn
	done  chan struct{}
	once  sync.Once
}

func newMemListener() *memListener {
	return &memListener{conns: make(chan net.Conn), done: make(chan struct{})}
}

func (l *memListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.conns:
		return c, nil
	case <-l.done:
		return nil, net.ErrClosed
	}
}

func (l *memListener) Close() error {
	l.once.Do(func() { close(l.done) })
	return nil
}

func (l *memListener) Addr() net.Addr { return memAddr }

func (l *memListener) dial(ctx context.Context) (net.Conn, error) {
	client, server := net.Pipe()
	select {
	case l.conns <- memConn{server}:
		return memConn{client}, nil
	case <-l.done:
	case <-ctx.Done():
	}
	client.Close()
	server.Close()
	return nil, net.ErrClosed
}

var memAddr = &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 443}

// memConn is a pipe with the addresses of a loopback connection, which the proxy takes the client's from.
type memConn struct{ net.Conn }

func (memConn) LocalAddr() net.Addr  { return memAddr }
func (memConn) RemoteAddr() net.Addr { return memAddr }

// streamBench is andaru-web over connections in memory, its engine serving engine, its server set by configure.
type streamBench struct {
	server  *httptest.Server
	client  *http.Client
	backend *http.Server
	serving sync.WaitGroup // the engine's and andaru-web's handlers
}

func newStreamBench(t *testing.T, h2 bool, streams context.Context, engine http.HandlerFunc, configure func(*http.Server)) *streamBench {
	backendListener := newMemListener()
	previous := dialBackend
	dialBackend = func(ctx context.Context, _ string) (net.Conn, error) { return backendListener.dial(ctx) }
	t.Cleanup(func() { dialBackend = previous })
	b := &streamBench{}
	b.backend = &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b.serving.Add(1)
		defer b.serving.Done()
		engine(w, r)
	})}
	go func() { _ = b.backend.Serve(backendListener) }()
	assets := t.TempDir()
	if err := os.WriteFile(filepath.Join(assets, "index.html"), []byte("INDEX"), 0600); err != nil {
		t.Fatal(err)
	}
	handler, err := newHandler("/run/andaru-web/engine.sock", assets, map[string]struct{}{"https://router.example": {}}, map[string]struct{}{"router.example": {}}, streams)
	if err != nil {
		t.Fatal(err)
	}
	// close waits for these too: a proxy handler left running reads the settings a test restores after it.
	front := newMemListener()
	b.server = &httptest.Server{Listener: front, Config: &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b.serving.Add(1)
		defer b.serving.Done()
		handler.ServeHTTP(w, r)
	})}, EnableHTTP2: h2}
	if configure != nil {
		configure(b.server.Config)
	}
	b.server.StartTLS()
	b.client = b.server.Client()
	b.client.Transport.(*http.Transport).DialContext = func(ctx context.Context, _, _ string) (net.Conn, error) { return front.dial(ctx) }
	return b
}

// close ends every connection, and waits for every handler: a bubble ends only once its goroutines do.
func (b *streamBench) close() {
	b.server.Close()
	b.client.CloseIdleConnections()
	_ = b.backend.Close()
	b.serving.Wait()
}

func (b *streamBench) open(t *testing.T, path string) *http.Response {
	t.Helper()
	request, _ := http.NewRequest(http.MethodGet, b.server.URL+path, nil)
	request.Host = "router.example"
	response, err := b.client.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	return response
}

// An event stream outlives the server's read and write timeouts, and its own limit on each write, and each event
// reaches the browser as it is sent.
func TestEventStreamOutlivesTheTimeouts(t *testing.T) {
	for _, h2 := range []bool{false, true} {
		t.Run(map[bool]string{false: "HTTP/1.1", true: "HTTP/2"}[h2], func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) { eventStreamOutlivesTheTimeouts(t, h2) })
		})
	}
}

func eventStreamOutlivesTheTimeouts(t *testing.T, h2 bool) {
	defer func(previous time.Duration) { streamWriteTimeout = previous }(streamWriteTimeout)
	// Over HTTP/2 a write deadline resets the stream when it passes, written to or not, so it must outlast the
	// gap between writes (200 ms here, 25 s from the engine); the server's own timeouts are shorter than either.
	streamWriteTimeout = 300 * time.Millisecond
	b := newStreamBench(t, h2, context.Background(), func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		for i := range 3 {
			_, _ = io.WriteString(w, "data: "+strconv.Itoa(i)+"\n\n")
			w.(http.Flusher).Flush()
			time.Sleep(200 * time.Millisecond)
		}
	}, func(s *http.Server) { s.ReadTimeout, s.WriteTimeout = 100*time.Millisecond, 100*time.Millisecond })
	defer b.close()
	for _, path := range []string{"/api/v1/events", "/api/v1/fleet/events/stream"} {
		response := b.open(t, path)
		defer response.Body.Close()
		if want := map[bool]int{false: 1, true: 2}[h2]; response.ProtoMajor != want {
			t.Fatalf("HTTP/%d, want HTTP/%d", response.ProtoMajor, want)
		}
		reader := bufio.NewReader(response.Body)
		for i := range 3 {
			line, err := reader.ReadString('\n')
			if want := "data: " + strconv.Itoa(i) + "\n"; err != nil || line != want {
				t.Fatalf("line %d = %q, %v; want %q", i, line, err, want)
			}
			_, _ = reader.ReadString('\n')
		}
	}
}

// A stream ends, and lets go of the engine, when its browser stops reading and when andaru-web shuts down. Not in a
// synctest bubble: a write that waits for the stalled browser holds the proxy's flush lock, which its first flush may
// then wait for, and a goroutine waiting for a lock keeps the bubble's clock, and so the write's deadline, from moving.
// Over a pipe the stall needs no socket buffers to fill (over HTTP/2, only the client's flow-control window), and the
// write deadline is the only wait.
func TestEventStreamEndsWhenStalledOrShutDown(t *testing.T) {
	for _, h2 := range []bool{false, true} {
		t.Run(map[bool]string{false: "HTTP/1.1", true: "HTTP/2"}[h2], func(t *testing.T) { eventStreamEndsWhenStalledOrShutDown(t, h2) })
	}
}

func eventStreamEndsWhenStalledOrShutDown(t *testing.T, h2 bool) {
	defer func(previous time.Duration) { streamWriteTimeout = previous }(streamWriteTimeout)
	streamWriteTimeout = 200 * time.Millisecond
	ended := make(chan struct{}, 2)
	chunk := "data: " + strings.Repeat("x", 32<<10) + "\n\n"
	engine := func(w http.ResponseWriter, r *http.Request) {
		defer func() { ended <- struct{}{} }()
		w.Header().Set("Content-Type", "text/event-stream")
		for r.Context().Err() == nil {
			if _, err := io.WriteString(w, chunk); err != nil {
				return
			}
			w.(http.Flusher).Flush()
		}
	}
	wait := func(what string) {
		t.Helper()
		select {
		case <-ended:
		case <-time.After(5 * time.Second):
			t.Fatalf("the engine's stream outlived %s", what)
		}
	}

	func() { // closed before the deadline below changes, even when the wait fails
		b := newStreamBench(t, h2, context.Background(), engine, nil)
		defer b.close()
		stalled := b.open(t, "/api/v1/events")
		defer stalled.Body.Close()
		wait("a browser that stopped reading")
	}()

	// No write deadline ends this one: only the shutdown can.
	streamWriteTimeout = time.Hour
	streams, endStreams := context.WithCancel(context.Background())
	b := newStreamBench(t, h2, streams, engine, nil)
	defer b.close()
	reading := b.open(t, "/api/v1/events")
	defer reading.Body.Close()
	go func() { _, _ = io.Copy(io.Discard, reading.Body) }()
	endStreams()
	wait("the shutdown")
}

// The server offers HTTP/2, and still answers HTTP/1.1.
func TestServerOffersHTTP2(t *testing.T) {
	certified := httptest.NewTLSServer(http.NotFoundHandler())
	certified.Close()
	server := newServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, r.Proto) }), func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return &certified.TLS.Certificates[0], nil })
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = server.Serve(tls.NewListener(listener, server.TLSConfig)) }()
	defer server.Close()
	for _, h2 := range []bool{true, false} {
		transport := &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, ForceAttemptHTTP2: h2}
		response, err := (&http.Client{Transport: transport}).Get("https://" + listener.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(response.Body)
		response.Body.Close()
		if want := map[bool]string{true: "HTTP/2.0", false: "HTTP/1.1"}[h2]; string(body) != want {
			t.Errorf("served %s, want %s", body, want)
		}
	}

	// net/http answers this one itself, past the limit on open requests, unless told not to.
	peer, err := tls.Dial("tcp", listener.Addr().String(), &tls.Config{InsecureSkipVerify: true})
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()
	_, _ = io.WriteString(peer, "OPTIONS * HTTP/1.1\r\nHost: box\r\nConnection: close\r\n\r\n")
	if answer, _ := io.ReadAll(peer); !strings.HasSuffix(string(answer), "HTTP/1.1") {
		t.Errorf("OPTIONS * did not reach the handler: %q", answer)
	}

	// Requests that HTTP/2 itself refuses never reach that limit: only this one, for each connection, bounds them.
	peer, err = tls.Dial("tcp", listener.Addr().String(), &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"h2"}})
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()
	_, _ = io.WriteString(peer, http2.ClientPreface)
	frames := http2.NewFramer(peer, peer)
	_ = frames.WriteSettings()
	frame, err := frames.ReadFrame()
	if err != nil {
		t.Fatal(err)
	}
	if n, _ := frame.(*http2.SettingsFrame).Value(http2.SettingMaxConcurrentStreams); n != 50 {
		t.Errorf("%d requests at once on a connection, want 50", n)
	}
}

func writePair(t *testing.T, dir, name, cn string) (certPath, keyPath string) {
	t.Helper()
	ca, err := pki.NewCA(pki.CARequest{CommonName: cn, KeyAlgorithm: "ecdsa-p256", ValidDays: 1}, nil)
	if err != nil {
		t.Fatal(err)
	}
	certPath, keyPath = filepath.Join(dir, name+".crt"), filepath.Join(dir, name+".key")
	if os.WriteFile(certPath, ca.CertPEM, 0o600) != nil || os.WriteFile(keyPath, []byte(ca.KeyPEM), 0o600) != nil {
		t.Fatal("write pair")
	}
	return certPath, keyPath
}

// The override pair is served once it exists, a reload that fails keeps the pair being served, and a reload never
// drops a connection already open.
func TestCertificateReloadKeepsConnections(t *testing.T) {
	dir := t.TempDir()
	bootCert, bootKey := writePair(t, dir, "boot", "bootstrap")
	served := &certificate{config: Config{TLSCertificate: bootCert, TLSKey: bootKey,
		TLSCertificateOverride: filepath.Join(dir, "tls.crt"), TLSKeyOverride: filepath.Join(dir, "tls.key")}}
	if err := served.load(); err != nil {
		t.Fatal(err)
	}
	subject := func() string {
		c, _ := served.get(nil)
		leaf, _ := x509.ParseCertificate(c.Certificate[0])
		return leaf.Subject.CommonName
	}
	if subject() != "bootstrap" {
		t.Fatalf("without an override serves %q", subject())
	}
	server := newServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, "ok") }), served.get)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = server.Serve(tls.NewListener(listener, server.TLSConfig)) }()
	defer server.Close()
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}}
	peer := func() string {
		response, err := client.Get("https://" + listener.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer response.Body.Close()
		_, _ = io.ReadAll(response.Body)
		return response.TLS.PeerCertificates[0].Subject.CommonName
	}
	if peer() != "bootstrap" {
		t.Fatal("first connection not on the bootstrap certificate")
	}
	writePair(t, dir, "tls", "managed")
	if err := served.load(); err != nil || subject() != "managed" {
		t.Fatalf("override not loaded: %v %q", err, subject())
	}
	// The kept-alive connection still answers, with the certificate it was opened with.
	if got := peer(); got != "bootstrap" {
		t.Fatalf("open connection now presents %q", got)
	}
	client.CloseIdleConnections()
	if got := peer(); got != "managed" {
		t.Fatalf("new connection presents %q", got)
	}
	if err := os.WriteFile(filepath.Join(dir, "tls.key"), []byte("broken"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := served.load(); err == nil || subject() != "managed" {
		t.Fatalf("broken override replaced the served pair: %v %q", err, subject())
	}
	_ = os.Remove(filepath.Join(dir, "tls.crt"))
	_ = os.Remove(filepath.Join(dir, "tls.key"))
	if err := served.load(); err != nil || subject() != "bootstrap" {
		t.Fatalf("removed override: %v %q", err, subject())
	}
}

// remoteConn is a connection in memory from another machine.
type remoteConn struct{ net.Conn }

func (remoteConn) LocalAddr() net.Addr  { return &net.TCPAddr{IP: net.IPv4(192, 0, 2, 254), Port: 443} }
func (remoteConn) RemoteAddr() net.Addr { return &net.TCPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 50000} }

// Before anyone signs in, one client gets its share of the connections, over all listeners: the next is closed at once.
func TestOneClientsConnectionsAreLimited(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		first, second := newMemListener(), newMemListener()
		server := newServer(http.NotFoundHandler(), nil)
		done := serveAll(server, []net.Listener{first, second})
		defer func() { _ = server.Close(); <-done; <-done }()
		deadline := time.Now().Add(time.Second) // an accepted one waits 5 s for its handshake
		open := func(l *memListener) net.Conn {
			client, server := net.Pipe()
			_ = client.SetReadDeadline(deadline)
			l.conns <- remoteConn{server}
			return client
		}
		var clients []net.Conn
		for range 128 {
			clients = append(clients, open(first))
		}
		synctest.Wait() // the first listener has counted them all
		for i, client := range append(clients, open(second)) {
			defer client.Close()
			if _, err := client.Read(make([]byte, 1)); (err == io.EOF) != (i == 128) {
				t.Fatalf("connection %d: %v, want only the last closed", i, err)
			}
		}
	})
}

// A connection carries many requests at once over HTTP/2, so those of one client are limited too, before it signs in.
func TestOneClientsRequestsAreLimited(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		previous, end := dialBackend, make(chan struct{})
		defer func() { close(end); synctest.Wait(); dialBackend = previous }()
		dialBackend = func(context.Context, string) (net.Conn, error) { <-end; return nil, net.ErrClosed }
		assets := t.TempDir()
		if err := os.WriteFile(filepath.Join(assets, "index.html"), nil, 0o600); err != nil {
			t.Fatal(err)
		}
		h, err := newHandler("/unused", assets, nil, map[string]struct{}{"box": {}}, context.Background())
		if err != nil {
			t.Fatal(err)
		}
		cut := 0
		ask := func() {
			defer func() {
				if recover() == http.ErrAbortHandler {
					cut++
				}
			}()
			h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "https://box/api/v1/session", nil))
		}
		for range 256 {
			go ask()
		}
		synctest.Wait()
		if cut != 0 {
			t.Fatalf("%d of 256 requests cut off", cut)
		}
		if ask(); cut != 1 {
			t.Fatal("one request too many was not cut off")
		}
	})
}

// An unfinished request holds no connection to the engine: with many of them open, another client's is answered.
func TestUnfinishedRequestsHoldNoEngineConnection(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		engineListener := newMemListener()
		previous := dialBackend
		dialBackend = func(ctx context.Context, _ string) (net.Conn, error) { return engineListener.dial(ctx) }
		backend := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/api/v1/refused" {
				_ = http.NewResponseController(w).EnableFullDuplex() // as the engine does
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			body, err := io.ReadAll(r.Body)
			_, _ = fmt.Fprintf(w, "%d bytes, %v%s", len(body), err, r.Header.Get("Expect"))
		})}
		go func() { _ = backend.Serve(engineListener) }()
		end := make(chan struct{})
		defer func() {
			close(end)
			synctest.Wait()
			_ = backend.Close()
			time.Sleep(time.Second) // on the bubble's clock: net/http waits half of it before it closes a connection
			dialBackend = previous
		}()
		h := newProxy("/unused")
		ask := func(path string, body io.Reader, length int64) *httptest.ResponseRecorder {
			r := httptest.NewRequest(http.MethodPost, "https://box/api/v1/"+path, body)
			r.ContentLength = length
			r.Header.Set("Expect", "100-continue") // answered here, and not once more by the engine
			w := httptest.NewRecorder()
			go h.ServeHTTP(w, r)
			return w
		}
		for range 100 { // more than the connections to the engine
			ask("session", io.MultiReader(strings.NewReader(strings.Repeat("x", engine.MaxLogoutBody)), waitReader(end)), engine.MaxLogoutBody+1)
			ask("refused", io.MultiReader(strings.NewReader(strings.Repeat("x", 2*bodyStart)), waitReader(end)), 100_000)
		}
		time.Sleep(time.Second) // on the bubble's clock: net/http closes a connection with an unfinished request after half of it
		for _, size := range []int{0, 10, 100_000} {
			w := ask("session", strings.NewReader(strings.Repeat("x", size)), int64(size))
			synctest.Wait()
			if want := fmt.Sprintf("%d bytes, <nil>", size); w.Body.String() != want {
				t.Errorf("%q, want %q", w.Body, want)
			}
		}
	})
}

// A request leaves nothing on its connection to the engine that the next one would meet: no trailer, and no connection
// that the engine closes because it refused the request with much of the body unread.
func TestRequestsLeaveTheirEngineConnectionClean(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		engineListener := newMemListener()
		previous := dialBackend
		dialBackend = func(ctx context.Context, _ string) (net.Conn, error) { return engineListener.dial(ctx) }
		backend := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			n, err := io.Copy(io.Discard, r.Body)
			_, _ = fmt.Fprintf(w, "%d %v, trailer %d, last %v", n, err, len(r.Trailer), r.Close)
		})}
		go func() { _ = backend.Serve(engineListener) }()
		defer func() {
			_ = backend.Close()
			synctest.Wait()
			dialBackend = previous
		}()
		h := newProxy("/unused")
		ask := func(body io.Reader) *httptest.ResponseRecorder {
			r := httptest.NewRequest(http.MethodPost, "https://box/api/v1/session", body)
			r.ContentLength, r.Trailer = -1, http.Header{"X-Long": {strings.Repeat("x", 8000)}}
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			return w
		}
		for size, want := range map[int]string{
			10:            "10 <nil>, trailer 0, last false",
			bodyStart - 1: fmt.Sprintf("%d <nil>, trailer 0, last false", bodyStart-1),
			100_000:       "100000 <nil>, trailer 0, last false",
		} {
			if w := ask(strings.NewReader(strings.Repeat("x", size))); w.Body.String() != want {
				t.Errorf("%q, want %q", w.Body, want)
			}
		}
		cut := make(waitReader)
		close(cut)
		if w := ask(io.MultiReader(strings.NewReader("x"), cut)); w.Code != http.StatusBadRequest {
			t.Errorf("a body cut short: %d %s", w.Code, w.Body)
		}
	})
}

// The largest restore that the engine takes arrives whole, and one byte more is refused as too large.
func TestLargestRestoreReachesTheEngine(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		engineListener := newMemListener()
		previous := dialBackend
		dialBackend = func(ctx context.Context, _ string) (net.Conn, error) { return engineListener.dial(ctx) }
		var asked atomic.Int32
		backend := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			asked.Add(1)
			n, err := io.Copy(io.Discard, r.Body)
			_, _ = fmt.Fprintf(w, "%d %v", n, err)
		})}
		go func() { _ = backend.Serve(engineListener) }()
		defer func() {
			_ = backend.Close()
			time.Sleep(time.Second) // on the bubble's clock: net/http waits half of it before it closes a connection
			dialBackend = previous
		}()
		h := newProxy("/unused")
		for _, declared := range []bool{true, false} {
			ask := func(size int64) *httptest.ResponseRecorder {
				r := httptest.NewRequest(http.MethodPost, "https://box/api/v1/restores/preview", io.LimitReader(endless{}, size))
				r.ContentLength = -1
				if declared {
					r.ContentLength = size
				}
				w := httptest.NewRecorder()
				h.ServeHTTP(w, r)
				return w
			}
			if w := ask(engine.MaxRestoreBody); w.Code != http.StatusOK || w.Body.String() != fmt.Sprintf("%d <nil>", engine.MaxRestoreBody) {
				t.Errorf("the largest, length declared %v: %d %s", declared, w.Code, w.Body)
			}
			if w := ask(engine.MaxRestoreBody + 1); w.Code != http.StatusRequestEntityTooLarge || !strings.Contains(w.Body.String(), "REQUEST_TOO_LARGE") {
				t.Errorf("one byte more, length declared %v: %d %s", declared, w.Code, w.Body)
			}
			if declared && asked.Load() != 1 {
				t.Error("a request whose length says that it is too large reached the engine")
			}
		}
	})
}

type endless struct{}

func (endless) Read(p []byte) (int, error) { return len(p), nil }

// waitReader has nothing to read until it is closed, and then fails.
type waitReader chan struct{}

func (r waitReader) Read([]byte) (int, error) { <-r; return 0, io.ErrUnexpectedEOF }
