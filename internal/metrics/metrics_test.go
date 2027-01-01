package metrics

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"testing/synctest"
	"time"
)

func digest(secret string) string {
	sum := sha256.Sum256([]byte(secret))
	return hex.EncodeToString(sum[:])
}

var quiet = slog.New(slog.DiscardHandler)

func TestParseConfig(t *testing.T) {
	d := digest("pw")
	for _, row := range []struct {
		json string
		ok   bool
	}{
		{`{"port":9100,"tls":true,"nodeExporter":true,"auth":{"method":"basic","username":"prom","digest":"` + d + `"}}`, true},
		{`{"port":9100,"auth":{"method":"bearer","digest":"` + d + `"}}`, true},
		{`{"port":9100,"auth":{"method":"none"}}`, true},
		{`{"port":9100,"auth":{"method":"none"},"extra":1}`, false},
		{`{"port":9100,"auth":{"method":"none","extra":1}}`, false},
		{`{"port":9100,"auth":{"method":"none"}} {}`, false},
		{`{"port":0,"auth":{"method":"none"}}`, false},
		{`{"port":65536,"auth":{"method":"none"}}`, false},
		{`{"port":9100,"auth":{"method":"digest"}}`, false},
		{`{"port":9100,"auth":{}}`, false},
		{`{"port":9100,"auth":{"method":"basic","digest":"` + d + `"}}`, false},
		{`{"port":9100,"auth":{"method":"basic","username":"prom"}}`, false},
		{`{"port":9100,"auth":{"method":"basic","username":"prom","digest":"` + d[2:] + `"}}`, false},
		{`{"port":9100,"auth":{"method":"basic","username":"prom","digest":"` + strings.ToUpper(d) + `"}}`, false},
		{`{"port":9100,"auth":{"method":"bearer","username":"prom","digest":"` + d + `"}}`, false},
		{`{"port":9100,"auth":{"method":"bearer"}}`, false},
		{`{"port":9100,"auth":{"method":"none","username":"prom"}}`, false},
		{`{"port":9100,"auth":{"method":"none","digest":"` + d + `"}}`, false},
	} {
		if _, err := parseConfig([]byte(row.json)); (err == nil) != row.ok {
			t.Errorf("%s: err=%v, want ok=%v", row.json, err, row.ok)
		}
	}
}

func TestLoadConfigNeedsTheCertificateForTLS(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, configFile, `{"port":9100,"tls":true,"auth":{"method":"none"}}`)
	if _, err := LoadConfig(dir); err == nil {
		t.Fatal("TLS without certificate files loaded")
	}
	certPEM, keyPEM := selfSigned(t)
	write(t, dir, certificateFile, string(certPEM))
	write(t, dir, keyFile, string(keyPEM))
	config, err := LoadConfig(dir)
	if err != nil || config.Certificate == nil || config.Port != 9100 {
		t.Fatalf("config=%+v err=%v", config, err)
	}
}

func write(t *testing.T, dir, name, content string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func get(t *testing.T, h http.Handler, method, target string, header http.Header) *httptest.ResponseRecorder {
	t.Helper()
	r := httptest.NewRequest(method, target, nil)
	for k, v := range header {
		r.Header[k] = v
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func basic(user, password string) http.Header {
	r := httptest.NewRequest("GET", "/", nil)
	r.SetBasicAuth(user, password)
	return r.Header
}

func TestBasicAuth(t *testing.T) {
	h := Handler(Config{Auth: Auth{Method: "basic", Username: "prom", Digest: digest("pw")}}, "", addonStub{}, quiet)
	if w := get(t, h, "GET", "/", basic("prom", "pw")); w.Code != 200 {
		t.Fatalf("right credential: %d", w.Code)
	}
	// The saved password was trimmed when it was written, so a scraper's copy with the line break of a file still fits.
	if w := get(t, h, "GET", "/", basic("prom", "pw\n")); w.Code != 200 {
		t.Fatalf("right credential with a line break: %d", w.Code)
	}
	if w := get(t, Handler(Config{Auth: Auth{Method: "basic", Username: "prom", Digest: digest("")}}, "", addonStub{}, quiet), "GET", "/", basic("prom", " ")); w.Code != 401 {
		t.Fatalf("an empty password: %d", w.Code)
	}
	var bodies []string
	for _, header := range []http.Header{basic("other", "pw"), basic("prom", "bad"), nil, {"Authorization": {"Bearer pw"}}} {
		w := get(t, h, "GET", "/", header)
		if w.Code != 401 || w.Header().Get("WWW-Authenticate") != `Basic realm="Andaru metrics"` {
			t.Fatalf("%v: %d %q", header, w.Code, w.Header())
		}
		bodies = append(bodies, w.Body.String())
	}
	if bodies[0] != bodies[1] {
		t.Fatalf("wrong user and wrong password answer differently: %q %q", bodies[0], bodies[1])
	}
}

func TestBearerAuth(t *testing.T) {
	h := Handler(Config{Auth: Auth{Method: "bearer", Digest: digest("tok")}}, "", addonStub{}, quiet)
	for _, value := range []string{"Bearer tok", "Bearer   tok "} {
		if w := get(t, h, "GET", "/", http.Header{"Authorization": {value}}); w.Code != 200 {
			t.Fatalf("%q: %d", value, w.Code)
		}
	}
	for _, header := range []http.Header{{"Authorization": {"Bearer bad"}}, {"Authorization": {"Token tok"}}, {"Authorization": {"Bearer"}}, nil, basic("tok", "tok")} {
		w := get(t, h, "GET", "/", header)
		if w.Code != 401 || w.Header().Get("WWW-Authenticate") != `Bearer realm="Andaru metrics"` {
			t.Fatalf("%v: %d %q", header, w.Code, w.Header())
		}
	}
}

// A blank token, which could be saved once, lets nobody in.
func TestEmptyBearerToken(t *testing.T) {
	h := Handler(Config{Auth: Auth{Method: "bearer", Digest: digest("")}}, "", addonStub{}, quiet)
	if w := get(t, h, "GET", "/", http.Header{"Authorization": {"Bearer "}}); w.Code != 401 {
		t.Fatalf("an empty token: %d", w.Code)
	}
}

// lineWriter has what a log writes, a line each.
type lineWriter chan string

func (w lineWriter) Write(line []byte) (int, error) { w <- string(line); return len(line), nil }

// A wrong credential is logged with the client's address, at most once a minute, and the next line counts those between.
// What was sent is never logged.
func TestWrongCredentialsAreLogged(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		lines := make(lineWriter, 10)
		log := slog.New(slog.NewTextHandler(lines, nil))
		h := Handler(Config{Auth: Auth{Method: "basic", Username: "prom", Digest: digest("pw")}}, "", addonStub{}, log)
		logged := func(when string, want ...string) {
			t.Helper()
			synctest.Wait()
			var got []string
			for len(lines) > 0 {
				got = append(got, strings.TrimSpace(<-lines))
			}
			if len(got) != len(want) {
				t.Fatalf("%s: logged %q, want %q", when, got, want)
			}
			for i := range want {
				if !strings.Contains(got[i], "level=WARN") || !strings.HasSuffix(got[i], want[i]) {
					t.Errorf("%s: logged %q, want %q", when, got[i], want[i])
				}
			}
		}
		line := `msg="andaru-metrics: refused a wrong credential" client=%s unlogged_before=%d`

		get(t, h, "GET", "/", nil) // a browser's first request
		get(t, h, "GET", "/", basic("prom", "pw"))
		logged("no wrong credential")
		var asked sync.WaitGroup
		for range 5 {
			asked.Go(func() { get(t, h, "GET", "/", basic("typed-here", "guess")) })
		}
		asked.Wait()
		logged("the first of 5", fmt.Sprintf(line, "192.0.2.1", 0))
		time.Sleep(time.Minute - 1)
		get(t, h, "GET", "/", basic("prom", "guess"))
		logged("within the minute")
		time.Sleep(1)
		logged("after the minute, without a request")
		other := httptest.NewRequest("GET", "/", nil)
		other.RemoteAddr = "[2001:db8::2]:50000"
		other.Header.Set("Authorization", "Bearer guess")
		h.ServeHTTP(httptest.NewRecorder(), other)
		logged("after the minute", fmt.Sprintf(line, "2001:db8::2", 5))
		time.Sleep(time.Minute)
		get(t, h, "GET", "/", basic("prom", "guess"))
		logged("after a quiet minute", fmt.Sprintf(line, "192.0.2.1", 0))
	})
}

const addonsLine = "/addons/SLUG/metrics[/NAME]  a running add-on's metrics, its default one without NAME\n" +
	"/addons/metrics  every add-on's CPU, memory, I/O, pressure, task and network figures\n"

func TestMethodsPathsAndIndex(t *testing.T) {
	h := Handler(Config{Auth: Auth{Method: "none"}}, "", addonStub{}, quiet)
	w := get(t, h, "GET", "/", nil)
	if w.Code != 200 || w.Body.String() != "Andaru metrics\n/metrics  pfBlockerNG's metrics\n"+addonsLine || !strings.HasPrefix(w.Header().Get("Content-Type"), "text/plain") {
		t.Fatalf("index without node metrics: %d %q", w.Code, w.Body)
	}
	if w := get(t, h, "HEAD", "/", nil); w.Code != 200 {
		t.Fatalf("HEAD /: %d", w.Code)
	}
	if w := get(t, h, "POST", "/", nil); w.Code != 405 || w.Header().Get("Allow") != "GET, HEAD" {
		t.Fatalf("POST /: %d %q", w.Code, w.Header())
	}
	for _, path := range []string{"/nothing", "/addons"} {
		if w := get(t, h, "GET", path, nil); w.Code != 404 {
			t.Fatalf("%s: %d", path, w.Code)
		}
	}
	h = Handler(Config{NodeExporter: true, Auth: Auth{Method: "none"}}, "", addonStub{}, quiet)
	if w := get(t, h, "GET", "/", nil); w.Body.String() != "Andaru metrics\n/metrics  the host's metrics, from node_exporter, and pfBlockerNG's\n"+addonsLine {
		t.Fatalf("index with node metrics: %q", w.Body)
	}
	if w := get(t, h, "DELETE", "/metrics", nil); w.Code != 405 || w.Header().Get("Allow") != "GET, HEAD" {
		t.Fatalf("DELETE /metrics: %d %q", w.Code, w.Header())
	}
}

func TestNodeMetricsAreProxied(t *testing.T) {
	var seen *http.Request
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen = r
		w.Header().Set("Content-Type", "text/plain; version=0.0.4")
		w.WriteHeader(203)
		_, _ = io.WriteString(w, "node_load1 0.5\n")
	}))
	defer upstream.Close()
	h := Handler(Config{NodeExporter: true, Auth: Auth{Method: "basic", Username: "prom", Digest: digest("pw")}}, upstream.Listener.Addr().String(), addonStub{}, quiet)
	header := basic("prom", "pw")
	header.Set("Cookie", "a=b")
	header.Set("Connection", "Upgrade")
	header.Set("Upgrade", "websocket")
	w := get(t, h, "GET", "/metrics?collect[]=cpu", header)
	if w.Code != 203 || w.Body.String() != "node_load1 0.5\n" || w.Header().Get("Content-Type") != "text/plain; version=0.0.4" {
		t.Fatalf("proxied: %d %q %q", w.Code, w.Body, w.Header())
	}
	if seen.URL.Path != "/metrics" || seen.URL.RawQuery != "collect[]=cpu" || seen.Header.Get("Authorization") != "" || seen.Header.Get("Cookie") != "" || seen.Header.Get("Upgrade") != "" {
		t.Fatalf("upstream saw %s %q", seen.URL, seen.Header)
	}
}

func TestNodeExporterDownIs502(t *testing.T) {
	closed, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := closed.Addr().String()
	closed.Close()
	h := Handler(Config{NodeExporter: true, Auth: Auth{Method: "none"}}, address, addonStub{}, quiet)
	if w := get(t, h, "GET", "/metrics", nil); w.Code != 502 || w.Body.String() != "node_exporter did not answer\n" {
		t.Fatalf("%d %q", w.Code, w.Body)
	}
}

func TestServeTLS(t *testing.T) {
	certPEM, keyPEM := selfSigned(t)
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	config := Config{Port: heldPort(t), TLS: true, Certificate: &pair, Auth: Auth{Method: "none"}}
	s := serveLooks(t, config, quiet)
	s.look(loopback(2), nil)
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(certPEM)
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{
		RootCAs: roots, ServerName: "metrics.test",
		// The test certificate's fixed validity, not the real clock.
		Time: func() time.Time { return time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC) },
	}}}
	resp, err := client.Get("https://" + netip.AddrPortFrom(loopback(2)[0], uint16(config.Port)).String() + "/")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	client.CloseIdleConnections()
	if resp.StatusCode != 200 || string(body) != "Andaru metrics\n/metrics  pfBlockerNG's metrics\n"+addonsLine || resp.TLS == nil {
		t.Fatalf("%d %q", resp.StatusCode, body)
	}
	s.stop()
}

// loopback are the addresses 127.0.0.last, which Linux takes without one on an interface.
func loopback(last ...byte) []netip.Addr {
	var out []netip.Addr
	for _, b := range last {
		out = append(out, netip.AddrFrom4([4]byte{127, 0, 0, b}))
	}
	return out
}

// heldPort is a TCP port of 127.0.0.2 and up for the whole test: held on 127.0.0.9, no process gets it for every address.
func heldPort(t *testing.T) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.9:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	return l.Addr().(*net.TCPAddr).Port
}

type lookedAt struct {
	addresses []netip.Addr
	err       error
}

// served is a running serve whose looks the test gives.
type served struct {
	t     *testing.T
	tick  chan time.Time
	looks chan lookedAt
	done  chan error
	end   context.CancelFunc
}

// serveLooks runs serve, which first waits for what a first look finds.
func serveLooks(t *testing.T, config Config, log *slog.Logger) *served {
	ctx, cancel := context.WithCancel(t.Context())
	s := &served{t, make(chan time.Time), make(chan lookedAt), make(chan error, 1), cancel}
	go func() {
		s.done <- serve(ctx, config, func() ([]netip.Addr, error) {
			select {
			case l := <-s.looks:
				return l.addresses, l.err
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}, s.tick, Handler(config, "", addonStub{}, quiet), log)
	}()
	return s
}

// look gives serve what the look it waits for finds, and returns once it has acted on it: it takes the next tick then,
// and waits for the next look.
func (s *served) look(addresses []netip.Addr, err error) {
	s.t.Helper()
	select {
	case s.looks <- lookedAt{addresses, err}:
	case err := <-s.done:
		s.t.Fatalf("serve ended: %v", err)
	}
	select {
	case s.tick <- time.Time{}:
	case err := <-s.done:
		s.t.Fatalf("serve ended: %v", err)
	}
}

// stop ends serve, which then finds nothing new at the look it waits for.
func (s *served) stop() {
	s.t.Helper()
	s.end()
	if err := <-s.done; err != nil {
		s.t.Fatalf("serve after cancel: %v", err)
	}
}

// answers fails unless something listens at port of a exactly if want.
func answers(t *testing.T, when string, a netip.Addr, port int, want bool) {
	t.Helper()
	c, err := net.Dial("tcp", netip.AddrPortFrom(a, uint16(port)).String())
	if err == nil {
		c.Close()
	}
	if (err == nil) != want {
		t.Fatalf("%s: %s answers %v, want %v", when, a, err == nil, want)
	}
}

// The listener answers only on the addresses it is given, follows them at each look, goes on without one this box does
// not hold, and keeps the connections of an address that goes.
func TestServeFollowsItsAddresses(t *testing.T) {
	config := Config{Port: heldPort(t), Auth: Auth{Method: "none"}}
	s := serveLooks(t, config, quiet)
	s.look(append(loopback(2), netip.MustParseAddr("192.0.2.1")), nil)
	answers(t, "started", loopback(2)[0], config.Port, true)
	answers(t, "started", loopback(3)[0], config.Port, false)
	kept, err := net.Dial("tcp", netip.AddrPortFrom(loopback(2)[0], uint16(config.Port)).String())
	if err != nil {
		t.Fatal(err)
	}
	defer kept.Close()
	from := bufio.NewReader(kept)
	ask := func() {
		t.Helper()
		if _, err := io.WriteString(kept, "GET / HTTP/1.1\r\nHost: x\r\n\r\n"); err != nil {
			t.Fatal(err)
		}
		response, err := http.ReadResponse(from, nil)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := io.Copy(io.Discard, response.Body); err != nil || response.StatusCode != http.StatusOK {
			t.Fatalf("the open connection: %s, %v", response.Status, err)
		}
	}
	ask() // answered, so surely accepted before its address goes
	s.look(loopback(3), nil)
	answers(t, "moved", loopback(2)[0], config.Port, false)
	answers(t, "moved", loopback(3)[0], config.Port, true)
	// A later listener speaks plain HTTP too, as the first.
	response, err := http.Get("http://" + netip.AddrPortFrom(loopback(3)[0], uint16(config.Port)).String() + "/")
	if err != nil || response.StatusCode != http.StatusOK {
		t.Fatalf("moved: %v, %v", response, err)
	}
	response.Body.Close()
	ask()
	s.stop()
}

// Once it runs, neither addresses that cannot be read nor a port taken on one of them end the listener: it keeps what
// is open, says so once, and tries again.
func TestServeGoesOnAfterAFault(t *testing.T) {
	config := Config{Port: heldPort(t), Auth: Auth{Method: "none"}}
	other, err := net.Listen("tcp", netip.AddrPortFrom(loopback(3)[0], uint16(config.Port)).String())
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	var log bytes.Buffer // read only while serve waits for a look
	s := serveLooks(t, config, slog.New(slog.NewTextHandler(&log, &slog.HandlerOptions{Level: slog.LevelError})))
	s.look(loopback(2), nil)
	for range 2 {
		s.look(nil, errors.New("no netlink"))
	}
	answers(t, "unreadable", loopback(2)[0], config.Port, true)
	for range 2 {
		s.look(loopback(2, 3), nil)
	}
	answers(t, "port taken", loopback(2)[0], config.Port, true)
	if n := strings.Count(log.String(), "\n"); n != 2 {
		t.Fatalf("%d faults logged, want each once:\n%s", n, log.String())
	}
	other.Close()
	answers(t, "port free", loopback(3)[0], config.Port, false)
	s.look(loopback(2, 3), nil)
	answers(t, "tried again", loopback(3)[0], config.Port, true)
}

// At its start, addresses that cannot be read end it.
func TestServeEndsWhenItsFirstLookFails(t *testing.T) {
	fault := errors.New("no netlink")
	if err := serve(t.Context(), Config{}, func() ([]netip.Addr, error) { return nil, fault }, nil, http.NotFoundHandler(), quiet); !errors.Is(err, fault) {
		t.Fatalf("serve = %v", err)
	}
}

// A port another service holds ends the listener, which fails the apply that set it (#605).
func TestServeEndsOnATakenPort(t *testing.T) {
	taken, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer taken.Close()
	config := Config{Port: taken.Addr().(*net.TCPAddr).Port, Auth: Auth{Method: "none"}}
	err = serve(t.Context(), config, func() ([]netip.Addr, error) { return loopback(1), nil }, nil, http.NotFoundHandler(), quiet)
	if !errors.Is(err, syscall.EADDRINUSE) {
		t.Fatalf("serve on a taken port: %v", err)
	}
}

// selfSigned makes a certificate for metrics.test with a fixed validity.
func selfSigned(t *testing.T) (certPEM, keyPEM []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "metrics.test"},
		DNSNames:     []string{"metrics.test"},
		NotBefore:    time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC),
		NotAfter:     time.Date(2036, 1, 1, 0, 0, 0, 0, time.UTC),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
}

// The listener takes the configured addresses and those its interfaces hold, and no other interface's.
func TestListenAddressesAreTheInterfacesOwn(t *testing.T) {
	ifaces, err := net.Interfaces()
	if err != nil {
		t.Fatal(err)
	}
	lo := slices.IndexFunc(ifaces, func(i net.Interface) bool { return i.Flags&net.FlagLoopback != 0 })
	if lo < 0 {
		t.Skip("no loopback interface")
	}
	given, home := netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("127.0.0.1")
	config := Config{Addresses: []netip.Addr{given}, Interfaces: []string{ifaces[lo].Name}}
	if got, err := listenAddresses(config); err != nil || !slices.Contains(got, given) || !slices.Contains(got, home) {
		t.Errorf("on loopback: %v, %v", got, err)
	}
	config.Interfaces = []string{"gone:0"}
	if got, err := listenAddresses(config); err != nil || !slices.Equal(got, config.Addresses) {
		t.Errorf("on an interface that is not there: %v, %v", got, err)
	}
}
