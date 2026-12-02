package metrics

import (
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
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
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
	for _, value := range []string{"Bearer tok", "Bearer   tok"} {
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

const addonsLine = "/addons/SLUG/metrics[/NAME]  a running add-on's metrics, its default one without NAME\n" +
	"/addons/metrics  every add-on's CPU, memory, I/O, pressure, task and network figures\n"

func TestMethodsPathsAndIndex(t *testing.T) {
	h := Handler(Config{Auth: Auth{Method: "none"}}, "", addonStub{}, quiet)
	w := get(t, h, "GET", "/", nil)
	if w.Code != 200 || w.Body.String() != "Andaru metrics\n"+addonsLine || !strings.HasPrefix(w.Header().Get("Content-Type"), "text/plain") {
		t.Fatalf("index without node metrics: %d %q", w.Code, w.Body)
	}
	if w := get(t, h, "HEAD", "/", nil); w.Code != 200 {
		t.Fatalf("HEAD /: %d", w.Code)
	}
	if w := get(t, h, "POST", "/", nil); w.Code != 405 || w.Header().Get("Allow") != "GET, HEAD" {
		t.Fatalf("POST /: %d %q", w.Code, w.Header())
	}
	for _, path := range []string{"/metrics", "/nothing", "/addons"} {
		if w := get(t, h, "GET", path, nil); w.Code != 404 {
			t.Fatalf("%s: %d", path, w.Code)
		}
	}
	h = Handler(Config{NodeExporter: true, Auth: Auth{Method: "none"}}, "", addonStub{}, quiet)
	if w := get(t, h, "GET", "/", nil); w.Body.String() != "Andaru metrics\n/metrics  the host's metrics, from node_exporter\n"+addonsLine {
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
	w := get(t, h, "GET", "/metrics?collect[]=cpu", header)
	if w.Code != 203 || w.Body.String() != "node_load1 0.5\n" || w.Header().Get("Content-Type") != "text/plain; version=0.0.4" {
		t.Fatalf("proxied: %d %q %q", w.Code, w.Body, w.Header())
	}
	if seen.URL.Path != "/metrics" || seen.URL.RawQuery != "collect[]=cpu" || seen.Header.Get("Authorization") != "" || seen.Header.Get("Cookie") != "" {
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
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	config := Config{TLS: true, Certificate: &pair, Auth: Auth{Method: "none"}}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- serve(ctx, listener, config, Handler(config, "", addonStub{}, quiet)) }()
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(certPEM)
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{
		RootCAs: roots, ServerName: "metrics.test",
		// The test certificate's fixed validity, not the real clock.
		Time: func() time.Time { return time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC) },
	}}}
	resp, err := client.Get("https://" + listener.Addr().String() + "/")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	client.CloseIdleConnections()
	if resp.StatusCode != 200 || string(body) != "Andaru metrics\n"+addonsLine || resp.TLS == nil {
		t.Fatalf("%d %q", resp.StatusCode, body)
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatalf("serve after cancel: %v", err)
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
