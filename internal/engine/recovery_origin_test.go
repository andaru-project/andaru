package engine

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/andaru-project/andaru/internal/generation"
)

// While andaru-web listens on a recovery segment, its origin is trusted beside the configured ones, and only then.
func TestRecoveryOriginTrustedOnlyInRecovery(t *testing.T) {
	root := t.TempDir()
	old := systemRoot
	systemRoot = root
	t.Cleanup(func() { systemRoot = old })
	h := &webAPI{origins: map[string]struct{}{"https://192.168.1.1:8443": {}}}
	trusted := func(origin string) bool {
		r := httptest.NewRequest(http.MethodPost, "/api/v1/session", nil)
		r.Header.Set("Origin", origin)
		return h.requireOrigin(httptest.NewRecorder(), r)
	}
	if !trusted("https://192.168.1.1:8443") || trusted("https://192.168.2.1:8443") || isRuntimeHost("") {
		t.Fatal("recovery origin trusted outside recovery")
	}
	path := filepath.Join(root, generation.RecoveryEnv)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("# recovery\nANDARU_WEB_LISTEN=192.168.2.1:8443\nANDARU_WEB_ARGS=--listen 192.168.2.1:8443 --origin https://192.168.2.1:8443\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if !trusted("https://192.168.2.1:8443") || trusted("https://192.168.3.1:8443") || trusted("http://192.168.2.1:8443") ||
		!isRuntimeHost("192.168.2.1:8443") || isRuntimeHost("") {
		t.Fatal("recovery origin not trusted in recovery")
	}
	if misdirected(h, "192.168.2.1:8443") || !misdirected(h, "192.168.3.1:8443") || !misdirected(h, "") {
		t.Fatal("recovery host not trusted in recovery")
	}
	// An andaru-web whose restart for recovery failed may still have started on the file: it is trusted there.
	if err := os.WriteFile(path+".pending", nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if !trusted("https://192.168.2.1:8443") || misdirected(h, "192.168.2.1:8443") {
		t.Fatal("recovery origin not trusted while its restart is pending")
	}
	// Recovery ended, and andaru-web's restart for it failed: it still listens on the recovery address, trusted until
	// it was restarted.
	if err := os.Rename(path, path+".pending"); err != nil {
		t.Fatal(err)
	}
	if !trusted("https://192.168.2.1:8443") || misdirected(h, "192.168.2.1:8443") {
		t.Fatal("recovery origin not trusted while andaru-web still listens there")
	}
	if err := os.Remove(path + ".pending"); err != nil {
		t.Fatal(err)
	}
	if !misdirected(h, "192.168.2.1:8443") || !misdirected(h, "") {
		t.Fatal("recovery host trusted outside recovery")
	}
}

// misdirected says whether the engine refuses a web request for host with INVALID_HOST.
func misdirected(h *webAPI, host string) bool {
	r := httptest.NewRequest(http.MethodGet, "/api/v1/status/links", nil)
	r.Host = host
	r.Header.Set(WebSourceHeader, "192.0.2.20")
	// Both credentials: past the Host check, the engine refuses them before it reads any store.
	r.Header.Set("Authorization", "Bearer a.b")
	r.AddCookie(&http.Cookie{Name: webSessionCookie, Value: "session.secret"})
	r = r.WithContext(context.WithValue(r.Context(), peerKey{}, peerIdentity{uid: 123, verified: true, web: true}))
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w.Code == http.StatusMisdirectedRequest
}

// The management zones' addresses, which the address sync has andaru-web listen on, are trusted while it does.
func TestZoneOriginTrusted(t *testing.T) {
	root := t.TempDir()
	old := systemRoot
	systemRoot = root
	t.Cleanup(func() { systemRoot = old })
	h := &webAPI{origins: map[string]struct{}{"https://192.168.1.1:8443": {}}}
	trusted := func(origin string) bool {
		r := httptest.NewRequest(http.MethodPost, "/api/v1/session", nil)
		r.Header.Set("Origin", origin)
		return h.requireOrigin(httptest.NewRecorder(), r)
	}
	if trusted("https://100.64.0.1:8443") || !misdirected(h, "100.64.0.1:8443") {
		t.Fatal("zone origin trusted without the zone file")
	}
	path := filepath.Join(root, generation.ZoneEnv)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("ANDARU_WEB_ZONE_ARGS=--listen 100.64.0.1:8443 --origin https://100.64.0.1:8443 --listen [fd7a:115c:a1e0::1]:8443 --origin https://[fd7a:115c:a1e0::1]:8443\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if !trusted("https://100.64.0.1:8443") || !trusted("https://[fd7a:115c:a1e0::1]:8443") || trusted("https://100.64.0.2:8443") ||
		misdirected(h, "100.64.0.1:8443") || misdirected(h, "[fd7a:115c:a1e0::1]:8443") || !misdirected(h, "100.64.0.2:8443") {
		t.Fatal("zone origin not trusted from the zone file")
	}
}
