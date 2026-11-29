package web

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/andaru-project/andaru/internal/engine"
)

func TestSecurityHeadersGiveAddonIconsTheirOwnPolicy(t *testing.T) {
	h := securityHeaders(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	for target, want := range map[string]string{
		"/api/v1/addons/tailscale/icon.svg":  engine.AddonIconCSP,
		"/api/v1/addons/tailscale/changelog": appCSP,
		"/api/v1/addons/a/b/icon.svg":        appCSP,
		"/addons/tailscale/icon.svg":         appCSP,
		"/api/v1/addons/tailscale/icon.svgx": appCSP,
	} {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, target, nil))
		if got := rec.Header().Values("Content-Security-Policy"); len(got) != 1 || got[0] != want {
			t.Errorf("%s: CSP %q, want %q", target, got, want)
		}
	}
}
