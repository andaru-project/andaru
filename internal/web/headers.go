package web

import (
	"net/http"
	"path"
)

const (
	appCSP = "default-src 'self'; base-uri 'none'; object-src 'none'; frame-ancestors 'none'; form-action 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'"
	// Add-on icons are SVG documents that may use inline styles. Browsers enforce every CSP a response
	// carries, so the app policy here would block them; the icon gets the engine's sandboxed policy instead.
	addonIconCSP = "default-src 'none'; style-src 'unsafe-inline'; sandbox"
)

func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		header := w.Header()
		csp := appCSP
		if ok, _ := path.Match("/api/v1/addons/*/icon.svg", r.URL.Path); ok {
			csp = addonIconCSP
		}
		header.Set("Content-Security-Policy", csp)
		header.Set("Strict-Transport-Security", "max-age=31536000")
		header.Set("X-Content-Type-Options", "nosniff")
		header.Set("X-Frame-Options", "DENY")
		header.Set("Referrer-Policy", "no-referrer")
		header.Set("Permissions-Policy", "camera=(), geolocation=(), microphone=()")
		header.Set("Cross-Origin-Opener-Policy", "same-origin")
		header.Set("Cross-Origin-Resource-Policy", "same-origin")
		next.ServeHTTP(w, r)
	})
}

func writePublicError(w http.ResponseWriter, status int, code, message string) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_, _ = w.Write([]byte(`{"error":{"code":"` + code + `","message":"` + message + `","details":[]}}` + "\n"))
}
