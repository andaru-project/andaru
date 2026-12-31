package web

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"net/url"
	"time"

	"github.com/andaru-project/andaru/internal/engine"
)

// bodyStart is how much of a request's body arrives before the request gets a connection to the engine, of which there
// are few: more than any body that the engine reads before it knows who asks.
const bodyStart = engine.MaxLogoutBody + 1

type sourceKey struct{}

// dialBackend connects to the engine's socket; a variable only so that tests can connect in memory.
var dialBackend = func(ctx context.Context, socket string) (net.Conn, error) {
	return (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, "unix", socket)
}

func newProxy(backendSocket string) http.Handler {
	transport := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return dialBackend(ctx, backendSocket)
		},
		DisableCompression:    true,
		ForceAttemptHTTP2:     false,
		MaxIdleConns:          16,
		MaxIdleConnsPerHost:   16,
		MaxConnsPerHost:       64,
		IdleConnTimeout:       30 * time.Second,
		ResponseHeaderTimeout: 180 * time.Second,
	}
	proxy := &httputil.ReverseProxy{
		Transport: transport,
		ErrorLog:  log.New(io.Discard, "", 0),
		Rewrite: func(request *httputil.ProxyRequest) {
			request.SetURL(&url.URL{Scheme: "http", Host: "unix"})
			request.Out.Host = request.In.Host
			stripUntrustedMetadata(request.Out.Header)
			request.Out.Header.Del("Expect") // its body has begun to arrive
			request.Out.Trailer = nil        // the engine reads none, and would take the rest of a long one for a request
			request.Out.Header.Set(engine.WebSourceHeader, request.In.Context().Value(sourceKey{}).(string))
		},
		ErrorHandler: func(w http.ResponseWriter, _ *http.Request, err error) {
			if _, ok := errors.AsType[*http.MaxBytesError](err); ok {
				writeTooLarge(w)
				return
			}
			writePublicError(w, http.StatusBadGateway, "BACKEND_UNAVAILABLE", "The management API is temporarily unavailable.")
		},
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		source, err := clientAddress(r.RemoteAddr)
		if err != nil {
			writePublicError(w, http.StatusBadRequest, "INVALID_SOURCE", "The client address is invalid.")
			return
		}
		if r.ContentLength > engine.MaxRestoreBody {
			writeTooLarge(w)
			return
		}
		body := http.MaxBytesReader(w, r.Body, engine.MaxRestoreBody)
		start, err := io.ReadAll(io.LimitReader(body, bodyStart))
		if err != nil {
			writePublicError(w, http.StatusBadRequest, "INVALID_REQUEST", "The request did not arrive completely.")
			return
		}
		r.Body = struct {
			io.Reader
			io.Closer
		}{io.MultiReader(bytes.NewReader(start), body), body}
		proxy.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), sourceKey{}, source)))
	})
}

func writeTooLarge(w http.ResponseWriter) {
	writePublicError(w, http.StatusRequestEntityTooLarge, "REQUEST_TOO_LARGE", fmt.Sprintf("The request is larger than %d bytes, the most that the management API takes.", engine.MaxRestoreBody))
}

func clientAddress(remote string) (string, error) {
	host, _, err := net.SplitHostPort(remote)
	if err != nil {
		return "", err
	}
	address, err := netip.ParseAddr(host)
	if err != nil || address.IsUnspecified() {
		return "", errors.New("invalid remote address")
	}
	return address.Unmap().String(), nil
}

func stripUntrustedMetadata(header http.Header) {
	for _, name := range []string{
		engine.WebSourceHeader, "Forwarded", "X-Forwarded-For", "X-Forwarded-Host", "X-Forwarded-Proto", "X-Real-IP",
		"X-UID", "X-User", "X-Role", "X-Andaru-Actor", "X-Andaru-Capabilities",
	} {
		header.Del(name)
	}
}
