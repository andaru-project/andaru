package relay

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"net/http"
	"net/url"
	"time"
)

const (
	// requestLimit is how long one request to the provider may take, its answer's body included.
	requestLimit = 10 * time.Second
	// maxAnswer is the longest body of the provider's answer that can be read; the next byte is an error.
	maxAnswer = 1 << 20
	// maxAnswerHeader is the same for its header.
	maxAnswerHeader = 64 << 10
)

// errNotHTTPS refuses a request the relay could read.
var errNotHTTPS = errors.New("the OpenID Connect provider is reached over https only")

// Client is the engine's HTTP client for the OpenID Connect provider, through the relay at socket. It checks the
// provider's certificate against the PEM certificates in ca instead of the system's, unless ca is empty, and follows
// no redirect: the caller gets the 3xx answer. A ca that does not parse trusts nothing.
func Client(socket, ca string) *http.Client {
	var roots *x509.CertPool // nil is the system's
	if ca != "" {
		roots = x509.NewCertPool()
		roots.AppendCertsFromPEM([]byte(ca))
	}
	return &http.Client{
		Timeout:       requestLimit,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Transport: limited{&http.Transport{
			Proxy: func(r *http.Request) (*url.URL, error) {
				if r.URL.Scheme != "https" {
					return nil, errNotHTTPS
				}
				return &url.URL{Scheme: "http", Host: "relay"}, nil // the address DialContext takes the place of
			},
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, "unix", socket)
			},
			TLSClientConfig:        &tls.Config{RootCAs: roots},
			MaxResponseHeaderBytes: maxAnswerHeader,
			DisableKeepAlives:      true, // a tunnel is short-lived, so none is kept for the next sign-in
		}},
	}
}

// limited is a transport whose answers end in an error after maxAnswer bytes.
type limited struct{ *http.Transport }

func (t limited) RoundTrip(r *http.Request) (*http.Response, error) {
	resp, err := t.Transport.RoundTrip(r)
	if err != nil {
		return nil, err
	}
	resp.Body = http.MaxBytesReader(nil, resp.Body, maxAnswer)
	return resp, nil
}
