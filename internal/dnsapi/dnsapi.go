// Package dnsapi holds what the DNS provider clients of ACME's DNS-01 challenge and of dynamic DNS share: the
// public-only HTTP client, one JSON call, and each provider's zone lookup.
package dnsapi

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"syscall"
	"time"

	"github.com/andaru-project/andaru/internal/secret"
)

// Endpoints are the providers' API base URLs.
var Endpoints = map[string]string{
	"cloudflare":   "https://api.cloudflare.com/client/v4",
	"hetzner":      "https://api.hetzner.cloud/v1",
	"digitalocean": "https://api.digitalocean.com/v2",
	"porkbun":      "https://api.porkbun.com/api/json/v3",
}

const maxProviderBody = 1 << 20

// Client talks to a DNS provider over t, which it owns. It follows no redirect, which would send the credentials
// elsewhere; with publicOnly, it also reaches no private, loopback, link-local or multicast address. With d, or with
// publicOnly, t dials with d (a 10 s dialer when nil) over network ("" for either family), and through no proxy.
func Client(t *http.Transport, d *net.Dialer, network string, publicOnly bool) *http.Client {
	if publicOnly && d == nil {
		d = &net.Dialer{Timeout: 10 * time.Second}
	}
	if publicOnly {
		d.Control = PublicOnly
	}
	if d != nil {
		t.Proxy = nil // a proxy would dial for us, past the check and the family
		t.DialContext = func(ctx context.Context, nw, addr string) (net.Conn, error) {
			if network != "" {
				nw = network
			}
			return d.DialContext(ctx, nw, addr)
		}
	}
	return &http.Client{Timeout: 30 * time.Second, Transport: t, CheckRedirect: func(*http.Request, []*http.Request) error {
		return errors.New("redirects are not followed")
	}}
}

// PublicOnly is a net.Dialer Control that refuses to connect to an address that is not public: the check runs on the
// address dialed, after resolution, so no DNS answer slips past it.
func PublicOnly(_, address string, _ syscall.RawConn) error {
	ap, err := netip.ParseAddrPort(address)
	if err != nil {
		return err
	}
	if !Public(ap.Addr()) {
		return fmt.Errorf("connecting to %s is not allowed: not a public address", ap.Addr())
	}
	return nil
}

var nonPublicPrefixes = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),       // "this" network (RFC 1122)
	netip.MustParsePrefix("100.64.0.0/10"),   // shared address space / CGNAT (RFC 6598)
	netip.MustParsePrefix("192.0.0.0/24"),    // IETF protocol assignments (RFC 6890)
	netip.MustParsePrefix("192.0.2.0/24"),    // TEST-NET-1 (RFC 5737)
	netip.MustParsePrefix("198.18.0.0/15"),   // benchmarking (RFC 2544)
	netip.MustParsePrefix("198.51.100.0/24"), // TEST-NET-2 (RFC 5737)
	netip.MustParsePrefix("203.0.113.0/24"),  // TEST-NET-3 (RFC 5737)
	netip.MustParsePrefix("240.0.0.0/4"),     // reserved (RFC 1112)
	netip.MustParsePrefix("64:ff9b::/96"),    // NAT64 well-known (RFC 6052)
	netip.MustParsePrefix("64:ff9b:1::/48"),  // NAT64 local-use (RFC 8215)
	netip.MustParsePrefix("100::/64"),        // discard-only (RFC 6666)
	netip.MustParsePrefix("2001::/32"),       // Teredo (RFC 4380)
	netip.MustParsePrefix("2001:db8::/32"),   // documentation (RFC 3849)
	netip.MustParsePrefix("2002::/16"),       // 6to4 (RFC 3056)
	netip.MustParsePrefix("::/96"),           // deprecated IPv4-compatible (RFC 4291)
}

// Public reports whether a is a globally routable public unicast address: not loopback, link-local,
// private (RFC 1918 or ULA), shared (CGNAT), NAT64, reserved, documentation, multicast, or unspecified.
func Public(a netip.Addr) bool {
	a = a.Unmap()
	if !a.IsGlobalUnicast() || a.IsPrivate() {
		return false
	}
	for _, p := range nonPublicPrefixes {
		if p.Contains(a) {
			return false
		}
	}
	return true
}

// StatusError is a provider's answer outside 2xx.
type StatusError struct{ Status int }

func (e *StatusError) Error() string { return fmt.Sprintf("status %d", e.Status) }

// Call sends one JSON request and decodes a JSON answer into out, when given; its errors hold no credential.
func Call(ctx context.Context, client *http.Client, method, rawURL string, header map[string]string, body, out any) (int, error) {
	var r io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return 0, err
		}
		r = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, rawURL, r)
	if err != nil {
		return 0, errors.New("invalid provider URL")
	}
	req.Header.Set("User-Agent", "andaru-outbound")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	for k, v := range header {
		req.Header.Set(k, v)
	}
	resp, err := client.Do(req)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) {
			return 0, ue.Err // the URL may hold a key
		}
		return 0, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxProviderBody))
	if err != nil {
		return resp.StatusCode, err
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return resp.StatusCode, &StatusError{resp.StatusCode}
	}
	if out != nil && len(data) > 0 {
		if err := json.Unmarshal(data, out); err != nil {
			return resp.StatusCode, errors.New("unreadable answer")
		}
	}
	return resp.StatusCode, nil
}

// Zones are the names fqdn's zone may be, longest first, down to a registrable two-label name.
func Zones(fqdn string) []string {
	labels := strings.Split(strings.TrimSuffix(fqdn, "."), ".")
	var out []string
	for i := 1; i <= len(labels)-2; i++ {
		out = append(out, strings.Join(labels[i:], "."))
	}
	return out
}

// Relative is fqdn's name inside zone.
func Relative(fqdn, zone string) string { return strings.TrimSuffix(fqdn, "."+zone) }

// Bearer is the Authorization header of a provider that takes an API token.
func Bearer(token secret.SecretValue) map[string]string {
	return map[string]string{"Authorization": string("Bearer " + token)}
}

// CloudflareZone returns the ID of the Cloudflare zone that holds fqdn, looking from among names.
func CloudflareZone(ctx context.Context, client *http.Client, base string, token secret.SecretValue, names []string) (string, error) {
	for _, z := range names {
		var out struct {
			Success bool `json:"success"`
			Result  []struct {
				ID string `json:"id"`
			} `json:"result"`
		}
		if _, err := Call(ctx, client, http.MethodGet, base+"/zones?name="+url.QueryEscape(z), Bearer(token), nil, &out); err != nil {
			return "", fmt.Errorf("cloudflare: find the zone: %w", err)
		}
		if out.Success && len(out.Result) > 0 && out.Result[0].ID != "" {
			return out.Result[0].ID, nil
		}
	}
	return "", nil
}

// HetznerZone returns the ID and the name of the Hetzner zone that holds a name, looking from among names.
func HetznerZone(ctx context.Context, client *http.Client, base string, token secret.SecretValue, names []string) (int64, string, error) {
	for _, z := range names {
		var out struct {
			Zones []struct {
				ID int64 `json:"id"`
			} `json:"zones"`
		}
		status, err := Call(ctx, client, http.MethodGet, base+"/zones?name="+url.QueryEscape(z), Bearer(token), nil, &out)
		if status == http.StatusNotFound {
			continue
		}
		if err != nil {
			return 0, "", fmt.Errorf("hetzner: find the zone: %w", err)
		}
		if len(out.Zones) > 0 && out.Zones[0].ID != 0 {
			return out.Zones[0].ID, z, nil
		}
	}
	return 0, "", nil
}

// DigitalOceanDomain returns the DigitalOcean domain that holds a name, looking from among names.
func DigitalOceanDomain(ctx context.Context, client *http.Client, base string, token secret.SecretValue, names []string) (string, error) {
	for _, z := range names {
		status, err := Call(ctx, client, http.MethodGet, base+"/domains/"+url.PathEscape(z), Bearer(token), nil, nil)
		if status == http.StatusNotFound {
			continue
		}
		if err != nil {
			return "", fmt.Errorf("digitalocean: find the domain: %w", err)
		}
		return z, nil
	}
	return "", nil
}

// PorkbunKeys is a Porkbun request's body: the keys, and extra.
func PorkbunKeys(apiKey, secretKey secret.SecretValue, extra map[string]any) map[string]any {
	m := map[string]any{"apikey": string(apiKey), "secretapikey": string(secretKey)}
	maps.Copy(m, extra)
	return m
}

// PorkbunDomain returns the Porkbun domain that holds a name, looking from among names.
func PorkbunDomain(ctx context.Context, client *http.Client, base string, apiKey, secretKey secret.SecretValue, names []string) (string, error) {
	for _, z := range names {
		var out struct {
			Status string `json:"status"`
		}
		status, err := Call(ctx, client, http.MethodPost, base+"/dns/retrieve/"+url.PathEscape(z), nil, PorkbunKeys(apiKey, secretKey, nil), &out)
		if status == http.StatusBadRequest || status == http.StatusNotFound || err == nil && out.Status != "SUCCESS" {
			continue
		}
		if err != nil {
			return "", fmt.Errorf("porkbun: find the domain: %w", err)
		}
		return z, nil
	}
	return "", nil
}
