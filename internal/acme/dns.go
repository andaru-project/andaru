package acme

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/andaru-project/andaru/internal/dnsapi"
	"github.com/andaru-project/andaru/internal/msg"
	"github.com/andaru-project/andaru/internal/secret"
)

// Why a DNS-01 challenge failed.
const (
	dnsProviderFailed      msg.Key = "acme.dnsProviderFailed"
	dnsProviderUnsupported msg.Key = "acme.dnsProviderUnsupported"
	dnsRecordFailed        msg.Key = "acme.dnsRecordFailed"
	dnsRecordNoID          msg.Key = "acme.dnsRecordNoID"
	dnsRecordRefused       msg.Key = "acme.dnsRecordRefused"
	dnsRecordNotVisible    msg.Key = "acme.dnsRecordNotVisible"
	dnsWebhookFailed       msg.Key = "acme.dnsWebhookFailed"
	dnsZoneMissing         msg.Key = "acme.dnsZoneMissing"
)

const (
	defaultPropagation = 120 * time.Second
	txtTTL             = 120
)

// publishDNS publishes one TXT record value for domain's challenge without polling propagation yet.
// The cleanup it returns, even with an error, removes the record.
func (is *Issuer) publishDNS(ctx context.Context, p DNS01, creds map[string]secret.SecretValue, domain, value string) (func(), error) {
	fqdn := "_acme-challenge." + domain
	client := is.providerClient(p)
	var cleanup func(context.Context) error
	var err error
	switch p.Provider {
	case "cloudflare":
		cleanup, err = is.cloudflare(ctx, client, creds, fqdn, value)
	case "hetzner":
		cleanup, err = is.hetzner(ctx, client, creds, fqdn, value)
	case "digitalocean":
		cleanup, err = is.digitalocean(ctx, client, creds, fqdn, value)
	case "porkbun":
		cleanup, err = is.porkbun(ctx, client, creds, fqdn, value)
	case "acme-dns":
		err = acmeDNS(ctx, client, p, creds, value) // acme-dns keeps the last two values: nothing to remove
	case "webhook":
		err = webhook(ctx, client, p, creds, "present", domain, fqdn, value)
		cleanup = func(ctx context.Context) error { return webhook(ctx, client, p, creds, "cleanup", domain, fqdn, value) }
	default:
		return nil, msg.New(dnsProviderUnsupported).With(map[string]any{"provider": p.Provider})
	}
	var done func()
	if cleanup != nil {
		done = func() {
			// The order's context may be over; the record is removed regardless.
			ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
			defer cancel()
			_ = cleanup(ctx)
		}
	}
	return done, err
}

// propagated waits until fqdn's TXT records hold every value in values, for at most the provider's propagation timeout.
func (is *Issuer) propagated(ctx context.Context, p DNS01, fqdn string, values []string) error {
	limit := defaultPropagation
	if p.PropagationTimeoutSeconds > 0 {
		limit = time.Duration(p.PropagationTimeoutSeconds) * time.Second
	}
	lookup, poll := is.LookupTXT, is.Poll
	if lookup == nil {
		lookup = lookupTXT
	}
	if poll <= 0 {
		poll = 2 * time.Second
	}
	pctx, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	ticker := time.NewTicker(poll)
	defer ticker.Stop()
	for {
		if records, err := lookup(pctx, fqdn); err == nil {
			allPresent := true
			for _, v := range values {
				if !slices.Contains(records, v) {
					allPresent = false
					break
				}
			}
			if allPresent {
				return nil
			}
		}
		select {
		case <-pctx.Done():
			if ctx.Err() != nil {
				return ctx.Err()
			}
			return msg.New(dnsRecordNotVisible).With(map[string]any{"name": fqdn, "count": int(limit / time.Second)})
		case <-ticker.C:
		}
	}
}

func (is *Issuer) endpoint(provider string) string {
	if e := is.Endpoints[provider]; e != "" {
		return strings.TrimRight(e, "/")
	}
	return dnsapi.Endpoints[provider]
}

// providerClient talks to a DNS provider. It follows no redirect, which would send the credentials elsewhere; a
// webhook's also reaches no private, loopback, link-local or multicast address unless the order allows it.
func (is *Issuer) providerClient(p DNS01) *http.Client {
	var t *http.Transport
	if is.Transport != nil {
		t = is.Transport.Clone()
	} else {
		t = http.DefaultTransport.(*http.Transport).Clone()
	}
	return dnsapi.Client(t, nil, "", (p.Provider == "webhook" || p.Provider == "acme-dns") && !p.AllowPrivateIP)
}

// Public reports whether a is a globally routable public unicast address, as dnsapi.Public does.
func Public(a netip.Addr) bool { return dnsapi.Public(a) }

var (
	call     = dnsapi.Call
	zones    = dnsapi.Zones
	relative = dnsapi.Relative
)

func (is *Issuer) cloudflare(ctx context.Context, client *http.Client, creds map[string]secret.SecretValue, fqdn, value string) (func(context.Context) error, error) {
	token := creds[APIToken]
	base, auth := is.endpoint("cloudflare"), dnsapi.Bearer(token)
	zoneID, err := dnsapi.CloudflareZone(ctx, client, base, token, zones(fqdn))
	if err != nil {
		return nil, msg.New(dnsProviderFailed).With(map[string]any{"provider": "cloudflare", "detail": err.Error()})
	}
	if zoneID == "" {
		return nil, msg.New(dnsZoneMissing).With(map[string]any{"provider": "cloudflare", "name": fqdn})
	}
	var created struct {
		Success bool `json:"success"`
		Result  struct {
			ID string `json:"id"`
		} `json:"result"`
	}
	if _, err := call(ctx, client, http.MethodPost, base+"/zones/"+url.PathEscape(zoneID)+"/dns_records", auth,
		map[string]any{"type": "TXT", "name": fqdn, "content": value, "ttl": txtTTL}, &created); err != nil {
		return nil, msg.New(dnsRecordFailed).With(map[string]any{"provider": "cloudflare", "detail": err.Error()})
	}
	if !created.Success || created.Result.ID == "" {
		return nil, msg.New(dnsRecordNoID).With(map[string]any{"provider": "cloudflare"})
	}
	return func(ctx context.Context) error {
		_, err := call(ctx, client, http.MethodDelete, base+"/zones/"+url.PathEscape(zoneID)+"/dns_records/"+url.PathEscape(created.Result.ID), auth, nil, nil)
		return err
	}, nil
}

func (is *Issuer) hetzner(ctx context.Context, client *http.Client, creds map[string]secret.SecretValue, fqdn, value string) (func(context.Context) error, error) {
	token := creds[APIToken]
	base, auth := is.endpoint("hetzner"), dnsapi.Bearer(token)
	zoneID, zoneName, err := dnsapi.HetznerZone(ctx, client, base, token, zones(fqdn))
	if err != nil {
		return nil, msg.New(dnsProviderFailed).With(map[string]any{"provider": "hetzner", "detail": err.Error()})
	}
	if zoneID == 0 {
		return nil, msg.New(dnsZoneMissing).With(map[string]any{"provider": "hetzner", "name": fqdn})
	}
	rrName := relative(fqdn, zoneName)
	quotedValue := strconv.Quote(value)
	rrBase := fmt.Sprintf("%s/zones/%d/rrsets/%s/TXT/actions", base, zoneID, url.PathEscape(rrName))
	if _, err := call(ctx, client, http.MethodPost, rrBase+"/add_records", auth,
		map[string]any{"ttl": txtTTL, "records": []map[string]string{{"value": quotedValue}}}, nil); err != nil {
		return nil, msg.New(dnsRecordFailed).With(map[string]any{"provider": "hetzner", "detail": err.Error()})
	}
	return func(ctx context.Context) error {
		_, err := call(ctx, client, http.MethodPost, rrBase+"/remove_records", auth,
			map[string]any{"records": []map[string]string{{"value": quotedValue}}}, nil)
		return err
	}, nil
}

func (is *Issuer) digitalocean(ctx context.Context, client *http.Client, creds map[string]secret.SecretValue, fqdn, value string) (func(context.Context) error, error) {
	token := creds[APIToken]
	base, auth := is.endpoint("digitalocean"), dnsapi.Bearer(token)
	domain, err := dnsapi.DigitalOceanDomain(ctx, client, base, token, zones(fqdn))
	if err != nil {
		return nil, msg.New(dnsProviderFailed).With(map[string]any{"provider": "digitalocean", "detail": err.Error()})
	}
	if domain == "" {
		return nil, msg.New(dnsZoneMissing).With(map[string]any{"provider": "digitalocean", "name": fqdn})
	}
	var created struct {
		Record struct {
			ID int64 `json:"id"`
		} `json:"domain_record"`
	}
	if _, err := call(ctx, client, http.MethodPost, base+"/domains/"+url.PathEscape(domain)+"/records", auth,
		map[string]any{"type": "TXT", "name": relative(fqdn, domain), "data": value, "ttl": txtTTL}, &created); err != nil {
		return nil, msg.New(dnsRecordFailed).With(map[string]any{"provider": "digitalocean", "detail": err.Error()})
	}
	if created.Record.ID == 0 {
		return nil, msg.New(dnsRecordNoID).With(map[string]any{"provider": "digitalocean"})
	}
	return func(ctx context.Context) error {
		_, err := call(ctx, client, http.MethodDelete, fmt.Sprintf("%s/domains/%s/records/%d", base, url.PathEscape(domain), created.Record.ID), auth, nil, nil)
		return err
	}, nil
}

func (is *Issuer) porkbun(ctx context.Context, client *http.Client, creds map[string]secret.SecretValue, fqdn, value string) (func(context.Context) error, error) {
	base := is.endpoint("porkbun")
	apiKey, secretKey := creds[APIKey], creds[SecretKey]
	keys := func(extra map[string]any) map[string]any { return dnsapi.PorkbunKeys(apiKey, secretKey, extra) }
	type answer struct {
		Status string          `json:"status"`
		ID     json.RawMessage `json:"id"`
	}
	domain, err := dnsapi.PorkbunDomain(ctx, client, base, apiKey, secretKey, zones(fqdn))
	if err != nil {
		return nil, msg.New(dnsProviderFailed).With(map[string]any{"provider": "porkbun", "detail": err.Error()})
	}
	if domain == "" {
		return nil, msg.New(dnsZoneMissing).With(map[string]any{"provider": "porkbun", "name": fqdn})
	}
	var created answer
	if _, err := call(ctx, client, http.MethodPost, base+"/dns/create/"+url.PathEscape(domain), nil,
		keys(map[string]any{"name": relative(fqdn, domain), "type": "TXT", "content": value, "ttl": "600"}), &created); err != nil || created.Status != "SUCCESS" {
		if err == nil {
			return nil, msg.New(dnsRecordRefused).With(map[string]any{"provider": "porkbun"})
		}
		return nil, msg.New(dnsRecordFailed).With(map[string]any{"provider": "porkbun", "detail": err.Error()})
	}
	id := strings.Trim(string(created.ID), `"`)
	if id == "" || id == "null" {
		return nil, msg.New(dnsRecordNoID).With(map[string]any{"provider": "porkbun"})
	}
	return func(ctx context.Context) error {
		_, err := call(ctx, client, http.MethodPost, base+"/dns/delete/"+url.PathEscape(domain)+"/"+url.PathEscape(id), nil, keys(nil), nil)
		return err
	}, nil
}

func acmeDNS(ctx context.Context, client *http.Client, p DNS01, creds map[string]secret.SecretValue, value string) error {
	if _, err := call(ctx, client, http.MethodPost, strings.TrimRight(p.ServerURL, "/")+"/update",
		map[string]string{"X-Api-User": p.Username, "X-Api-Key": string(creds[Password])}, map[string]string{"subdomain": p.Subdomain, "txt": value}, nil); err != nil {
		return msg.New(dnsRecordFailed).With(map[string]any{"provider": "acme-dns", "detail": err.Error()})
	}
	return nil
}

func webhook(ctx context.Context, client *http.Client, p DNS01, creds map[string]secret.SecretValue, action, domain, fqdn, value string) error {
	var header map[string]string
	if a := creds[Authorization]; a != "" {
		header = map[string]string{"Authorization": string(a)}
	}
	if _, err := call(ctx, client, http.MethodPost, p.URL, header, map[string]string{"action": action, "domain": domain, "fqdn": fqdn, "value": value}, nil); err != nil {
		return msg.New(dnsWebhookFailed).With(map[string]any{"action": action, "detail": err.Error()})
	}
	return nil
}
