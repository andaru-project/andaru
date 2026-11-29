package ddns

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"

	"github.com/andaru-project/andaru/internal/dnsapi"
)

// APISettings are the settings of the DNS API providers. They apply to a record Andaru creates; one that exists keeps
// its own TTL, proxied flag and the rest, and only its address changes.
type APISettings struct {
	TTL     int   `json:"ttl,omitempty"`
	Proxied *bool `json:"proxied,omitempty"` // Cloudflare only
}

func apiSettings(job Job) APISettings {
	var s APISettings
	_ = json.Unmarshal(job.Settings, &s) // the engine validated them; a zero value creates with the provider's defaults
	return s
}

// refused says an API answer means bad credentials, which no retry fixes.
func refused(status int) bool {
	return status == http.StatusUnauthorized || status == http.StatusForbidden
}

func apiFailed(provider, what string, status int, err error) Outcome {
	return failed(fmt.Errorf("%s: %s: %w", provider, what, err), refused(status))
}

func noZone(provider, host string) Outcome {
	return failed(fmt.Errorf("%s: no zone holds %s", provider, host), true)
}

// zoneErr is the outcome of a failed zone lookup, a stop answer for bad credentials.
func zoneErr(err error) Outcome {
	return failed(err, strings.Contains(err.Error(), "status 401") || strings.Contains(err.Error(), "status 403"))
}

type cloudflare struct{}

func (cloudflare) Families() (bool, bool) { return true, true }

func (cloudflare) Update(ctx context.Context, n *Net, job Job, due, _ map[string]netip.Addr) map[string]Outcome {
	client, base, token, s := n.HTTP("", "", false), n.endpoint("cloudflare"), job.Secrets["apiToken"], apiSettings(job)
	zoneID, err := dnsapi.CloudflareZone(ctx, client, base, token, names(job.Hostname))
	return each(due, func(family string, a netip.Addr) Outcome {
		switch {
		case err != nil:
			return zoneErr(err)
		case zoneID == "":
			return noZone("cloudflare", job.Hostname)
		}
		records := base + "/zones/" + url.PathEscape(zoneID) + "/dns_records"
		var found struct {
			Result []struct {
				ID      string `json:"id"`
				Content string `json:"content"`
			} `json:"result"`
		}
		q := url.Values{"type": {recordType(family)}, "name": {job.Hostname}}
		if status, err := dnsapi.Call(ctx, client, http.MethodGet, records+"?"+q.Encode(), dnsapi.Bearer(token), nil, &found); err != nil {
			return apiFailed("cloudflare", "find the record", status, err)
		}
		for _, r := range found.Result {
			if same(r.Content, a) {
				return Outcome{OK: true, Unchanged: true}
			}
		}
		if len(found.Result) > 0 {
			status, err := dnsapi.Call(ctx, client, http.MethodPatch, records+"/"+url.PathEscape(found.Result[0].ID), dnsapi.Bearer(token),
				map[string]any{"content": a.String()}, nil)
			if err != nil {
				return apiFailed("cloudflare", "update the record", status, err)
			}
			return Outcome{OK: true}
		}
		create := map[string]any{"type": recordType(family), "name": job.Hostname, "content": a.String(), "ttl": max(s.TTL, 1)}
		if s.Proxied != nil {
			create["proxied"] = *s.Proxied
		}
		if status, err := dnsapi.Call(ctx, client, http.MethodPost, records, dnsapi.Bearer(token), create, nil); err != nil {
			return apiFailed("cloudflare", "create the record", status, err)
		}
		return Outcome{OK: true}
	})
}

type hetzner struct{}

func (hetzner) Families() (bool, bool) { return true, true }

func (hetzner) Update(ctx context.Context, n *Net, job Job, due, _ map[string]netip.Addr) map[string]Outcome {
	client, base, token, s := n.HTTP("", "", false), n.endpoint("hetzner"), job.Secrets["apiToken"], apiSettings(job)
	zoneID, zone, err := dnsapi.HetznerZone(ctx, client, base, token, names(job.Hostname))
	return each(due, func(family string, a netip.Addr) Outcome {
		switch {
		case err != nil:
			return zoneErr(err)
		case zoneID == 0:
			return noZone("hetzner", job.Hostname)
		}
		rrset := fmt.Sprintf("%s/zones/%d/rrsets/%s/%s", base, zoneID, url.PathEscape(relativeOr(job.Hostname, zone, "@")), recordType(family))
		var found struct {
			RRSet struct {
				Records []struct {
					Value string `json:"value"`
				} `json:"records"`
			} `json:"rrset"`
		}
		status, err := dnsapi.Call(ctx, client, http.MethodGet, rrset, dnsapi.Bearer(token), nil, &found)
		switch {
		case status == http.StatusNotFound:
			body := map[string]any{"records": []map[string]string{{"value": a.String()}}}
			if s.TTL > 0 {
				body["ttl"] = s.TTL
			}
			if status, err := dnsapi.Call(ctx, client, http.MethodPost, rrset+"/actions/add_records", dnsapi.Bearer(token), body, nil); err != nil {
				return apiFailed("hetzner", "create the record", status, err)
			}
			return Outcome{OK: true}
		case err != nil:
			return apiFailed("hetzner", "find the record", status, err)
		case len(found.RRSet.Records) == 1 && same(found.RRSet.Records[0].Value, a):
			return Outcome{OK: true, Unchanged: true}
		}
		if status, err := dnsapi.Call(ctx, client, http.MethodPost, rrset+"/actions/set_records", dnsapi.Bearer(token),
			map[string]any{"records": []map[string]string{{"value": a.String()}}}, nil); err != nil {
			return apiFailed("hetzner", "update the record", status, err)
		}
		return Outcome{OK: true}
	})
}

type digitalocean struct{}

func (digitalocean) Families() (bool, bool) { return true, true }

func (digitalocean) Update(ctx context.Context, n *Net, job Job, due, _ map[string]netip.Addr) map[string]Outcome {
	client, base, token, s := n.HTTP("", "", false), n.endpoint("digitalocean"), job.Secrets["apiToken"], apiSettings(job)
	domain, err := dnsapi.DigitalOceanDomain(ctx, client, base, token, names(job.Hostname))
	return each(due, func(family string, a netip.Addr) Outcome {
		switch {
		case err != nil:
			return zoneErr(err)
		case domain == "":
			return noZone("digitalocean", job.Hostname)
		}
		records := base + "/domains/" + url.PathEscape(domain) + "/records"
		var found struct {
			Records []struct {
				ID   int64  `json:"id"`
				Data string `json:"data"`
			} `json:"domain_records"`
		}
		q := url.Values{"type": {recordType(family)}, "name": {job.Hostname}}
		if status, err := dnsapi.Call(ctx, client, http.MethodGet, records+"?"+q.Encode(), dnsapi.Bearer(token), nil, &found); err != nil {
			return apiFailed("digitalocean", "find the record", status, err)
		}
		for _, r := range found.Records {
			if same(r.Data, a) {
				return Outcome{OK: true, Unchanged: true}
			}
		}
		if len(found.Records) > 0 {
			status, err := dnsapi.Call(ctx, client, http.MethodPatch, records+"/"+strconv.FormatInt(found.Records[0].ID, 10), dnsapi.Bearer(token),
				map[string]any{"type": recordType(family), "data": a.String()}, nil)
			if err != nil {
				return apiFailed("digitalocean", "update the record", status, err)
			}
			return Outcome{OK: true}
		}
		create := map[string]any{"type": recordType(family), "name": relativeOr(job.Hostname, domain, "@"), "data": a.String()}
		if s.TTL > 0 {
			create["ttl"] = s.TTL
		}
		if status, err := dnsapi.Call(ctx, client, http.MethodPost, records, dnsapi.Bearer(token), create, nil); err != nil {
			return apiFailed("digitalocean", "create the record", status, err)
		}
		return Outcome{OK: true}
	})
}

type porkbun struct{}

func (porkbun) Families() (bool, bool) { return true, true }

func (porkbun) Update(ctx context.Context, n *Net, job Job, due, _ map[string]netip.Addr) map[string]Outcome {
	client, base, s := n.HTTP("", "", false), n.endpoint("porkbun"), apiSettings(job)
	apiKey, secretKey := job.Secrets["apiKey"], job.Secrets["secretKey"]
	keys := func(extra map[string]any) map[string]any { return dnsapi.PorkbunKeys(apiKey, secretKey, extra) }
	domain, err := dnsapi.PorkbunDomain(ctx, client, base, apiKey, secretKey, names(job.Hostname))
	return each(due, func(family string, a netip.Addr) Outcome {
		switch {
		case err != nil:
			return zoneErr(err)
		case domain == "":
			// Porkbun answers bad keys as it does a domain it does not hold.
			return failed(fmt.Errorf("porkbun: no domain holds %s, or the API keys are not valid", job.Hostname), true)
		}
		sub := relativeOr(job.Hostname, domain, "")
		byName := "/" + url.PathEscape(domain) + "/" + recordType(family)
		if sub != "" {
			byName += "/" + url.PathEscape(sub)
		}
		var found struct {
			Status  string `json:"status"`
			Records []struct {
				Content string `json:"content"`
				TTL     string `json:"ttl"`
			} `json:"records"`
		}
		if status, err := dnsapi.Call(ctx, client, http.MethodPost, base+"/dns/retrieveByNameType"+byName, nil, keys(nil), &found); err != nil || found.Status != "SUCCESS" {
			return apiFailed("porkbun", "find the record", status, cmpErr(err))
		}
		for _, r := range found.Records {
			if same(r.Content, a) {
				return Outcome{OK: true, Unchanged: true}
			}
		}
		var answer struct {
			Status string `json:"status"`
		}
		if len(found.Records) > 0 {
			edit := map[string]any{"content": a.String()}
			if ttl := found.Records[0].TTL; ttl != "" {
				edit["ttl"] = ttl
			}
			if status, err := dnsapi.Call(ctx, client, http.MethodPost, base+"/dns/editByNameType"+byName, nil, keys(edit), &answer); err != nil || answer.Status != "SUCCESS" {
				return apiFailed("porkbun", "update the record", status, cmpErr(err))
			}
			return Outcome{OK: true}
		}
		create := map[string]any{"name": sub, "type": recordType(family), "content": a.String(), "ttl": "600"}
		if s.TTL > 0 {
			create["ttl"] = strconv.Itoa(s.TTL)
		}
		if status, err := dnsapi.Call(ctx, client, http.MethodPost, base+"/dns/create/"+url.PathEscape(domain), nil, keys(create), &answer); err != nil || answer.Status != "SUCCESS" {
			return apiFailed("porkbun", "create the record", status, cmpErr(err))
		}
		return Outcome{OK: true}
	})
}

func cmpErr(err error) error {
	if err == nil {
		return errors.New("refused")
	}
	return err
}

// same says a record's value is a.
func same(value string, a netip.Addr) bool {
	v, err := netip.ParseAddr(value)
	return err == nil && v == a
}

// relativeOr is host's name inside zone, or apex for the zone itself.
func relativeOr(host, zone, apex string) string {
	if host == zone {
		return apex
	}
	return dnsapi.Relative(host, zone)
}
