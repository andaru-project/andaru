package ddns

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"time"

	"github.com/andaru-project/andaru/internal/dnsapi"
	"github.com/andaru-project/andaru/internal/msg"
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
func refused(err error) bool {
	var se *dnsapi.StatusError
	return errors.As(err, &se) && (se.Status == http.StatusUnauthorized || se.Status == http.StatusForbidden)
}

// apiFailed is the outcome m of a failed call, a stop answer when err is bad credentials.
func apiFailed(m *msg.Error, err error) Outcome { return failed(m, refused(err)) }

func noZone(host string) Outcome {
	return failed(msg.New(outcomeNoZone).With(map[string]any{"host": host}), true)
}

// zoneErr is the outcome of a failed zone lookup, a stop answer for bad credentials.
func zoneErr(err error) Outcome { return apiFailed(msg.Wrap(outcomeZoneFailed, err), err) }

// others notes the records of the name and family besides the one updated: Andaru never deletes records.
func others(n int, family string) *msg.Error {
	if n < 2 {
		return nil
	}
	return msg.New(outcomeOtherRecords).With(map[string]any{"count": n - 1, "type": recordType(family)})
}

type cloudflare struct{}

func (cloudflare) Families() (bool, bool) { return true, true }

func (cloudflare) Update(ctx context.Context, n *Net, job Job, due, _ map[string]netip.Addr) map[string]Outcome {
	client, base, token, s := n.HTTP("", "", false), n.endpoint("cloudflare"), string(job.Secrets["apiToken"].Value()), apiSettings(job)
	zoneID, err := dnsapi.CloudflareZone(ctx, client, base, token, names(job.Hostname))
	return each(due, func(family string, a netip.Addr) Outcome {
		switch {
		case err != nil:
			return zoneErr(err)
		case zoneID == "":
			return noZone(job.Hostname)
		}
		records := base + "/zones/" + url.PathEscape(zoneID) + "/dns_records"
		var found struct {
			Result []struct {
				ID      string `json:"id"`
				Content string `json:"content"`
			} `json:"result"`
		}
		q := url.Values{"type": {recordType(family)}, "name": {job.Hostname}}
		if _, err := dnsapi.Call(ctx, client, http.MethodGet, records+"?"+q.Encode(), dnsapi.Bearer(token), nil, &found); err != nil {
			return apiFailed(msg.Wrap(outcomeFindRecordFailed, err), err)
		}
		note := others(len(found.Result), family)
		for _, r := range found.Result {
			if same(r.Content, a) {
				return Outcome{OK: true, Unchanged: true, Message: note}
			}
		}
		if len(found.Result) > 0 {
			_, err := dnsapi.Call(ctx, client, http.MethodPatch, records+"/"+url.PathEscape(found.Result[0].ID), dnsapi.Bearer(token),
				map[string]any{"content": a.String()}, nil)
			if err != nil {
				return apiFailed(msg.Wrap(outcomeUpdateRecordFailed, err), err)
			}
			return Outcome{OK: true, Message: note}
		}
		create := map[string]any{"type": recordType(family), "name": job.Hostname, "content": a.String(), "ttl": max(s.TTL, 1)}
		if s.Proxied != nil {
			create["proxied"] = *s.Proxied
		}
		if _, err := dnsapi.Call(ctx, client, http.MethodPost, records, dnsapi.Bearer(token), create, nil); err != nil {
			return apiFailed(msg.Wrap(outcomeCreateRecordFailed, err), err)
		}
		return Outcome{OK: true}
	})
}

type hetzner struct{}

func (hetzner) Families() (bool, bool) { return true, true }

func (hetzner) Update(ctx context.Context, n *Net, job Job, due, _ map[string]netip.Addr) map[string]Outcome {
	client, base, token, s := n.HTTP("", "", false), n.endpoint("hetzner"), string(job.Secrets["apiToken"].Value()), apiSettings(job)
	zoneID, zone, err := dnsapi.HetznerZone(ctx, client, base, token, names(job.Hostname))
	return each(due, func(family string, a netip.Addr) Outcome {
		switch {
		case err != nil:
			return zoneErr(err)
		case zoneID == 0:
			return noZone(job.Hostname)
		}
		rrset := fmt.Sprintf("%s/zones/%d/rrsets/%s/%s", base, zoneID, url.PathEscape(relativeOr(job.Hostname, zone, "@")), recordType(family))
		var found struct {
			RRSet struct {
				Records []hetznerRecord `json:"records"`
			} `json:"rrset"`
		}
		status, err := dnsapi.Call(ctx, client, http.MethodGet, rrset, dnsapi.Bearer(token), nil, &found)
		records := found.RRSet.Records
		note := others(len(records), family)
		create, action, body := false, "/actions/set_records", map[string]any{}
		what := func(err error) *msg.Error {
			if create {
				return msg.Wrap(outcomeCreateRecordFailed, err)
			}
			return msg.Wrap(outcomeUpdateRecordFailed, err)
		}
		switch {
		case status == http.StatusNotFound:
			create, action, note = true, "/actions/add_records", nil
			body["records"] = []hetznerRecord{{Value: a.String()}}
			if s.TTL > 0 {
				body["ttl"] = s.TTL
			}
		case err != nil:
			return apiFailed(msg.Wrap(outcomeFindRecordFailed, err), err)
		case slices.ContainsFunc(records, func(r hetznerRecord) bool { return same(r.Value, a) }):
			return Outcome{OK: true, Unchanged: true, Message: note}
		case len(records) == 0:
			body["records"] = []hetznerRecord{{Value: a.String()}}
		default:
			// set_records replaces the whole RRset: the first record takes the address, the others go back as they were.
			records[0].Value = a.String()
			body["records"] = records
		}
		var answer struct {
			Action hetznerAction `json:"action"`
		}
		if _, err := dnsapi.Call(ctx, client, http.MethodPost, rrset+action, dnsapi.Bearer(token), body, &answer); err != nil {
			return apiFailed(what(err), err)
		}
		if err := answer.Action.wait(ctx, client, base, token); err != nil {
			if m := (*msg.Error)(nil); errors.As(err, &m) {
				return failed(m, false)
			}
			return apiFailed(what(err), err)
		}
		return Outcome{OK: true, Message: note}
	})
}

// hetznerRecord is one value of an RRset, with the comment Hetzner keeps beside it.
type hetznerRecord struct {
	Value   string `json:"value"`
	Comment string `json:"comment,omitempty"`
}

// hetznerPoll is how often a running Hetzner action is asked for again.
var hetznerPoll = time.Second

// hetznerAction is what Hetzner answers a change with: it is done once its status is success.
type hetznerAction struct {
	ID     int64  `json:"id"`
	Status string `json:"status"`
	Error  struct {
		Message string `json:"message"`
	} `json:"error"`
}

// wait asks for a running action until it succeeds or fails, or ctx ends. Its error is a *msg.Error but for a failed
// call's.
func (a hetznerAction) wait(ctx context.Context, client *http.Client, base, token string) error {
	for {
		switch a.Status {
		case "success":
			return nil
		case "error":
			return msg.New(outcomeHetznerActionFailed).With(map[string]any{"detail": snippet(a.Error.Message)})
		}
		select {
		case <-ctx.Done():
			return msg.New(outcomeHetznerActionPending).With(map[string]any{"status": cmp.Or(a.Status, "running"), "detail": ctx.Err().Error()})
		case <-time.After(hetznerPoll):
		}
		var out struct {
			Action hetznerAction `json:"action"`
		}
		if _, err := dnsapi.Call(ctx, client, http.MethodGet, fmt.Sprintf("%s/actions/%d", base, a.ID), dnsapi.Bearer(token), nil, &out); err != nil {
			return err
		}
		a = out.Action
	}
}

type digitalocean struct{}

func (digitalocean) Families() (bool, bool) { return true, true }

func (digitalocean) Update(ctx context.Context, n *Net, job Job, due, _ map[string]netip.Addr) map[string]Outcome {
	client, base, token, s := n.HTTP("", "", false), n.endpoint("digitalocean"), string(job.Secrets["apiToken"].Value()), apiSettings(job)
	domain, err := dnsapi.DigitalOceanDomain(ctx, client, base, token, names(job.Hostname))
	return each(due, func(family string, a netip.Addr) Outcome {
		switch {
		case err != nil:
			return zoneErr(err)
		case domain == "":
			return noZone(job.Hostname)
		}
		records := base + "/domains/" + url.PathEscape(domain) + "/records"
		var found struct {
			Records []struct {
				ID   int64  `json:"id"`
				Data string `json:"data"`
			} `json:"domain_records"`
		}
		q := url.Values{"type": {recordType(family)}, "name": {job.Hostname}}
		if _, err := dnsapi.Call(ctx, client, http.MethodGet, records+"?"+q.Encode(), dnsapi.Bearer(token), nil, &found); err != nil {
			return apiFailed(msg.Wrap(outcomeFindRecordFailed, err), err)
		}
		note := others(len(found.Records), family)
		for _, r := range found.Records {
			if same(r.Data, a) {
				return Outcome{OK: true, Unchanged: true, Message: note}
			}
		}
		if len(found.Records) > 0 {
			_, err := dnsapi.Call(ctx, client, http.MethodPatch, records+"/"+strconv.FormatInt(found.Records[0].ID, 10), dnsapi.Bearer(token),
				map[string]any{"type": recordType(family), "data": a.String()}, nil)
			if err != nil {
				return apiFailed(msg.Wrap(outcomeUpdateRecordFailed, err), err)
			}
			return Outcome{OK: true, Message: note}
		}
		create := map[string]any{"type": recordType(family), "name": relativeOr(job.Hostname, domain, "@"), "data": a.String()}
		if s.TTL > 0 {
			create["ttl"] = s.TTL
		}
		if _, err := dnsapi.Call(ctx, client, http.MethodPost, records, dnsapi.Bearer(token), create, nil); err != nil {
			return apiFailed(msg.Wrap(outcomeCreateRecordFailed, err), err)
		}
		return Outcome{OK: true}
	})
}

type porkbun struct{}

func (porkbun) Families() (bool, bool) { return true, true }

func (porkbun) Update(ctx context.Context, n *Net, job Job, due, _ map[string]netip.Addr) map[string]Outcome {
	client, base, s := n.HTTP("", "", false), n.endpoint("porkbun"), apiSettings(job)
	apiKey, secretKey := string(job.Secrets["apiKey"].Value()), string(job.Secrets["secretKey"].Value())
	keys := func(extra map[string]any) map[string]any { return dnsapi.PorkbunKeys(apiKey, secretKey, extra) }
	domain, err := dnsapi.PorkbunDomain(ctx, client, base, apiKey, secretKey, names(job.Hostname))
	return each(due, func(family string, a netip.Addr) Outcome {
		switch {
		case err != nil:
			return zoneErr(err)
		case domain == "":
			// Porkbun answers bad keys as it does a domain it does not hold.
			return failed(msg.New(outcomePorkbunNoDomain).With(map[string]any{"host": job.Hostname}), true)
		}
		sub := relativeOr(job.Hostname, domain, "")
		byName := "/" + url.PathEscape(domain) + "/" + recordType(family)
		if sub != "" {
			byName += "/" + url.PathEscape(sub)
		}
		var found struct {
			Status  string `json:"status"`
			Records []struct {
				ID      string `json:"id"`
				Content string `json:"content"`
				TTL     string `json:"ttl"`
			} `json:"records"`
		}
		if _, err := dnsapi.Call(ctx, client, http.MethodPost, base+"/dns/retrieveByNameType"+byName, nil, keys(nil), &found); err != nil {
			return apiFailed(msg.Wrap(outcomeFindRecordFailed, err), err)
		} else if found.Status != "SUCCESS" {
			return failed(msg.New(outcomeFindRecordRefused), false)
		}
		note := others(len(found.Records), family)
		for _, r := range found.Records {
			if same(r.Content, a) {
				return Outcome{OK: true, Unchanged: true, Message: note}
			}
		}
		var answer struct {
			Status string `json:"status"`
		}
		if len(found.Records) > 0 {
			// By ID: editByNameType would set every record of the name and type.
			r := found.Records[0]
			edit := map[string]any{"name": sub, "type": recordType(family), "content": a.String()}
			if r.TTL != "" {
				edit["ttl"] = r.TTL
			}
			if _, err := dnsapi.Call(ctx, client, http.MethodPost, base+"/dns/edit/"+url.PathEscape(domain)+"/"+url.PathEscape(r.ID), nil, keys(edit), &answer); err != nil {
				return apiFailed(msg.Wrap(outcomeUpdateRecordFailed, err), err)
			} else if answer.Status != "SUCCESS" {
				return failed(msg.New(outcomeUpdateRecordRefused), false)
			}
			return Outcome{OK: true, Message: note}
		}
		create := map[string]any{"name": sub, "type": recordType(family), "content": a.String(), "ttl": "600"}
		if s.TTL > 0 {
			create["ttl"] = strconv.Itoa(s.TTL)
		}
		if _, err := dnsapi.Call(ctx, client, http.MethodPost, base+"/dns/create/"+url.PathEscape(domain), nil, keys(create), &answer); err != nil {
			return apiFailed(msg.Wrap(outcomeCreateRecordFailed, err), err)
		} else if answer.Status != "SUCCESS" {
			return failed(msg.New(outcomeCreateRecordRefused), false)
		}
		return Outcome{OK: true}
	})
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
