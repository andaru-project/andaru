// Package ddns is dynamic DNS's message format between the engine, which decides when an entry's records are due and
// publishes a job on Topic(entry), and andaru-outbound, which runs it through the entry's provider and answers on
// ResultTopic(entry); and the providers themselves.
package ddns

import (
	"cmp"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/andaru-project/andaru/internal/dnsapi"
	"github.com/andaru-project/andaru/internal/msg"
	"github.com/andaru-project/andaru/internal/secret"
)

const (
	// Filter is what andaru-outbound subscribes to: a job is not durable, as it carries credentials.
	Filter = "ddns-update/#"
	// ResultFilter is what the engine subscribes to. A result is not durable either: an engine that was away rereads
	// the links and its state file when it starts, and asks again for an entry whose job it no longer waits for.
	ResultFilter = "ddns-result/#"
	// JobType and ResultType are the types of a job's and a result's event.
	JobType    = "ddns.update.v1"
	ResultType = "ddns.result.v1"

	IPv4 = "ipv4"
	IPv6 = "ipv6"
)

// familyName is how a message names a family.
var familyName = map[string]string{IPv4: "IPv4", IPv6: "IPv6"}

// An outcome's messages. A {detail} is text from elsewhere: a library's error or the provider's answer.
const (
	outcomeAddressInvalid       msg.Key = "ddns.outcome.addressInvalid"
	outcomeAnswerMismatch       msg.Key = "ddns.outcome.answerMismatch"
	outcomeCheckFailed          msg.Key = "ddns.outcome.checkFailed"
	outcomeCheckNotAddress      msg.Key = "ddns.outcome.checkNotAddress"
	outcomeCheckNotPublic       msg.Key = "ddns.outcome.checkNotPublic"
	outcomeCheckStatus          msg.Key = "ddns.outcome.checkStatus"
	outcomeCheckURLInvalid      msg.Key = "ddns.outcome.checkURLInvalid"
	outcomeCheckUnreadable      msg.Key = "ddns.outcome.checkUnreadable"
	outcomeCheckWrongFamily     msg.Key = "ddns.outcome.checkWrongFamily"
	outcomeCreateRecordFailed   msg.Key = "ddns.outcome.createRecordFailed"
	outcomeCreateRecordRefused  msg.Key = "ddns.outcome.createRecordRefused"
	outcomeDuckDNSRefused       msg.Key = "ddns.outcome.duckdnsRefused"
	outcomeFindRecordFailed     msg.Key = "ddns.outcome.findRecordFailed"
	outcomeFindRecordRefused    msg.Key = "ddns.outcome.findRecordRefused"
	outcomeHeaderLineBreak      msg.Key = "ddns.outcome.headerLineBreak"
	outcomeHetznerActionFailed  msg.Key = "ddns.outcome.hetznerActionFailed"
	outcomeHetznerActionPending msg.Key = "ddns.outcome.hetznerActionPending"
	outcomeNoZone               msg.Key = "ddns.outcome.noZone"
	outcomeOtherRecords         msg.Key = "ddns.outcome.otherRecords"
	outcomePorkbunNoDomain      msg.Key = "ddns.outcome.porkbunNoDomain"
	outcomeRegexInvalid         msg.Key = "ddns.outcome.regexInvalid"
	outcomeRequestFailed        msg.Key = "ddns.outcome.requestFailed"
	outcomeRFC2136Algorithm     msg.Key = "ddns.outcome.rfc2136Algorithm"
	outcomeRFC2136Clock         msg.Key = "ddns.outcome.rfc2136Clock"
	outcomeRFC2136Failed        msg.Key = "ddns.outcome.rfc2136Failed"
	outcomeRFC2136KeyNotBase64  msg.Key = "ddns.outcome.rfc2136KeyNotBase64"
	outcomeRFC2136NotSigned     msg.Key = "ddns.outcome.rfc2136NotSigned"
	outcomeRFC2136Rcode         msg.Key = "ddns.outcome.rfc2136Rcode"
	outcomeRFC2136WrongKey      msg.Key = "ddns.outcome.rfc2136WrongKey"
	outcomeSecretsUnavailable   msg.Key = "ddns.outcome.secretsUnavailable"
	outcomeSettingsUnreadable   msg.Key = "ddns.outcome.settingsUnreadable"
	outcomeStatus               msg.Key = "ddns.outcome.status"
	outcomeStatusAnswer         msg.Key = "ddns.outcome.statusAnswer"
	outcomeURLInvalid           msg.Key = "ddns.outcome.urlInvalid"
	outcomeURLNotHTTPS          msg.Key = "ddns.outcome.urlNotHTTPS"
	outcomeUnexpectedAnswer     msg.Key = "ddns.outcome.unexpectedAnswer"
	outcomeUnknownProvider      msg.Key = "ddns.outcome.unknownProvider"
	outcomeUpdateRecordFailed   msg.Key = "ddns.outcome.updateRecordFailed"
	outcomeUpdateRecordRefused  msg.Key = "ddns.outcome.updateRecordRefused"
	outcomeWaitingAddress       msg.Key = "ddns.outcome.waitingAddress"
	outcomeWrongFamily          msg.Key = "ddns.outcome.wrongFamily"
	outcomeZoneFailed           msg.Key = "ddns.outcome.zoneFailed"
)

// CheckPresets are the check services an entry may name, by family. ipify and icanhazip answer over https with the
// address alone. dyndns and noip answer over plain http only, so an on-path attacker can answer with another address:
// naming one is the administrator's choice of that. dyndns answers with HTML holding "Current IP Address: <address>",
// noip with the address alone.
var CheckPresets = map[string]map[string]string{
	"ipify":     {IPv4: "https://api.ipify.org", IPv6: "https://api6.ipify.org"},
	"icanhazip": {IPv4: "https://ipv4.icanhazip.com", IPv6: "https://ipv6.icanhazip.com"},
	"dyndns":    {IPv4: "http://checkip.dyndns.org", IPv6: "http://checkipv6.dyndns.org"},
	"noip":      {IPv4: "http://ip1.dynupdate.no-ip.com", IPv6: "http://ip1.dynupdate6.no-ip.com"},
}

// ULA is the unique local range in use (RFC 4193): its addresses reach every network of the site, so a split-horizon
// zone can publish them. fc00::/8, its other half, was never assigned.
var ULA = netip.MustParsePrefix("fd00::/8")

// checkDefault is the preset a check source asks when it names none.
const checkDefault = "ipify"

// CheckService is the URL a check source of family asks for its service: a preset's (ipify when none is named), or
// the custom URL.
func CheckService(family, service string) string {
	if service == "" {
		service = checkDefault
	}
	if p, ok := CheckPresets[service]; ok {
		return p[family]
	}
	return service
}

// Destination is where the job sends, as far as it says without its secrets: its provider, hostname and settings,
// and which secret fills each credential. Its secrets are read only for the destination saved with them.
func (j Job) Destination() string {
	raw, _ := json.Marshal([]any{j.Provider, j.Hostname, j.Settings, j.SecretNames})
	return string(raw) // settings are JSON on both sides: the store keeps them so, and the bus decodes them so
}

// SecretsUnavailable is the result of a job whose secrets andaru-outbound cannot read: a failure, which the engine
// retries, for each family the job would send or check. A family it carries only as its last address keeps its state,
// as Run leaves it.
func SecretsUnavailable(job Job) Result {
	r := Result{Request: job.ID, At: time.Now().UTC()}
	asks := func(t *Target) *Outcome {
		if t == nil || !t.Due && t.Check == "" {
			return nil
		}
		return &Outcome{Error: msg.New(outcomeSecretsUnavailable)}
	}
	r.IPv4, r.IPv6 = asks(job.IPv4), asks(job.IPv6)
	return r
}

// Topic is where an entry's jobs are published; ResultTopic is where their results are.
func Topic(entry string) string       { return "ddns-update/" + entry }
func ResultTopic(entry string) string { return "ddns-result/" + entry }

// Job asks for one update of an entry's records. It names the entry's secrets and carries none of their values:
// andaru-outbound reads them from delivery.SecretsFile into Secrets, which no job on the bus holds.
type Job struct {
	// ID is the job's own, which its result carries.
	ID       string          `json:"id"`
	Entry    string          `json:"entry"`
	Hostname string          `json:"hostname"`
	Provider string          `json:"provider"`
	Settings json.RawMessage `json:"settings,omitempty"`
	// SecretNames names the secret of each credential, by the name the provider (or a Custom template) knows it by.
	SecretNames map[string]string `json:"secrets,omitempty"`
	// Secrets are the credentials' values, by the same names, once andaru-outbound has read them. Each prints as ***.
	Secrets map[string]secret.SecretValue `json:"-"`
	// IPv4 and IPv6 are the families the entry publishes that have an address, or a check to find it.
	IPv4 *Target `json:"ipv4,omitempty"`
	IPv6 *Target `json:"ipv6,omitempty"`
	// Expires is when the job is stale: the engine has asked again by then.
	Expires time.Time `json:"expires"`
}

// Target is one family's part of a job.
type Target struct {
	// Address is the address to publish; empty when Check finds it.
	Address string `json:"address,omitempty"`
	// Check is the check service to ask for the public address.
	Check string `json:"check,omitempty"`
	// Local is the uplink's own address the family's requests leave from, when known.
	Local string `json:"local,omitempty"`
	// Last is the address the provider last accepted: a check that sees it sends nothing unless Due.
	Last string `json:"last,omitempty"`
	// Due says the family is sent: its address changed, its forceAfter passed, or Update now asked.
	Due bool `json:"due,omitempty"`
}

// Result is the outcome of a job, for each family it checked or sent.
type Result struct {
	Request string    `json:"request"`
	IPv4    *Outcome  `json:"ipv4,omitempty"`
	IPv6    *Outcome  `json:"ipv6,omitempty"`
	At      time.Time `json:"at"`
}

// Outcome is one family's.
type Outcome struct {
	// Address is the address published, or the one the check saw.
	Address string `json:"address,omitempty"`
	OK      bool   `json:"ok"`
	// Unchanged says the check saw the last published address, or the provider held it already: nothing was sent.
	Unchanged bool       `json:"unchanged,omitempty"`
	Error     *msg.Error `json:"error,omitempty"`
	// Stop says the answer means the entry must not be tried again until it changes: bad credentials, an unknown host.
	Stop bool `json:"stop,omitempty"`
	// Waiting says why nothing was sent: the request needs an address the job does not have. It is no failure.
	Waiting *msg.Error `json:"waiting,omitempty"`
	// Message notes what an OK outcome left as it was, such as the name's other records.
	Message *msg.Error `json:"message,omitempty"`
}

// Net is how the providers reach the network.
type Net struct {
	// HTTP returns a client for family (IPv4, IPv6, or "" for either) whose connections leave from local, when set.
	// Unless private, it reaches public addresses only. It verifies TLS and follows no redirect.
	HTTP func(family, local string, private bool) *http.Client
	// Endpoints overrides the providers' API base URLs, by provider; for tests.
	Endpoints map[string]string
}

func (n *Net) endpoint(provider string) string {
	if e := n.Endpoints[provider]; e != "" {
		return strings.TrimRight(e, "/")
	}
	if e, ok := dnsapi.Endpoints[provider]; ok {
		return e
	}
	return map[string]string{"duckdns": "https://www.duckdns.org"}[provider]
}

// Provider updates one host name's A and AAAA records.
type Provider interface {
	// Families says which families the provider can update.
	Families() (ipv4, ipv6 bool)
	// Update sends the due families' addresses, each in job's target, and returns each sent family's outcome.
	Update(ctx context.Context, n *Net, job Job, due map[string]netip.Addr, all map[string]netip.Addr) map[string]Outcome
}

var providers = map[string]Provider{
	"custom":       custom{},
	"rfc2136":      rfc2136{},
	"duckdns":      duckdns{},
	"cloudflare":   cloudflare{},
	"hetzner":      hetzner{},
	"digitalocean": digitalocean{},
	"porkbun":      porkbun{},
}

// Families says which families provider can update; both false for one Andaru does not know.
func Families(provider string) (ipv4, ipv6 bool) {
	if p, ok := providers[provider]; ok {
		return p.Families()
	}
	return false, false
}

const maxAnswer = 64 << 10

// Run runs a job: it asks the check services of the families that have one, then sends the due families through the
// provider. Its errors hold no secret.
func Run(ctx context.Context, n *Net, job Job) Result {
	r := Result{Request: job.ID}
	p, ok := providers[job.Provider]
	forms := secretForms(job)
	set := func(family string, o Outcome) {
		if o.Error != nil {
			params := map[string]any{}
			for k, v := range o.Error.Params {
				switch v.(type) {
				case int, int8, int16, int32, int64, uint, uint8, uint16, uint32, uint64, float32, float64:
				default:
					v = clip(redact(fmt.Sprint(v), forms)) // redacted whole, then cut: a cut could leave part of a secret
				}
				params[k] = v
			}
			o.Error = o.Error.With(params)
		}
		if family == IPv4 {
			r.IPv4 = &o
		} else {
			r.IPv6 = &o
		}
	}
	due, all := map[string]netip.Addr{}, map[string]netip.Addr{}
	for _, f := range []struct {
		family string
		t      *Target
	}{{IPv4, job.IPv4}, {IPv6, job.IPv6}} {
		if f.t == nil {
			continue
		}
		if !ok {
			set(f.family, Outcome{Error: msg.New(outcomeUnknownProvider).With(map[string]any{"provider": job.Provider}), Stop: true})
			continue
		}
		var a netip.Addr
		var m *msg.Error
		var err error
		if f.t.Check != "" {
			a, m = check(ctx, n.HTTP(f.family, f.t.Local, false), f.family, f.t.Check)
		} else if a, err = netip.ParseAddr(f.t.Address); err != nil {
			m = msg.Wrap(outcomeAddressInvalid, err)
		} else if !familyOf(a, f.family) {
			m = msg.New(outcomeWrongFamily).With(map[string]any{"family": familyName[f.family]})
		}
		if m != nil {
			set(f.family, Outcome{Error: m})
			continue
		}
		all[f.family] = a
		if f.t.Due || f.t.Check != "" && a.String() != f.t.Last {
			due[f.family] = a
		} else if f.t.Check != "" {
			set(f.family, Outcome{Address: a.String(), OK: true, Unchanged: true})
		}
	}
	if len(due) > 0 {
		for family, o := range p.Update(ctx, n, job, due, all) {
			set(family, o)
		}
	}
	r.At = time.Now().UTC()
	return r
}

func familyOf(a netip.Addr, family string) bool {
	if family == IPv4 {
		return a.Is4()
	}
	return a.Is6() && !a.Is4In6() && a.Zone() == ""
}

// check asks service for the public address of family, over client.
func check(ctx context.Context, client *http.Client, family, service string) (netip.Addr, *msg.Error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, service, nil)
	if err != nil {
		return netip.Addr{}, msg.New(outcomeCheckURLInvalid)
	}
	status, text, err := send(client, req, 1024)
	if err != nil {
		return netip.Addr{}, msg.Wrap(outcomeCheckFailed, err)
	}
	if status != http.StatusOK {
		return netip.Addr{}, msg.New(outcomeCheckStatus).With(map[string]any{"status": status})
	}
	if _, rest, ok := strings.Cut(text, "Current IP Address:"); ok { // dyndns's HTML
		text, _, _ = strings.Cut(rest, "<")
		text = strings.TrimSpace(text)
	} else if strings.HasPrefix(text, "{") {
		var v struct {
			IP string `json:"ip"`
		}
		if json.Unmarshal([]byte(text), &v) != nil {
			return netip.Addr{}, msg.New(outcomeCheckUnreadable)
		}
		text = v.IP
	}
	a, err := netip.ParseAddr(text)
	switch {
	case err != nil:
		return netip.Addr{}, msg.New(outcomeCheckNotAddress).With(map[string]any{"answer": snippet(text)})
	case !familyOf(a, family):
		return netip.Addr{}, msg.New(outcomeCheckWrongFamily).With(map[string]any{"address": a.String(), "family": familyName[family]})
	case !dnsapi.Public(a):
		return netip.Addr{}, msg.New(outcomeCheckNotPublic).With(map[string]any{"address": a.String()})
	}
	return a, nil
}

// send sends req as andaru-outbound and returns the answer's status and trimmed body, up to limit bytes. Its errors
// hold no URL.
func send(client *http.Client, req *http.Request, limit int64) (int, string, error) {
	req.Header.Set("User-Agent", "andaru-outbound")
	resp, err := client.Do(req)
	if err != nil {
		return 0, "", unwrapURL(err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, limit))
	if err != nil {
		return 0, "", unwrapURL(err)
	}
	return resp.StatusCode, strings.TrimSpace(string(body)), nil
}

// unwrapURL drops the URL from a request's error: it may hold a token.
func unwrapURL(err error) error {
	if ue := (*url.Error)(nil); errors.As(err, &ue) {
		return ue.Err
	}
	return err
}

// secretForms are the job's secrets as an answer may echo them: raw, query-, path- and JSON-escaped, and Custom's
// Basic credentials in base64; longest first, so no shorter form breaks a longer one.
func secretForms(job Job) []string {
	var forms []string
	for _, value := range job.Secrets {
		v := string(value)
		if v == "" {
			continue
		}
		j, _ := json.Marshal(v)
		forms = append(forms, v, url.QueryEscape(v), url.PathEscape(v), pathEscape(v), string(j[1:len(j)-1]))
	}
	var basic struct{ Auth, Username string }
	if job.Provider == "custom" && json.Unmarshal(job.Settings, &basic) == nil && basic.Auth == "basic" {
		forms = append(forms, base64.StdEncoding.EncodeToString([]byte(basic.Username+":"+string(job.Secrets["password"]))))
	}
	slices.SortFunc(forms, func(a, b string) int { return cmp.Compare(len(b), len(a)) })
	return slices.Compact(forms)
}

// redact replaces each of forms in s.
func redact(s string, forms []string) string {
	for _, v := range forms {
		s = strings.ReplaceAll(s, v, "[redacted]")
	}
	return s
}

// snippet is an answer, trimmed, with control characters shown as replacement characters. Run cuts it once redacted.
func snippet(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return '�'
		}
		return r
	}, strings.TrimSpace(s))
}

// clip cuts an error's text to 300 bytes, once Run has redacted it.
func clip(s string) string {
	if len(s) > 300 {
		s = strings.ToValidUTF8(s[:300], "") + "…"
	}
	return s
}

// names are the zones a host name may be in, itself first.
func names(host string) []string { return append([]string{host}, dnsapi.Zones(host)...) }

// recordType is family's record type.
func recordType(family string) string {
	if family == IPv4 {
		return "A"
	}
	return "AAAA"
}

// each runs send for every due family, and returns their outcomes.
func each(due map[string]netip.Addr, send func(family string, a netip.Addr) Outcome) map[string]Outcome {
	out := map[string]Outcome{}
	for family, a := range due {
		o := send(family, a)
		if o.Address == "" {
			o.Address = a.String()
		}
		out[family] = o
	}
	return out
}

// failed is an outcome for m; a stop answer when stop.
func failed(m *msg.Error, stop bool) Outcome { return Outcome{Error: m, Stop: stop} }
