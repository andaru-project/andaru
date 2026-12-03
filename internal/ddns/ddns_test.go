package ddns

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"testing"

	"github.com/andaru-project/andaru/internal/msg"
	"github.com/andaru-project/andaru/internal/secret"
)

// exchange is one request a fake provider expects, exactly, and its answer.
type exchange struct {
	method, uri string
	header      map[string]string
	body        string
	status      int
	answer      string
}

// fake serves exchanges in order and fails the test on any request that differs.
type fake struct {
	t    *testing.T
	mu   sync.Mutex
	want []exchange
	srv  *httptest.Server
}

func newFake(t *testing.T, tls bool, want ...exchange) *fake {
	f := &fake{t: t, want: want}
	h := http.HandlerFunc(f.serve)
	if tls {
		f.srv = httptest.NewTLSServer(h)
	} else {
		f.srv = httptest.NewServer(h)
	}
	t.Cleanup(func() {
		f.srv.Close()
		f.mu.Lock()
		defer f.mu.Unlock()
		if len(f.want) > 0 {
			t.Errorf("%d requests not made, next %s %s", len(f.want), f.want[0].method, f.want[0].uri)
		}
	})
	return f
}

func (f *fake) serve(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	body, _ := io.ReadAll(r.Body)
	if len(f.want) == 0 {
		f.t.Errorf("unexpected request %s %s", r.Method, r.RequestURI)
		w.WriteHeader(500)
		return
	}
	e := f.want[0]
	f.want = f.want[1:]
	if r.Method != e.method || r.RequestURI != e.uri {
		f.t.Errorf("request %s %s, want %s %s", r.Method, r.RequestURI, e.method, e.uri)
	}
	for k, v := range e.header {
		if got := r.Header.Get(k); got != v {
			f.t.Errorf("%s %s: header %s = %q, want %q", e.method, e.uri, k, got, v)
		}
	}
	if string(body) != e.body {
		f.t.Errorf("%s %s: body %s, want %s", e.method, e.uri, body, e.body)
	}
	w.WriteHeader(e.status)
	_, _ = io.WriteString(w, e.answer)
}

// net is a Net whose clients reach the fake, recording what each was asked for.
func (f *fake) net(provider string) (*Net, *[]string) {
	var asked []string
	var mu sync.Mutex
	return &Net{Endpoints: map[string]string{provider: f.srv.URL}, HTTP: func(family, local string, private bool) *http.Client {
		mu.Lock()
		asked = append(asked, family+"|"+local+"|"+map[bool]string{true: "private", false: "public"}[private])
		mu.Unlock()
		c := f.srv.Client()
		c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
		return c
	}}, &asked
}

func settings(t *testing.T, v any) json.RawMessage {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// text is m's English, or nothing.
func text(m *msg.Error) string {
	if m == nil {
		return ""
	}
	return m.Error()
}

func outcome(t *testing.T, r Result, family string) Outcome {
	t.Helper()
	o := map[string]*Outcome{IPv4: r.IPv4, IPv6: r.IPv6}[family]
	if o == nil {
		t.Fatalf("no %s outcome in %+v", family, r)
	}
	return *o
}

func TestCheckSendsOnlyAChangedAddress(t *testing.T) {
	f := newFake(t, true,
		exchange{method: "GET", uri: "/ip", status: 200, answer: "8.8.4.4\n"},
		exchange{method: "GET", uri: "/ip", status: 200, answer: `{"ip":"8.8.8.8"}`},
		exchange{method: "GET", uri: "/update?ip=8.8.8.8", status: 200, answer: "good"},
	)
	n, asked := f.net("")
	job := Job{ID: "r1", Hostname: "h.example.com", Provider: "custom", Settings: settings(t, CustomSettings{URL: f.srv.URL + "/update?ip={ip}"}),
		IPv4: &Target{Check: f.srv.URL + "/ip", Local: "192.0.2.10", Last: "8.8.4.4"}}
	r := Run(context.Background(), n, job)
	if o := outcome(t, r, IPv4); !o.OK || !o.Unchanged || o.Address != "8.8.4.4" {
		t.Fatalf("unchanged check: %+v", o)
	}
	r = Run(context.Background(), n, job)
	if o := outcome(t, r, IPv4); !o.OK || o.Unchanged || o.Address != "8.8.8.8" {
		t.Fatalf("changed check: %+v", o)
	}
	if r.Request != "r1" || r.IPv6 != nil {
		t.Fatalf("result %+v", r)
	}
	want := []string{"ipv4|192.0.2.10|public", "ipv4|192.0.2.10|public", "ipv4|192.0.2.10|public"}
	if strings.Join(*asked, ",") != strings.Join(want, ",") {
		t.Fatalf("clients %v, want %v", *asked, want)
	}
}

func TestCheckRefusesAnAnswerThatIsNotPublic(t *testing.T) {
	f := newFake(t, true, exchange{method: "GET", uri: "/a", status: 200, answer: "100.64.1.2"})
	n, _ := f.net("")
	r := Run(context.Background(), n, Job{Provider: "custom", IPv4: &Target{Check: f.srv.URL + "/a"}})
	if o := outcome(t, r, IPv4); o.OK || !strings.Contains(text(o.Error), "100.64.1.2 is not a public address") {
		t.Fatalf("outcome %+v", o)
	}
}

// Each family's check service: ipify when none is named, a named preset's (https or plain http), or a custom URL.
func TestCheckService(t *testing.T) {
	for _, c := range []struct{ family, service, want string }{
		{IPv4, "", "https://api.ipify.org"},
		{IPv6, "", "https://api6.ipify.org"},
		{IPv4, "ipify", "https://api.ipify.org"},
		{IPv6, "ipify", "https://api6.ipify.org"},
		{IPv4, "icanhazip", "https://ipv4.icanhazip.com"},
		{IPv6, "icanhazip", "https://ipv6.icanhazip.com"},
		{IPv4, "dyndns", "http://checkip.dyndns.org"},
		{IPv6, "dyndns", "http://checkipv6.dyndns.org"},
		{IPv4, "noip", "http://ip1.dynupdate.no-ip.com"},
		{IPv6, "noip", "http://ip1.dynupdate6.no-ip.com"},
		{IPv6, "https://api64.ipify.org", "https://api64.ipify.org"},
	} {
		if got := CheckService(c.family, c.service); got != c.want {
			t.Errorf("%s %q: %s, want %s", c.family, c.service, got, c.want)
		}
	}
}

// An IPv6 check asks over IPv6 from the uplink's address, and takes dyndns's HTML answer as well as a plain one.
func TestCheckIPv6(t *testing.T) {
	f := newFake(t, false,
		exchange{method: "GET", uri: "/ip", status: 200, answer: "<html><head><title>Current IP Check</title></head><body>Current IP Address: 2001:4860:4860::8888</body></html>\r\n"},
		exchange{method: "GET", uri: "/update?ip=2001%3A4860%3A4860%3A%3A8888", status: 200, answer: "good"},
	)
	n, asked := f.net("")
	job := Job{ID: "r1", Hostname: "h.example.com", Provider: "custom", Settings: settings(t, CustomSettings{URL: f.srv.URL + "/update?ip={ip}", AllowInsecureHTTP: true}),
		IPv6: &Target{Check: f.srv.URL + "/ip", Local: "2001:4860::5"}}
	if o := outcome(t, Run(context.Background(), n, job), IPv6); !o.OK || o.Address != "2001:4860:4860::8888" {
		t.Fatalf("outcome %+v", o)
	}
	if (*asked)[0] != "ipv6|2001:4860::5|public" {
		t.Fatalf("clients %v", *asked)
	}
}

// An IPv6 answer must be one global unicast address: not link-local, unique local, IPv4-mapped or zoned.
func TestCheckRefusesAnIPv6AnswerThatIsNotPublic(t *testing.T) {
	for _, answer := range []string{"fe80::1", "fd00::1", "::ffff:8.8.8.8", "2001:4860::1%eth0", "8.8.8.8", "2001:4860::1 2001:4860::2"} {
		f := newFake(t, true, exchange{method: "GET", uri: "/a", status: 200, answer: answer})
		n, _ := f.net("")
		r := Run(context.Background(), n, Job{Provider: "custom", IPv6: &Target{Check: f.srv.URL + "/a"}})
		if o := outcome(t, r, IPv6); o.OK || o.Error == nil {
			t.Fatalf("answer %s: outcome %+v", answer, o)
		}
	}
}

func TestRunRedactsSecrets(t *testing.T) {
	f := newFake(t, true, exchange{method: "GET", uri: "/u?k=s3cr3t-token&ip=2001%3A4860%3A%3A8", status: 401, answer: "bad key s3cr3t-token"})
	n, _ := f.net("")
	r := Run(context.Background(), n, Job{Provider: "custom", Hostname: "h", Secrets: revealed(map[string]string{"key": "s3cr3t-token"}),
		Settings: settings(t, CustomSettings{URL: f.srv.URL + "/u?k={secret.key}&ip={ip}"}), IPv6: &Target{Address: "2001:4860::8", Due: true}})
	o := outcome(t, r, IPv6)
	if o.OK || o.Stop || o.Error.Params["detail"] != "bad key [redacted]" || o.Error.Error() != "The provider answered with status 401: bad key [redacted]." {
		t.Fatalf("outcome %+v", o)
	}
	// The result as published: the secret is in neither the message's English nor its params.
	if raw, _ := json.Marshal(r); strings.Contains(string(raw), "s3cr3t") || !strings.Contains(string(raw), `"params":{"detail":"bad key [redacted]","status":401}`) {
		t.Fatalf("published %s", raw)
	}
}

func TestRunSkipsAFamilyThatIsNotDue(t *testing.T) {
	n := &Net{HTTP: func(string, string, bool) *http.Client { t.Fatal("no request expected"); return nil }}
	r := Run(context.Background(), n, Job{Provider: "cloudflare", IPv4: &Target{Address: "8.8.8.8"}})
	if r.IPv4 != nil || r.IPv6 != nil {
		t.Fatalf("result %+v", r)
	}
}

// An answer that echoes a secret escaped, or Basic auth's credentials, is redacted too; so is a short secret.
func TestRunRedactsEscapedSecrets(t *testing.T) {
	const secret = `a b/"c`
	basic := base64.StdEncoding.EncodeToString([]byte("me:" + secret))
	for _, echo := range []string{url.QueryEscape(secret), url.PathEscape(secret), `a b/\"c`, basic, "x"} {
		f := newFake(t, true, exchange{method: "GET", uri: "/u", status: 500, answer: "echo " + echo})
		n, _ := f.net("")
		r := Run(context.Background(), n, Job{Provider: "custom", Secrets: revealed(map[string]string{"password": secret, "short": "x"}),
			Settings: settings(t, CustomSettings{URL: f.srv.URL + "/u", Auth: "basic", Username: "me"}), IPv4: &Target{Address: "8.8.8.8", Due: true}})
		if o := outcome(t, r, IPv4); text(o.Error) != "The provider answered with status 500: echo [redacted]." {
			t.Fatalf("echo %s: outcome %+v", echo, o)
		}
	}
}

// A secret near the end of a long answer is redacted before the error is cut, so no part of it shows; so is its
// path-escaped form, which Custom sends before the query.
func TestRunRedactsBeforeCutting(t *testing.T) {
	secret := "a b:c@d-secret-value"
	answer := strings.Repeat("x", 190) + secret + " " + pathEscape(secret)
	f := newFake(t, true, exchange{method: "GET", uri: "/u", status: 400, answer: answer})
	n, _ := f.net("")
	s := CustomSettings{URL: f.srv.URL + "/u"}
	r := Run(context.Background(), n, Job{Provider: "custom", Hostname: "h.example.com", Settings: settings(t, s), Secrets: revealed(map[string]string{"k": secret}),
		IPv4: &Target{Address: "8.8.8.8", Due: true}})
	o := outcome(t, r, IPv4)
	if strings.Contains(text(o.Error), "a b") || strings.Contains(text(o.Error), "a%20b") || !strings.Contains(text(o.Error), "[redacted]") {
		t.Fatalf("error %q", text(o.Error))
	}
}

// A result published before messages had keys still reads after an upgrade: the durable bus replays it.
func TestResultReadsLegacyText(t *testing.T) {
	var r Result
	if err := json.Unmarshal([]byte(`{"request":"j","ipv4":{"ok":false,"error":"status 500"},"ipv6":{"ok":true,"waiting":"w","message":"m"}}`), &r); err != nil {
		t.Fatal(err)
	}
	if r.IPv4.Error.Error() != "status 500" || r.IPv6.Waiting.Error() != "w" || r.IPv6.Message.Error() != "m" {
		t.Fatalf("result %+v %+v", r.IPv4, r.IPv6)
	}
}

// echo is a provider whose outcome holds params of every kind, each echoing the secret.
type echo struct{}

func (echo) Families() (bool, bool) { return true, true }

func (echo) Update(_ context.Context, _ *Net, job Job, due, _ map[string]netip.Addr) map[string]Outcome {
	s := string(job.Secrets["k"])
	return each(due, func(string, netip.Addr) Outcome {
		return failed(msg.New(outcomeStatusAnswer).With(map[string]any{"status": 401, "detail": []string{s}, "flag": errors.New(s), "long": strings.Repeat("x", 400)}), false)
	})
}

// Every param but a number is redacted and cut, whatever its type.
func TestRunRedactsEveryParam(t *testing.T) {
	providers["echo"] = echo{}
	defer delete(providers, "echo")
	r := Run(context.Background(), &Net{}, Job{Provider: "echo", Secrets: revealed(map[string]string{"k": "s3cr3t"}), IPv4: &Target{Address: "8.8.8.8", Due: true}})
	p := outcome(t, r, IPv4).Error.Params
	if p["status"] != 401 || p["detail"] != "[[redacted]]" || p["flag"] != "[redacted]" || len(p["long"].(string)) > 303 {
		t.Fatalf("params %#v", p)
	}
}

// An address that does not read says so, apart from one of the other family.
func TestRunTellsAnUnreadableAddress(t *testing.T) {
	r := Run(context.Background(), &Net{}, Job{Provider: "cloudflare", IPv4: &Target{Address: "garbage", Due: true}, IPv6: &Target{Address: "8.8.8.8", Due: true}})
	if o := outcome(t, r, IPv4); o.Error.Key != outcomeAddressInvalid || o.Error.Params["detail"] == "" {
		t.Fatalf("ipv4 %+v", o)
	}
	if o := outcome(t, r, IPv6); o.Error.Key != outcomeWrongFamily || o.Error.Error() != "The address is not an IPv6 address." {
		t.Fatalf("ipv6 %+v", o)
	}
}

// A job on the bus names its secrets and holds none of their values.
func TestJobCarriesNoSecretValue(t *testing.T) {
	token, _ := secret.Ref("CF", true).Reveal(secret.Map{"CF": "T0K3N"})
	job := Job{SecretNames: map[string]string{"apiToken": "CF"}, Secrets: map[string]secret.SecretValue{"apiToken": token}}
	raw, err := json.Marshal(job)
	if err != nil || strings.Contains(string(raw), "T0K3N") || !strings.Contains(string(raw), `"secrets":{"apiToken":"CF"}`) {
		t.Fatalf("job %s %v", raw, err)
	}
	// Nor does it print one, as a log line or an error would show it.
	if s := fmt.Sprintf("%v %+v %#v", job, job, job); strings.Contains(s, "T0K3N") || !strings.Contains(s, "apiToken:***") {
		t.Fatalf("job prints as %s", s)
	}
}

// Each of the provider, hostname, settings and secret names is part of where a job sends.
func TestDestinationNamesWhereAJobSends(t *testing.T) {
	job := Job{Provider: "custom", Hostname: "home.example.com", Settings: json.RawMessage(`{"url":"https://a.example/u"}`),
		SecretNames: map[string]string{"k": "K"}}
	for name, other := range map[string]Job{
		"provider": {Provider: "duckdns", Hostname: job.Hostname, Settings: job.Settings, SecretNames: job.SecretNames},
		"hostname": {Provider: job.Provider, Hostname: "other.example.com", Settings: job.Settings, SecretNames: job.SecretNames},
		"settings": {Provider: job.Provider, Hostname: job.Hostname, Settings: json.RawMessage(`{"url":"https://b.example/u"}`), SecretNames: job.SecretNames},
		"names":    {Provider: job.Provider, Hostname: job.Hostname, Settings: job.Settings, SecretNames: map[string]string{"k": "L"}},
	} {
		if other.Destination() == job.Destination() {
			t.Errorf("%s: a change keeps the destination", name)
		}
	}
	// Encoding a job and decoding it, as the bus does, keeps its destination, whatever the settings' spacing.
	spaced := job
	spaced.Settings = json.RawMessage(`{ "url": "https://a.example/u" }`)
	raw, _ := json.Marshal(spaced)
	var back Job
	if err := json.Unmarshal(raw, &back); err != nil || back.Destination() != job.Destination() {
		t.Fatalf("round trip %s %v", back.Destination(), err)
	}
}

// A job without its secrets fails only the families it would send or check: an unchanged family keeps its state.
func TestSecretsUnavailableFailsOnlyWhatTheJobAsks(t *testing.T) {
	r := SecretsUnavailable(Job{ID: "j", IPv4: &Target{Address: "8.8.8.8", Due: true}, IPv6: &Target{Address: "2001:db8::1"}})
	if r.Request != "j" || r.IPv4 == nil || r.IPv4.OK || r.IPv4.Stop || r.IPv4.Error == nil || r.IPv6 != nil {
		t.Fatalf("result %+v", r)
	}
	if r := SecretsUnavailable(Job{IPv6: &Target{Check: "https://api6.ipify.org"}}); r.IPv6 == nil || r.IPv6.OK {
		t.Fatalf("a check: %+v", r)
	}
}

// revealed loads values as andaru-outbound does, each secret named as its credential is.
func revealed(values map[string]string) map[string]secret.SecretValue {
	out := map[string]secret.SecretValue{}
	for name := range values {
		out[name], _ = secret.Ref(name, true).Reveal(secret.Map(values))
	}
	return out
}

type failingTransport struct{}

func (failingTransport) RoundTrip(*http.Request) (*http.Response, error) {
	return nil, errors.New("connection refused")
}

// A request that fails says why without its URL, which holds the token.
func TestTransportErrorHoldsNoURL(t *testing.T) {
	n := &Net{Endpoints: map[string]string{"duckdns": "https://duck.example"}, HTTP: func(string, string, bool) *http.Client {
		return &http.Client{Transport: failingTransport{}}
	}}
	r := Run(context.Background(), n, Job{Provider: "duckdns", Hostname: "home.duckdns.org", Secrets: revealed(map[string]string{"token": "a7c4d0ad-1"}),
		IPv4: &Target{Address: "8.8.8.8", Due: true}})
	o := outcome(t, r, IPv4)
	if e := text(o.Error); o.OK || !strings.Contains(e, "connection refused") || strings.Contains(e, "a7c4d0ad") || strings.Contains(e, "duck.example") {
		t.Fatalf("outcome %+v: %s", o, e)
	}
}
