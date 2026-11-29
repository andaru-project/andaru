package ddns

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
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
		IPv4: &Target{Check: []string{f.srv.URL + "/ip"}, Local: "192.0.2.10", Last: "8.8.4.4"}}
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
	f := newFake(t, true,
		exchange{method: "GET", uri: "/a", status: 200, answer: "100.64.1.2"},
		exchange{method: "GET", uri: "/b", status: 200, answer: "2001:4860::1"},
	)
	n, _ := f.net("")
	r := Run(context.Background(), n, Job{Provider: "custom", IPv4: &Target{Check: []string{f.srv.URL + "/a", f.srv.URL + "/b"}}})
	o := outcome(t, r, IPv4)
	if o.OK || !strings.Contains(o.Error, "100.64.1.2 is not a public address") || !strings.Contains(o.Error, "not an ipv4 address") {
		t.Fatalf("outcome %+v", o)
	}
}

func TestRunRedactsSecrets(t *testing.T) {
	f := newFake(t, true, exchange{method: "GET", uri: "/u?k=s3cr3t-token&ip=2001%3A4860%3A%3A8", status: 401, answer: "bad key s3cr3t-token"})
	n, _ := f.net("")
	r := Run(context.Background(), n, Job{Provider: "custom", Hostname: "h", Secrets: map[string]string{"key": "s3cr3t-token"},
		Settings: settings(t, CustomSettings{URL: f.srv.URL + "/u?k={secret.key}&ip={ip}"}), IPv6: &Target{Address: "2001:4860::8", Due: true}})
	o := outcome(t, r, IPv6)
	if o.OK || o.Stop || strings.Contains(o.Error, "s3cr3t") || !strings.Contains(o.Error, "status 401: bad key [redacted]") {
		t.Fatalf("outcome %+v", o)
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
		r := Run(context.Background(), n, Job{Provider: "custom", Secrets: map[string]string{"password": secret, "short": "x"},
			Settings: settings(t, CustomSettings{URL: f.srv.URL + "/u", Auth: "basic", Username: "me"}), IPv4: &Target{Address: "8.8.8.8", Due: true}})
		if o := outcome(t, r, IPv4); o.Error != "status 500: echo [redacted]" {
			t.Fatalf("echo %s: outcome %+v", echo, o)
		}
	}
}
