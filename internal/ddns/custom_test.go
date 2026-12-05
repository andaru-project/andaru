package ddns

import (
	"context"
	"encoding/base64"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"
)

func TestCustomPerFamilyEscapesEachContext(t *testing.T) {
	f := newFake(t, true,
		exchange{method: "POST", uri: "/nic/update?hostname=h.example.com&myip=8.8.8.8&tok=a%26b%3Dc",
			header: map[string]string{"X-Key": "a&b=c", "Content-Type": "application/json",
				"Authorization": "Basic " + base64.StdEncoding.EncodeToString([]byte("me:pa\"ss"))},
			body: `{"ip":"8.8.8.8","other":"2001:4860::8","note":"pa\"ss"}`, status: 200, answer: "  good 8.8.8.8 \n"},
		exchange{method: "POST", uri: "/nic/update?hostname=h.example.com&myip=2001%3A4860%3A%3A8&tok=a%26b%3Dc",
			body: `{"ip":"2001:4860::8","other":"2001:4860::8","note":"pa\"ss"}`, status: 200, answer: "nochg 2001:4860::8"},
	)
	n, asked := f.net("")
	s := CustomSettings{Method: "POST", URL: f.srv.URL + "/nic/update?hostname={hostname}&myip=%IP%&tok={secret.tok}",
		Headers: map[string]string{"X-Key": "{secret.tok}", "Content-Type": "application/json"},
		Body:    `{"ip":"{ip}","other":"{ipv6}","note":"{secret.password}"}`, Auth: "basic", Username: "me",
		Success: &CustomSuccess{Regex: `^(good|nochg) {ip}$`}}
	job := Job{Hostname: "h.example.com", Provider: "custom", Settings: settings(t, s), Secrets: revealed(map[string]string{"tok": "a&b=c", "password": `pa"ss`}),
		IPv4: &Target{Address: "8.8.8.8", Local: "8.8.8.1", Due: true}, IPv6: &Target{Address: "2001:4860::8", Local: "2001:4860::1", Due: true}}
	// Families are sent in map order: serve them in a fixed one.
	job4 := job
	job4.IPv6 = &Target{Address: "2001:4860::8", Local: "2001:4860::1"}
	r := Run(context.Background(), n, job4)
	if o := outcome(t, r, IPv4); !o.OK || o.Address != "8.8.8.8" {
		t.Fatalf("ipv4: %+v", o)
	}
	if r.IPv6 != nil {
		t.Fatalf("ipv6 not due: %+v", r.IPv6)
	}
	job6 := job
	job6.IPv4 = &Target{Address: "8.8.8.8", Local: "8.8.8.1"}
	r = Run(context.Background(), n, job6)
	if o := outcome(t, r, IPv6); !o.OK {
		t.Fatalf("ipv6: %+v", o)
	}
	if want := []string{"ipv4|8.8.8.1|public", "ipv6|2001:4860::1|public"}; !slices.Equal(*asked, want) {
		t.Fatalf("clients %v, want %v", *asked, want)
	}
}

func TestCustomCombinedSendsOneRequestOverEitherFamily(t *testing.T) {
	f := newFake(t, true, exchange{method: "GET", uri: "/u?a=8.8.8.8&aaaa=2001%3A4860%3A%3A8", header: map[string]string{"Authorization": "Bearer t0ken"},
		status: 200, answer: "ok"})
	n, asked := f.net("")
	s := CustomSettings{URL: f.srv.URL + "/u?a={ipv4}&aaaa={ipv6}", Requests: "combined", Auth: "bearer", AllowPrivateAddress: true,
		Success: &CustomSuccess{Contains: "ok"}}
	r := Run(context.Background(), n, Job{Provider: "custom", Settings: settings(t, s), Secrets: revealed(map[string]string{"token": "t0ken"}),
		IPv4: &Target{Address: "8.8.8.8", Due: true}, IPv6: &Target{Address: "2001:4860::8"}})
	if o := outcome(t, r, IPv4); !o.OK || o.Address != "8.8.8.8" {
		t.Fatalf("ipv4 %+v", o)
	}
	if o := outcome(t, r, IPv6); !o.OK || o.Address != "2001:4860::8" {
		t.Fatalf("ipv6 %+v", o)
	}
	if want := []string{"||private"}; !slices.Equal(*asked, want) {
		t.Fatalf("clients %v", *asked)
	}
}

func TestCustomFailsAnAnswerThatDoesNotMatch(t *testing.T) {
	f := newFake(t, true, exchange{method: "GET", uri: "/u", status: 200, answer: "badauth"})
	n, _ := f.net("")
	r := Run(context.Background(), n, Job{Provider: "custom", Settings: settings(t, CustomSettings{URL: f.srv.URL + "/u", Success: &CustomSuccess{Regex: "good|nochg"}}),
		IPv4: &Target{Address: "8.8.8.8", Due: true}})
	if o := outcome(t, r, IPv4); o.OK || o.Stop || text(o.Error) != "The answer does not match: badauth." {
		t.Fatalf("outcome %+v", o)
	}
}

func TestCustomRefusesHTTPWithoutAllowInsecureHTTP(t *testing.T) {
	r := Run(context.Background(), &Net{HTTP: func(string, string, bool) *http.Client { return http.DefaultClient }}, Job{Provider: "custom", Settings: settings(t, CustomSettings{URL: "http://example.com/u"}),
		IPv4: &Target{Address: "8.8.8.8", Due: true}})
	if o := outcome(t, r, IPv4); o.OK || !strings.Contains(text(o.Error), "not a valid HTTPS URL") {
		t.Fatalf("outcome %+v", o)
	}
}

func TestCheckCustom(t *testing.T) {
	for _, c := range []struct {
		name   string
		s      CustomSettings
		v4, v6 bool
		want   map[string]string
	}{
		{"valid", CustomSettings{URL: "https://x.example/?ip=%IP%&h={hostname}&k={secret.k}", Body: "", Auth: "bearer"}, true, true, map[string]string{}},
		{"http", CustomSettings{URL: "http://x.example/"}, true, false, map[string]string{"/url": "An HTTP URL sends the credentials in the clear: it needs allowInsecureHttp."}},
		{"http allowed", CustomSettings{URL: "http://x.example/", AllowInsecureHTTP: true}, true, false, map[string]string{}},
		{"ftp", CustomSettings{URL: "ftp://x.example/"}, true, false, map[string]string{"/url": "Expected an HTTPS URL with a host."}},
		{"ip in combined", CustomSettings{URL: "https://x.example/{ip}", Requests: "combined"}, true, true,
			map[string]string{"/url": "{ip} names the family of one request; a combined request uses {ipv4} and {ipv6}."}},
		{"other family unpublished", CustomSettings{URL: "https://x.example/", Headers: map[string]string{"X": "{ipv6}"}}, true, false,
			map[string]string{"/headers/X": "{ipv6} names a family the entry does not publish."}},
		{"unknown secret", CustomSettings{URL: "https://x.example/", Method: "POST", Body: "{secret.nope}"}, true, false,
			map[string]string{"/body": "{secret.nope} names a secret the entry does not have."}},
		{"secret name the schema refuses", CustomSettings{URL: "https://x.example/?k={secret.api_key}"}, true, false,
			map[string]string{"/url": "{secret.api_key} is no secret placeholder: a secret's name is a letter, then up to 31 letters and digits."}},
		{"secret name too long", CustomSettings{URL: "https://x.example/", Headers: map[string]string{"X": "{secret.a" + strings.Repeat("b", 32) + "}"}}, true, false,
			map[string]string{"/headers/X": "{secret.a" + strings.Repeat("b", 32) + "} is no secret placeholder: a secret's name is a letter, then up to 31 letters and digits."}},
		{"get body", CustomSettings{URL: "https://x.example/", Body: "x"}, true, false, map[string]string{"/body": "A GET request has no body."}},
		{"basic without password", CustomSettings{URL: "https://x.example/", Auth: "basic"}, true, false,
			map[string]string{"/auth": `basic authentication needs the secret "password".`}},
		{"bad regex", CustomSettings{URL: "https://x.example/", Success: &CustomSuccess{Regex: "(good"}}, true, false,
			map[string]string{"/success/regex": "Expected a regular expression."}},
		{"combined naming one family of two", CustomSettings{URL: "https://x.example/?a={ipv4}", Requests: "combined"}, true, true,
			map[string]string{"/requests": "A combined request names the address of every family the entry publishes, or of none."}},
		{"combined naming none", CustomSettings{URL: "https://x.example/?h={hostname}", Requests: "combined"}, true, true, map[string]string{}},
	} {
		t.Run(c.name, func(t *testing.T) {
			got := map[string]string{}
			for path, p := range CheckCustom(c.s, c.v4, c.v6, []string{"k", "token"}) {
				got[path] = p.Error()
			}
			if !maps.Equal(got, c.want) {
				t.Fatalf("got %v, want %v", got, c.want)
			}
		})
	}
}

// A request that names an address the job lacks waits, sending nothing; per family or combined.
func TestCustomWaitsForAMissingAddress(t *testing.T) {
	n := &Net{HTTP: func(string, string, bool) *http.Client { t.Fatal("no request expected"); return nil }}
	for _, requests := range []string{"", "combined"} {
		s := CustomSettings{URL: "https://x.example/u?a={ipv4}&b={ipv6}", Requests: requests}
		r := Run(context.Background(), n, Job{Provider: "custom", Settings: settings(t, s), IPv4: &Target{Address: "8.8.8.8", Due: true}})
		if o := outcome(t, r, IPv4); o.OK || o.Error != nil || text(o.Waiting) != "The request needs the IPv6 address, which is not known yet." {
			t.Fatalf("%q: outcome %+v", requests, o)
		}
	}
}

// A combined request reports only the families it carried.
func TestCustomCombinedReportsWhatItCarried(t *testing.T) {
	f := newFake(t, true, exchange{method: "GET", uri: "/u?a=8.8.8.8", status: 200, answer: "ok"})
	n, _ := f.net("")
	s := CustomSettings{URL: f.srv.URL + "/u?a={ipv4}", Requests: "combined"}
	r := Run(context.Background(), n, Job{Provider: "custom", Settings: settings(t, s),
		IPv4: &Target{Address: "8.8.8.8", Due: true}, IPv6: &Target{Address: "2001:4860::8", Due: true}})
	if o := outcome(t, r, IPv4); !o.OK || r.IPv6 != nil {
		t.Fatalf("result %+v %+v", o, r.IPv6)
	}
}

// A placeholder in the path is path-escaped, one in the query query-escaped, one in a form body form-escaped.
func TestCustomEscapesThePathAndAForm(t *testing.T) {
	f := newFake(t, true, exchange{method: "POST", uri: "/update/a%2Fb%20c%3F/h.example.com?k=a%2Fb+c%3F",
		body: "ip=8.8.8.8&key=a%2Fb+c%3F", status: 200, answer: "good"})
	n, _ := f.net("")
	s := CustomSettings{Method: "POST", URL: f.srv.URL + "/update/{secret.k}/{hostname}?k={secret.k}", Body: "ip={ip}&key={secret.k}",
		Headers: map[string]string{"Content-Type": "application/x-www-form-urlencoded"}}
	r := Run(context.Background(), n, Job{Provider: "custom", Hostname: "h.example.com", Settings: settings(t, s), Secrets: revealed(map[string]string{"k": "a/b c?"}),
		IPv4: &Target{Address: "8.8.8.8", Due: true}})
	if o := outcome(t, r, IPv4); !o.OK {
		t.Fatalf("outcome %+v", o)
	}
}

// Before the query, @ and : are escaped too: a value placed ahead of the path cannot add userinfo or a port, and so
// cannot send the request, with its credentials, to another host.
func TestCustomEscapesTheAuthority(t *testing.T) {
	f := newFake(t, true, exchange{method: "GET", uri: "/u/x%40attacker.example%3A443", status: 200, answer: "good"})
	n, _ := f.net("")
	s := CustomSettings{URL: f.srv.URL + "/u/{secret.k}"}
	r := Run(context.Background(), n, Job{Provider: "custom", Hostname: "h.example.com", Settings: settings(t, s), Secrets: revealed(map[string]string{"k": "x@attacker.example:443"}),
		IPv4: &Target{Address: "8.8.8.8", Due: true}})
	if o := outcome(t, r, IPv4); !o.OK {
		t.Fatalf("outcome %+v", o)
	}
	u, err := url.Parse(strings.Replace("https://{v}.dyn.example/", "{v}", pathEscape("x@attacker.example#"), 1))
	// In the host, the escaped value makes the URL invalid, so the request is refused rather than sent elsewhere.
	if err == nil && (u.User != nil || u.Hostname() == "attacker.example") {
		t.Fatalf("parsed %+v", u)
	}
}

// A placeholder in success.regex is quoted: the address's dots match only dots.
func TestCustomRegexQuotesItsPlaceholders(t *testing.T) {
	f := newFake(t, true, exchange{method: "GET", uri: "/u", status: 200, answer: "good 8x8x8x8"})
	n, _ := f.net("")
	s := CustomSettings{URL: f.srv.URL + "/u", Success: &CustomSuccess{Regex: `^good {ip}$`}}
	r := Run(context.Background(), n, Job{Provider: "custom", Settings: settings(t, s), IPv4: &Target{Address: "8.8.8.8", Due: true}})
	if o := outcome(t, r, IPv4); o.OK {
		t.Fatalf("an unquoted address matched: %+v", o)
	}
}
