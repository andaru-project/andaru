package oidc

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"reflect"
	"runtime"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/go-jose/go-jose/v4"

	"github.com/andaru-project/andaru/internal/audit"
	"github.com/andaru-project/andaru/internal/config"
	"github.com/andaru-project/andaru/internal/oidctest"
)

const (
	source   = "192.0.2.7"
	redirect = "https://192.0.2.1:8443/api/v1/session/oidc/callback"
)

// fixture is a client of a fake provider, at a clock the test moves between requests.
type fixture struct {
	*Client
	fake     *oidctest.Provider
	settings *config.Provider
	clock    time.Time
}

func newFixture(t *testing.T, path string) *fixture {
	t.Helper()
	f := &fixture{clock: time.Unix(1_800_000_000, 0)}
	now := func() time.Time { return f.clock }
	f.fake = oidctest.New(t, path, now)
	f.Client = New(func(ca string) *http.Client {
		roots := x509.NewCertPool()
		roots.AppendCertsFromPEM([]byte(ca))
		return &http.Client{
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
			Transport:     &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots}, DisableKeepAlives: true},
		}
	}, now)
	f.settings = &config.Provider{Issuer: f.fake.Issuer, ClientID: oidctest.ClientID, ClientSecret: oidctest.ClientSecret,
		Scopes: []string{"openid", "profile"}, GroupsClaim: "groups", CACertificate: f.fake.CA, Digest: [32]byte{1}}
	return f
}

// begin begins an attempt and returns the provider's answer to it.
func (f *fixture) begin(t *testing.T) (Attempt, url.Values) {
	t.Helper()
	page, cookie, err := f.Begin(t.Context(), f.settings, source, redirect)
	if err != nil {
		t.Fatal(err)
	}
	query := f.fake.SignIn(t, page)
	attempt, ok := f.Take(string(cookie), query.Get("state"))
	if !ok {
		t.Fatal("the attempt is gone")
	}
	return attempt, query
}

func (f *fixture) signIn(t *testing.T) (Person, error) {
	t.Helper()
	attempt, query := f.begin(t)
	return f.Redeem(t.Context(), f.settings, attempt, query)
}

// refused checks that err is an Error of that reason, at a step that contains step, and shows nothing secret.
func refused(t *testing.T, err error, reason, step string) *Error {
	t.Helper()
	e, ok := errors.AsType[*Error](err)
	if !ok || e.Reason != reason || !strings.Contains(e.Step, step) {
		t.Fatalf("got %v, want %s at %q", err, reason, step)
	}
	for _, secret := range []string{oidctest.ClientSecret, url.QueryEscape(oidctest.ClientSecret), oidctest.AccessToken, "eyJ"} {
		if strings.Contains(fmt.Sprintf("%+v", *e), secret) {
			t.Fatalf("%+v holds %q", *e, secret)
		}
	}
	return e
}

var alice = Person{Subject: oidctest.Subject, PreferredUsername: "alice", Name: "Alice Example", Groups: []string{"network-admins"}}

func TestSignIn(t *testing.T) {
	for _, path := range []string{"", "/", "/application/o/andaru/"} {
		f := newFixture(t, path)
		if person, err := f.signIn(t); err != nil || !reflect.DeepEqual(person, alice) {
			t.Fatalf("issuer %s: %+v, %v", f.fake.Issuer, person, err)
		}
		if n := f.fake.Asked("/userinfo"); n != 0 {
			t.Fatalf("%d UserInfo requests for claims the ID token has", n)
		}
	}
}

func TestClientAuthentication(t *testing.T) {
	for name, tc := range map[string]struct {
		methods any
		basic   bool
	}{
		"none listed": {nil, true},
		"both":        {[]string{"client_secret_post", "client_secret_basic"}, true},
		"post only":   {[]string{"client_secret_post"}, false},
	} {
		f := newFixture(t, "")
		f.fake.Set(func(a *oidctest.Answers) {
			a.Metadata["token_endpoint_auth_methods_supported"] = tc.methods
			a.Handle["/token"] = func(w http.ResponseWriter, r *http.Request) {
				if _, _, basic := r.BasicAuth(); basic != tc.basic || r.PostFormValue("client_secret") == "" != tc.basic {
					t.Errorf("%s: basic is %v", name, basic)
				}
				w.WriteHeader(http.StatusBadRequest)
			}
		})
		_, err := f.signIn(t)
		refused(t, err, audit.ReasonProviderRefused, "redeeming the code")
		f.fake.Set(func(a *oidctest.Answers) { delete(a.Handle, "/token") })
		if _, err = f.signIn(t); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
	}
}

// Each row of the design's table of checks on the ID token, one wrong thing at a time.
func TestIDTokenChecks(t *testing.T) {
	f := newFixture(t, "")
	now := f.clock.Unix()
	var keys [2]jose.JSONWebKey // the provider's, and another of the same algorithm
	for i := range keys {
		key, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			t.Fatal(err)
		}
		keys[i] = jose.JSONWebKey{Key: key, Algorithm: "RS256"}
	}
	f.fake.UseKey(keys[0].Key.(*rsa.PrivateKey), jose.RS256)
	const checked = "its signature, issuer, audience, times or form"
	claim := func(name string, value any) func(*oidctest.Answers) {
		return func(a *oidctest.Answers) { a.Claims[name] = value }
	}
	signed := func(sign func([]byte) string) func(*oidctest.Answers) {
		return func(a *oidctest.Answers) { a.Sign = sign }
	}
	for _, tc := range []struct {
		name   string
		change func(*oidctest.Answers)
		reason string // "" signs in
		step   string
	}{
		{"unchanged", func(*oidctest.Answers) {}, "", ""},
		{"another key", signed(func(c []byte) string {
			return oidctest.Sign(keys[1], c)
		}), audit.ReasonTokenInvalid, checked},
		{"none", signed(func(c []byte) string {
			return base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none"}`)) + "." + base64.RawURLEncoding.EncodeToString(c) + "."
		}), audit.ReasonTokenInvalid, checked},
		{"HMAC with the client secret", signed(func(c []byte) string {
			return oidctest.Sign(jose.JSONWebKey{Key: []byte(strings.Repeat(oidctest.ClientSecret, 2)), Algorithm: "HS256"}, c)
		}), audit.ReasonTokenInvalid, checked},
		{"no ID token", signed(func([]byte) string { return "" }), audit.ReasonTokenInvalid, checked},
		{"claims changed after signing", signed(func(c []byte) string {
			parts := strings.Split(oidctest.Sign(keys[0], c), ".")
			changed := bytes.Replace(c, []byte(oidctest.Subject), []byte("mallory"), 1)
			return parts[0] + "." + base64.RawURLEncoding.EncodeToString(changed) + "." + parts[2]
		}), audit.ReasonTokenInvalid, checked},
		{"iss", claim("iss", "https://other.example.net"), audit.ReasonTokenInvalid, checked},
		{"iss, a slash more", claim("iss", f.fake.Issuer+"/"), audit.ReasonTokenInvalid, checked},
		{"aud", claim("aud", "other"), audit.ReasonTokenInvalid, checked},
		{"aud missing", claim("aud", nil), audit.ReasonTokenInvalid, checked},
		{"aud, listed alone", claim("aud", []string{"andaru"}), "", ""},
		{"aud, another too", claim("aud", []string{"andaru", "other"}), audit.ReasonTokenInvalid, "another audience"},
		{"azp", claim("azp", "other"), audit.ReasonTokenInvalid, "authorized party"},
		{"azp not a string", claim("azp", 1), audit.ReasonTokenInvalid, "authorized party"},
		{"azp right", claim("azp", "andaru"), "", ""},
		{"exp now", claim("exp", now), "", ""},
		{"exp a second ago", claim("exp", now-1), audit.ReasonTokenExpired, "expired"},
		{"exp missing", claim("exp", nil), audit.ReasonTokenExpired, "expired"},
		{"nbf in 5 minutes", claim("nbf", now+300), "", ""},
		{"nbf a second later", claim("nbf", now+301), audit.ReasonTokenInvalid, checked},
		{"iat missing", claim("iat", nil), audit.ReasonTokenInvalid, "no time of issue"},
		{"iat null", claim("iat", json.RawMessage("null")), audit.ReasonTokenInvalid, checked},
		{"iat long ago", claim("iat", now-86400), "", ""},
		{"nonce", claim("nonce", "other"), audit.ReasonTokenInvalid, "nonce"},
		{"nonce missing", claim("nonce", nil), audit.ReasonTokenInvalid, "nonce"},
		{"sub missing", claim("sub", nil), audit.ReasonTokenInvalid, "subject"},
		{"sub with a control character", claim("sub", "a\nb"), audit.ReasonTokenInvalid, "subject"},
		{"sub too long", claim("sub", strings.Repeat("a", 256)), audit.ReasonTokenInvalid, "subject"},
		{"sub of 255", claim("sub", strings.Repeat("a", 255)), "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f.fake.Set(func(a *oidctest.Answers) {
				a.Claims, a.Sign = map[string]any{}, nil
				tc.change(a)
			})
			_, err := f.signIn(t)
			if tc.reason == "" {
				if err != nil {
					t.Fatal(err)
				}
				return
			}
			if e := refused(t, err, tc.reason, tc.step); e.Subject != "" {
				t.Fatalf("an unverified subject: %+v", e)
			}
		})
	}
}

// The library takes Google's issuer without its scheme.
func TestGoogleIssuerWithoutScheme(t *testing.T) {
	f := newFixture(t, "")
	attempt, _ := f.begin(t)
	settings := *f.settings
	settings.Issuer = "https://accounts.google.com"
	var key jose.JSONWebKey
	rsaKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	f.fake.UseKey(rsaKey, jose.ES256)
	key = jose.JSONWebKey{Key: rsaKey, Algorithm: "ES256"}
	m := *f.metadata
	m.Algorithms = []string{"ES256"}
	for issuer, step := range map[string]string{"https://accounts.google.com": "", "accounts.google.com": "its issuer"} {
		raw := oidctest.Sign(key, fmt.Appendf(nil, `{"iss":%q,"aud":"andaru","sub":"1","nonce":%q,"iat":1,"exp":%d}`, issuer, string(attempt.Nonce), f.clock.Unix()))
		_, _, err := f.verify(t.Context(), &settings, &m, attempt, raw)
		if step == "" && err != nil {
			t.Fatal(err)
		} else if step != "" {
			refused(t, err, audit.ReasonTokenInvalid, step)
		}
	}
}

func TestAlgorithms(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for name, tc := range map[string]struct {
		listed any
		step   string
	}{
		"listed":           {[]string{"HS256", "ES256"}, ""},
		"not listed":       {[]string{"RS256"}, "its signature"},
		"none listed":      {nil, "its signature"}, // RS256
		"only others":      {[]string{"HS256", "none"}, "no algorithm"},
		"an unknown other": {[]string{"ES256K"}, "no algorithm"},
	} {
		f := newFixture(t, "")
		f.fake.UseKey(key, jose.ES256)
		f.fake.Set(func(a *oidctest.Answers) { a.Metadata["id_token_signing_alg_values_supported"] = tc.listed })
		_, err := f.signIn(t)
		if tc.step == "" {
			if err != nil {
				t.Fatalf("%s: %v", name, err)
			}
			continue
		}
		refused(t, err, audit.ReasonTokenInvalid, tc.step)
	}
}

func TestAuthorizationResponseChecks(t *testing.T) {
	f := newFixture(t, "")
	for name, tc := range map[string]struct {
		change func(url.Values)
		reason string
	}{
		"iss":              {func(q url.Values) { q.Set("iss", f.fake.Issuer) }, ""},
		"another iss":      {func(q url.Values) { q.Set("iss", "https://other.example.net") }, audit.ReasonTokenInvalid},
		"repeated code":    {func(q url.Values) { q.Add("code", "x") }, audit.ReasonTokenInvalid},
		"repeated other":   {func(q url.Values) { q["x"] = []string{"1", "2"} }, audit.ReasonTokenInvalid},
		"no code":          {func(q url.Values) { q.Del("code") }, audit.ReasonTokenInvalid},
		"code and error":   {func(q url.Values) { q.Set("error", "access_denied") }, audit.ReasonTokenInvalid},
		"error":            {func(q url.Values) { q.Del("code"); q.Set("error", "eyJ"); q.Set("error_description", "eyJ") }, audit.ReasonProviderRefused},
		"a code not given": {func(q url.Values) { q.Set("code", "guess") }, audit.ReasonProviderRefused},
	} {
		attempt, query := f.begin(t)
		tc.change(query)
		_, err := f.Redeem(t.Context(), f.settings, attempt, query)
		if tc.reason == "" && err != nil {
			t.Fatalf("%s: %v", name, err)
		} else if tc.reason != "" {
			refused(t, err, tc.reason, "")
		}
	}

	f = newFixture(t, "")
	f.fake.Set(func(a *oidctest.Answers) { a.Metadata["authorization_response_iss_parameter_supported"] = true })
	attempt, query := f.begin(t)
	_, err := f.Redeem(t.Context(), f.settings, attempt, query)
	refused(t, err, audit.ReasonTokenInvalid, "no issuer")
}

func TestUserInfo(t *testing.T) {
	status := func(code int) http.HandlerFunc {
		return func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(code)
			_, _ = w.Write([]byte(oidctest.AccessToken))
		}
	}
	cut := func(w http.ResponseWriter, _ *http.Request) { panic(http.ErrAbortHandler) }
	noGroups := func(a *oidctest.Answers) { a.Claims["groups"] = nil }
	noName := func(a *oidctest.Answers) { a.Claims["preferred_username"] = nil }
	fallback := alice
	fallback.PreferredUsername = ""
	for _, tc := range []struct {
		name   string
		change func(*oidctest.Answers)
		want   Person
		reason string
	}{
		{"groups there", func(a *oidctest.Answers) {
			noGroups(a)
			a.UserInfo = map[string]any{"groups": []string{"helpdesk"}, "preferred_username": "mallory"}
		}, Person{Subject: alice.Subject, PreferredUsername: "alice", Name: alice.Name, Groups: []string{"helpdesk"}}, ""},
		{"groups nowhere", noGroups, Person{Subject: alice.Subject, PreferredUsername: "alice", Name: alice.Name}, ""},
		{"groups, no endpoint", func(a *oidctest.Answers) { noGroups(a); a.Metadata["userinfo_endpoint"] = nil }, Person{}, audit.ReasonTokenInvalid},
		{"groups, refused", func(a *oidctest.Answers) { noGroups(a); a.Handle["/userinfo"] = status(403) }, Person{}, audit.ReasonProviderRefused},
		{"groups, broken", func(a *oidctest.Answers) { noGroups(a); a.Handle["/userinfo"] = status(500) }, Person{}, audit.ReasonProviderUnreachable},
		{"groups, connection lost", func(a *oidctest.Answers) { noGroups(a); a.Handle["/userinfo"] = cut }, Person{}, audit.ReasonProviderUnreachable},
		{"groups, not JSON", func(a *oidctest.Answers) { noGroups(a); a.Handle["/userinfo"] = status(200) }, Person{}, audit.ReasonTokenInvalid},
		{"groups, another sub", func(a *oidctest.Answers) {
			noGroups(a)
			a.UserInfo = map[string]any{"sub": "other", "groups": []string{"network-admins"}}
		}, Person{}, audit.ReasonTokenInvalid},
		{"name there", func(a *oidctest.Answers) {
			noName(a)
			a.UserInfo = map[string]any{"preferred_username": "alice", "groups": []string{"other"}}
		}, alice, ""},
		{"name, no endpoint", func(a *oidctest.Answers) { noName(a); a.Metadata["userinfo_endpoint"] = nil }, fallback, ""},
		{"name, broken", func(a *oidctest.Answers) { noName(a); a.Handle["/userinfo"] = status(500) }, fallback, ""},
		{"name, another sub", func(a *oidctest.Answers) {
			noName(a)
			a.UserInfo = map[string]any{"sub": "other", "preferred_username": "mallory"}
		}, fallback, ""},
		{"groups not an array", func(a *oidctest.Answers) { a.Claims["groups"] = "network-admins" }, Person{Subject: alice.Subject, PreferredUsername: "alice", Name: alice.Name}, ""},
		{"groups not all strings", func(a *oidctest.Answers) { a.Claims["groups"] = []any{"network-admins", 1} }, Person{Subject: alice.Subject, PreferredUsername: "alice", Name: alice.Name}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t, "")
			f.fake.Set(tc.change)
			person, err := f.signIn(t)
			if tc.reason != "" {
				if e := refused(t, err, tc.reason, "UserInfo"); e.Subject != oidctest.Subject {
					t.Fatalf("subject %q", e.Subject)
				}
				return
			}
			if err != nil || !reflect.DeepEqual(person, tc.want) {
				t.Fatalf("%+v, %v", person, err)
			}
		})
	}
}

// A token endpoint whose error holds the client secret and a token: neither is in the Error.
func TestTokenEndpointFailures(t *testing.T) {
	f := newFixture(t, "")
	answer := func(status int, body string) http.HandlerFunc {
		return func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(status)
			_, _ = w.Write([]byte(body))
		}
	}
	echo := fmt.Sprintf(`{"error":%q,"error_description":%q}`, oidctest.ClientSecret, oidctest.AccessToken)
	for name, tc := range map[string]struct {
		handle http.HandlerFunc
		reason string
		status int
	}{
		"refused":              {answer(400, echo), audit.ReasonProviderRefused, 400},
		"refused with success": {answer(200, echo), audit.ReasonProviderRefused, 200},
		"a redirect":           {func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, "/keys", 307) }, audit.ReasonProviderRefused, 307},
		"broken":               {answer(502, echo), audit.ReasonProviderUnreachable, 502},
		"not JSON":             {answer(200, oidctest.AccessToken), audit.ReasonTokenInvalid, 200},
		"cut while it answered": {func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Length", "100")
			_, _ = w.Write([]byte("{"))
			_ = http.NewResponseController(w).Flush()
			panic(http.ErrAbortHandler)
		}, audit.ReasonProviderUnreachable, 0},
	} {
		f.fake.Set(func(a *oidctest.Answers) { a.Handle["/token"] = tc.handle })
		_, err := f.signIn(t)
		e := refused(t, err, tc.reason, "redeeming the code")
		if e.Status != tc.status || "https://"+e.Host != f.fake.URL {
			t.Fatalf("%s: %+v", name, e)
		}
	}
}

func TestMetadataFailures(t *testing.T) {
	const path = "/.well-known/openid-configuration"
	plain := "http://" + "192.0.2.9/x"
	for name, change := range map[string]func(*oidctest.Answers){
		"another issuer": func(a *oidctest.Answers) { a.Metadata["issuer"] = "https://other.example.net" },
		"a page": func(a *oidctest.Answers) {
			a.Handle[path] = func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("<p>")) }
		},
		"not found":     func(a *oidctest.Answers) { a.Handle[path] = http.NotFound },
		"authorization": func(a *oidctest.Answers) { a.Metadata["authorization_endpoint"] = plain },
		"token":         func(a *oidctest.Answers) { a.Metadata["token_endpoint"] = plain },
		"keys":          func(a *oidctest.Answers) { a.Metadata["jwks_uri"] = plain },
		"userinfo":      func(a *oidctest.Answers) { a.Metadata["userinfo_endpoint"] = plain },
		"no host":       func(a *oidctest.Answers) { a.Metadata["token_endpoint"] = "https://:443/token" },
		"a wrong type":  func(a *oidctest.Answers) { a.Metadata["token_endpoint_auth_methods_supported"] = "client_secret_post" },
		"keys missing":  func(a *oidctest.Answers) { a.Metadata["jwks_uri"] = nil },
	} {
		f := newFixture(t, "")
		f.fake.Set(change)
		_, _, err := f.Begin(t.Context(), f.settings, source, redirect)
		refused(t, err, audit.ReasonProviderUnreachable, "metadata")
		if len(f.Attempts) != 0 {
			t.Fatalf("%s: an attempt remains", name)
		}
		// Nothing of a failure is kept.
		f.fake.Set(func(a *oidctest.Answers) { a.Metadata, a.Handle = map[string]any{}, map[string]http.HandlerFunc{} })
		if _, err = f.signIn(t); err != nil {
			t.Fatalf("%s, repaired: %v", name, err)
		}
	}

	f := newFixture(t, "")
	f.settings.CACertificate = ""
	_, _, err := f.Begin(t.Context(), f.settings, source, redirect)
	refused(t, err, audit.ReasonProviderUnreachable, "metadata")
}

func TestMetadataAndKeysAreKeptForAnHour(t *testing.T) {
	const path = "/.well-known/openid-configuration"
	f := newFixture(t, "")
	asked := func(metadata, keys int) {
		t.Helper()
		if _, err := f.signIn(t); err != nil {
			t.Fatal(err)
		}
		if m, k := f.fake.Asked(path), f.fake.Asked("/keys"); m != metadata || k != keys {
			t.Fatalf("asked %d times for the metadata and %d for the keys, not %d and %d", m, k, metadata, keys)
		}
	}
	asked(1, 1)
	f.clock = f.clock.Add(time.Hour - time.Second)
	asked(1, 1)
	// A key the cache does not hold is fetched at once.
	f.fake.Rotate(t)
	asked(1, 2)
	f.clock = f.clock.Add(time.Second)
	asked(2, 3)
	// Other settings have their own.
	f.settings.Digest = [32]byte{2}
	asked(3, 4)

	f.fake.Rotate(t)
	f.fake.Set(func(a *oidctest.Answers) { a.Handle["/keys"] = http.NotFound })
	_, err := f.signIn(t)
	if e := refused(t, err, audit.ReasonProviderUnreachable, "keys"); e.Status != http.StatusNotFound {
		t.Fatalf("%+v", e)
	}
}

func TestAttempts(t *testing.T) {
	f := newFixture(t, "")
	begin := func(source string) (cookie, state string, err error) {
		t.Helper()
		page, value, err := f.Begin(t.Context(), f.settings, source, redirect)
		if err != nil {
			return "", "", err
		}
		u, err := url.Parse(page)
		if err != nil {
			t.Fatal(err)
		}
		return string(value), u.Query().Get("state"), nil
	}
	must := func(source string) (cookie, state string) {
		t.Helper()
		cookie, state, err := begin(source)
		if err != nil {
			t.Fatal(err)
		}
		return cookie, state
	}

	cookie, state := must(source)
	attempt, ok := f.Take(cookie, state)
	if !ok || attempt.RedirectURI != redirect || attempt.Settings != f.settings.Digest {
		t.Fatalf("%+v, %v", attempt, ok)
	}
	if _, ok = f.Take(cookie, state); ok {
		t.Fatal("taken twice")
	}
	// The state of another attempt ends this one.
	cookie, state = must(source)
	_, other := must(source)
	if _, ok = f.Take(cookie, other); ok {
		t.Fatal("another attempt's state")
	}
	if _, ok = f.Take(cookie, state); ok {
		t.Fatal("an attempt that failed is still there")
	}
	if _, ok = f.Take("", state); ok {
		t.Fatal("no cookie")
	}
	cookie, state = must(source)
	f.clock = f.clock.Add(AttemptLife)
	if _, ok = f.Take(cookie, state); !ok {
		t.Fatal("at the end of its life")
	}
	cookie, state = must(source)
	f.clock = f.clock.Add(AttemptLife + time.Second)
	if _, ok = f.Take(cookie, state); ok {
		t.Fatal("past its life")
	}

	// The ninth of a source takes the place of its oldest.
	neighbor, neighborState := must("192.0.2.8")
	f.clock = f.clock.Add(time.Second)
	first, firstState := must(source)
	f.clock = f.clock.Add(time.Second)
	second, secondState := must(source)
	for range maxSourceAttempts - 1 {
		f.clock = f.clock.Add(time.Second)
		must(source)
	}
	if _, ok = f.Take(first, firstState); ok {
		t.Fatal("the oldest is still there")
	}
	if _, ok = f.Take(second, secondState); !ok {
		t.Fatal("the second is gone")
	}
	if _, ok = f.Take(neighbor, neighborState); !ok {
		t.Fatal("another source's older attempt made room")
	}
	for i := len(f.Attempts); i < maxAttempts; i++ {
		must(fmt.Sprintf("2001:db8::%x", i))
	}
	_, _, err := begin("198.51.100.1")
	refused(t, err, audit.ReasonRateLimited, "in progress")
	f.clock = f.clock.Add(AttemptLife + time.Second)
	must("198.51.100.1")
	if len(f.Attempts) != 1 {
		t.Fatalf("%d attempts past their life", len(f.Attempts))
	}
	if n := f.fake.Asked("/.well-known/openid-configuration"); n != 1 {
		t.Fatalf("%d requests for attempts in one hour", n)
	}
	if text := fmt.Sprintf("%+v", f.Attempts); !strings.Contains(text, "***") {
		t.Fatalf("attempts print as %s", text)
	}
}

// Eight requests may wait for the provider, which share one request for its metadata; the ninth fails at once.
func TestWaiting(t *testing.T) {
	const path = "/.well-known/openid-configuration"
	f := newFixture(t, "")
	arrived, release := make(chan struct{}, maxWaiting), make(chan struct{})
	defer close(release)
	f.fake.Set(func(a *oidctest.Answers) {
		a.Handle[path] = func(_ http.ResponseWriter, r *http.Request) {
			arrived <- struct{}{}
			<-release
		}
	})
	ctx, cancel := context.WithCancel(t.Context())
	results := make(chan error, maxWaiting)
	for range maxWaiting {
		go func() {
			_, _, err := f.Begin(ctx, f.settings, source, redirect)
			results <- err
		}()
	}
	<-arrived
	for len(f.waiting) < maxWaiting { // each takes its place before it waits
		select {
		case err := <-results:
			t.Fatalf("did not wait: %v", err)
		default:
			runtime.Gosched()
		}
	}
	_, _, err := f.Begin(t.Context(), f.settings, source, redirect)
	refused(t, err, audit.ReasonProviderUnreachable, "waiting")
	// The provider never answers: leaving ends the wait.
	cancel()
	for range maxWaiting {
		refused(t, <-results, audit.ReasonProviderUnreachable, "metadata")
	}
	if n := f.fake.Asked(path); n != 1 {
		t.Fatalf("%d requests", n)
	}
}

// The code's redemption takes a place too.
func TestRedeemWaits(t *testing.T) {
	f := newFixture(t, "")
	attempt, query := f.begin(t)
	for range maxWaiting {
		f.waiting <- struct{}{}
	}
	_, err := f.Redeem(t.Context(), f.settings, attempt, query)
	refused(t, err, audit.ReasonProviderUnreachable, "waiting")
	if n := f.fake.Asked("/token"); n != 0 {
		t.Fatalf("%d requests", n)
	}
}

// The shared request for the metadata outlives the caller that began it.
func TestDiscoveryOutlivesItsCaller(t *testing.T) {
	const path = "/.well-known/openid-configuration"
	f := newFixture(t, "")
	arrived, release := make(chan struct{}, 2), make(chan struct{})
	open := sync.OnceFunc(func() { close(release) })
	defer open()
	f.fake.Set(func(a *oidctest.Answers) {
		a.Handle[path] = func(w http.ResponseWriter, _ *http.Request) {
			arrived <- struct{}{}
			<-release
			w.Header().Set("Content-Type", "application/json")
			_, _ = fmt.Fprintf(w, `{"issuer":%q,"authorization_endpoint":%[2]q,"token_endpoint":%[2]q,"jwks_uri":%[2]q}`, f.fake.Issuer, f.fake.URL+"/x")
		}
	})
	begin := func(ctx context.Context) <-chan error {
		result := make(chan error, 1)
		go func() {
			_, _, err := f.Begin(ctx, f.settings, source, redirect)
			result <- err
		}()
		return result
	}
	ctx, cancel := context.WithCancel(t.Context())
	first := begin(ctx)
	<-arrived
	second := begin(t.Context())
	cancel()
	refused(t, <-first, audit.ReasonProviderUnreachable, "metadata")
	open()
	if err := <-second; err != nil || f.fake.Asked(path) != 1 {
		t.Fatalf("the second caller: %v, %d requests", err, f.fake.Asked(path))
	}
}

// Without its secret the provider is not asked, whether its metadata is in memory or not.
func TestClientSecretMissing(t *testing.T) {
	f := newFixture(t, "")
	missing := *f.settings
	missing.ClientSecret = ""
	_, _, err := f.Begin(t.Context(), &missing, source, redirect)
	refused(t, err, audit.ReasonProviderUnreachable, "client secret")
	if n := f.fake.Asked("/.well-known/openid-configuration"); n != 0 {
		t.Fatalf("%d requests", n)
	}
	attempt, query := f.begin(t)
	_, _, err = f.Begin(t.Context(), &missing, source, redirect)
	refused(t, err, audit.ReasonProviderUnreachable, "client secret")
	_, err = f.Redeem(t.Context(), &missing, attempt, query)
	refused(t, err, audit.ReasonProviderUnreachable, "client secret")
	if n := f.fake.Asked("/token"); n != 0 || len(f.Attempts) != 0 {
		t.Fatalf("%d requests, %d attempts", n, len(f.Attempts))
	}
}

type roundTrip func(*http.Request) (*http.Response, error)

func (r roundTrip) RoundTrip(request *http.Request) (*http.Response, error) { return r(request) }

// A sign-in waits for a provider that never answers 20 seconds in all, on the test's clock.
func TestSignInLimit(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		end := make(chan struct{})
		defer close(end)
		c := New(func(string) *http.Client {
			return &http.Client{Transport: roundTrip(func(*http.Request) (*http.Response, error) {
				<-end
				return nil, errors.New("ended")
			})}
		}, time.Now)
		began := time.Now()
		_, err := c.Redeem(t.Context(), &config.Provider{Issuer: "https://auth.example.net", ClientSecret: "x"}, Attempt{}, url.Values{"code": {"x"}})
		refused(t, err, audit.ReasonProviderUnreachable, "metadata")
		if waited := time.Since(began); waited != 20*time.Second || len(c.waiting) != 0 {
			t.Fatalf("waited %s, %d places still taken", waited, len(c.waiting))
		}
	})
}
