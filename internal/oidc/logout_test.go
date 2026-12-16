package oidc

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"maps"
	"net/http"
	"strings"
	"testing"

	"github.com/go-jose/go-jose/v4"

	"github.com/andaru-project/andaru/internal/audit"
	"github.com/andaru-project/andaru/internal/oidctest"
	"github.com/andaru-project/andaru/internal/secret"
)

// Each check on a logout token, one wrong thing at a time.
func TestLogoutTokenChecks(t *testing.T) {
	f := newFixture(t, "")
	now := f.clock.Unix()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	f.fake.UseKey(key, jose.RS256)
	right := jose.JSONWebKey{Key: key, Algorithm: "RS256"}
	strange, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	const checked = "the logout token: its signature, issuer, audience, times or form"
	const both = "session-1"
	claim := func(name string, value any) string {
		return f.fake.LogoutToken("logout+jwt", both, map[string]any{name: value})
	}
	valid := f.fake.LogoutToken(nil, both, nil)
	payload, err := base64.RawURLEncoding.DecodeString(strings.Split(valid, ".")[1])
	if err != nil {
		t.Fatal(err)
	}
	idToken := func(changes map[string]any) string { // as oidctest's token endpoint has it
		claims := map[string]any{"iss": f.fake.Issuer, "aud": "andaru", "sub": oidctest.Subject, "nonce": "n", "iat": now, "exp": now + 60, "sid": both}
		maps.Copy(claims, changes)
		maps.DeleteFunc(claims, func(_ string, value any) bool { return value == nil })
		raw, err := json.Marshal(claims)
		if err != nil {
			t.Fatal(err)
		}
		return oidctest.Sign(right, raw)
	}
	for _, tc := range []struct {
		name, token  string
		reason, step string // "" passes
	}{
		{"no typ", valid, "", ""},
		{"typ logout+jwt", f.fake.LogoutToken("logout+jwt", both, nil), "", ""},
		{"typ JWT", f.fake.LogoutToken("JWT", both, nil), "", ""},
		{"typ in another case", f.fake.LogoutToken("jwt", both, nil), "", ""}, // RFC 7515 §4.1.9: a media type
		{"typ of an access token", f.fake.LogoutToken("at+jwt", both, nil), audit.ReasonTokenInvalid, "its type"},
		{"typ empty", f.fake.LogoutToken("", both, nil), audit.ReasonTokenInvalid, "its type"},
		{"typ not a string", f.fake.LogoutToken(1, both, nil), audit.ReasonTokenInvalid, "its type"},
		{"an ID token", idToken(nil), audit.ReasonTokenInvalid, checked},
		{"an ID token without a nonce", idToken(map[string]any{"nonce": nil, "jti": "1"}), audit.ReasonTokenInvalid, checked},
		{"another key", oidctest.Sign(jose.JSONWebKey{Key: strange, Algorithm: "RS256"}, payload), audit.ReasonTokenInvalid, checked},
		{"none", base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none"}`)) + "." + base64.RawURLEncoding.EncodeToString(payload) + ".", audit.ReasonTokenInvalid, checked},
		{"HMAC with the client secret", oidctest.Sign(jose.JSONWebKey{Key: []byte(strings.Repeat(oidctest.ClientSecret, 2)), Algorithm: "HS256"}, payload), audit.ReasonTokenInvalid, checked},
		{"claims changed after signing", strings.Replace(valid, base64.RawURLEncoding.EncodeToString(payload),
			base64.RawURLEncoding.EncodeToString(bytes.Replace(payload, []byte(both), []byte("session-2"), 1)), 1), audit.ReasonTokenInvalid, checked},
		{"not a token", "x", audit.ReasonTokenInvalid, checked},
		{"empty", "", audit.ReasonTokenInvalid, checked},
		{"iss", claim("iss", "https://other.example.net"), audit.ReasonTokenInvalid, checked},
		{"iss missing", claim("iss", nil), audit.ReasonTokenInvalid, checked},
		{"aud", claim("aud", "other"), audit.ReasonTokenInvalid, checked},
		{"aud missing", claim("aud", nil), audit.ReasonTokenInvalid, checked},
		{"aud, listed alone", claim("aud", []string{"andaru"}), "", ""},
		{"aud, another too", claim("aud", []string{"andaru", "other"}), audit.ReasonTokenInvalid, "another audience"},
		{"iat missing", claim("iat", nil), audit.ReasonTokenInvalid, "no time of issue"},
		{"exp now", claim("exp", now), "", ""},
		{"exp a second ago", claim("exp", now-1), audit.ReasonTokenExpired, "the logout token expired"},
		{"exp missing", claim("exp", nil), audit.ReasonTokenInvalid, checked},
		{"jti missing", claim("jti", nil), audit.ReasonTokenInvalid, checked},
		{"events missing", claim("events", nil), audit.ReasonTokenInvalid, checked},
		{"another event", claim("events", map[string]any{"http://schemas.openid.net/event/other": map[string]any{}}), audit.ReasonTokenInvalid, checked},
		{"a nonce", claim("nonce", "n"), audit.ReasonTokenInvalid, checked},
		{"a nonce that is null", claim("nonce", json.RawMessage("null")), audit.ReasonTokenInvalid, checked},
		{"sid not a string", claim("sid", 1), audit.ReasonTokenInvalid, checked},
		{"neither sub nor sid", f.fake.LogoutToken(nil, both, map[string]any{"sub": nil, "sid": nil}), audit.ReasonTokenInvalid, checked},
		{"neither, both empty", f.fake.LogoutToken(nil, "", map[string]any{"sub": ""}), audit.ReasonTokenInvalid, checked},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := f.VerifyLogout(t.Context(), f.settings, secret.SecretValue(tc.token))
			if tc.reason != "" {
				refused(t, err, tc.reason, tc.step)
				if got != (Logout{}) {
					t.Fatalf("says %+v", got)
				}
			} else if err != nil || got != (Logout{Subject: oidctest.Subject, SessionID: both}) {
				t.Fatalf("%+v, %v", got, err)
			}
		})
	}
	for _, tc := range []struct {
		changes map[string]any
		want    Logout
	}{{map[string]any{"sub": nil}, Logout{SessionID: both}}, {map[string]any{"sid": nil}, Logout{Subject: oidctest.Subject}}} {
		if got, err := f.VerifyLogout(t.Context(), f.settings, secret.SecretValue(f.fake.LogoutToken(nil, both, tc.changes))); err != nil || got != tc.want {
			t.Fatalf("%+v, %v, want %+v", got, err, tc.want)
		}
	}
}

// A provider that cannot give its keys or its metadata is out of reach, whatever the token is.
func TestLogoutProviderUnreachable(t *testing.T) {
	f := newFixture(t, "")
	token := secret.SecretValue(f.fake.LogoutToken(nil, "s", nil))
	f.fake.Set(func(a *oidctest.Answers) { a.Handle["/keys"] = http.NotFound })
	_, err := f.VerifyLogout(t.Context(), f.settings, token)
	refused(t, err, audit.ReasonProviderUnreachable, "keys")
	f = newFixture(t, "")
	f.fake.Set(func(a *oidctest.Answers) { a.Handle["/.well-known/openid-configuration"] = http.NotFound })
	_, err = f.VerifyLogout(t.Context(), f.settings, token)
	refused(t, err, audit.ReasonProviderUnreachable, "metadata")
}

// A logout takes one of the places to wait for the provider, gives it back, and needs no client secret.
func TestLogoutWaits(t *testing.T) {
	f := newFixture(t, "")
	f.settings.ClientSecret = ""
	token := secret.SecretValue(f.fake.LogoutToken(nil, "s", nil))
	for range maxWaiting {
		f.waiting <- struct{}{}
	}
	_, err := f.VerifyLogout(t.Context(), f.settings, token)
	refused(t, err, audit.ReasonProviderUnreachable, "waiting")
	if n := f.fake.Asked("/.well-known/openid-configuration"); n != 0 {
		t.Fatalf("%d requests", n)
	}
	<-f.waiting
	if _, err = f.VerifyLogout(t.Context(), f.settings, token); err != nil || len(f.waiting) != maxWaiting-1 {
		t.Fatalf("%v, %d places taken", err, len(f.waiting))
	}
}

// The sid of the ID token, and of nothing else, goes with the person. One of another type does not stop the sign-in.
func TestSessionID(t *testing.T) {
	for _, tc := range []struct {
		sid  any
		want string
	}{{"s1", "s1"}, {nil, ""}, {"", ""}, {1, ""}, {[]string{"s1"}, ""}} {
		f := newFixture(t, "")
		f.fake.Set(func(a *oidctest.Answers) {
			a.Claims["sid"], a.Claims["groups"] = tc.sid, nil // so that UserInfo is asked
			a.UserInfo = map[string]any{"sid": "of UserInfo", "groups": []string{"network-admins"}}
		})
		person, err := f.signIn(t)
		if err != nil || person.SessionID != tc.want || len(person.Groups) != 1 {
			t.Errorf("%v: %+v, %v", tc.sid, person, err)
		}
	}
}
