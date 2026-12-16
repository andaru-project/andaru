// Package oidctest is an OpenID Connect provider for tests: an HTTPS server that signs people in as a real one does,
// checking PKCE, the client and the redirect URI itself, and whose every answer a test can change.
package oidctest

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
)

// The client registered at the provider, and who signs in there.
const (
	ClientID     = "andaru"
	ClientSecret = "client-secret:of/the provider"
	AccessToken  = "access-token-of-the-person"
	Subject      = "auth0|5f7c"
)

// Answers are what the provider answers with. In the maps, a nil value removes the member from what it would answer.
type Answers struct {
	Metadata map[string]any
	Claims   map[string]any // of the ID token
	UserInfo map[string]any
	// Sign makes the ID token of its claims, instead of the provider's key.
	Sign func(claims []byte) string
	// Handle answers a path instead of the provider.
	Handle map[string]http.HandlerFunc
}

// Provider is a running provider.
type Provider struct {
	Issuer string
	CA     string // PEM
	URL    string // the server's, without the issuer's path

	now func() time.Time

	mu      sync.Mutex
	answers Answers
	key     jose.JSONWebKey
	grants  map[string]url.Values // the authorization request, by its code
	asked   map[string]int
}

// New starts a provider whose issuer is its address and path. It ends with the test.
func New(t testing.TB, path string, now func() time.Time) *Provider {
	t.Helper()
	p := &Provider{now: now, grants: map[string]url.Values{}, asked: map[string]int{},
		answers: Answers{Metadata: map[string]any{}, Claims: map[string]any{}, UserInfo: map[string]any{}, Handle: map[string]http.HandlerFunc{}}}
	p.Rotate(t)
	mux := http.NewServeMux()
	mux.HandleFunc("GET "+strings.TrimSuffix(path, "/")+"/.well-known/openid-configuration", p.metadata)
	mux.HandleFunc("GET /keys", p.keys)
	mux.HandleFunc("POST /token", p.token)
	mux.HandleFunc("GET /userinfo", p.userInfo)
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p.mu.Lock()
		p.asked[r.URL.Path]++
		handle := p.answers.Handle[r.URL.Path]
		p.mu.Unlock()
		if handle != nil {
			handle(w, r)
			return
		}
		mux.ServeHTTP(w, r)
	}))
	t.Cleanup(server.Close)
	p.URL, p.Issuer = server.URL, server.URL+path
	p.CA = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}))
	return p
}

// Set changes the provider's answers.
func (p *Provider) Set(change func(*Answers)) {
	p.mu.Lock()
	defer p.mu.Unlock()
	change(&p.answers)
}

// Asked is how many requests path had.
func (p *Provider) Asked(path string) int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.asked[path]
}

// Rotate replaces the provider's key.
func (p *Provider) Rotate(t testing.TB) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	p.UseKey(key, jose.RS256)
}

// UseKey replaces the provider's key, and the algorithm it signs with.
func (p *Provider) UseKey(key crypto.Signer, algorithm jose.SignatureAlgorithm) {
	jwk := jose.JSONWebKey{Key: key, Algorithm: string(algorithm), Use: "sig"}
	thumbprint, err := jwk.Thumbprint(crypto.SHA256)
	if err != nil {
		panic(err)
	}
	jwk.KeyID = base64.RawURLEncoding.EncodeToString(thumbprint)
	p.mu.Lock()
	defer p.mu.Unlock()
	p.key = jwk
}

// SignIn is the person signing in on the page at authorizationURL. It returns the query the provider sends their
// browser back with.
func (p *Provider) SignIn(t testing.TB, authorizationURL string) url.Values {
	t.Helper()
	page, err := url.Parse(authorizationURL)
	if err != nil {
		t.Fatal(err)
	}
	q := page.Query()
	for name, want := range map[string]string{"response_type": "code", "client_id": ClientID, "code_challenge_method": "S256"} {
		if q.Get(name) != want {
			t.Fatalf("authorization request: %s is %q", name, q.Get(name))
		}
	}
	for _, name := range []string{"state", "nonce", "code_challenge"} {
		if raw, err := base64.RawURLEncoding.DecodeString(q.Get(name)); err != nil || len(raw) != 32 {
			t.Fatalf("authorization request: %s is %q", name, q.Get(name))
		}
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	code := fmt.Sprintf("code-%d", len(p.grants)+1)
	p.grants[code] = q
	return url.Values{"code": {code}, "state": {q.Get("state")}}
}

func merged(base, changes map[string]any) map[string]any {
	maps.Copy(base, changes)
	maps.DeleteFunc(base, func(_ string, v any) bool { return v == nil })
	return base
}

func answer(w http.ResponseWriter, value any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(value)
}

func (p *Provider) metadata(w http.ResponseWriter, _ *http.Request) {
	p.mu.Lock()
	defer p.mu.Unlock()
	answer(w, merged(map[string]any{
		"issuer": p.Issuer, "authorization_endpoint": p.URL + "/authorize", "token_endpoint": p.URL + "/token",
		"jwks_uri": p.URL + "/keys", "userinfo_endpoint": p.URL + "/userinfo",
		"id_token_signing_alg_values_supported": []string{p.key.Algorithm},
	}, p.answers.Metadata))
}

func (p *Provider) keys(w http.ResponseWriter, _ *http.Request) {
	p.mu.Lock()
	defer p.mu.Unlock()
	answer(w, jose.JSONWebKeySet{Keys: []jose.JSONWebKey{p.key.Public()}})
}

func (p *Provider) token(w http.ResponseWriter, r *http.Request) {
	p.mu.Lock()
	defer p.mu.Unlock()
	refuse := func(code string) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": code})
	}
	id, password, basic := r.BasicAuth()
	if basic { // RFC 6749 §2.3.1 has both encoded as a form's values
		id, _ = url.QueryUnescape(id)
		password, _ = url.QueryUnescape(password)
	} else {
		id, password = r.PostFormValue("client_id"), r.PostFormValue("client_secret")
	}
	if id != ClientID || password != ClientSecret {
		refuse("invalid_client")
		return
	}
	grant, ok := p.grants[r.PostFormValue("code")]
	delete(p.grants, r.PostFormValue("code"))
	challenge := sha256.Sum256([]byte(r.PostFormValue("code_verifier")))
	if !ok || r.PostFormValue("grant_type") != "authorization_code" || r.PostFormValue("redirect_uri") != grant.Get("redirect_uri") ||
		base64.RawURLEncoding.EncodeToString(challenge[:]) != grant.Get("code_challenge") {
		refuse("invalid_grant")
		return
	}
	now := p.now()
	claims, err := json.Marshal(merged(map[string]any{
		"iss": p.Issuer, "aud": ClientID, "sub": Subject, "nonce": grant.Get("nonce"),
		"iat": now.Unix(), "exp": now.Add(time.Minute).Unix(),
		"preferred_username": "alice", "name": "Alice Example", "groups": []string{"network-admins"},
	}, p.answers.Claims))
	if err != nil {
		panic(err)
	}
	sign := p.answers.Sign
	if sign == nil {
		sign = func(claims []byte) string { return Sign(p.key, claims) }
	}
	answer(w, map[string]any{"access_token": AccessToken, "token_type": "Bearer", "expires_in": 60, "id_token": sign(claims)})
}

// LogoutToken is a logout token of the provider's about Subject and session, with a typ unless it is nil. A nil value
// in changes removes the claim.
func (p *Provider) LogoutToken(typ any, session string, changes map[string]any) string {
	p.mu.Lock()
	defer p.mu.Unlock()
	now := p.now()
	claims, err := json.Marshal(merged(map[string]any{
		"iss": p.Issuer, "aud": ClientID, "sub": Subject, "sid": session, "jti": "logout-1",
		"iat": now.Unix(), "exp": now.Add(2 * time.Minute).Unix(),
		"events": map[string]any{"http://schemas.openid.net/event/backchannel-logout": map[string]any{}},
	}, changes))
	if err != nil {
		panic(err)
	}
	return SignTyped(p.key, typ, claims)
}

// Sign signs claims with key, and its algorithm.
func Sign(key jose.JSONWebKey, claims []byte) string { return SignTyped(key, nil, claims) }

// SignTyped signs claims as Sign does, with a typ in the header unless it is nil.
func SignTyped(key jose.JSONWebKey, typ any, claims []byte) string {
	options := &jose.SignerOptions{}
	if typ != nil {
		options.WithHeader(jose.HeaderType, typ)
	}
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.SignatureAlgorithm(key.Algorithm), Key: key}, options)
	if err != nil {
		panic(err)
	}
	signed, err := signer.Sign(claims)
	if err != nil {
		panic(err)
	}
	token, err := signed.CompactSerialize()
	if err != nil {
		panic(err)
	}
	return token
}

func (p *Provider) userInfo(w http.ResponseWriter, r *http.Request) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if r.Header.Get("Authorization") != "Bearer "+AccessToken {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	answer(w, merged(map[string]any{"sub": Subject}, p.answers.UserInfo))
}
