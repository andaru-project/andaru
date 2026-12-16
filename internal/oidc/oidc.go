// Package oidc is the engine's client of the OpenID Connect provider people sign in through: the attempts in progress,
// the provider's metadata and keys, and the checks on what it answers and on its logouts. It decides who a person is;
// what they may do is the engine's.
//
// The libraries' errors can hold an answer's body, and a token endpoint's body a token, so none leaves the package:
// every failure is an Error, which holds only what may be logged and recorded.
package oidc

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
	"golang.org/x/sync/singleflight"

	"github.com/andaru-project/andaru/internal/audit"
	"github.com/andaru-project/andaru/internal/config"
	"github.com/andaru-project/andaru/internal/identity"
)

const (
	// maxWaiting is how many requests may wait for the provider at once: andaru-web has 64 connections to the engine,
	// and the rest stay free for passwords.
	maxWaiting = 8
	// signInLimit is how long a sign-in or a logout may wait for the provider in all.
	signInLimit = 20 * time.Second
	// metadataLife is how long the provider's metadata and keys are kept.
	metadataLife = time.Hour
)

// algorithms are those an ID token may be signed with, if the provider's metadata lists them.
var algorithms = []string{oidc.RS256, oidc.RS384, oidc.RS512, oidc.PS256, oidc.PS384, oidc.PS512, oidc.ES256, oidc.ES384, oidc.ES512, oidc.EdDSA}

// Error is a sign-in or a logout that failed. Subject apart, it never holds text the provider or a library wrote.
type Error struct {
	Reason string // an audit.Reason
	Step   string
	Host   string // of the provider's endpoint, when the step asked one
	Status int    // the endpoint's answer, 0 without a whole one
	// Subject is who the verified ID token is about, empty before it is verified.
	Subject string
}

func (e *Error) Error() string {
	return fmt.Sprintf("OpenID Connect provider: %s: %s (host %q, status %d)", e.Step, e.Reason, e.Host, e.Status)
}

// Person is who the provider says signed in.
type Person struct {
	Subject           string
	PreferredUsername string
	Name              string
	Groups            []string
	// SessionID is the provider's of its own session, empty when the ID token has none.
	SessionID string
}

// Client signs people in through the provider.
type Client struct {
	connect func(ca string) *http.Client
	now     func() time.Time
	waiting chan struct{}
	fetches singleflight.Group

	mu       sync.Mutex
	metadata *metadata
	// Attempts are the sign-ins in progress, by the SHA-256 of their browser's cookie. Guarded by mu; exported because
	// fmt reads an unexported field past its secrets' methods.
	Attempts map[[32]byte]Attempt
}

// New returns a client that reaches the provider through the HTTP clients connect makes, which trust the PEM
// certificates in ca, or the system's when it is empty.
func New(connect func(ca string) *http.Client, now func() time.Time) *Client {
	return &Client{connect: connect, now: now, waiting: make(chan struct{}, maxWaiting), Attempts: map[[32]byte]Attempt{}}
}

// metadata is what the provider says about itself, with its keys.
type metadata struct {
	settings [32]byte
	fetched  time.Time
	provider *oidc.Provider
	keys     *oidc.RemoteKeySet
	// keysAnswer is the status of the last answer with the keys.
	keysAnswer *atomic.Int64

	JWKS        string   `json:"jwks_uri"`
	Algorithms  []string `json:"id_token_signing_alg_values_supported"`
	ClientAuth  []string `json:"token_endpoint_auth_methods_supported"`
	IssRequired bool     `json:"authorization_response_iss_parameter_supported"`
}

// recorder keeps the status of the last answer, 0 when it did not arrive whole: the libraries tell that apart only in
// the text of their errors.
type recorder struct {
	http.RoundTripper
	status *atomic.Int64
}

func (r recorder) RoundTrip(request *http.Request) (*http.Response, error) {
	r.status.Store(0)
	response, err := r.RoundTripper.RoundTrip(request)
	if err != nil {
		return nil, err
	}
	r.status.Store(int64(response.StatusCode))
	response.Body = recordedBody{response.Body, r.status}
	return response, nil
}

type recordedBody struct {
	io.ReadCloser
	status *atomic.Int64
}

func (b recordedBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	if err != nil && err != io.EOF {
		b.status.Store(0)
	}
	return n, err
}

// client returns ctx with an HTTP client for the provider's requests, as the libraries take it, and the status of its
// last answer.
func (c *Client) client(ctx context.Context, provider *config.Provider) (context.Context, *atomic.Int64) {
	client, status := *c.connect(provider.CACertificate), new(atomic.Int64)
	client.Transport = recorder{client.Transport, status}
	return oidc.ClientContext(ctx, &client), status
}

// failed is the failure of a request whose answer had status: without a whole answer, or with a server error, the
// provider is out of reach; any other error is its refusal; and an answer that says success is one the checks refuse.
func failed(step, endpoint string, status *atomic.Int64) *Error {
	e := &Error{Reason: audit.ReasonTokenInvalid, Step: step, Status: int(status.Load())}
	if u, err := url.Parse(endpoint); err == nil {
		e.Host = u.Host
	}
	switch {
	case e.Status == 0 || e.Status >= 500:
		e.Reason = audit.ReasonProviderUnreachable
	case e.Status < 200 || e.Status > 299:
		e.Reason = audit.ReasonProviderRefused
	}
	return e
}

// ready refuses a provider whose client secret a restore or an import left to be set: without it no code can be
// redeemed, so there is nothing to ask the provider.
func ready(provider *config.Provider) error {
	if provider.ClientSecret == "" {
		return &Error{Reason: audit.ReasonProviderUnreachable, Step: "the client secret is not set"}
	}
	return nil
}

// wait takes one of the places to wait for the provider, until leave.
func (c *Client) wait() (leave func(), err error) {
	select {
	case c.waiting <- struct{}{}:
		return func() { <-c.waiting }, nil
	default:
		return nil, &Error{Reason: audit.ReasonProviderUnreachable, Step: "too many requests are waiting for the provider"}
	}
}

// cached is the metadata in memory, nil when it is of other settings or too old.
func (c *Client) cached(provider *config.Provider) *metadata {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.metadata == nil || c.metadata.settings != provider.Digest || c.now().Sub(c.metadata.fetched) >= metadataLife {
		return nil
	}
	return c.metadata
}

// discover returns the provider's metadata. Simultaneous calls share one request, which outlives a caller that leaves.
func (c *Client) discover(ctx context.Context, provider *config.Provider) (*metadata, error) {
	if m := c.cached(provider); m != nil {
		return m, nil
	}
	fetch := c.fetches.DoChan(string(provider.Digest[:]), func() (any, error) {
		m, err := c.fetch(context.WithoutCancel(ctx), provider)
		if err != nil {
			return nil, err
		}
		c.mu.Lock()
		defer c.mu.Unlock()
		c.metadata = m
		return m, nil
	})
	select {
	case <-ctx.Done():
		return nil, failed("the provider's metadata", provider.Issuer, new(atomic.Int64))
	case result := <-fetch:
		if result.Err != nil {
			return nil, result.Err
		}
		return result.Val.(*metadata), nil
	}
}

func (c *Client) fetch(ctx context.Context, provider *config.Provider) (*metadata, error) {
	m := &metadata{settings: provider.Digest, fetched: c.now()}
	request, status := c.client(ctx, provider)
	// Nobody can sign in without the metadata, whatever is wrong with it.
	unusable := func(step string) error {
		e := failed(step, provider.Issuer, status)
		e.Reason = audit.ReasonProviderUnreachable
		return e
	}
	var err error
	if m.provider, err = oidc.NewProvider(request, provider.Issuer); err != nil {
		if _, ok := errors.AsType[*oidc.IssuerMismatchError](err); ok {
			return nil, unusable("the provider's metadata names another issuer")
		}
		return nil, unusable("the provider's metadata")
	}
	if err = m.provider.Claims(m); err != nil {
		return nil, unusable("the provider's metadata")
	}
	endpoints := []string{m.provider.Endpoint().AuthURL, m.provider.Endpoint().TokenURL, m.JWKS}
	if userInfo := m.provider.UserInfoEndpoint(); userInfo != "" {
		endpoints = append(endpoints, userInfo)
	}
	for _, endpoint := range endpoints {
		if u, err := url.Parse(endpoint); err != nil || u.Scheme != "https" || u.Hostname() == "" {
			return nil, unusable("the provider's metadata names an endpoint that is not https")
		}
	}
	keys, keysAnswer := c.client(ctx, provider)
	m.keys, m.keysAnswer = oidc.NewRemoteKeySet(keys, m.JWKS), keysAnswer
	return m, nil
}

// algorithms are those this provider's ID tokens may be signed with.
func (m *metadata) algorithms() []string {
	if len(m.Algorithms) == 0 {
		return []string{oidc.RS256}
	}
	return slices.DeleteFunc(slices.Clone(algorithms), func(a string) bool { return !slices.Contains(m.Algorithms, a) })
}

// oauth is the configuration of the authorization code flow, without the client secret.
func (m *metadata) oauth(provider *config.Provider, redirectURI string) oauth2.Config {
	endpoint := m.provider.Endpoint()
	// Set, because the library finds it out by trying, and the first try can use up the code.
	endpoint.AuthStyle = oauth2.AuthStyleInHeader
	if slices.Contains(m.ClientAuth, "client_secret_post") && !slices.Contains(m.ClientAuth, "client_secret_basic") {
		endpoint.AuthStyle = oauth2.AuthStyleInParams
	}
	return oauth2.Config{ClientID: provider.ClientID, Endpoint: endpoint, RedirectURL: redirectURI, Scopes: provider.Scopes}
}

// Redeem checks the provider's answer to attempt, the callback's query, and returns who signed in. Its errors are
// Errors.
func (c *Client) Redeem(ctx context.Context, provider *config.Provider, attempt Attempt, query url.Values) (Person, error) {
	invalid := func(step string) (Person, error) {
		return Person{}, &Error{Reason: audit.ReasonTokenInvalid, Step: step}
	}
	for _, values := range query {
		if len(values) != 1 {
			return invalid("a repeated parameter in the provider's answer")
		}
	}
	if query.Has("code") == query.Has("error") {
		return invalid("the provider's answer has not one of code and error")
	}
	if query.Has("iss") && query.Get("iss") != provider.Issuer {
		return invalid("another issuer in the provider's answer")
	}
	if query.Has("error") {
		return Person{}, &Error{Reason: audit.ReasonProviderRefused, Step: "the provider's answer is an error"}
	}

	if err := ready(provider); err != nil {
		return Person{}, err
	}
	leave, err := c.wait()
	if err != nil {
		return Person{}, err
	}
	defer leave()
	ctx, cancel := context.WithTimeout(ctx, signInLimit)
	defer cancel()
	m, err := c.discover(ctx, provider)
	if err != nil {
		return Person{}, err
	}
	if m.IssRequired && !query.Has("iss") {
		return invalid("no issuer in the provider's answer")
	}

	request, status := c.client(ctx, provider)
	flow := m.oauth(provider, attempt.RedirectURI)
	flow.ClientSecret = string(provider.ClientSecret)
	token, err := flow.Exchange(request, query.Get("code"), oauth2.VerifierOption(string(attempt.Verifier)))
	if err != nil {
		e := failed("redeeming the code", flow.Endpoint.TokenURL, status)
		if _, ok := errors.AsType[*oauth2.RetrieveError](err); ok && e.Reason == audit.ReasonTokenInvalid {
			e.Reason = audit.ReasonProviderRefused // an error in an answer that says success
		}
		return Person{}, e
	}
	raw, _ := token.Extra("id_token").(string)
	subject, claims, err := c.verify(ctx, provider, m, attempt, raw)
	if err != nil {
		return Person{}, err
	}
	person, err := complete(request, provider, m, token, status, subject, claims)
	person.SessionID = claims.text("sid")
	return person, err
}

// claims are a token's, by their exact names.
type claims map[string]json.RawMessage

// text is the claim name, empty when it is missing or not a string.
func (c claims) text(name string) (value string) {
	if json.Unmarshal(c[name], &value) != nil {
		return ""
	}
	return
}

// keySet is the provider's keys for one check of a token, which notes whether they could be fetched: the verifier's
// error does not tell.
type keySet struct {
	*oidc.RemoteKeySet
	lost bool
}

func (k *keySet) VerifySignature(ctx context.Context, jwt string) ([]byte, error) {
	payload, err := k.RemoteKeySet.VerifySignature(ctx, jwt)
	k.lost = errors.Unwrap(err) != nil // only a failed fetch wraps its cause
	return payload, err
}

// only reports an audience of clientID alone.
func only(audience []string, clientID string) bool {
	return !slices.ContainsFunc(audience, func(a string) bool { return a != clientID })
}

// check returns the token verify, a call of the library's verifier, accepts, and its claims. name is for the Errors.
func check[T interface{ Claims(any) error }](c *Client, provider *config.Provider, m *metadata, name string, verify func(*oidc.IDTokenVerifier) (T, error)) (token T, all claims, err error) {
	var none T
	refuse := func(reason, step string) (T, claims, error) {
		return none, nil, &Error{Reason: reason, Step: name + step}
	}
	accepted := m.algorithms()
	if len(accepted) == 0 { // the verifier would take none for RS256
		return refuse(audit.ReasonTokenInvalid, ": the provider lists no algorithm Andaru accepts")
	}
	keys := &keySet{RemoteKeySet: m.keys}
	token, err = verify(oidc.NewVerifier(provider.Issuer, keys, &oidc.Config{ClientID: provider.ClientID, SupportedSigningAlgs: accepted, Now: c.now}))
	if _, ok := errors.AsType[*oidc.TokenExpiredError](err); ok {
		return refuse(audit.ReasonTokenExpired, " expired, or this device's clock is ahead")
	}
	if keys.lost {
		e := failed("the provider's keys", m.JWKS, m.keysAnswer)
		e.Reason = audit.ReasonProviderUnreachable
		return none, nil, e
	}
	if err != nil {
		return refuse(audit.ReasonTokenInvalid, ": its signature, issuer, audience, times or form")
	}
	if err = token.Claims(&all); err != nil {
		return refuse(audit.ReasonTokenInvalid, ": its claims")
	}
	return token, all, nil
}

// verify checks the ID token raw as OpenID Connect Core §3.1.3.7 has it, and returns whom it is about and its claims.
func (c *Client) verify(ctx context.Context, provider *config.Provider, m *metadata, attempt Attempt, raw string) (string, claims, error) {
	invalid := func(step string) (string, claims, error) {
		return "", nil, &Error{Reason: audit.ReasonTokenInvalid, Step: "the ID token: " + step}
	}
	token, all, err := check(c, provider, m, "the ID token", func(verifier *oidc.IDTokenVerifier) (*oidc.IDToken, error) {
		return verifier.Verify(ctx, raw)
	})
	if err != nil {
		return "", nil, err
	}
	_, issued := all["iat"]
	_, authorized := all["azp"]
	switch {
	case token.Issuer != provider.Issuer: // the library takes Google's without its scheme
		return invalid("its issuer")
	case !only(token.Audience, provider.ClientID):
		return invalid("another audience")
	case authorized && all.text("azp") != provider.ClientID:
		return invalid("its authorized party")
	case !issued:
		return invalid("no time of issue")
	case subtle.ConstantTimeCompare([]byte(token.Nonce), []byte(attempt.Nonce)) != 1:
		return invalid("its nonce")
	case !(identity.ExternalIdentity{Issuer: provider.Issuer, Subject: token.Subject}).Valid():
		return invalid("its subject")
	}
	return token.Subject, all, nil
}

// complete returns the person the ID token's claims are about, asking UserInfo for the groups and login they lack.
// Without the groups nobody signs in; without the login the engine makes one.
func complete(ctx context.Context, provider *config.Provider, m *metadata, token *oauth2.Token, status *atomic.Int64, subject string, all claims) (Person, error) {
	_, named := all["preferred_username"]
	_, grouped := all[provider.GroupsClaim]
	if !grouped || !named && m.provider.UserInfoEndpoint() != "" {
		status.Store(http.StatusOK) // what a provider without the endpoint counts as
		more := claims{}
		info, err := m.provider.UserInfo(ctx, oauth2.StaticTokenSource(token))
		if err == nil && info.Subject == subject {
			err = info.Claims(&more)
		} else if err == nil {
			err = errors.New("UserInfo is about another person")
		}
		if err != nil && !grouped {
			e := failed("asking UserInfo for the groups", m.provider.UserInfoEndpoint(), status)
			e.Subject = subject
			return Person{}, e
		}
		if err == nil {
			for name, value := range all { // the ID token's win
				more[name] = value
			}
			all = more
		}
	}
	person := Person{Subject: subject, PreferredUsername: all.text("preferred_username"), Name: all.text("name")}
	if json.Unmarshal(all[provider.GroupsClaim], &person.Groups) != nil {
		person.Groups = nil // what it could read of a malformed claim
	}
	return person, nil
}
