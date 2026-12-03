// Package acme issues certificates from an RFC 8555 (ACME) certificate authority for andaru-outbound, which has the
// network: it registers the account, answers the HTTP-01 or DNS-01 challenges and finalizes the engine's CSR. The
// engine, which has no network, keeps the certificate's private key; only the CSR travels over the bus.
package acme

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	xacme "golang.org/x/crypto/acme"

	"github.com/andaru-project/andaru/internal/msg"
	"github.com/andaru-project/andaru/internal/pki"
	"github.com/andaru-project/andaru/internal/secret"
)

// The bus topics and event types of an order and its result. Both are published non-durable and never reach the
// bus's log.
const (
	OrderFilter  = "acme-order/#"
	ResultFilter = "acme-result/+"
	JobType      = "acme.order.v1"
	ReadyType    = "acme.http01.ready.v1"
	ResultType   = "acme.result.v1"
	// StagingDirectory is Let's Encrypt's staging directory, which a staging test orders from.
	StagingDirectory = "https://acme-staging-v02.api.letsencrypt.org/directory"
	// HTTP01Addr is where the HTTP-01 responder listens while a challenge is open; the packet filter redirects port 80
	// of the order's segments to it.
	HTTP01Addr = "[::]:8480"
)

// Why an issuance failed.
const (
	accountKeyInvalid     msg.Key = "acme.accountKeyInvalid"
	accountLookupFailed   msg.Key = "acme.accountLookupFailed"
	acceptFailed          msg.Key = "acme.acceptFailed"
	authorizationFailed   msg.Key = "acme.authorizationFailed"
	authorizationNotDNS   msg.Key = "acme.authorizationNotDNS"
	authorizationRead     msg.Key = "acme.authorizationRead"
	certificateTooLarge   msg.Key = "acme.certificateTooLarge"
	chainTooLong          msg.Key = "acme.chainTooLong"
	challengeMissing      msg.Key = "acme.challengeMissing"
	challengeUnsupported  msg.Key = "acme.challengeUnsupported"
	challengeAnswerFailed msg.Key = "acme.challengeAnswerFailed"
	domainUnrequested     msg.Key = "acme.domainUnrequested"
	eabInvalid            msg.Key = "acme.eabInvalid"
	finalizeFailed        msg.Key = "acme.finalizeFailed"
	issueFailed           msg.Key = "acme.issueFailed"
	listenFailed          msg.Key = "acme.listenFailed"
	noAccountURL          msg.Key = "acme.noAccountURL"
	noCertificate         msg.Key = "acme.noCertificate"
	noDNSProvider         msg.Key = "acme.noDNSProvider"
	orderCreateFailed     msg.Key = "acme.orderCreateFailed"
	orderIncomplete       msg.Key = "acme.orderIncomplete"
	orderStatus           msg.Key = "acme.orderStatus"
	orderWaitFailed       msg.Key = "acme.orderWaitFailed"
	registerFailed        msg.Key = "acme.registerFailed"
	tokenInvalid          msg.Key = "acme.tokenInvalid"
	tooManyAuthorizations msg.Key = "acme.tooManyAuthorizations"
	validateFailed        msg.Key = "acme.validateFailed"
)

// OrderTopic and ResultTopic are the topics of one order's job and result.
func OrderTopic(orderID string) string  { return "acme-order/" + orderID }
func ResultTopic(orderID string) string { return "acme-result/" + orderID }

// Job is one issuance: the account, the challenge's provider and the CSR, with the names of the secrets they take.
// It must never be published durably. andaru-outbound reads the secrets' values from delivery.SecretsFile, under the
// order's ID, into Secrets.
type Job struct {
	JobID     string `json:"jobId"`
	OrderID   string `json:"orderId"`
	AccountID string `json:"accountId"`
	// AccountBinding stands for the account's directory and key as the engine read them (config.ACMEAccount's
	// KeyBinding): a key replaced since then is not read for the job, which the engine bound to the old one.
	AccountBinding string     `json:"accountBinding,omitempty"`
	StagingTest    bool       `json:"stagingTest"`
	DirectoryURL   string     `json:"directoryUrl"`
	Email          string     `json:"email,omitempty"`
	AccountURI     string     `json:"accountUri,omitempty"`
	EABKeyID       string     `json:"eabKeyId,omitempty"`
	Domains        []string   `json:"domains"`
	CSR            []byte     `json:"csr"`
	Challenge      Challenge  `json:"challenge"`
	Deadline       *time.Time `json:"deadline,omitempty"`
	// SecretNames names the secret of each credential, by its place: AccountKey, EABHMAC and the DNS provider's.
	SecretNames map[string]string `json:"secrets,omitempty"`
	// Secrets are the credentials' values, by the same places, once andaru-outbound has read them.
	Secrets map[string]secret.SecretValue `json:"-"`
}

// The places of a job's credentials in SecretNames and Secrets.
const (
	AccountKey    = "accountKey"
	EABHMAC       = "eabHmac"
	APIToken      = "apiToken" // cloudflare's, hetzner's and digitalocean's
	APIKey        = "apiKey"   // porkbun's, with SecretKey
	SecretKey     = "secretKey"
	Password      = "password"      // acme-dns's
	Authorization = "authorization" // a webhook's
)

// Destination is what a job's secrets are read for: its account and its key's binding, its challenge (the DNS
// provider, where it sends them) and the names of its secrets (a job that names others than the order's is given none). A staging test keeps its order's, as it takes the same
// secrets (it sends no EAB).
func (j Job) Destination() string {
	raw, _ := json.Marshal([]any{j.AccountID, j.AccountBinding, j.Challenge, j.SecretNames}) // cannot fail
	return string(raw)
}

// Challenge is how the order proves control of its domains: "http-01" or "dns-01" with a DNS provider.
type Challenge struct {
	Type  string `json:"type"`
	DNS01 *DNS01 `json:"dns01,omitempty"`
}

// DNS01 is a DNS provider and its credentials. The fields a provider does not use are empty.
type DNS01 struct {
	Provider                  string `json:"provider"`
	PropagationTimeoutSeconds int    `json:"propagationTimeoutSeconds,omitempty"`
	// ServerURL, Username, Subdomain and FullDomain are an acme-dns registration; its password is a secret.
	ServerURL  string `json:"serverUrl,omitempty"`
	Username   string `json:"username,omitempty"`
	Subdomain  string `json:"subdomain,omitempty"`
	FullDomain string `json:"fullDomain,omitempty"`
	// URL and AllowPrivateIP are a webhook's; its Authorization header is a secret.
	URL            string `json:"url,omitempty"`
	AllowPrivateIP bool   `json:"allowPrivateIp,omitempty"`
}

// HTTP01Ready notifies the engine that andaru-outbound has bound the HTTP-01 responder and is ready for port 80
// redirection to open.
type HTTP01Ready struct {
	JobID   string `json:"jobId"`
	OrderID string `json:"orderId"`
}

// Result is what an issuance returned: the certificate and its chain, or why it failed. It holds no secret.
type Result struct {
	JobID       string     `json:"jobId"`
	OrderID     string     `json:"orderId"`
	AccountID   string     `json:"accountId"`
	StagingTest bool       `json:"stagingTest"`
	OK          bool       `json:"ok"`
	CertPEM     string     `json:"certPem,omitempty"`
	ChainPEM    string     `json:"chainPem,omitempty"`
	AccountURI  string     `json:"accountUri,omitempty"`
	Error       *msg.Error `json:"error,omitempty"`
}

// Issuer runs jobs. Its zero value talks to the real CA and DNS providers.
type Issuer struct {
	// HTTP talks to the CA; nil is a client that follows no redirect.
	HTTP *http.Client
	// Transport is the base transport of the DNS providers' clients; nil is http.DefaultTransport.
	Transport *http.Transport
	// HTTP01Addr is where the HTTP-01 responder listens; empty is HTTP01Addr.
	HTTP01Addr string
	// LookupTXT resolves TXT records; nil is Go's resolver.
	LookupTXT func(ctx context.Context, name string) ([]string, error)
	// Poll is the wait between propagation checks; zero is two seconds.
	Poll time.Duration
	// Endpoints overrides the providers' API base URLs, by provider name, for tests.
	Endpoints map[string]string
	// OnHTTP01Ready, when set, is called right after the HTTP-01 responder starts listening.
	OnHTTP01Ready func()
}

// Issue runs job to its end and says how it went.
func (is *Issuer) Issue(ctx context.Context, job Job) Result {
	res := Result{JobID: job.JobID, OrderID: job.OrderID, AccountID: job.AccountID, StagingTest: job.StagingTest}
	certPEM, chainPEM, uri, err := is.issue(ctx, job)
	res.AccountURI = uri
	if err != nil {
		if !errors.As(err, &res.Error) {
			res.Error = msg.Wrap(issueFailed, err)
		}
		return res
	}
	res.OK, res.CertPEM, res.ChainPEM = true, certPEM, chainPEM
	return res
}

func (is *Issuer) issue(ctx context.Context, job Job) (certPEM, chainPEM, accountURI string, err error) {
	key, err := accountSigner(job.Secrets[AccountKey])
	if err != nil {
		return "", "", "", msg.New(accountKeyInvalid)
	}
	if len(job.Domains) == 0 || len(job.CSR) == 0 {
		return "", "", "", msg.New(orderIncomplete)
	}
	var cleanups []func()
	defer func() {
		for _, c := range slices.Backward(cleanups) {
			c()
		}
	}()
	// Start the HTTP-01 responder before contacting the CA so port 8480 is listening before port 80 redirects.
	var responder *responder
	if job.Challenge.Type == "http-01" {
		addr := is.HTTP01Addr
		if addr == "" {
			addr = HTTP01Addr
		}
		if responder, err = startResponder(addr); err != nil {
			return "", "", "", err
		}
		cleanups = append(cleanups, responder.close)
		if is.OnHTTP01Ready != nil {
			is.OnHTTP01Ready()
		}
	}
	httpClient := is.HTTP
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 30 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	}
	client := &xacme.Client{Key: key, DirectoryURL: job.DirectoryURL, HTTPClient: httpClient, UserAgent: "andaru-outbound", KID: xacme.KeyID(job.AccountURI)}
	if job.AccountURI == "" {
		if err := register(ctx, client, job); err != nil {
			return "", "", "", err
		}
	}
	accountURI = string(client.KID)
	order, err := client.AuthorizeOrder(ctx, xacme.DomainIDs(job.Domains...))
	if err != nil {
		return "", "", accountURI, msg.New(orderCreateFailed).With(caParams(err, nil))
	}
	if len(order.AuthzURLs) > len(job.Domains) || len(order.AuthzURLs) > 100 {
		return "", "", accountURI, msg.New(tooManyAuthorizations)
	}
	allowed := make(map[string]bool, len(job.Domains))
	for _, d := range job.Domains {
		allowed[strings.ToLower(d)] = true
	}
	type pendingAuthz struct {
		authz  *xacme.Authorization
		chal   *xacme.Challenge
		domain string
	}
	var pending []pendingAuthz
	for _, u := range order.AuthzURLs {
		z, err := client.GetAuthorization(ctx, u)
		if err != nil {
			return "", "", accountURI, msg.New(authorizationRead).With(caParams(err, nil))
		}
		if z.Identifier.Type != "dns" {
			return "", "", accountURI, msg.New(authorizationNotDNS).With(map[string]any{"type": z.Identifier.Type})
		}
		ident := strings.ToLower(z.Identifier.Value)
		if z.Wildcard && !strings.HasPrefix(ident, "*.") {
			ident = "*." + ident
		}
		if !allowed[ident] {
			return "", "", accountURI, msg.New(domainUnrequested).With(map[string]any{"domain": z.Identifier.Value})
		}
		if z.Status == xacme.StatusValid {
			continue
		}
		i := slices.IndexFunc(z.Challenges, func(c *xacme.Challenge) bool { return c.Type == job.Challenge.Type })
		if i < 0 {
			return "", "", accountURI, msg.New(challengeMissing).With(map[string]any{"challenge": job.Challenge.Type, "domain": z.Identifier.Value})
		}
		pending = append(pending, pendingAuthz{
			authz:  z,
			chal:   z.Challenges[i],
			domain: strings.TrimPrefix(strings.ToLower(z.Identifier.Value), "*."),
		})
	}
	switch job.Challenge.Type {
	case "http-01":
		for _, p := range pending {
			answer, err := client.HTTP01ChallengeResponse(p.chal.Token)
			if err != nil {
				return "", "", accountURI, msg.Wrap(challengeAnswerFailed, err)
			}
			if !responder.add(p.chal.Token, answer) {
				return "", "", accountURI, msg.New(tokenInvalid)
			}
		}
		for _, p := range pending {
			if _, err := client.Accept(ctx, p.chal); err != nil {
				return "", "", accountURI, msg.New(acceptFailed).With(caParams(err, map[string]any{"domain": p.authz.Identifier.Value}))
			}
			if _, err := client.WaitAuthorization(ctx, p.authz.URI); err != nil {
				return "", "", accountURI, caFailed(err, msg.New(validateFailed).With(caParams(err, map[string]any{"domain": p.authz.Identifier.Value})))
			}
		}
	case "dns-01":
		if job.Challenge.DNS01 == nil {
			return "", "", accountURI, msg.New(noDNSProvider)
		}
		// Group authorizations sharing the same _acme-challenge.<domain> owner (e.g. example.com and *.example.com)
		// so all TXT values are published before propagation polling caches the RRset.
		var orderDomains []string
		byDomain := map[string][]pendingAuthz{}
		for _, p := range pending {
			if _, seen := byDomain[p.domain]; !seen {
				orderDomains = append(orderDomains, p.domain)
			}
			byDomain[p.domain] = append(byDomain[p.domain], p)
		}
		dnsCfg := *job.Challenge.DNS01
		for _, domain := range orderDomains {
			group := byDomain[domain]
			// acme-dns retains the last two TXT values per subdomain; batch by 2 if a domain somehow has more.
			batchSize := len(group)
			if dnsCfg.Provider == "acme-dns" && batchSize > 2 {
				batchSize = 2
			}
			for start := 0; start < len(group); start += batchSize {
				batch := group[start:min(start+batchSize, len(group))]
				values := make([]string, 0, len(batch))
				for _, item := range batch {
					value, err := client.DNS01ChallengeRecord(item.chal.Token)
					if err != nil {
						return "", "", accountURI, msg.Wrap(challengeAnswerFailed, err)
					}
					cleanup, err := is.publishDNS(ctx, dnsCfg, job.Secrets, domain, value)
					if cleanup != nil {
						cleanups = append(cleanups, cleanup)
					}
					if err != nil {
						return "", "", accountURI, err
					}
					values = append(values, value)
				}
				fqdn := "_acme-challenge." + domain
				if dnsCfg.Provider == "acme-dns" && dnsCfg.FullDomain != "" {
					fqdn = dnsCfg.FullDomain
				}
				if err := is.propagated(ctx, dnsCfg, fqdn, values); err != nil {
					return "", "", accountURI, err
				}
				for _, item := range batch {
					if _, err := client.Accept(ctx, item.chal); err != nil {
						return "", "", accountURI, msg.New(acceptFailed).With(caParams(err, map[string]any{"domain": item.authz.Identifier.Value}))
					}
					if _, err := client.WaitAuthorization(ctx, item.authz.URI); err != nil {
						return "", "", accountURI, caFailed(err, msg.New(validateFailed).With(caParams(err, map[string]any{"domain": item.authz.Identifier.Value})))
					}
				}
			}
		}
	default:
		if len(pending) > 0 {
			return "", "", accountURI, msg.New(challengeUnsupported).With(map[string]any{"challenge": job.Challenge.Type})
		}
	}
	if _, err := client.WaitOrder(ctx, order.URI); err != nil {
		return "", "", accountURI, caFailed(err, msg.New(orderWaitFailed).With(caParams(err, nil)))
	}
	der, _, err := client.CreateOrderCert(ctx, order.FinalizeURL, job.CSR, true)
	if err != nil {
		return "", "", accountURI, caFailed(err, msg.New(finalizeFailed).With(caParams(err, nil)))
	}
	if len(der) == 0 {
		return "", "", accountURI, msg.New(noCertificate)
	}
	if len(der) > 10 {
		return "", "", accountURI, msg.New(chainTooLong)
	}
	certOut, chainOut := string(encodeDER(der[:1])), string(encodeDER(der[1:]))
	if len(certOut) > 65536 || len(chainOut) > 65536 {
		return "", "", accountURI, msg.New(certificateTooLarge)
	}
	return certOut, chainOut, accountURI, nil
}

// register creates the account, or finds the one the key already has.
func register(ctx context.Context, client *xacme.Client, job Job) error {
	acct := &xacme.Account{}
	if job.Email != "" {
		acct.Contact = []string{"mailto:" + job.Email}
	}
	if job.EABKeyID != "" {
		hmac, err := decodeEAB(job.Secrets[EABHMAC])
		if err != nil {
			return err
		}
		acct.ExternalAccountBinding = &xacme.ExternalAccountBinding{KID: job.EABKeyID, Key: hmac}
	}
	_, err := client.Register(ctx, acct, xacme.AcceptTOS)
	if err != nil && !errors.Is(err, xacme.ErrAccountAlreadyExists) {
		return msg.New(registerFailed).With(caParams(err, nil))
	}
	if errors.Is(err, xacme.ErrAccountAlreadyExists) || client.KID == "" {
		existing, regErr := client.GetReg(ctx, "")
		if regErr != nil {
			return msg.New(accountLookupFailed).With(caParams(regErr, nil))
		}
		client.KID = xacme.KeyID(existing.URI)
	}
	if client.KID == "" {
		return msg.New(noAccountURL)
	}
	return nil
}

// decodeEAB reads an EAB HMAC key, base64url as CAs hand it out, padded or not.
// accountSigner is the account's signer, from its PEM.
func accountSigner(v secret.SecretValue) (crypto.Signer, error) { return pki.ParseKey([]byte(v)) }

func decodeEAB(v secret.SecretValue) ([]byte, error) {
	s := strings.TrimRight(strings.TrimSpace(string(v)), "=")
	b, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil || len(b) == 0 {
		return nil, msg.New(eabInvalid)
	}
	return b, nil
}

// caParams is params with the CA's answer as the {detail}: its problem document's type and detail, or a failed
// order's status or authorization's identifier, never a request URL or oversized body.
func caParams(err error, params map[string]any) map[string]any {
	var detail string
	var e *xacme.Error
	var oe *xacme.OrderError
	var ae *xacme.AuthorizationError
	var ue *url.Error
	switch {
	case errors.As(err, &e):
		detail = fmt.Sprintf("%s: %s", e.ProblemType, e.Detail)
	case errors.As(err, &oe): // its Error() holds the order's URL
		detail = oe.Status
	case errors.As(err, &ae): // its Error() holds the authorization's URL
		detail = ae.Identifier
	case errors.As(err, &ue) && ue.Err != nil:
		detail = ue.Err.Error()
	default:
		detail = err.Error()
	}
	if len(detail) > 512 {
		detail = strings.ToValidUTF8(detail[:512], "") + "…" // marks the cut, where notify.Scrub looks for a secret it split
	}
	p := map[string]any{"detail": detail}
	maps.Copy(p, params)
	return p
}

// caFailed is why a wait for an order or an authorization ended: the order's status or the authorization that
// failed, or else m.
func caFailed(err error, m *msg.Error) *msg.Error {
	var oe *xacme.OrderError
	var ae *xacme.AuthorizationError
	switch {
	case errors.As(err, &oe):
		return msg.New(orderStatus).With(map[string]any{"status": oe.Status})
	case errors.As(err, &ae):
		return msg.New(authorizationFailed).With(map[string]any{"domain": ae.Identifier})
	}
	return m
}

func encodeDER(der [][]byte) []byte {
	var out []byte
	for _, b := range der {
		out = append(out, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: b})...)
	}
	return out
}

// NewCSR is a CSR for domains signed by key, the first domain its common name.
func NewCSR(key crypto.Signer, domains []string) ([]byte, error) {
	if len(domains) == 0 {
		return nil, errors.New("no domains")
	}
	tmpl := &x509.CertificateRequest{DNSNames: domains}
	tmpl.Subject.CommonName = domains[0]
	return x509.CreateCertificateRequest(rand.Reader, tmpl, key)
}

// lookupTXT is Go's resolver, never the C library's.
func lookupTXT(ctx context.Context, name string) ([]string, error) {
	return (&net.Resolver{PreferGo: true}).LookupTXT(ctx, name)
}
