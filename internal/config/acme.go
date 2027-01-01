package config

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"maps"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/andaru-project/andaru/internal/acme"
	"github.com/andaru-project/andaru/internal/msg"
	"github.com/andaru-project/andaru/internal/pki"
	"github.com/andaru-project/andaru/internal/secret"
)

// Message keys of ACME.
const (
	acmeAccountKeyRequired msg.Key = "config.acme.accountKeyRequired"
	acmeAccountUnknown     msg.Key = "config.acme.accountUnknown"
	acmeCertificateRenewed msg.Key = "config.acme.certificateRenewed"
	acmeDns01Settings      msg.Key = "config.acme.dns01Settings"
	acmeDomainDuplicate    msg.Key = "config.acme.domainDuplicate"
	acmeDomainInvalid      msg.Key = "config.acme.domainInvalid"
	acmeEabIncomplete      msg.Key = "config.acme.eabIncomplete"
	acmeFullDomainInvalid  msg.Key = "config.acme.fullDomainInvalid"
	acmeHttp01Settings     msg.Key = "config.acme.http01Settings"
	acmeHttpsUrl           msg.Key = "config.acme.httpsUrl"
	acmeProviderSettings   msg.Key = "config.acme.providerSettings"
	acmeSecretRequired     msg.Key = "config.acme.secretRequired"
	acmeWildcardNeedsDns01 msg.Key = "config.acme.wildcardNeedsDns01"
	objectSegmentUnknown   msg.Key = "config.object.segmentUnknown"
)

// acmeSettings are the ACME accounts and the orders that keep certificates issued from them. They take effect when
// saved, except for the HTTP-01 orders' port-80 redirect, which the packet filter realizes. What changes as orders
// run (registered accounts, attempts, errors) is kept by the engine beside the store, not in it.
type acmeSettings struct {
	Accounts []acmeAccount `json:"accounts,omitempty"`
	Orders   []acmeOrder   `json:"orders,omitempty"`
}

// acmeAccount is an account at an ACME directory; AccountKeyRef is generated when a create leaves it out.
type acmeAccount struct {
	identity
	DirectoryURL  string           `json:"directoryUrl"`
	Email         string           `json:"email"`
	EABKeyID      string           `json:"eabKeyId,omitempty"`
	EABHMACRef    *secretReference `json:"eabHmacRef,omitempty"`
	AccountKeyRef *secretReference `json:"accountKeyRef,omitempty"`
}

// acmeOrder keeps a certificate for domains issued from an account. CertificateID names the certificate it renews;
// the first issuance creates it.
type acmeOrder struct {
	identity
	AccountID       string        `json:"accountId"`
	CertificateID   string        `json:"certificateId,omitempty"`
	Domains         []string      `json:"domains"`
	KeyAlgorithm    string        `json:"keyAlgorithm"`
	RenewBeforeDays int           `json:"renewBeforeDays,omitempty"`
	Enabled         bool          `json:"enabled"`
	Challenge       acmeChallenge `json:"challenge"`
}

type acmeChallenge struct {
	Type   string      `json:"type"`
	HTTP01 *acmeHTTP01 `json:"http01,omitempty"`
	DNS01  *acmeDNS01  `json:"dns01,omitempty"`
}

type acmeHTTP01 struct {
	ListenSegments []string `json:"listenSegments"`
}

type acmeDNS01 struct {
	Provider                  string         `json:"provider"`
	PropagationTimeoutSeconds int            `json:"propagationTimeoutSeconds,omitempty"`
	Cloudflare                *acmeAPIToken  `json:"cloudflare,omitempty"`
	Hetzner                   *acmeAPIToken  `json:"hetzner,omitempty"`
	DigitalOcean              *acmeAPIToken  `json:"digitalocean,omitempty"`
	Porkbun                   *acmePorkbun   `json:"porkbun,omitempty"`
	ACMEDNS                   *acmeDNSServer `json:"acmeDns,omitempty"`
	Webhook                   *acmeWebhook   `json:"webhook,omitempty"`
}

type acmeAPIToken struct {
	APITokenRef *secretReference `json:"apiTokenRef,omitempty"`
}

type acmePorkbun struct {
	APIKeyRef    *secretReference `json:"apiKeyRef,omitempty"`
	SecretKeyRef *secretReference `json:"secretKeyRef,omitempty"`
}

type acmeDNSServer struct {
	ServerURL   string           `json:"serverUrl"`
	Username    string           `json:"username"`
	PasswordRef *secretReference `json:"passwordRef,omitempty"`
	Subdomain   string           `json:"subdomain"`
	FullDomain  string           `json:"fullDomain,omitempty"`
}

type acmeWebhook struct {
	URL              string           `json:"url"`
	AuthorizationRef *secretReference `json:"authorizationRef,omitempty"`
	AllowPrivateIP   bool             `json:"allowPrivateIp,omitempty"`
}

const (
	defaultRenewBeforeDays = 30
	defaultPropagation     = 120
)

var acmeCollections = []Collection{CollectionACMEAccounts, CollectionACMEOrders}

// acmeDNSFields are each provider's object and secret fields, as they are written.
var acmeDNSFields = map[string]struct {
	object string
	refs   []string
}{
	"cloudflare": {"cloudflare", []string{"apiTokenRef"}}, "hetzner": {"hetzner", []string{"apiTokenRef"}}, "digitalocean": {"digitalocean", []string{"apiTokenRef"}},
	"porkbun": {"porkbun", []string{"apiKeyRef", "secretKeyRef"}}, "acme-dns": {"acmeDns", []string{"passwordRef"}}, "webhook": {"webhook", []string{"authorizationRef"}},
}

func (a *acmeAccount) secrets() []channelSecret {
	return []channelSecret{{"/eabHmacRef", a.EABHMACRef}, {"/accountKeyRef", a.AccountKeyRef}}
}

func (o *acmeOrder) secrets() []channelSecret {
	d := o.Challenge.DNS01
	if d == nil {
		return nil
	}
	const p = "/challenge/dns01/"
	var out []channelSecret
	for name, t := range map[string]*acmeAPIToken{"cloudflare": d.Cloudflare, "hetzner": d.Hetzner, "digitalocean": d.DigitalOcean} {
		if t != nil {
			out = append(out, channelSecret{p + name + "/apiTokenRef", t.APITokenRef})
		}
	}
	if d.Porkbun != nil {
		out = append(out, channelSecret{p + "porkbun/apiKeyRef", d.Porkbun.APIKeyRef}, channelSecret{p + "porkbun/secretKeyRef", d.Porkbun.SecretKeyRef})
	}
	if d.ACMEDNS != nil {
		out = append(out, channelSecret{p + "acmeDns/passwordRef", d.ACMEDNS.PasswordRef})
	}
	if d.Webhook != nil {
		out = append(out, channelSecret{p + "webhook/authorizationRef", d.Webhook.AuthorizationRef})
	}
	slices.SortFunc(out, func(a, b channelSecret) int { return strings.Compare(a.path, b.path) })
	return out
}

// acmeSecrets are the secret references of an ACME account or order, a WireGuard, IPsec or OpenVPN object, a dynamic
// DNS entry, the metrics listener, the sign-in provider, pfBlockerNG's settings or a Netplane device, nil for any other
// object: each is dropped with its object, and a replace drops those it no longer holds.
func acmeSecrets(v any) []channelSecret {
	switch x := v.(type) {
	case *acmeAccount:
		return x.secrets()
	case *acmeOrder:
		return x.secrets()
	case *wireguardInterface:
		return x.secrets()
	case *ipsecConnection:
		return x.secrets()
	case *openvpnInstance:
		return x.secrets()
	case *ddnsEntry:
		return x.secrets()
	case *metricsService:
		return x.secrets()
	case *oidcSettings:
		return x.secrets()
	case *pfbCredentials:
		return x.secrets()
	case *pfbIPSettings:
		return x.secrets()
	case *pfbDNSSettings:
		return x.secrets()
	case *netplaneDevice:
		return x.secrets()
	}
	return nil
}

// acmeSecretFields are the places in a written ACME object that may hold a secret reference.
func acmeSecretFields(collection Collection, value map[string]any) []secretField {
	if collection == CollectionACMEAccounts {
		return []secretField{{"/eabHmacRef", value, "eabHmacRef"}, {"/accountKeyRef", value, "accountKeyRef"}}
	}
	challenge, _ := value["challenge"].(map[string]any)
	dns01, _ := challenge["dns01"].(map[string]any)
	var out []secretField
	for _, provider := range slices.Sorted(maps.Keys(acmeDNSFields)) {
		f := acmeDNSFields[provider]
		if obj, ok := dns01[f.object].(map[string]any); ok {
			for _, ref := range f.refs {
				out = append(out, secretField{"/challenge/dns01/" + f.object + "/" + ref, obj, ref})
			}
		}
	}
	return out
}

// acmeRefAt is the reference old holds at path, so a replace that leaves it out keeps it.
func acmeRefAt(old any, path string) *secretReference {
	for _, s := range acmeSecrets(old) {
		if s.path == path {
			return s.ref
		}
	}
	return nil
}

// ACMESecretName is the name of a secret the engine generates for an ACME object, such as an account's key.
func ACMESecretName(id, field string) string {
	prefix, uuid, _ := strings.Cut(id, "_")
	return "acme_" + prefix + "_" + strings.ReplaceAll(uuid, "-", "") + "_" + field
}

// newACMEAccountKey is a new ECDSA P-256 account key, PKCS #8 PEM.
func newACMEAccountKey() (string, error) {
	k, err := pki.GenerateKey("ecdsa-p256")
	if err != nil {
		return "", err
	}
	der, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		return "", err
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})), nil
}

var acmeDomain = regexp.MustCompile(`^(\*\.)?([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

func httpsURL(s string) bool {
	u, err := url.Parse(s)
	return err == nil && u.Scheme == "https" && u.Host != "" && u.Hostname() != "" && u.User == nil && u.Fragment == ""
}

// validateACME checks the accounts and orders and what they name: an order's account, its certificate, which no
// other order may name, and its HTTP-01 segments. A wildcard domain is proved only by DNS-01.
func validateACME(d *declaration) []FieldError {
	var out []FieldError
	bad := func(path string, m *msg.Error) {
		if len(out) < 100 {
			out = append(out, fieldError(path, m))
		}
	}
	unique := func(p, id, name string, seen map[string]bool) {
		if seen[id] {
			bad(p+"/id", msg.New(objectDuplicateId))
		}
		if invalidText(name, true) {
			bad(p+"/name", msg.New(objectControlOrFormat))
		}
		if seen["name:"+name] {
			bad(p+"/name", msg.New(objectNameExists))
		}
		seen[id], seen["name:"+name] = true, true
	}
	accounts := map[string]bool{}
	for i, a := range d.ACME.Accounts {
		p := fmt.Sprintf("/acme/accounts/%d", i)
		unique(p, a.ID, a.Name, accounts)
		if !httpsURL(a.DirectoryURL) {
			bad(p+"/directoryUrl", msg.New(acmeHttpsUrl))
		}
		if (a.EABKeyID == "") != (a.EABHMACRef == nil) {
			bad(p+"/eabKeyId", msg.New(acmeEabIncomplete))
		}
		if a.AccountKeyRef == nil {
			bad(p+"/accountKeyRef", msg.New(acmeAccountKeyRequired))
		}
	}
	certs := certificateIndex(d)
	segments := map[string]bool{}
	for _, s := range d.Segments {
		segments[s.ID] = true
	}
	orders, bound := map[string]bool{}, map[string]string{}
	for i, o := range d.ACME.Orders {
		p := fmt.Sprintf("/acme/orders/%d", i)
		unique(p, o.ID, o.Name, orders)
		if !accounts[o.AccountID] {
			bad(p+"/accountId", msg.New(acmeAccountUnknown))
		}
		if o.CertificateID != "" {
			if certs[o.CertificateID] == nil {
				bad(p+"/certificateId", msg.New(objectCertificateUnknown))
			}
			if other, taken := bound[o.CertificateID]; taken {
				bad(p+"/certificateId", msg.New(acmeCertificateRenewed).With(map[string]any{"order": other}))
			}
			bound[o.CertificateID] = o.ID
		}
		seen := map[string]bool{}
		for j, name := range o.Domains {
			dp := fmt.Sprintf("%s/domains/%d", p, j)
			switch {
			case len(name) > 253 || !acmeDomain.MatchString(name):
				bad(dp, msg.New(acmeDomainInvalid))
			case seen[name]:
				bad(dp, msg.New(acmeDomainDuplicate))
			case strings.HasPrefix(name, "*.") && o.Challenge.Type != "dns-01":
				bad(dp, msg.New(acmeWildcardNeedsDns01))
			}
			seen[name] = true
		}
		c := o.Challenge
		switch c.Type {
		case "http-01":
			if c.HTTP01 == nil || c.DNS01 != nil {
				bad(p+"/challenge", msg.New(acmeHttp01Settings))
				break
			}
			for j, s := range c.HTTP01.ListenSegments {
				if !segments[s] {
					bad(fmt.Sprintf("%s/challenge/http01/listenSegments/%d", p, j), msg.New(objectSegmentUnknown))
				}
			}
		case "dns-01":
			if c.DNS01 == nil || c.HTTP01 != nil {
				bad(p+"/challenge", msg.New(acmeDns01Settings))
				break
			}
			validateDNS01(p+"/challenge/dns01", c.DNS01, bad)
		}
	}
	return out
}

func validateDNS01(p string, d *acmeDNS01, bad func(string, *msg.Error)) {
	present := map[string]bool{"cloudflare": d.Cloudflare != nil, "hetzner": d.Hetzner != nil, "digitalocean": d.DigitalOcean != nil,
		"porkbun": d.Porkbun != nil, "acme-dns": d.ACMEDNS != nil, "webhook": d.Webhook != nil}
	for provider, has := range present {
		if has != (provider == d.Provider) {
			bad(p, msg.New(acmeProviderSettings).With(map[string]any{"provider": d.Provider}))
			return
		}
	}
	missing := func(field string, ref *secretReference) {
		if ref == nil {
			bad(p+"/"+acmeDNSFields[d.Provider].object+"/"+field, msg.New(acmeSecretRequired))
		}
	}
	switch d.Provider {
	case "cloudflare", "hetzner", "digitalocean":
		t := map[string]*acmeAPIToken{"cloudflare": d.Cloudflare, "hetzner": d.Hetzner, "digitalocean": d.DigitalOcean}[d.Provider]
		missing("apiTokenRef", t.APITokenRef)
	case "porkbun":
		missing("apiKeyRef", d.Porkbun.APIKeyRef)
		missing("secretKeyRef", d.Porkbun.SecretKeyRef)
	case "acme-dns":
		missing("passwordRef", d.ACMEDNS.PasswordRef)
		if !httpsURL(d.ACMEDNS.ServerURL) {
			bad(p+"/acmeDns/serverUrl", msg.New(acmeHttpsUrl))
		}
		if f := d.ACMEDNS.FullDomain; f != "" && (strings.HasPrefix(f, "*.") || !acmeDomain.MatchString(f)) {
			bad(p+"/acmeDns/fullDomain", msg.New(acmeFullDomainInvalid))
		}
	case "webhook":
		if !httpsURL(d.Webhook.URL) {
			bad(p+"/webhook/url", msg.New(acmeHttpsUrl))
		}
	}
}

// ACMEOrder is one saved order with its account, for an issuance or its status. It names its credentials:
// andaru-outbound reads their values from the secrets file.
type ACMEOrder struct {
	ID, Name, AccountID, CertificateID string
	Domains                            []string
	KeyAlgorithm                       string
	RenewBeforeDays                    int
	Enabled                            bool
	// Challenge is "http-01" or "dns-01": ListenSegments are the first's, DNS01 the second's.
	Challenge      string
	ListenSegments []string
	DNS01          *acme.DNS01
	Account        ACMEAccount
	// CertificateNotBefore and CertificateNotAfter are the bound certificate's validity window; zero when unbound.
	CertificateNotBefore time.Time
	CertificateNotAfter  time.Time
	// Unresolved are the paths of secrets the order needs that a restore left unresolved.
	Unresolved []string
	// Secrets names the secret of each credential the order's job takes, by its place (acme.AccountKey and the
	// others).
	Secrets map[string]string
}

// ACMEAccount is an account. KeyBinding stands for its directory and its key's current value, hashed from the key
// secret's name and version, never the value; it is empty when the key has none.
type ACMEAccount struct {
	ID, Name, DirectoryURL, Email, EABKeyID string
	KeyBinding                              string
}

// ACMESettings are the saved head's orders, and the IDs of all its accounts.
type ACMESettings struct {
	Orders     []ACMEOrder
	AccountIDs []string
}

// ACME returns the saved head's ACME orders and accounts.
func (s *Store) ACME(ctx context.Context) (result ACMESettings, err error) {
	err = s.read(ctx, "", nil, func(state savedState, _ VersionInfo) error {
		result = acmeSettingsOf(&state)
		return nil
	})
	return
}

func acmeSettingsOf(state *savedState) (result ACMESettings) {
	d := &state.Config
	for _, a := range d.ACME.Accounts {
		result.AccountIDs = append(result.AccountIDs, a.ID)
	}
	core := state.Secrets.Scopes["core"]
	accounts := map[string]*acmeAccount{}
	for i := range d.ACME.Accounts {
		accounts[d.ACME.Accounts[i].ID] = &d.ACME.Accounts[i]
	}
	certs := certificateIndex(d)
	for i := range d.ACME.Orders {
		o := &d.ACME.Orders[i]
		out := ACMEOrder{ID: o.ID, Name: o.Name, AccountID: o.AccountID, CertificateID: o.CertificateID, Domains: slices.Clone(o.Domains),
			KeyAlgorithm: o.KeyAlgorithm, RenewBeforeDays: o.RenewBeforeDays, Enabled: o.Enabled, Challenge: o.Challenge.Type}
		out.Secrets = map[string]string{}
		name := func(place, path string, ref *secretReference) {
			switch {
			case ref == nil:
			case ref.Unresolved:
				out.Unresolved = append(out.Unresolved, path)
			default:
				out.Secrets[place] = ref.Secret
			}
		}
		if a := accounts[o.AccountID]; a != nil {
			out.Account = ACMEAccount{ID: a.ID, Name: a.Name, DirectoryURL: a.DirectoryURL, Email: a.Email, EABKeyID: a.EABKeyID}
			name(acme.EABHMAC, "/acme/accounts/"+a.ID+"/eabHmacRef", a.EABHMACRef)
			name(acme.AccountKey, "/acme/accounts/"+a.ID+"/accountKeyRef", a.AccountKeyRef)
			if r := a.AccountKeyRef; r != nil && !r.Unresolved && core[r.Secret].Value != "" {
				sum := sha256.Sum256([]byte(a.DirectoryURL + "\x00" + r.Secret + "\x00" + string(core[r.Secret].Version)))
				out.Account.KeyBinding = hex.EncodeToString(sum[:])
			}
		}
		if h := o.Challenge.HTTP01; h != nil {
			out.ListenSegments = slices.Clone(h.ListenSegments)
		}
		if x := o.Challenge.DNS01; x != nil {
			p := "/acme/orders/" + o.ID + "/challenge/dns01/"
			j := &acme.DNS01{Provider: x.Provider, PropagationTimeoutSeconds: x.PropagationTimeoutSeconds}
			for _, t := range []*acmeAPIToken{x.Cloudflare, x.Hetzner, x.DigitalOcean} {
				if t != nil {
					name(acme.APIToken, p+acmeDNSFields[x.Provider].object+"/apiTokenRef", t.APITokenRef)
				}
			}
			if x.Porkbun != nil {
				name(acme.APIKey, p+"porkbun/apiKeyRef", x.Porkbun.APIKeyRef)
				name(acme.SecretKey, p+"porkbun/secretKeyRef", x.Porkbun.SecretKeyRef)
			}
			if x.ACMEDNS != nil {
				j.ServerURL, j.Username, j.Subdomain, j.FullDomain = x.ACMEDNS.ServerURL, x.ACMEDNS.Username, x.ACMEDNS.Subdomain, x.ACMEDNS.FullDomain
				name(acme.Password, p+"acmeDns/passwordRef", x.ACMEDNS.PasswordRef)
			}
			if x.Webhook != nil {
				j.URL, j.AllowPrivateIP = x.Webhook.URL, x.Webhook.AllowPrivateIP
				name(acme.Authorization, p+"webhook/authorizationRef", x.Webhook.AuthorizationRef)
			}
			out.DNS01 = j
		}
		if c := certs[o.CertificateID]; c != nil {
			out.CertificateNotBefore, _ = time.Parse(time.RFC3339, c.NotBefore)
			out.CertificateNotAfter, _ = time.Parse(time.RFC3339, c.NotAfter)
		}
		result.Orders = append(result.Orders, out)
	}
	return
}

// SaveACMECertificate saves what an order was issued: into the certificate it renews, or, on its first issuance,
// into a new certificate certID named after the order, which the order is then bound to. It atomically checks
// under the saved-head guard that the order still matches accountID, keyAlgorithm, and all requested domains.
func (s *Store) SaveACMECertificate(ctx context.Context, orderID, certID, accountID, certPEM, chainPEM string, keyPEM secret.SecretValue) (SaveResult, error) {
	var changes Changes
	err := s.read(ctx, "", nil, func(state savedState, _ VersionInfo) error {
		var err error
		changes, err = acmeCertificateChanges(&state, orderID, certID, accountID, certPEM, chainPEM, keyPEM)
		return err
	})
	if err != nil {
		return SaveResult{}, err
	}
	return s.Save(ctx, systemActor, changes)
}

// acmeCertificateChanges is the batch SaveACMECertificate saves over state, guarded by its version.
func acmeCertificateChanges(state *savedState, orderID, certID, accountID, certPEM, chainPEM string, keyPEM secret.SecretValue) (Changes, error) {
	var changes Changes
	info, _, err := pki.Inspect([]byte(certPEM))
	if err != nil {
		return changes, fault("VALIDATION_FAILED", "/certPem", msg.New(acmeOnePemCertificate))
	}
	d := &state.Config
	i := slices.IndexFunc(d.ACME.Orders, func(o acmeOrder) bool { return o.ID == orderID })
	if i < 0 {
		return changes, fault("NOT_FOUND", "", msg.New(changesObjectNotFound))
	}
	order := d.ACME.Orders[i]
	if accountID != "" && order.AccountID != accountID {
		return changes, fault("VALIDATION_FAILED", "/accountId", msg.New(acmeOrderAccountChanged))
	}
	if order.KeyAlgorithm != "" && info.KeyAlgorithm != order.KeyAlgorithm {
		return changes, fault("VALIDATION_FAILED", "/keyAlgorithm", msg.New(acmeOrderKeyAlgorithmChanged))
	}
	wantDomains := slices.Clone(order.Domains)
	gotDomains := slices.Clone(info.SANs)
	slices.Sort(wantDomains)
	slices.Sort(gotDomains)
	if !slices.Equal(gotDomains, wantDomains) {
		return changes, fault("VALIDATION_FAILED", "/domains", msg.New(acmeOrderDomainsChanged))
	}
	head := state.Version
	changes.ExpectedSavedVersion = &head
	value := certFields(info, certPEM, chainPEM)
	keyName, keyVersion := PKISecretName(certID), Version("0")
	create := order.CertificateID == ""
	if create {
		name := order.Name
		if slices.ContainsFunc(d.PKI.Certificates, func(c pkiCertificate) bool { return c.Name == name }) {
			r := []rune(name)
			name = strings.TrimSpace(string(r[:min(len(r), 100)])) + " (" + certID[:12] + ")"
		}
		value["name"] = name
	} else {
		c := certificateIndex(d)[certID]
		if order.CertificateID != certID || c == nil {
			return changes, fault("PRECONDITION_FAILED", "/certificateId", msg.New(acmeOrderRenewsAnother))
		}
		value["name"] = c.Name
		if c.Description != "" {
			value["description"] = c.Description
		}
		keyName = c.KeyRef.Secret // the renewed key replaces the old under its name
		if old, ok := state.Secrets.Scopes["core"][keyName]; ok {
			keyVersion = old.Version
		}
	}
	value["keyRef"] = map[string]any{"secret": keyName, "set": string(keyPEM), "expectedVersion": keyVersion}
	body, err := json.Marshal(value)
	if err != nil {
		return changes, err
	}
	if !create {
		v := state.Versions[objectKey{CollectionCertificates, certID}].Version
		changes.Operations = []Operation{{Op: OpReplace, Collection: CollectionCertificates, ID: certID, ExpectedVersion: &v, Value: body}}
		return changes, nil
	}
	changes.Operations = []Operation{{Op: OpCreate, Collection: CollectionCertificates, Value: body}}
	if err := changes.AssignID(0, certID); err != nil {
		return changes, err
	}
	order.CertificateID = certID
	raw, err := json.Marshal(order)
	if err != nil {
		return changes, err
	}
	v := state.Versions[objectKey{CollectionACMEOrders, orderID}].Version
	changes.Operations = append(changes.Operations, Operation{Op: OpReplace, Collection: CollectionACMEOrders, ID: orderID, ExpectedVersion: &v, Value: raw})
	return changes, nil
}

// certFields are a certificate's recorded fields, as validatePKI checks them.
func certFields(info pki.Info, certPEM, chainPEM string) map[string]any {
	v := map[string]any{"subject": info.Subject, "serial": info.Serial, "fingerprintSha256": info.FingerprintSHA256, "notBefore": info.NotBefore,
		"notAfter": info.NotAfter, "certPem": certPEM, "sans": info.SANs, "keyAlgorithm": info.KeyAlgorithm}
	if strings.TrimSpace(chainPEM) != "" {
		v["chainPem"] = chainPEM
	}
	return v
}
