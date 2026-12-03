package config

import (
	"bytes"
	"encoding/json"
	"maps"
	"strconv"
	"strings"
	"testing"

	"github.com/andaru-project/andaru/internal/acme"
	"github.com/andaru-project/andaru/internal/pki"
)

func acmeCreate(t *testing.T, s *savedState, collection string, value map[string]any, next Version) (string, savedState, error) {
	t.Helper()
	raw, _ := json.Marshal(value)
	id, p, err := pkiCreate(t, s, collection, raw, next)
	return id, p.State, err
}

func acmeReplace(t *testing.T, s savedState, collection, id string, value map[string]any, next Version) (savedState, error) {
	t.Helper()
	raw, _ := json.Marshal(value)
	v := s.Versions[objectKey{collection, id}].Version
	c, err := ObjectChange("replace", collection, id, &v, raw)
	if err != nil {
		t.Fatal(err)
	}
	p, err := prepareChanges(&s, c, next, fixedTime)
	return p.State, err
}

func acmeDelete(t *testing.T, s savedState, collection, id string, next Version) (savedState, error) {
	t.Helper()
	v := s.Versions[objectKey{collection, id}].Version
	c, _ := ObjectChange("delete", collection, id, &v, nil)
	p, err := prepareChanges(&s, c, next, fixedTime)
	return p.State, err
}

func secretSet(name, value string) map[string]any {
	return map[string]any{"secret": name, "set": value, "expectedVersion": "0"}
}

func dnsOrder(accountID string, domains ...string) map[string]any {
	return map[string]any{"name": "edge", "accountId": accountID, "domains": domains, "keyAlgorithm": "ecdsa-p256", "enabled": true,
		"challenge": map[string]any{"type": "dns-01", "dns01": map[string]any{"provider": "cloudflare", "cloudflare": map[string]any{"apiTokenRef": secretSet("acme_cf", "cf-token")}}}}
}

func httpOrder(accountID, segment string, domains ...string) map[string]any {
	return map[string]any{"name": "web", "accountId": accountID, "domains": domains, "keyAlgorithm": "ecdsa-p256", "enabled": true,
		"challenge": map[string]any{"type": "http-01", "http01": map[string]any{"listenSegments": []string{segment}}}}
}

func withAccount(t *testing.T) (string, savedState) {
	t.Helper()
	s := seededState(t)
	id, s, err := acmeCreate(t, &s, "acme.accounts", map[string]any{"name": "le", "directoryUrl": "https://acme-v02.api.letsencrypt.org/directory", "email": "admin@example.com"}, "8")
	if err != nil {
		t.Fatalf("create account: %s", faultText(err))
	}
	return id, s
}

// An account created without a key is given one, kept as an acme secret and never shown; replacing the account
// without its secrets keeps them.
func TestACMEAccountKeyGeneratedAndKept(t *testing.T) {
	id, s := withAccount(t)
	if !strings.HasPrefix(id, "aca_") {
		t.Fatalf("id %s", id)
	}
	a := s.Config.ACME.Accounts[0]
	if a.AccountKeyRef == nil || a.AccountKeyRef.Secret != ACMESecretName(id, "key") {
		t.Fatalf("account %+v", a)
	}
	entry := s.Secrets.Scopes["core"][a.AccountKeyRef.Secret]
	if entry.Kind != "acme" {
		t.Fatalf("kind %q", entry.Kind)
	}
	if _, err := pki.ParseKey([]byte(entry.Value)); err != nil {
		t.Fatalf("generated key: %v", err)
	}
	snap, err := publicSnapshot(s)
	if err != nil || bytes.Contains(snap.Value, []byte("PRIVATE KEY")) || !bytes.Contains(snap.Value, []byte(`"accountKeyRef":{"secret":"`+a.AccountKeyRef.Secret+`","isSet":true`)) {
		t.Fatalf("snapshot %s %v", snap.Value, err)
	}
	s, err = acmeReplace(t, s, "acme.accounts", id, map[string]any{"name": "le-renamed", "directoryUrl": "https://acme.example.com/dir", "email": "ops@example.com",
		"eabKeyId": "kid", "eabHmacRef": secretSet("acme_eab", "aGVsbG8")}, "9")
	if err != nil {
		t.Fatalf("replace with EAB: %s", faultText(err))
	}
	s, err = acmeReplace(t, s, "acme.accounts", id, map[string]any{"name": "le-again", "directoryUrl": "https://acme.example.com/dir", "email": "ops@example.com", "eabKeyId": "kid"}, "10")
	if err != nil {
		t.Fatalf("replace without secrets: %s", faultText(err))
	}
	a = s.Config.ACME.Accounts[0]
	if a.AccountKeyRef.Secret != ACMESecretName(id, "key") || a.EABHMACRef == nil || a.EABHMACRef.Secret != "acme_eab" || s.Secrets.Scopes["core"]["acme_eab"].Value != "aGVsbG8" {
		t.Fatalf("account after replace %+v", a)
	}
	// Clearing EAB drops eabHmacRef and prunes the orphaned EAB secret from secrets.db.
	s, err = acmeReplace(t, s, "acme.accounts", id, map[string]any{"name": "le-no-eab", "directoryUrl": "https://acme.example.com/dir", "email": "ops@example.com"}, "11")
	if err != nil {
		t.Fatalf("clear EAB: %s", faultText(err))
	}
	a = s.Config.ACME.Accounts[0]
	if a.EABKeyID != "" || a.EABHMACRef != nil {
		t.Fatalf("EAB not cleared: %+v", a)
	}
	if _, exists := s.Secrets.Scopes["core"]["acme_eab"]; exists {
		t.Fatal("orphaned EAB secret was not pruned")
	}
	// A key ID without its HMAC key, or a plain-http directory, is refused.
	if _, _, err := acmeCreate(t, &s, "acme.accounts", map[string]any{"name": "x", "directoryUrl": "https://ca.example/dir", "email": "a@b.c", "eabKeyId": "kid"}, "11"); !strings.Contains(faultText(err), "eabKeyId") {
		t.Fatalf("EAB without HMAC: %s", faultText(err))
	}
	if _, _, err := acmeCreate(t, &s, "acme.accounts", map[string]any{"name": "x", "directoryUrl": "http://ca.example/dir", "email": "a@b.c"}, "11"); err == nil {
		t.Fatal("http directory accepted")
	}
}

// An order's DNS provider secrets are kept when a replace leaves them out; a wildcard needs DNS-01.
func TestACMEOrderSecretsAndWildcards(t *testing.T) {
	accountID, s := withAccount(t)
	orderID, s, err := acmeCreate(t, &s, "acme.orders", dnsOrder(accountID, "*.example.com", "example.com"), "9")
	if err != nil {
		t.Fatalf("create order: %s", faultText(err))
	}
	o := s.Config.ACME.Orders[0]
	if !strings.HasPrefix(orderID, "aco_") || o.RenewBeforeDays != 30 || o.Challenge.DNS01.PropagationTimeoutSeconds != 120 || s.Secrets.Scopes["core"]["acme_cf"].Kind != "acme" {
		t.Fatalf("order %+v", o)
	}
	snap, _ := publicSnapshot(s)
	if bytes.Contains(snap.Value, []byte("cf-token")) || !bytes.Contains(snap.Value, []byte(`"apiTokenRef":{"secret":"acme_cf","isSet":true`)) {
		t.Fatalf("snapshot %s", snap.Value)
	}
	replaced := dnsOrder(accountID, "*.example.com")
	replaced["challenge"].(map[string]any)["dns01"].(map[string]any)["cloudflare"] = map[string]any{}
	replaced["renewBeforeDays"] = 20
	if s, err = acmeReplace(t, s, "acme.orders", orderID, replaced, "10"); err != nil {
		t.Fatalf("replace without token: %s", faultText(err))
	}
	if o := s.Config.ACME.Orders[0]; o.Challenge.DNS01.Cloudflare.APITokenRef.Secret != "acme_cf" || o.RenewBeforeDays != 20 || s.Secrets.Scopes["core"]["acme_cf"].Value != "cf-token" {
		t.Fatalf("order after replace %+v", o)
	}
	// The order names its secrets by place, and andaru-outbound is given their values; the account's binding names its
	// key by version, never by value, and changes with it.
	settings := acmeSettingsOf(&s)
	keyName := ACMESecretName(accountID, "key")
	order := settings.Orders[0]
	if !maps.Equal(order.Secrets, map[string]string{acme.AccountKey: keyName, acme.APIToken: "acme_cf"}) || order.Account.KeyBinding == "" {
		t.Fatalf("order %+v", order)
	}
	out := outboundSecretsOf(&s)
	if len(out.Orders) != 1 || string(out.Values["acme_cf"]) != "cf-token" || string(out.Values[keyName]) != s.Secrets.Scopes["core"][keyName].Value {
		t.Fatalf("outbound %+v", out)
	}
	rekeyed := s
	rekeyed.Secrets.Scopes = map[string]map[string]secretEntry{"core": maps.Clone(s.Secrets.Scopes["core"])}
	e := rekeyed.Secrets.Scopes["core"][keyName]
	e.Version = "99"
	rekeyed.Secrets.Scopes["core"][keyName] = e
	if b := acmeSettingsOf(&rekeyed).Orders[0].Account.KeyBinding; b == order.Account.KeyBinding || b == "" {
		t.Fatalf("binding %q after a new key, %q before", b, order.Account.KeyBinding)
	}
	// A new provider needs its own secret.
	hz := dnsOrder(accountID, "example.com")
	hz["challenge"] = map[string]any{"type": "dns-01", "dns01": map[string]any{"provider": "hetzner", "hetzner": map[string]any{}}}
	if _, err := acmeReplace(t, s, "acme.orders", orderID, hz, "11"); !strings.Contains(faultText(err), "required") {
		t.Fatalf("provider without secret: %s", faultText(err))
	}
	// Switching DNS provider prunes the old provider's orphaned secret.
	hzOK := dnsOrder(accountID, "example.com")
	hzOK["challenge"] = map[string]any{"type": "dns-01", "dns01": map[string]any{"provider": "hetzner", "hetzner": map[string]any{"apiTokenRef": secretSet("acme_hz_ok", "hz-token")}}}
	if s2, err := acmeReplace(t, s, "acme.orders", orderID, hzOK, "11"); err != nil {
		t.Fatalf("switch provider: %s", faultText(err))
	} else if _, exists := s2.Secrets.Scopes["core"]["acme_cf"]; exists {
		t.Fatal("old provider secret was not pruned on switch")
	}
	// A wildcard cannot be proved over HTTP-01.
	if _, _, err := acmeCreate(t, &s, "acme.orders", httpOrder(accountID, s.Config.Segments[0].ID, "*.example.com"), "11"); !strings.Contains(faultText(err), "wildcard") {
		t.Fatalf("wildcard over http-01: %s", faultText(err))
	}
	// Nor may an order name a provider block other than its own.
	mixed := dnsOrder(accountID, "example.com")
	mixed["name"] = "mixed"
	mixed["challenge"].(map[string]any)["dns01"].(map[string]any)["cloudflare"] = map[string]any{"apiTokenRef": map[string]any{"secret": "acme_cf"}}
	mixed["challenge"].(map[string]any)["dns01"].(map[string]any)["hetzner"] = map[string]any{"apiTokenRef": secretSet("acme_hz", "x")}
	if _, _, err := acmeCreate(t, &s, "acme.orders", mixed, "11"); !strings.Contains(faultText(err), "no other") {
		t.Fatalf("two providers: %s", faultText(err))
	}
	// A client may not invent an unresolved secret.
	invented := dnsOrder(accountID, "example.com")
	invented["challenge"].(map[string]any)["dns01"].(map[string]any)["cloudflare"] = map[string]any{"apiTokenRef": map[string]any{"secret": "acme_new", "unresolved": true}}
	if _, err := acmeReplace(t, s, "acme.orders", orderID, invented, "11"); !strings.Contains(faultText(err), "must be set or exist") {
		t.Fatalf("invented unresolved: %s", faultText(err))
	}
}

// What an order names cannot be deleted from under it, and no two orders, enabled or not, renew one certificate.
func TestACMEReferences(t *testing.T) {
	accountID, s := withAccount(t)
	ca, _ := pki.NewCA(pki.CARequest{CommonName: "CA", KeyAlgorithm: "ecdsa-p256", ValidDays: 30}, nil)
	issuer, _ := pki.ParseIssuer(ca.CertPEM, ca.KeyPEM)
	leaf, _ := pki.NewLeaf(pki.LeafRequest{CommonName: "edge.example.com", Usage: "server", KeyAlgorithm: "ecdsa-p256", ValidDays: 30}, issuer)
	crtID, p, err := pkiCreate(t, &s, "pki.certificates", pkiBody(t, "edge", leaf, map[string]any{"sans": leaf.Info.SANs, "keyAlgorithm": "ecdsa-p256", "keyRef": keyWrite("pki_edge", leaf.KeyPEM)}), "9")
	if err != nil {
		t.Fatal(faultText(err))
	}
	s = p.State
	segment := s.Config.Segments[0].ID
	first := httpOrder(accountID, segment, "edge.example.com")
	first["certificateId"], first["enabled"] = crtID, false
	orderID, s, err := acmeCreate(t, &s, "acme.orders", first, "10")
	if err != nil {
		t.Fatalf("create order: %s", faultText(err))
	}
	second := dnsOrder(accountID, "edge.example.com")
	second["certificateId"] = crtID
	if _, _, err := acmeCreate(t, &s, "acme.orders", second, "11"); !strings.Contains(faultText(err), "already renewed") {
		t.Fatalf("duplicate certificateId: %s", faultText(err))
	}
	for _, c := range []struct{ collection, id string }{{"acme.accounts", accountID}, {"pki.certificates", crtID}, {"segments", segment}} {
		if _, err := acmeDelete(t, s, c.collection, c.id, "11"); !strings.Contains(faultText(err), "remains referenced") {
			t.Fatalf("delete %s: %s", c.collection, faultText(err))
		}
	}
	// Deleted, the order and then its account go, the account's generated key with it.
	keyName := s.Config.ACME.Accounts[0].AccountKeyRef.Secret
	if s, err = acmeDelete(t, s, "acme.orders", orderID, "11"); err != nil {
		t.Fatal(faultText(err))
	}
	if s, err = acmeDelete(t, s, "acme.accounts", accountID, "12"); err != nil {
		t.Fatal(faultText(err))
	}
	if _, ok := s.Secrets.Scopes["core"][keyName]; ok {
		t.Fatal("deleted account's key kept")
	}
}

// Only an enabled HTTP-01 order's segments need an apply.
func TestACMESameRealization(t *testing.T) {
	order := func(typ string, enabled bool, segs string, cert string) RealizationInput {
		ch := `{"type":"dns-01","dns01":{"provider":"cloudflare"}}`
		if typ == "http-01" {
			ch = `{"type":"http-01","http01":{"listenSegments":[` + segs + `]}}`
		}
		v := `{"links":[],"acme":{"accounts":[{"id":"aca_1","name":"a"}],"orders":[{"id":"aco_1","enabled":` + map[bool]string{true: "true", false: "false"}[enabled] +
			`,"certificateId":"` + cert + `","challenge":` + ch + `}]}}`
		return RealizationInput{Value: json.RawMessage(v)}
	}
	none := RealizationInput{Value: json.RawMessage(`{"links":[]}`)}
	if !SameRealization(none, order("dns-01", true, "", "")) || !SameRealization(order("dns-01", true, "", ""), order("dns-01", false, "", "crt_1")) {
		t.Fatal("a DNS-01 order needs an apply")
	}
	if !SameRealization(none, order("http-01", false, `"seg_1"`, "")) {
		t.Fatal("a disabled HTTP-01 order needs an apply")
	}
	if SameRealization(none, order("http-01", true, `"seg_1"`, "")) {
		t.Fatal("enabling an HTTP-01 order needs no apply")
	}
	if SameRealization(order("http-01", true, `"seg_1"`, ""), order("http-01", true, `"seg_2"`, "")) {
		t.Fatal("moving an HTTP-01 order's segments needs no apply")
	}
	if !SameRealization(order("http-01", true, `"seg_1"`, ""), order("http-01", true, `"seg_1"`, "crt_1")) {
		t.Fatal("binding the issued certificate needs an apply")
	}
}

// Unresolved ACME secrets, as a restore without secrets leaves them, never block an apply.
func TestACMEUnresolvedSecretsDoNotGateApply(t *testing.T) {
	d := seededState(t).Config
	d.ACME.Accounts = []acmeAccount{{identity: identity{ID: "aca_6c1f5d0e-2b3a-4c5d-8e9f-0a1b2c3d4e5f", Name: "le"}, AccountKeyRef: &secretReference{Secret: "acme_key", Unresolved: true}}}
	d.ACME.Orders = []acmeOrder{{identity: identity{ID: "aco_6c1f5d0e-2b3a-4c5d-8e9f-0a1b2c3d4e5f", Name: "o"}, Enabled: true, AccountID: d.ACME.Accounts[0].ID,
		Challenge: acmeChallenge{Type: "dns-01", DNS01: &acmeDNS01{Provider: "cloudflare", Cloudflare: &acmeAPIToken{APITokenRef: &secretReference{Secret: "acme_cf", Unresolved: true}}}}}}
	if err := checkResolvedReferences(&d); err != nil {
		t.Fatalf("unresolved ACME secrets blocked an apply: %s", faultText(err))
	}
	held := 0
	for _, h := range heldSecrets(&d) {
		if strings.HasPrefix(h.path, "/acme/") {
			held++
		}
	}
	if held != 2 {
		t.Fatalf("held ACME secrets: %d", held)
	}
}

// A kept recovery copy holds no ACME section.
func TestKeptDeclarationDropsACME(t *testing.T) {
	body := []byte(`{"declaration":{"schemaVersion":4,"links":[],"segments":[],"zones":[],"roles":[],"acme":{"accounts":[{"id":"aca_6c1f5d0e-2b3a-4c5d-8e9f-0a1b2c3d4e5f","name":"le","directoryUrl":"https://ca.example/dir","email":"a@b.c","accountKeyRef":{"secret":"acme_key","isSet":true,"updatedAt":"2026-11-28T00:00:00Z","version":"3"}}]}},"secrets":{}}`)
	docs, err := KeptDeclaration(body)
	if err != nil {
		t.Fatal(faultText(err))
	}
	if strings.Contains(string(docs.Configuration), "acme") {
		t.Fatalf("kept copy holds acme: %s", docs.Configuration)
	}
	if err = ValidateBackupDocuments(docs); err != nil {
		t.Fatal(err)
	}
}

// The first issuance creates the certificate and binds the order to it; a renewal replaces it and its key in place.
func TestACMECertificateChanges(t *testing.T) {
	accountID, s := withAccount(t)
	orderID, s, err := acmeCreate(t, &s, "acme.orders", dnsOrder(accountID, "edge.example.com"), "9")
	if err != nil {
		t.Fatal(faultText(err))
	}
	issue := func() pki.Issued {
		ca, _ := pki.NewCA(pki.CARequest{CommonName: "LE", KeyAlgorithm: "ecdsa-p256", ValidDays: 30}, nil)
		issuer, _ := pki.ParseIssuer(ca.CertPEM, ca.KeyPEM)
		leaf, err := pki.NewLeaf(pki.LeafRequest{CommonName: "edge.example.com", SANs: []string{"edge.example.com"}, Usage: "server", KeyAlgorithm: "ecdsa-p256", ValidDays: 30}, issuer)
		if err != nil {
			t.Fatal(err)
		}
		return leaf
	}
	certID, _ := NewID("pki.certificates")
	first := issue()
	c, err := acmeCertificateChanges(&s, orderID, certID, accountID, string(first.CertPEM), "", string(first.KeyPEM))
	if err != nil {
		t.Fatal(faultText(err))
	}
	s = mustSave(t, s, c, "10")
	if s.Config.ACME.Orders[0].CertificateID != certID || len(s.Config.PKI.Certificates) != 1 || s.Config.PKI.Certificates[0].Name != "edge" ||
		s.Secrets.Scopes["core"][PKISecretName(certID)].Value != string(first.KeyPEM) {
		t.Fatalf("first issuance: %+v %+v", s.Config.ACME.Orders[0], s.Config.PKI.Certificates)
	}
	second := issue()
	if c, err = acmeCertificateChanges(&s, orderID, certID, accountID, string(second.CertPEM), "", string(second.KeyPEM)); err != nil {
		t.Fatal(faultText(err))
	}
	s = mustSave(t, s, c, "11")
	if s.Config.PKI.Certificates[0].Serial != second.Info.Serial || s.Secrets.Scopes["core"][PKISecretName(certID)].Value != string(second.KeyPEM) {
		t.Fatal("renewal not saved in place")
	}
	other, _ := NewID("pki.certificates")
	if _, err := acmeCertificateChanges(&s, orderID, other, accountID, string(second.CertPEM), "", string(second.KeyPEM)); err == nil {
		t.Fatal("renewed into another certificate")
	}
	// Editing the order's domains mid-issuance rejects saving a stale certificate.
	edited := dnsOrder(accountID, "edge.example.com", "api.example.com")
	edited["certificateId"] = certID
	edited["challenge"].(map[string]any)["dns01"].(map[string]any)["cloudflare"] = map[string]any{}
	if s, err = acmeReplace(t, s, "acme.orders", orderID, edited, "12"); err != nil {
		t.Fatal(faultText(err))
	}
	if _, err := acmeCertificateChanges(&s, orderID, certID, accountID, string(second.CertPEM), "", string(second.KeyPEM)); err == nil {
		t.Fatal("accepted stale certificate after order domains changed")
	}
	// Removing a domain mid-issuance also rejects a certificate that still carries the removed SAN.
	ca2, _ := pki.NewCA(pki.CARequest{CommonName: "LE2", KeyAlgorithm: "ecdsa-p256", ValidDays: 30}, nil)
	issuer2, _ := pki.ParseIssuer(ca2.CertPEM, ca2.KeyPEM)
	twoDomain, err := pki.NewLeaf(pki.LeafRequest{CommonName: "edge.example.com", SANs: []string{"edge.example.com", "api.example.com"}, Usage: "server", KeyAlgorithm: "ecdsa-p256", ValidDays: 30}, issuer2)
	if err != nil {
		t.Fatal(err)
	}
	narrowed := dnsOrder(accountID, "edge.example.com")
	narrowed["certificateId"] = certID
	narrowed["challenge"].(map[string]any)["dns01"].(map[string]any)["cloudflare"] = map[string]any{}
	if s, err = acmeReplace(t, s, "acme.orders", orderID, narrowed, "13"); err != nil {
		t.Fatal(faultText(err))
	}
	if _, err := acmeCertificateChanges(&s, orderID, certID, accountID, string(twoDomain.CertPEM), "", string(twoDomain.KeyPEM)); err == nil {
		t.Fatal("accepted certificate with extra SAN after a domain was removed from the order")
	}
	// Empty ACME arrays canonicalize to absent so round-trip encoding matches.
	d := seededState(t).Config
	d.ACME.Accounts, d.ACME.Orders = []acmeAccount{}, []acmeOrder{}
	normalizeDeclaration(&d)
	if d.ACME.Accounts != nil || d.ACME.Orders != nil {
		t.Fatal("empty ACME slices not cleared during normalization")
	}
}

// Each credential an order's job takes is named by its place: the account's key and EAB key, and each provider's own.
func TestACMEOrderSecretPlaces(t *testing.T) {
	s := seededState(t)
	accountID, s, err := acmeCreate(t, &s, "acme.accounts", map[string]any{"name": "le", "directoryUrl": "https://ca.example/dir", "email": "a@example.com",
		"eabKeyId": "kid", "eabHmacRef": secretSet("acme_eab", "aGVsbG8")}, "8")
	if err != nil {
		t.Fatalf("create account: %s", faultText(err))
	}
	key := ACMESecretName(accountID, "key")
	for i, c := range []struct {
		provider string
		block    map[string]any
		want     map[string]string
	}{
		{"porkbun", map[string]any{"porkbun": map[string]any{"apiKeyRef": secretSet("acme_pk", "k"), "secretKeyRef": secretSet("acme_sk", "s")}},
			map[string]string{acme.APIKey: "acme_pk", acme.SecretKey: "acme_sk"}},
		{"acme-dns", map[string]any{"acmeDns": map[string]any{"serverUrl": "https://auth.example", "username": "u", "subdomain": "sub",
			"passwordRef": secretSet("acme_pw", "p")}}, map[string]string{acme.Password: "acme_pw"}},
		{"webhook", map[string]any{"webhook": map[string]any{"url": "https://hook.example/dns", "authorizationRef": secretSet("acme_auth", "a")}},
			map[string]string{acme.Authorization: "acme_auth"}},
	} {
		dns01 := map[string]any{"provider": c.provider}
		maps.Copy(dns01, c.block)
		order := map[string]any{"name": c.provider, "accountId": accountID, "domains": []string{c.provider + ".example.com"}, "keyAlgorithm": "ecdsa-p256",
			"enabled": true, "challenge": map[string]any{"type": "dns-01", "dns01": dns01}}
		var id string
		if id, s, err = acmeCreate(t, &s, "acme.orders", order, Version(strconv.Itoa(9+i))); err != nil {
			t.Fatalf("create %s order: %s", c.provider, faultText(err))
		}
		want := map[string]string{acme.AccountKey: key, acme.EABHMAC: "acme_eab"}
		maps.Copy(want, c.want)
		found := false
		for _, o := range acmeSettingsOf(&s).Orders {
			if o.ID == id {
				found = true
				if !maps.Equal(o.Secrets, want) {
					t.Errorf("%s secrets %v, want %v", c.provider, o.Secrets, want)
				}
			}
		}
		if !found {
			t.Errorf("%s order %s not in the settings", c.provider, id)
		}
	}
}
