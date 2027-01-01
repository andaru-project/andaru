package config

import (
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/andaru-project/andaru/internal/addon"
	"github.com/andaru-project/andaru/internal/msg"
	"github.com/andaru-project/andaru/internal/secret"
)

// Message keys of secrets.
const (
	fieldCertificateKeyUnresolved msg.Key = "config.field.certificateKeyUnresolved"
	fieldSecretUnresolved         msg.Key = "config.field.secretUnresolved"
	secretsDocumentInvalid        msg.Key = "config.secrets.documentInvalid"
	secretsKindInvalid            msg.Key = "config.secrets.kindInvalid"
	secretsScopeInvalid           msg.Key = "config.secrets.scopeInvalid"
	secretsValueOrVersionInvalid  msg.Key = "config.secrets.valueOrVersionInvalid"
)

// maxSecretBytes bounds one secret's value: an RSA-4096 PKCS #8 private key in PEM fits with room to spare.
const maxSecretBytes = 8192

type secretEntry struct {
	Kind      string  `json:"kind"`
	Value     string  `json:"value"`
	UpdatedAt string  `json:"updatedAt"`
	Version   Version `json:"version"`
}
type secretDocument struct {
	SchemaVersion int                               `json:"schemaVersion"`
	Scopes        map[string]map[string]secretEntry `json:"secrets"`
}

func emptySecrets() secretDocument {
	return secretDocument{SchemaVersion: 1, Scopes: map[string]map[string]secretEntry{"core": {}}}
}
func secretPrecondition(doc secretDocument, scope string, pw map[string]any, path string) *Fault {
	name, ok := pw["secret"].(string)
	if !ok || !secret.ValidName(name) {
		return nil
	}
	raw, exists := pw["expectedVersion"]
	if !exists {
		return fault("PRECONDITION_REQUIRED", path, msg.New(secretsExpectedVersionRequired))
	}
	text, ok := raw.(string)
	if !ok {
		return fault("INVALID_REQUEST", path, msg.New(secretsVersionInvalid))
	}
	v, e := ParseVersion(text)
	if e != nil {
		return fault("INVALID_REQUEST", path, msg.New(secretsVersionInvalid))
	}
	actual := Version("0")
	if old, ok := doc.Scopes[scope][name]; ok {
		actual = old.Version
	}
	if v != actual {
		f := &Fault{Code: "PRECONDITION_FAILED", Details: []FieldError{}}
		f.Current = &Current{Kind: "secret", Name: name, Version: actual}
		return f
	}
	return nil
}
func validateSecrets(doc secretDocument, head Version) error {
	raw, e := json.Marshal(doc)
	if e != nil {
		return e
	}
	if len(raw) > documentLimit {
		return errTooLarge
	}
	instance, e := decodeStrictLimit(raw, documentLimit)
	if e != nil {
		return e
	}
	s, e := schemas()
	if e != nil {
		return e
	}
	if e = s.secret.Validate(instance); e != nil {
		return validationError{fieldError("", msg.New(secretsDocumentInvalid))}
	}
	h, e := strconv.ParseInt(string(head), 10, 64)
	if e != nil {
		return e
	}
	for scope, entries := range doc.Scopes {
		if !validSecretScope(scope) {
			return validationError{fieldError("", msg.New(secretsScopeInvalid))}
		}
		for name, v := range entries {
			n, e := strconv.ParseInt(string(v.Version), 10, 64)
			_, te := time.Parse(time.RFC3339Nano, v.UpdatedAt)
			if !secret.ValidName(name) || e != nil || n <= 0 || n > h || te != nil || len(v.Value) > maxSecretBytes || strings.ContainsRune(v.Value, 0) {
				return validationError{fieldError("", msg.New(secretsValueOrVersionInvalid))}
			}
			if scope == "core" && v.Kind == "addon" || scope != "core" && v.Kind != "addon" {
				return validationError{fieldError("", msg.New(secretsKindInvalid))}
			}
		}
	}
	return nil
}

// checkResolvedReferences gates an apply, so it covers links, enabled add-ons and WireGuard interfaces with their
// enabled peers, and the certificates management and enabled add-ons serve: channels take effect without an apply, and a CA without its key still verifies peers. A
// channel, disabled add-on or PKI object a restore left unresolved may be saved with that reference unchanged.
// catalog says which certificate references are trusted only, whose keys are not needed; without it, or without an
// add-on's manifest, every certificate an add-on names needs its key.
func checkResolvedReferences(d *declaration, catalog *addon.Catalog) error {
	var details []FieldError
	certs := certificateIndex(d)
	unresolvedCert := func(path, id string) {
		if c, ok := certs[id]; ok && c.KeyRef.Unresolved {
			details = append(details, fieldError(path, msg.New(fieldCertificateKeyUnresolved).With(map[string]any{"certificate": id})))
		}
	}
	if d.Management != nil && d.Management.Certificate != "" {
		unresolvedCert("/management/certificate", d.Management.Certificate)
	}
	for i := range d.Addons {
		if d.Addons[i].Enabled {
			for _, id := range addonKeyedCertificateRefs(&d.Addons[i], catalog) {
				unresolvedCert(fmt.Sprintf("/addons/%d/settings", i), id)
			}
		}
	}
	for _, s := range d.PfBlockerNG.realizedSecrets() {
		if s.ref.Unresolved {
			details = append(details, fieldError(s.path, msg.New(fieldSecretUnresolved).With(map[string]any{"secret": s.ref.Secret})))
		}
	}
	for i, l := range d.Links {
		if l.Password != nil && l.Password.Unresolved {
			details = append(details, fieldError("/links/"+strconv.Itoa(i)+"/password", msg.New(fieldSecretUnresolved).With(map[string]any{"secret": l.Password.Secret})))
		}
	}
	for i := range d.Addons {
		a := &d.Addons[i]
		if !a.Enabled {
			continue
		}
		for _, o := range addonSettingSecrets(a.Settings) {
			if ref := o.ref; ref.Unresolved {
				details = append(details, fieldError(fmt.Sprintf("/addons/%d/settings%s", i, o.path), msg.New(fieldSecretUnresolved).With(map[string]any{"secret": ref.Secret})))
			}
		}
	}
	if d.DNS != nil && d.DNS.Encrypted.on() {
		unresolvedCert("/dns/encrypted/certificate", d.DNS.Encrypted.Certificate)
	}
	if m := d.Metrics; m != nil && m.Enabled {
		if m.Certificate != "" {
			unresolvedCert("/metrics/certificate", m.Certificate)
		}
		for _, s := range m.secrets() {
			if s.ref.Unresolved {
				details = append(details, fieldError("/metrics"+s.path, msg.New(fieldSecretUnresolved).With(map[string]any{"secret": s.ref.Secret})))
			}
		}
	}
	details = append(details, unresolvedWireGuard(d)...)
	details = append(details, unresolvedIPsec(d)...)
	details = append(details, unresolvedOpenVPN(d)...)
	if len(details) != 0 {
		return &Fault{Code: "VALIDATION_FAILED", Details: details}
	}
	return nil
}

// heldSecret is a secret reference of a declaration, with the object and scope that hold it and its path.
type heldSecret struct {
	key   objectKey
	scope string
	path  string
	// property is the add-on setting that holds it; empty outside add-ons.
	property       string
	ref            *secretReference
	markUnresolved func()
}

func (h heldSecret) setUnresolved() {
	h.ref.Unresolved = true
	if h.markUnresolved != nil {
		h.markUnresolved()
	}
}

// heldSecrets are every secret reference of d.
func heldSecrets(d *declaration) []heldSecret {
	var out []heldSecret
	for i := range d.Links {
		if l := &d.Links[i]; l.Password != nil {
			out = append(out, heldSecret{key: objectKey{CollectionLinks, l.ID}, scope: "core", path: fmt.Sprintf("/links/%d/password", i), ref: l.Password})
		}
	}
	for i := range d.Notifications.Channels {
		c := &d.Notifications.Channels[i]
		for _, s := range c.secrets() {
			if s.ref != nil {
				out = append(out, heldSecret{key: objectKey{CollectionChannels, c.ID}, scope: "core", path: fmt.Sprintf("/notifications/channels/%d%s", i, s.path), ref: s.ref})
			}
		}
	}
	pkiKey := func(collection Collection, id, kind string, i int, ref *secretReference) {
		if ref != nil {
			out = append(out, heldSecret{key: objectKey{collection, id}, scope: "core", path: fmt.Sprintf("/pki/%s/%d/keyRef", kind, i), ref: ref})
		}
	}
	for i := range d.PKI.CAs {
		pkiKey(CollectionCAs, d.PKI.CAs[i].ID, "cas", i, d.PKI.CAs[i].KeyRef)
	}
	for i := range d.PKI.Certificates {
		pkiKey(CollectionCertificates, d.PKI.Certificates[i].ID, "certificates", i, &d.PKI.Certificates[i].KeyRef)
	}
	for i := range d.PKI.TLSCryptKeys {
		pkiKey(CollectionTLSCryptKeys, d.PKI.TLSCryptKeys[i].ID, "tlsCryptKeys", i, &d.PKI.TLSCryptKeys[i].KeyRef)
	}
	for i := range d.ACME.Accounts {
		for _, s := range d.ACME.Accounts[i].secrets() {
			if s.ref != nil {
				out = append(out, heldSecret{key: objectKey{CollectionACMEAccounts, d.ACME.Accounts[i].ID}, scope: "core", path: fmt.Sprintf("/acme/accounts/%d%s", i, s.path), ref: s.ref})
			}
		}
	}
	for i := range d.ACME.Orders {
		for _, s := range d.ACME.Orders[i].secrets() {
			if s.ref != nil {
				out = append(out, heldSecret{key: objectKey{CollectionACMEOrders, d.ACME.Orders[i].ID}, scope: "core", path: fmt.Sprintf("/acme/orders/%d%s", i, s.path), ref: s.ref})
			}
		}
	}
	for i := range d.VPN.WireGuard {
		w := &d.VPN.WireGuard[i]
		for _, s := range w.secrets() {
			out = append(out, heldSecret{key: objectKey{CollectionWireGuard, w.ID}, scope: "core", path: fmt.Sprintf("/vpn/wireguard/%d%s", i, s.path), ref: s.ref})
		}
	}
	for i := range d.VPN.IPsec {
		c := &d.VPN.IPsec[i]
		for _, s := range c.secrets() {
			out = append(out, heldSecret{key: objectKey{CollectionIPsec, c.ID}, scope: "core", path: fmt.Sprintf("/vpn/ipsec/%d%s", i, s.path), ref: s.ref})
		}
	}
	for i := range d.VPN.OpenVPN {
		o := &d.VPN.OpenVPN[i]
		for _, s := range o.secrets() {
			out = append(out, heldSecret{key: objectKey{CollectionOpenVPN, o.ID}, scope: "core", path: fmt.Sprintf("/vpn/openvpn/%d%s", i, s.path), ref: s.ref})
		}
	}
	for i := range d.DDNS {
		e := &d.DDNS[i]
		for _, s := range e.secrets() {
			out = append(out, heldSecret{key: objectKey{CollectionDDNS, e.ID}, scope: "core", path: fmt.Sprintf("/ddns/%d%s", i, s.path), ref: s.ref})
		}
	}
	if m := d.Metrics; m != nil {
		for _, s := range m.secrets() {
			out = append(out, heldSecret{key: listKey(CollectionMetrics), scope: "core", path: "/metrics" + s.path, ref: s.ref})
		}
	}
	if o := d.OIDC; o != nil {
		for _, s := range o.secrets() {
			out = append(out, heldSecret{key: listKey(CollectionOIDC), scope: "core", path: "/oidc" + s.path, ref: s.ref})
		}
	}
	for i := range d.PfBlockerNG.Credentials {
		c := &d.PfBlockerNG.Credentials[i]
		for _, s := range c.secrets() {
			out = append(out, heldSecret{key: objectKey{CollectionPfBlockerNGCredentials, c.ID}, scope: "core", path: fmt.Sprintf("/pfblockerng/credentials/%d%s", i, s.path), ref: s.ref})
		}
	}
	for _, s := range d.PfBlockerNG.IPSettings.secrets() {
		out = append(out, heldSecret{key: listKey(CollectionPfBlockerNGIPSettings), scope: "core", path: "/pfblockerng/ipSettings" + s.path, ref: s.ref})
	}
	for _, s := range d.PfBlockerNG.DNSSettings.secrets() {
		out = append(out, heldSecret{key: listKey(CollectionPfBlockerNGDNSSettings), scope: "core", path: "/pfblockerng/dnsSettings" + s.path, ref: s.ref})
	}
	for i := range d.Netplane.Devices {
		n := &d.Netplane.Devices[i]
		for _, s := range n.secrets() {
			out = append(out, heldSecret{key: objectKey{CollectionNetplaneDevices, n.ID}, scope: "core", path: fmt.Sprintf("/netplane/devices/%d%s", i, s.path), ref: s.ref})
		}
	}
	for i := range d.Addons {
		a := &d.Addons[i]
		scope := addonSecretScope(a.ID)
		for _, o := range addonSettingSecrets(a.Settings) {
			ref := o.ref
			m := o.parent[o.name].(map[string]any)
			out = append(out, heldSecret{
				key:      objectKey{CollectionAddons, a.ID},
				scope:    scope,
				path:     fmt.Sprintf("/addons/%d/settings%s", i, o.path),
				property: o.property,
				ref:      ref,
				markUnresolved: func() {
					m["unresolved"] = true
				},
			})
		}
	}
	return out
}

// secretField is a place in a written object that may hold a secret reference: parent[name], at path below the object.
type secretField struct {
	path   string
	parent map[string]any
	name   string
}

// secretKind is the kind of secret a collection holds. A secret is bound to its kind: a link's password, a channel's
// secrets, and an add-on's secrets are isolated so none may reach another's.
func secretKind(collection Collection) string {
	switch collection {
	case CollectionChannels:
		return "notification"
	case CollectionAddons:
		return "addon"
	case CollectionCAs, CollectionCertificates, CollectionTLSCryptKeys:
		return "pki"
	case CollectionACMEAccounts, CollectionACMEOrders:
		return "acme"
	case CollectionWireGuard:
		return "wireguard"
	case CollectionIPsec:
		return "ipsec"
	case CollectionOpenVPN:
		return "openvpn"
	case CollectionDDNS:
		return "ddns"
	case CollectionMetrics:
		return "metrics"
	case CollectionOIDC:
		return "oidc"
	case CollectionNetplaneDevices:
		return netplaneSecretKind
	case CollectionPfBlockerNGCredentials, CollectionPfBlockerNGIPSettings, CollectionPfBlockerNGDNSSettings:
		return "pfblockerng"
	default:
		return "password"
	}
}

// trimWritten removes the white space around the texts of a written object that are trimmed, before any check. What was saved
// earlier stays as it is until it is written again: a saved configuration has to read back byte for byte.
func trimWritten(collection Collection, value map[string]any) {
	if pfbFeeds(collection) {
		trimFeed(value)
	}
	if secretAsTyped(collection) {
		return
	}
	for _, f := range secretFields(collection, value) {
		if write, ok := f.parent[f.name].(map[string]any); ok {
			trimText(write, "set")
		}
	}
}

func trimText(object map[string]any, name string) {
	if text, ok := object[name].(string); ok {
		object[name] = strings.TrimSpace(text)
	}
}

// secretAsTyped reports whether a collection's secrets keep the white space around them. All others are mostly pasted from a
// provider's page or mail, where it easily comes along, and are trimmed.
func secretAsTyped(collection Collection) bool {
	switch collection {
	case CollectionWireGuard, CollectionIPsec, CollectionOpenVPN, CollectionCAs, CollectionCertificates, CollectionTLSCryptKeys,
		CollectionMetrics, CollectionNetplaneDevices, CollectionAddons:
		return true
	}
	return false
}

func secretScopeForOp(collection Collection, id string) string {
	if collection == CollectionAddons {
		return addonSecretScope(id)
	}
	return "core"
}

func secretFields(collection Collection, value map[string]any) []secretField {
	switch collection {
	case CollectionLinks:
		return []secretField{{"/password", value, "password"}}
	case CollectionCAs, CollectionCertificates, CollectionTLSCryptKeys:
		return []secretField{{"/keyRef", value, "keyRef"}}
	case CollectionACMEAccounts, CollectionACMEOrders:
		return acmeSecretFields(collection, value)
	case CollectionWireGuard:
		return wireguardSecretFields(value)
	case CollectionIPsec:
		return ipsecSecretFields(value)
	case CollectionOpenVPN:
		return openvpnSecretFields(value)
	case CollectionDDNS, CollectionPfBlockerNGCredentials, CollectionNetplaneDevices:
		return ddnsSecretFields(value)
	case CollectionPfBlockerNGIPSettings:
		fields := []secretField{{"/ipinfoToken", value, "ipinfoToken"}, {"/ip2locationToken", value, "ip2locationToken"}}
		if maxmind, ok := value["maxmind"].(map[string]any); ok {
			fields = append(fields, secretField{"/maxmind/licenseKey", maxmind, "licenseKey"})
		}
		if proxy, ok := value["proxy"].(map[string]any); ok {
			fields = append(fields, secretField{"/proxy/password", proxy, "password"})
		}
		if crowdsec, ok := value["crowdsec"].(map[string]any); ok {
			fields = append(fields, secretField{crowdSecKeyPath, crowdsec, "key"})
		}
		return fields
	case CollectionPfBlockerNGDNSSettings:
		return []secretField{{"/cloudflareToken", value, "cloudflareToken"}}
	case CollectionMetrics:
		return metricsSecretFields(value)
	case CollectionOIDC:
		return []secretField{{"/clientSecret", value, "clientSecret"}}
	case CollectionChannels:
		var out []secretField
		for _, kind := range []struct {
			name   string
			fields []string
		}{{"webhook", []string{"url", "authorization"}}, {"ntfy", []string{"token"}}, {"pushover", []string{"token", "user"}}, {"telegram", []string{"token"}}, {"email", []string{"password"}}} {
			if w, ok := value[kind.name].(map[string]any); ok {
				for _, f := range kind.fields {
					out = append(out, secretField{"/" + kind.name + "/" + f, w, f})
				}
			}
		}
		return out
	case CollectionAddons:
		settings, ok := value["settings"].(map[string]any)
		if !ok {
			return nil
		}
		// Every JSON object in add-on settings, at the top level or in a settings list's rows, is a secretWrite or
		// secretRef (no other property type is an object), so routing all of them through secretFields ensures
		// malformed secret objects never bypass validation.
		var out []secretField
		for _, o := range addonSettingObjects(settings) {
			out = append(out, secretField{"/settings" + o.path, o.parent, o.name})
		}
		return out
	}
	return nil
}
