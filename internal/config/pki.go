package config

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"maps"
	"math/big"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/andaru-project/andaru/internal/addon"
	"github.com/andaru-project/andaru/internal/authz"
	"github.com/andaru-project/andaru/internal/msg"
	"github.com/andaru-project/andaru/internal/pki"
	"github.com/andaru-project/andaru/internal/secret"
)

// Message keys of the PKI.
const (
	objectCertificateUnknown msg.Key = "config.object.certificateUnknown"
	// addonTrustCertificateNotRoot is the add-on settings' own message: the same refusal, of a reference not written.
	addonTrustCertificateNotRoot msg.Key = "addon.settings.trustCertificateNotRoot"
	pkiCaUnknown                 msg.Key = "config.pki.caUnknown"
	pkiCertInfoMismatch          msg.Key = "config.pki.certInfoMismatch"
	pkiCertPemInvalid            msg.Key = "config.pki.certPemInvalid"
	pkiChainPemInvalid           msg.Key = "config.pki.chainPemInvalid"
	pkiKeyAlgorithmMismatch      msg.Key = "config.pki.keyAlgorithmMismatch"
	pkiKeyInvalid                msg.Key = "config.pki.keyInvalid"
	pkiKeyMismatch               msg.Key = "config.pki.keyMismatch"
	pkiNotCA                     msg.Key = "config.pki.notCA"
	pkiNotLeaf                   msg.Key = "config.pki.notLeaf"
	pkiNotSignedByCA             msg.Key = "config.pki.notSignedByCA"
	pkiParentNotIssuer           msg.Key = "config.pki.parentNotIssuer"
	pkiParentUnknown             msg.Key = "config.pki.parentUnknown"
	pkiSansMismatch              msg.Key = "config.pki.sansMismatch"
	pkiTlsCryptKeyInvalid        msg.Key = "config.pki.tlsCryptKeyInvalid"
	pkiCrlInvalid                msg.Key = "config.pki.crlInvalid"
	pkiCrlInfoMismatch           msg.Key = "config.pki.crlInfoMismatch"
	pkiCrlNoKey                  msg.Key = "config.pki.crlNoKey"
	pkiCrlRollback               msg.Key = "config.pki.crlRollback"
	pkiCrlUnsupported            msg.Key = "config.pki.crlUnsupported"
	pkiRevokeNotIssued           msg.Key = "config.pki.revokeNotIssued"
	pkiRevokeKeyUnavailable      msg.Key = "config.pki.revokeKeyUnavailable"
	pkiAlreadyRevoked            msg.Key = "config.pki.alreadyRevoked"
)

// pkiSettings are the certificate authorities, certificates and OpenVPN static keys Andaru manages. They take effect
// when saved: the services that use one name it (management.certificate, an add-on's certificate-reference) and
// those references are what an apply realizes.
type pkiSettings struct {
	CAs          []pkiCA          `json:"cas,omitempty"`
	Certificates []pkiCertificate `json:"certificates,omitempty"`
	TLSCryptKeys []tlsCryptKey    `json:"tlsCryptKeys,omitempty"`
}

// pkiCertInfo is a certificate's PEM and what is read from it, recorded so lists need not parse it.
type pkiCertInfo struct {
	Subject           string `json:"subject"`
	Serial            string `json:"serial"`
	FingerprintSHA256 string `json:"fingerprintSha256"`
	NotBefore         string `json:"notBefore"`
	NotAfter          string `json:"notAfter"`
	CertPEM           string `json:"certPem"`
}

// pkiCA is a CA; one without a key is a trust anchor only, which signs nothing.
type pkiCA struct {
	identity
	ParentCAID string `json:"parentCaId,omitempty"`
	pkiCertInfo
	KeyRef *secretReference `json:"keyRef,omitempty"`
	// CRL is the revocation list the CA issues, which only a CA with its key has.
	CRL *pkiCRL `json:"crl,omitempty"`
}

// pkiCRL is a CA's CRL and what is read from it, recorded so lists need not parse it.
type pkiCRL struct {
	PEM        string          `json:"pem"`
	NextUpdate string          `json:"nextUpdate"`
	Revoked    []pkiRevocation `json:"revoked"`
}

// pkiRevocation is a certificate a CRL revokes, by serial.
type pkiRevocation struct {
	Serial    string `json:"serial"`
	RevokedAt string `json:"revokedAt"`
}

// crlRecord is what is recorded of a parsed CRL whose PEM is pemText.
func crlRecord(pemText string, crl *x509.RevocationList) pkiCRL {
	out := pkiCRL{PEM: pemText, NextUpdate: crl.NextUpdate.UTC().Format(time.RFC3339), Revoked: []pkiRevocation{}}
	for _, e := range crl.RevokedCertificateEntries {
		out.Revoked = append(out.Revoked, pkiRevocation{Serial: fmt.Sprintf("%x", e.SerialNumber), RevokedAt: e.RevocationTime.UTC().Format(time.RFC3339)})
	}
	return out
}

// pkiCertificate is a certificate and its private key; CAID names the managed CA that signed it, if any.
type pkiCertificate struct {
	identity
	CAID string `json:"caId,omitempty"`
	pkiCertInfo
	SANs         []string        `json:"sans"`
	ChainPEM     string          `json:"chainPem,omitempty"`
	KeyRef       secretReference `json:"keyRef"`
	KeyAlgorithm string          `json:"keyAlgorithm"`
}

// tlsCryptKey is an OpenVPN tls-crypt static key.
type tlsCryptKey struct {
	identity
	KeyRef secretReference `json:"keyRef"`
}

var pkiCollections = []Collection{CollectionCAs, CollectionCertificates, CollectionTLSCryptKeys}

var (
	certificateIDPattern = addon.CertificateIDPattern
	caIDPattern          = addon.CAIDPattern
)

// addonCertificateRef says whether s, a string in an add-on's settings, names a certificate, or a CA a trust
// reference names: no other setting holds one.
func addonCertificateRef(s string) bool {
	return certificateIDPattern.MatchString(s) || caIDPattern.MatchString(s)
}

// keyRefOf is a PKI object's key reference, nil for any other object or a CA without a key.
func keyRefOf(v any) *secretReference {
	switch x := v.(type) {
	case *pkiCA:
		return x.KeyRef
	case *pkiCertificate:
		return &x.KeyRef
	case *tlsCryptKey:
		return &x.KeyRef
	}
	return nil
}

// addonCertificateRefs are the certificates and CAs an add-on's settings name: a certificate-reference setting's
// value is the certificate's ID, at the top level or in a settings list's rows, and no other setting holds one.
func addonCertificateRefs(a *addonConfig) []string {
	var out []string
	addonSettingStrings(a.Settings, "", func(_, s string) {
		if addonCertificateRef(s) && !slices.Contains(out, s) {
			out = append(out, s)
		}
	})
	slices.Sort(out)
	return out
}

// addonKeyedCertificateRefs are the certificates an add-on's settings name whose keys it is given: all of them but
// those only trust references name, which catalog's manifest tells; without it, all of them.
func addonKeyedCertificateRefs(a *addonConfig, catalog *addon.Catalog) []string {
	refs := addonCertificateRefs(a)
	if m, ok := catalog.ByID(a.ID); ok {
		keyed := m.CertificateRefs(a.Settings)
		refs = slices.DeleteFunc(refs, func(id string) bool { return !keyed[id] })
	}
	return refs
}

// addonCertificateConsumers are the certificates an add-on's settings name, each under the top-level setting that
// holds it, a settings list for one a row names, with its place in that setting.
func addonCertificateConsumers(a *addonConfig) []CertificateConsumer {
	var out []CertificateConsumer
	for _, k := range slices.Sorted(maps.Keys(a.Settings)) {
		addonSettingStrings(a.Settings[k], "", func(path, v string) {
			if addonCertificateRef(v) {
				out = append(out, CertificateConsumer{Kind: "addon", AddonID: a.ID, Setting: k, Path: path, CertificateID: v})
			}
		})
	}
	return out
}

// addonSettingStrings calls fn with each string v holds and its JSON Pointer under base: v itself, a field of an
// object, or a field of a settings list's rows at any depth. A string-list's items are not visited.
func addonSettingStrings(v any, base string, fn func(path, s string)) {
	switch x := v.(type) {
	case string:
		fn(base, x)
	case map[string]any:
		for _, k := range slices.Sorted(maps.Keys(x)) {
			addonSettingStrings(x[k], base+"/"+escapeJSONPointer(k), fn)
		}
	case []any:
		for i, item := range x {
			if row, ok := item.(map[string]any); ok {
				addonSettingStrings(row, base+"/"+strconv.Itoa(i), fn)
			}
		}
	}
}

// trustableCertificates are the IDs of d's certificates and CAs, each true when a trust reference may name it: a root
// CA or a self-signed certificate: self-signed either way. An OpenSSL client trusts no chain through an intermediate
// alone (#482).
func trustableCertificates(d *declaration) map[string]bool {
	out := make(map[string]bool, len(d.PKI.Certificates)+len(d.PKI.CAs))
	for _, c := range d.PKI.Certificates {
		_, cert, err := pki.Inspect([]byte(c.CertPEM))
		out[c.ID] = err != nil || pki.SelfSigned(cert) // validatePKI reports a PEM that does not parse
	}
	for _, ca := range d.PKI.CAs {
		_, cert, err := pki.Inspect([]byte(ca.CertPEM))
		out[ca.ID] = err != nil || pki.SelfSigned(cert)
	}
	return out
}

// certificateAuthorities are the IDs of d's CAs that are CAs, which may issue or verify as one: not a self-signed
// certificate added as a trust anchor (#490), which only a trust reference names.
func certificateAuthorities(d *declaration) map[string]bool {
	out := make(map[string]bool, len(d.PKI.CAs))
	for _, ca := range d.PKI.CAs {
		info, _, err := pki.Inspect([]byte(ca.CertPEM))
		if err != nil || info.IsCA { // validatePKI reports a PEM that does not parse
			out[ca.ID] = true
		}
	}
	return out
}

func certificateIndex(d *declaration) map[string]*pkiCertificate {
	out := make(map[string]*pkiCertificate, len(d.PKI.Certificates))
	for i := range d.PKI.Certificates {
		out[d.PKI.Certificates[i].ID] = &d.PKI.Certificates[i]
	}
	return out
}

// validatePKI checks each PKI object's names and that its recorded fields are those of its PEM, and the references
// to them: a certificate's CA, management.certificate and add-on certificate settings, enabled or not.
func validatePKI(d *declaration) []FieldError {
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
	matches := func(p string, info pki.Info, c pkiCertInfo) {
		if info.Subject != c.Subject || info.Serial != c.Serial || info.FingerprintSHA256 != c.FingerprintSHA256 || info.NotBefore != c.NotBefore || info.NotAfter != c.NotAfter {
			bad(p+"/certPem", msg.New(pkiCertInfoMismatch))
		}
	}
	seenCAs := map[string]bool{}
	cas := certificateAuthorities(d)
	caCerts := map[string]*x509.Certificate{}
	for i, ca := range d.PKI.CAs {
		p := fmt.Sprintf("/pki/cas/%d", i)
		unique(p, ca.ID, ca.Name, seenCAs)
		info, cert, err := pki.Inspect([]byte(ca.CertPEM))
		switch {
		case err != nil:
			bad(p+"/certPem", msg.Keep(pkiCertPemInvalid, err))
		// A self-signed certificate that is no CA is a trust anchor only (#490): no key, no parent.
		case !info.IsCA && (ca.KeyRef != nil || ca.ParentCAID != "" || !pki.SelfSigned(cert)):
			bad(p+"/certPem", msg.New(pkiNotCA))
		default:
			matches(p, info, ca.pkiCertInfo)
			if info.IsCA {
				caCerts[ca.ID] = cert
			}
		}
		if ca.CRL != nil {
			if err != nil || !info.IsCA || ca.KeyRef == nil {
				bad(p+"/crl", msg.New(pkiCrlNoKey))
			} else if crl, err := pki.ParseCRL([]byte(ca.CRL.PEM), cert); err != nil {
				bad(p+"/crl/pem", msg.Keep(pkiCrlInvalid, err))
			} else if rec := crlRecord(ca.CRL.PEM, crl); rec.NextUpdate != ca.CRL.NextUpdate || !slices.Equal(rec.Revoked, ca.CRL.Revoked) {
				bad(p+"/crl", msg.New(pkiCrlInfoMismatch))
			}
		}
	}
	for i, ca := range d.PKI.CAs {
		p := fmt.Sprintf("/pki/cas/%d/parentCaId", i)
		switch child, parent := caCerts[ca.ID], caCerts[ca.ParentCAID]; {
		case ca.ParentCAID != "" && (!cas[ca.ParentCAID] || ca.ParentCAID == ca.ID):
			bad(p, msg.New(pkiParentUnknown))
		case child != nil && parent != nil && !pki.SignedBy(child, parent):
			bad(p, msg.New(pkiParentNotIssuer))
		case child != nil:
			// A CA verifies nothing unless its parents reach a self-signed root (#518).
			if _, ok := caAncestors(d.PKI.CAs, ca.ID); !ok {
				bad(p, msg.New(fieldCaNoRoot))
			}
		}
	}
	seen := map[string]bool{}
	for i, c := range d.PKI.Certificates {
		p := fmt.Sprintf("/pki/certificates/%d", i)
		unique(p, c.ID, c.Name, seen)
		if c.CAID != "" && !cas[c.CAID] {
			bad(p+"/caId", msg.New(pkiCaUnknown))
		}
		info, cert, err := pki.Inspect([]byte(c.CertPEM))
		if err != nil {
			bad(p+"/certPem", msg.Keep(pkiCertPemInvalid, err))
			continue
		}
		if info.IsCA {
			bad(p+"/certPem", msg.New(pkiNotLeaf))
		}
		if c.CAID != "" {
			if issuerCert := caCerts[c.CAID]; issuerCert != nil {
				if err := cert.CheckSignatureFrom(issuerCert); err != nil {
					bad(p+"/caId", msg.New(pkiNotSignedByCA))
				}
			}
		}
		matches(p, info, c.pkiCertInfo)
		if !slices.Equal(info.SANs, c.SANs) {
			bad(p+"/sans", msg.New(pkiSansMismatch))
		}
		if info.KeyAlgorithm != c.KeyAlgorithm {
			bad(p+"/keyAlgorithm", msg.New(pkiKeyAlgorithmMismatch))
		}
		if c.ChainPEM != "" {
			if _, err := pki.Certificates([]byte(c.ChainPEM)); err != nil {
				bad(p+"/chainPem", msg.New(pkiChainPemInvalid).With(map[string]any{"error": err.Error()}))
			}
		}
	}
	keys := map[string]bool{}
	for i, k := range d.PKI.TLSCryptKeys {
		unique(fmt.Sprintf("/pki/tlsCryptKeys/%d", i), k.ID, k.Name, keys)
	}
	if d.Management != nil && d.Management.Certificate != "" && !seen[d.Management.Certificate] {
		bad("/management/certificate", msg.New(objectCertificateUnknown))
	}
	for i := range d.Addons {
		if !d.Addons[i].installed() {
			continue // kept settings: an install validates them again
		}
		// A CA only a trust reference names, which the manifest tells: validateAddonTrustRefs checks those.
		addonSettingStrings(d.Addons[i].Settings, fmt.Sprintf("/addons/%d/settings", i), func(path, id string) {
			if certificateIDPattern.MatchString(id) && !seen[id] {
				bad(path, msg.New(objectCertificateUnknown))
			}
		})
	}
	return out
}

// validateAddonTrustRefs refuses a CA that a trust reference names and that does not exist, so a batch cannot delete a
// CA an add-on trusts, and a certificate it names that the batch replaced by one that is not its own root. It checks the add-ons the batch did not write, as ValidateSettings checks those it did, at the
// settings their manifest declares as certificate references; without the manifest, any setting shaped like a CA ID.
func validateAddonTrustRefs(cat *addon.Catalog, d *declaration, written map[objectKey][]byte) []FieldError {
	cas := map[string]bool{}
	for _, ca := range d.PKI.CAs {
		cas[ca.ID] = true
	}
	trustable := trustableCertificates(d)
	var out []FieldError
	bad := func(path string, m *msg.Error) {
		if len(out) < 100 {
			out = append(out, fieldError(path, m))
		}
	}
	check := func(path, id string) {
		if caIDPattern.MatchString(id) && !cas[id] {
			bad(path, msg.New(objectCertificateUnknown))
		}
	}
	for i := range d.Addons {
		a := &d.Addons[i]
		m, ok := cat.ByID(a.ID)
		ok = ok && !cat.PinUnavailable(a.ID)
		if _, w := written[objectKey{CollectionAddons, a.ID}]; !a.installed() || w && ok {
			continue
		}
		base := fmt.Sprintf("/addons/%d/settings", i)
		if ok {
			m.WalkCertificateRefs(a.Settings, func(path, id string, trust bool) {
				check(base+path, id)
				// A trusted certificate or CA the batch replaced must still be its own root.
				_, wc := written[objectKey{CollectionCertificates, id}]
				if _, wa := written[objectKey{CollectionCAs, id}]; (wc || wa) && trust && !trustable[id] {
					bad(base+path, msg.New(addonTrustCertificateNotRoot))
				}
			})
		} else {
			addonSettingStrings(a.Settings, base, check)
		}
	}
	return out
}

// checkAllPKIKeys checks every resolved PKI secret in secrets against its PKI object in d (used on backup restore).
func checkAllPKIKeys(d *declaration, secrets secretDocument) []FieldError {
	written := map[objectKey][]byte{}
	for _, ca := range d.PKI.CAs {
		written[objectKey{CollectionCAs, ca.ID}] = nil
	}
	for _, c := range d.PKI.Certificates {
		written[objectKey{CollectionCertificates, c.ID}] = nil
	}
	for _, k := range d.PKI.TLSCryptKeys {
		written[objectKey{CollectionTLSCryptKeys, k.ID}] = nil
	}
	return checkPKIKeys(d, secrets, written, nil)
}

// checkPKIKeys checks each PKI key a batch writes or sets: a CA's or certificate's key is the private key of its
// certificate, and a tls-crypt key is an OpenVPN static key. Unresolved keys, left by a restore, are not known.
func checkPKIKeys(d *declaration, secrets secretDocument, written map[objectKey][]byte, changed map[string]bool) []FieldError {
	value := func(collection Collection, id string, ref *secretReference) (secret.SecretValue, bool) {
		if ref == nil || ref.Unresolved {
			return "", false
		}
		_, w := written[objectKey{collection, id}]
		if !w && !changed["core\x00"+ref.Secret] {
			return "", false
		}
		return coreValue(secrets, ref.Secret), true
	}
	var out []FieldError
	pair := func(p, certPEM string, keyPEM secret.SecretValue) {
		_, cert, err := pki.Inspect([]byte(certPEM))
		if err != nil {
			return // validatePKI reports it
		}
		key, err := pki.ParseKey(keyPEM)
		if err != nil {
			out = append(out, fieldError(p+"/keyRef", msg.New(pkiKeyInvalid).With(map[string]any{"error": err.Error()})))
		} else if !pki.Matches(cert, key) {
			out = append(out, fieldError(p+"/keyRef", msg.New(pkiKeyMismatch)))
		}
	}
	for i, ca := range d.PKI.CAs {
		if v, ok := value(CollectionCAs, ca.ID, ca.KeyRef); ok {
			pair(fmt.Sprintf("/pki/cas/%d", i), ca.CertPEM, v)
		}
	}
	for i, c := range d.PKI.Certificates {
		if v, ok := value(CollectionCertificates, c.ID, &c.KeyRef); ok {
			pair(fmt.Sprintf("/pki/certificates/%d", i), c.CertPEM, v)
		}
	}
	for i, k := range d.PKI.TLSCryptKeys {
		if v, ok := value(CollectionTLSCryptKeys, k.ID, &k.KeyRef); ok && pki.TLSCryptKeyKind(v) == pki.TLSCryptInvalid {
			out = append(out, fieldError(fmt.Sprintf("/pki/tlsCryptKeys/%d/keyRef", i), msg.New(pkiTlsCryptKeyInvalid)))
		}
	}
	// A server needs a tls-crypt-v2 server key, a client a client key; a static key serves either.
	for i, o := range d.VPN.OpenVPN {
		j := slices.IndexFunc(d.PKI.TLSCryptKeys, func(k tlsCryptKey) bool { return k.ID == o.TLSCryptKeyID })
		if j < 0 || d.PKI.TLSCryptKeys[j].KeyRef.Unresolved {
			continue
		}
		switch pki.TLSCryptKeyKind(coreValue(secrets, d.PKI.TLSCryptKeys[j].KeyRef.Secret)) {
		case pki.TLSCryptV2Server:
			if o.Role != "server" {
				out = append(out, fieldError(fmt.Sprintf("/vpn/openvpn/%d/tlsCryptKeyId", i), msg.New(openvpnTLSCryptKeyServerOnly)))
			}
		case pki.TLSCryptV2Client:
			if o.Role == "server" {
				out = append(out, fieldError(fmt.Sprintf("/vpn/openvpn/%d/tlsCryptKeyId", i), msg.New(openvpnTLSCryptKeyClientOnly)))
			}
		}
	}
	return out
}

// PKIObject is one saved CA, certificate or tls-crypt key with its PEM and private key, for signing, download and
// deployment. Key is empty when the object has none or it is unresolved; it must never be logged or sent.
type PKIObject struct {
	// ParentCAID is a CA's parent, "" for a root.
	ID, Name, CAID, ParentCAID string
	CertPEM, ChainPEM          string
	Key                        secret.SecretValue
	Unresolved                 bool
}

// PKIObject returns one object of a PKI collection of the saved head.
func (s *Store) PKIObject(ctx context.Context, collection Collection, id string) (result PKIObject, err error) {
	if !slices.Contains(pkiCollections, collection) {
		return result, fault("NOT_FOUND", "", msg.New(changesObjectNotFound))
	}
	err = s.read(ctx, "", nil, func(state savedState, _ VersionInfo) error {
		v, ok := objects(&state.Config)[objectKey{collection, id}]
		if !ok {
			return fault("NOT_FOUND", "", msg.New(changesObjectNotFound))
		}
		switch x := v.(type) {
		case *pkiCA:
			result = PKIObject{ID: x.ID, Name: x.Name, CertPEM: x.CertPEM}
		case *pkiCertificate:
			result = PKIObject{ID: x.ID, Name: x.Name, CAID: x.CAID, CertPEM: x.CertPEM, ChainPEM: x.ChainPEM}
		case *tlsCryptKey:
			result = PKIObject{ID: x.ID, Name: x.Name}
		}
		if ref := keyRefOf(v); ref != nil {
			result.Unresolved = ref.Unresolved
			if !ref.Unresolved {
				result.Key = coreValue(state.Secrets, ref.Secret)
			}
		}
		return nil
	})
	return
}

// PKICAChain returns the CA id of the saved head followed by each CA above it up to its root, one PEM block each;
// complete is false when its parents reach no root, as pki.Ancestors says.
func (s *Store) PKICAChain(ctx context.Context, id string) (chain string, complete bool, err error) {
	err = s.read(ctx, "", nil, func(state savedState, _ VersionInfo) error {
		i := slices.IndexFunc(state.Config.PKI.CAs, func(c pkiCA) bool { return c.ID == id })
		if i < 0 {
			return nil
		}
		ancestors, ok := caAncestors(state.Config.PKI.CAs, id)
		chain, complete = strings.TrimRight(state.Config.PKI.CAs[i].CertPEM, "\n")+"\n"+ancestors, ok
		return nil
	})
	return
}

// caAncestors is pki.Ancestors over cas.
func caAncestors(cas []pkiCA, id string) (string, bool) {
	return pki.Ancestors(id, func(id string) (string, string, bool) {
		i := slices.IndexFunc(cas, func(c pkiCA) bool { return c.ID == id })
		if i < 0 {
			return "", "", false
		}
		return cas[i].CertPEM, cas[i].ParentCAID, true
	})
}

// PKICertificateAuthorities returns every CA certificate of the saved head, keys left out, for building chains, and
// that head's version, for a change built from them to expect.
func (s *Store) PKICertificateAuthorities(ctx context.Context) (result []PKIObject, head Version, err error) {
	err = s.read(ctx, "", nil, func(state savedState, _ VersionInfo) error {
		head = state.Version
		for _, ca := range state.Config.PKI.CAs {
			result = append(result, PKIObject{ID: ca.ID, Name: ca.Name, CertPEM: ca.CertPEM, ParentCAID: ca.ParentCAID})
		}
		return nil
	})
	return
}

// CertificateConsumer is one service's binding to a certificate: the management web server, or an add-on's
// certificate-reference setting.
type CertificateConsumer struct {
	// Kind is "management", "metrics", "dns", "addon", "ipsec" or "openvpn" (an enabled connection's or instance's certificate), or
	// "ipsec-ca", "openvpn-ca" or "syslog-ca" (an enabled TLS log forwarding's), whose CertificateID names a CA.
	Kind string
	// AddonID is the add-on's catalog ID, and Setting the name of its certificate-reference setting, or of the settings
	// list whose row names the certificate at Path, a JSON Pointer under it ("" at the top level).
	AddonID, Setting, Path string
	CertificateID          string
	// Name is what the DNS service is known as, which its certificate has to name.
	Name string
	// Ifname is an OpenVPN instance's interface.
	Ifname string
	// Applied is an "openvpn-ca" CA's certificate in the applied version, and Pinned says its openvpn.conf pins it
	// (verify-hash): the applied CA had a parent.
	Applied string
	Pinned  bool
}

// CertificateMaterial is a certificate as the saved head holds it now, with its private key.
type CertificateMaterial struct {
	Name, CertPEM, ChainPEM, Key string
	Unresolved                   bool
	// CRLs are those of a CA, the CAs above it and the CAs below it, which a peer's chain to it can pass through.
	CRLs []CRL
}

// CRL is a CA's CRL, by the CA's ID.
type CRL struct{ CAID, PEM string }

// CertificateBindings returns the consumers of certificates in the saved version live (the applied one), and the
// head's current certificate and key for each certificate they name: a renewed or replaced certificate is served at
// once by what is applied, while a binding saved but not applied is not.
func (s *Store) CertificateBindings(ctx context.Context, live Version) (consumers []CertificateConsumer, material map[string]CertificateMaterial, err error) {
	if live != "" {
		err = s.read(ctx, live, nil, func(state savedState, _ VersionInfo) error {
			if m := state.Config.Management; m != nil && m.Certificate != "" {
				consumers = append(consumers, CertificateConsumer{Kind: "management", CertificateID: m.Certificate})
			}
			if m := state.Config.Metrics; m != nil && m.Enabled && m.Certificate != "" {
				consumers = append(consumers, CertificateConsumer{Kind: "metrics", CertificateID: m.Certificate})
			}
			if s := state.Config.DNS; s != nil && s.Encrypted.on() {
				consumers = append(consumers, CertificateConsumer{Kind: "dns", CertificateID: s.Encrypted.Certificate, Name: s.Encrypted.Name})
			}
			for i := range state.Config.Addons {
				a := &state.Config.Addons[i]
				if !a.Enabled {
					continue
				}
				consumers = append(consumers, addonCertificateConsumers(a)...)
			}
			for _, c := range state.Config.VPN.IPsec {
				if !c.Enabled {
					continue
				}
				if c.Auth.LocalCertID != "" {
					consumers = append(consumers, CertificateConsumer{Kind: "ipsec", CertificateID: c.Auth.LocalCertID})
				}
				if c.Auth.CAID != "" {
					consumers = append(consumers, CertificateConsumer{Kind: "ipsec-ca", CertificateID: c.Auth.CAID})
				}
			}
			if l := state.Config.Logs; l != nil && l.Forwarding != nil && l.Forwarding.Enabled && l.Forwarding.CAID != "" {
				consumers = append(consumers, CertificateConsumer{Kind: "syslog-ca", CertificateID: l.Forwarding.CAID})
			}
			for _, o := range state.Config.VPN.OpenVPN {
				if !o.Enabled {
					continue
				}
				if o.CertID != "" {
					consumers = append(consumers, CertificateConsumer{Kind: "openvpn", CertificateID: o.CertID, Ifname: o.Ifname})
				}
				applied, pinned := "", false
				if i := slices.IndexFunc(state.Config.PKI.CAs, func(c pkiCA) bool { return c.ID == o.CAID }); i >= 0 {
					applied, pinned = state.Config.PKI.CAs[i].CertPEM, state.Config.PKI.CAs[i].ParentCAID != ""
				}
				consumers = append(consumers, CertificateConsumer{Kind: "openvpn-ca", CertificateID: o.CAID, Ifname: o.Ifname, Applied: applied, Pinned: pinned})
			}
			return nil
		})
		if err != nil {
			return nil, nil, err
		}
	}
	material = map[string]CertificateMaterial{}
	if len(consumers) == 0 {
		return consumers, material, nil
	}
	err = s.read(ctx, "", nil, func(state savedState, _ VersionInfo) error {
		certs := certificateIndex(&state.Config)
		cas := map[string]*pkiCA{}
		for i := range state.Config.PKI.CAs {
			cas[state.Config.PKI.CAs[i].ID] = &state.Config.PKI.CAs[i]
		}
		for _, c := range consumers {
			if c.Kind == "ipsec-ca" || c.Kind == "openvpn-ca" || c.Kind == "syslog-ca" || caIDPattern.MatchString(c.CertificateID) {
				if ca, ok := cas[c.CertificateID]; ok {
					chain, complete := caAncestors(state.Config.PKI.CAs, ca.ID)
					if !complete {
						// Validation holds every VPN's CA to a root, and log forwarding and add-ons trust roots only:
						// only a VPN the head no longer names can hold one, and it keeps its files until an apply.
						continue
					}
					m := CertificateMaterial{Name: ca.Name, CertPEM: ca.CertPEM, ChainPEM: chain}
					for _, other := range state.Config.PKI.CAs {
						if other.CRL != nil && (above(cas, ca.ID, other.ID) || above(cas, other.ID, ca.ID)) {
							m.CRLs = append(m.CRLs, CRL{CAID: other.ID, PEM: other.CRL.PEM})
						}
					}
					material[c.CertificateID] = m
				}
				continue
			}
			x, ok := certs[c.CertificateID]
			if !ok {
				continue // deleted since: the consumer keeps what it has until an apply
			}
			m := CertificateMaterial{Name: x.Name, CertPEM: x.CertPEM, ChainPEM: x.ChainPEM, Unresolved: x.KeyRef.Unresolved}
			if !x.KeyRef.Unresolved {
				m.Key = state.Secrets.Scopes["core"][x.KeyRef.Secret].Value
			}
			material[c.CertificateID] = m
		}
		return nil
	})
	return consumers, material, err
}

// keepsCRL reports whether a CA that a replace without a CRL makes of old keeps old's CRL: unless its new certificate
// has another key, which that CRL no longer verifies against.
func keepsCRL(old *pkiCA, value map[string]any) bool {
	certPEM, _ := value["certPem"].(string)
	if certPEM == old.CertPEM {
		return true
	}
	_, cert, err := pki.Inspect([]byte(certPEM))
	if err != nil {
		return true // validation refuses the certificate
	}
	_, err = pki.ParseCRL([]byte(old.CRL.PEM), cert)
	return err == nil
}

// crlSucceeds reports whether the CRL a replace carries, next, is old or one issued after it: every CRL the CA
// signed is the engine's, numbered up from 1 and never dropping a revocation, so an older one would un-revoke.
// Validation holds the PEM to the CA's signature.
func crlSucceeds(old *pkiCRL, next any) bool {
	number := func(text string) *big.Int {
		block, _ := pem.Decode([]byte(text))
		if block == nil {
			return nil
		}
		crl, err := x509.ParseRevocationList(block.Bytes)
		if err != nil || crl.Number == nil {
			return nil
		}
		return crl.Number
	}
	record, _ := next.(map[string]any)
	text, _ := record["pem"].(string)
	was, is := number(old.PEM), number(text)
	return was == nil || is == nil || is.Cmp(was) >= 0 // one that does not parse is refused by validation
}

// above reports whether CA id is CA from or one of the CAs above it.
func above(cas map[string]*pkiCA, from, id string) bool {
	for n := 0; from != "" && n <= 10; n++ {
		if from == id {
			return true
		}
		ca, ok := cas[from]
		if !ok {
			return false
		}
		from = ca.ParentCAID
	}
	return false
}

// PKISecretName is the name a PKI object's key secret is created under, derived from the object's ID.
func PKISecretName(id string) string {
	prefix, uuid, _ := strings.Cut(id, "_")
	return "pki_" + prefix + "_" + strings.ReplaceAll(uuid, "-", "")
}

// RevokeCertificate revokes certificate id, at version when set: the CA that issued it, which holds its key, issues its CRL again at at with
// the certificate's serial added.
func (s *Store) RevokeCertificate(ctx context.Context, actor authz.Actor, id string, version *Version, at time.Time) (SaveResult, error) {
	return s.saveCRL(ctx, actor, "", id, version, at)
}

// RenewCRL issues CA id's CRL again at at, with the same revocations, as the system.
func (s *Store) RenewCRL(ctx context.Context, id string, at time.Time) (SaveResult, error) {
	return s.saveCRL(ctx, systemActor, id, "", nil, at)
}

// CRLDue is a CA whose CRL is due: NextUpdate is when its CRL lapses, zero when it has none.
type CRLDue struct {
	ID, Name   string
	NextUpdate time.Time
}

// CRLsDue are the CAs of the saved head that can sign CRLs whose CRL is missing or ends before due. A CA whose key is
// unresolved is among them once it has a CRL, which its renewal cannot sign: that CRL lapses unless its key is restored.
func (s *Store) CRLsDue(ctx context.Context, due time.Time) (list []CRLDue, err error) {
	err = s.read(ctx, "", nil, func(state savedState, _ VersionInfo) error {
		list = crlsDue(&state.Config, due)
		return nil
	})
	return list, err
}

func crlsDue(d *declaration, due time.Time) (list []CRLDue) {
	cas := certificateAuthorities(d)
	for _, ca := range d.PKI.CAs {
		unresolved := ca.KeyRef == nil || ca.KeyRef.Unresolved
		if !cas[ca.ID] || unresolved && ca.CRL == nil {
			continue
		}
		if _, cert, err := pki.Inspect([]byte(ca.CertPEM)); err != nil || !pki.SignsCRLs(cert) {
			continue
		}
		if ca.CRL == nil {
			list = append(list, CRLDue{ID: ca.ID, Name: ca.Name})
		} else if next, err := time.Parse(time.RFC3339, ca.CRL.NextUpdate); err != nil || next.Before(due) {
			list = append(list, CRLDue{ID: ca.ID, Name: ca.Name, NextUpdate: next})
		}
	}
	return list
}

// saveCRL saves CA caID's CRL issued again at at, revoking certificate certID (whose CA it is) when set. A save that
// moved the head in between is read again: the batch is guarded by the head it was built on.
func (s *Store) saveCRL(ctx context.Context, actor authz.Actor, caID, certID string, version *Version, at time.Time) (result SaveResult, err error) {
	for attempt := 0; ; attempt++ {
		var changes Changes
		err = s.read(ctx, "", nil, func(state savedState, _ VersionInfo) error {
			changes, err = crlChanges(&state, caID, certID, version, at)
			return err
		})
		if err != nil {
			return result, err
		}
		result, err = s.Save(ctx, actor, changes)
		var f *Fault
		if err == nil || attempt == 2 || !errors.As(err, &f) || f.Code != "PRECONDITION_FAILED" {
			return result, err
		}
	}
}

// crlChanges is the batch that replaces a CA's CRL with one issued at at, guarded by state's version.
func crlChanges(state *savedState, caID, certID string, certVersion *Version, at time.Time) (Changes, error) {
	d := &state.Config
	var serial *big.Int
	if certID != "" {
		c := certificateIndex(d)[certID]
		if c == nil {
			return Changes{}, fault("NOT_FOUND", "", msg.New(changesObjectNotFound))
		}
		// The certificate the operator confirmed, not one that replaced it since.
		if v := state.Versions[objectKey{CollectionCertificates, certID}].Version; certVersion != nil && v != *certVersion {
			return Changes{}, &Fault{Code: "PRECONDITION_FAILED", Details: []FieldError{}, Current: &Current{Kind: "object", Collection: CollectionCertificates, ID: certID, Version: v}}
		}
		_, cert, err := pki.Inspect([]byte(c.CertPEM))
		if c.CAID == "" || err != nil {
			return Changes{}, fault("VALIDATION_FAILED", "", msg.New(pkiRevokeNotIssued))
		}
		caID, serial = c.CAID, cert.SerialNumber
	}
	i := slices.IndexFunc(d.PKI.CAs, func(c pkiCA) bool { return c.ID == caID })
	if i < 0 {
		return Changes{}, fault("NOT_FOUND", "", msg.New(changesObjectNotFound))
	}
	ca := d.PKI.CAs[i]
	if ca.KeyRef == nil || ca.KeyRef.Unresolved {
		return Changes{}, fault("VALIDATION_FAILED", "", msg.New(pkiRevokeKeyUnavailable))
	}
	issuer, err := pki.ParseIssuer([]byte(ca.CertPEM), coreValue(state.Secrets, ca.KeyRef.Secret))
	if err != nil {
		return Changes{}, fault("VALIDATION_FAILED", "", msg.New(pkiRevokeKeyUnavailable))
	}
	if !pki.SignsCRLs(issuer.Cert) {
		return Changes{}, fault("VALIDATION_FAILED", "", msg.New(pkiCrlUnsupported))
	}
	number := big.NewInt(1)
	var revoked []x509.RevocationListEntry
	if ca.CRL != nil {
		old, err := pki.ParseCRL([]byte(ca.CRL.PEM), issuer.Cert)
		if err != nil {
			return Changes{}, fault("VALIDATION_FAILED", "", msg.Keep(pkiCrlInvalid, err))
		}
		if old.Number != nil {
			number.Add(old.Number, number)
		}
		for _, e := range old.RevokedCertificateEntries {
			revoked = append(revoked, x509.RevocationListEntry{SerialNumber: e.SerialNumber, RevocationTime: e.RevocationTime})
		}
	}
	if serial != nil {
		if slices.ContainsFunc(revoked, func(e x509.RevocationListEntry) bool { return e.SerialNumber.Cmp(serial) == 0 }) {
			return Changes{}, fault("VALIDATION_FAILED", "", msg.New(pkiAlreadyRevoked))
		}
		revoked = append(revoked, x509.RevocationListEntry{SerialNumber: serial, RevocationTime: at.UTC().Truncate(time.Second)})
	}
	crlPEM, err := pki.NewCRL(issuer, number, revoked, at)
	if err != nil {
		return Changes{}, err
	}
	crl, err := pki.ParseCRL(crlPEM, issuer.Cert)
	if err != nil {
		return Changes{}, err
	}
	record := crlRecord(string(crlPEM), crl)
	ca.CRL, ca.KeyRef = &record, nil // a replace that leaves the key out keeps it
	var value map[string]any
	raw, err := json.Marshal(ca)
	if err == nil {
		err = json.Unmarshal(raw, &value)
	}
	if err != nil {
		return Changes{}, err
	}
	delete(value, "id")
	if raw, err = json.Marshal(value); err != nil {
		return Changes{}, err
	}
	head, version := state.Version, state.Versions[objectKey{CollectionCAs, caID}].Version
	return Changes{ExpectedSavedVersion: &head, Operations: []Operation{{Op: OpReplace, Collection: CollectionCAs, ID: caID, ExpectedVersion: &version, Value: raw}}}, nil
}
