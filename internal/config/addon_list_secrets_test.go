package config

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/andaru-project/andaru/internal/addon"
	"github.com/andaru-project/andaru/internal/pki"
)

const shipperID = "org.example.shipper"

// shipperCatalog holds an add-on whose destinations each hold a trusted CA and a password, beside a top-level
// trusted CA.
func shipperCatalog(t *testing.T) *addon.Catalog {
	t.Helper()
	manifest := `{
  "manifestVersion": 1, "description": "Test add-on.", "id": "` + shipperID + `", "slug": "shipper", "name": "Shipper", "version": "1.0.0",
  "application": { "name": "Shipper", "version": "1.0.0" },
  "requires": [{ "name": "andaru.extension-api", "version": ">=1.0.0 <2.0.0" }],
  "permissions": [{ "name": "view", "title": "View" }],
  "runtime": { "image": "ghcr.io/example/shipper@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef", "imageTag": "v1", "network": "host" },
  "properties": [
    { "name": "upstream", "type": "certificate-reference", "format": "trust", "title": "Upstream CA", "binding": { "type": "certificate", "name": "upstream" } },
    { "name": "destinations", "type": "object-list", "title": "Destinations", "key": "name", "sync": "shared",
      "binding": { "type": "file", "name": "destinations", "format": "json" },
      "items": [
        { "name": "name", "type": "string", "required": true, "title": "Name" },
        { "name": "ca", "type": "certificate-reference", "format": "trust", "title": "CA" },
        { "name": "client", "type": "certificate-reference", "title": "Client certificate" },
        { "name": "password", "type": "secret-reference", "title": "Password" }
      ] }
  ]
}`
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "shipper"), 0o755); err != nil || os.WriteFile(filepath.Join(dir, "shipper", "manifest.json"), []byte(manifest), 0o644) != nil {
		t.Fatal("write catalog")
	}
	cat, err := addon.LoadCatalog(dir)
	if err != nil {
		t.Fatal(err)
	}
	return cat
}

// saveShipper saves the shipper's settings, created or replaced.
func saveShipper(t *testing.T, s savedState, cat *addon.Catalog, settings string, next Version) (savedState, error) {
	t.Helper()
	body := []byte(`{"id":"` + shipperID + `","enabled":true,"settings":` + settings + `}`)
	var c Changes
	if v, ok := s.Versions[objectKey{"addons", shipperID}]; ok {
		c, _ = ObjectChange("replace", "addons", shipperID, &v.Version, body)
	} else {
		c, _ = ObjectChange("create", "addons", "", nil, body)
	}
	p, err := prepareChangesWithCatalog(&s, c, next, fixedTime, cat, nil)
	return p.State, err
}

// Each row of a list holds its own secret under the name the row carries: it is set, shown as set, carried to an
// apply and to settings sync with its list, kept when rows move, and removed with its row.
func TestAddonListSecrets(t *testing.T) {
	cat := shipperCatalog(t)
	scope := addonSecretScope(shipperID)
	s, err := saveShipper(t, seededState(t), cat, `{"destinations": [
		{"name": "a", "password": {"secret": "password_aaaaaaaaaaaa", "set": "alpha-pass", "expectedVersion": "0"}},
		{"name": "b", "password": {"secret": "password_bbbbbbbbbbbb", "set": "bravo-pass", "expectedVersion": "0"}}]}`, "8")
	if err != nil {
		t.Fatalf("create: %s", faultText(err))
	}
	if got := s.Secrets.Scopes[scope]; got["password_aaaaaaaaaaaa"].Value != "alpha-pass" || got["password_bbbbbbbbbbbb"].Value != "bravo-pass" || got["password_aaaaaaaaaaaa"].Kind != "addon" {
		t.Fatalf("secrets %+v", got)
	}
	view, err := viewObject(&s.Config.Addons[0], "8", s.Secrets)
	if err != nil || strings.Contains(string(view.Value), "-pass") || !strings.Contains(string(view.Value), `"password":{"secret":"password_aaaaaaaaaaaa","isSet":true`) {
		t.Fatalf("view %s %v", view.Value, err)
	}
	if _, isRef := s.Config.Addons[0].Settings["destinations"].([]any)[0].(map[string]any)["password"].(map[string]any)["set"]; isRef {
		t.Fatal("a row kept its secret's value")
	}
	held := shipperSecrets(&s.Config)
	if len(held) != 2 || held[0].property != "destinations" || held[0].path != "/addons/0/settings/destinations/0/password" || held[1].ref.Secret != "password_bbbbbbbbbbbb" {
		t.Fatalf("held %+v", held)
	}

	// Reordered, each row keeps its own secret; a row that names another's is refused.
	s, err = saveShipper(t, s, cat, `{"destinations": [{"name": "b", "password": {"secret": "password_bbbbbbbbbbbb"}}, {"name": "a", "password": {"secret": "password_aaaaaaaaaaaa"}}]}`, "9")
	if err != nil || len(s.Secrets.Scopes[scope]) != 2 {
		t.Fatalf("reorder: %s %+v", faultText(err), s.Secrets.Scopes[scope])
	}
	if _, err := saveShipper(t, s, cat, `{"destinations": [{"name": "b", "password": {"secret": "password_bbbbbbbbbbbb"}}, {"name": "c", "password": {"secret": "password_bbbbbbbbbbbb"}}]}`, "10"); !strings.Contains(faultText(err), "/settings/destinations/1/password/secret") {
		t.Fatalf("shared secret: %s", faultText(err))
	}
	// A row's field must be a secret-reference to take one.
	if _, err := saveShipper(t, s, cat, `{"destinations": [{"name": {"secret": "x", "set": "y"}}]}`, "10"); err == nil {
		t.Fatal("a string item took a secret")
	}

	// A removed row's secret goes with it; the other stays.
	s, err = saveShipper(t, s, cat, `{"destinations": [{"name": "b", "password": {"secret": "password_bbbbbbbbbbbb"}}]}`, "10")
	if err != nil {
		t.Fatalf("remove: %s", faultText(err))
	}
	if got := s.Secrets.Scopes[scope]; len(got) != 1 || got["password_bbbbbbbbbbbb"].Value != "bravo-pass" {
		t.Fatalf("secrets after removal %+v", got)
	}

	// Left unresolved by a restore, a row's secret blocks an apply, at its row, and may be saved unchanged.
	shipperSecrets(&s.Config)[0].markUnresolved()
	if err := checkResolvedReferences(&s.Config, cat); !strings.Contains(faultText(err), "/addons/0/settings/destinations/0/password") {
		t.Fatalf("unresolved row secret: %s", faultText(err))
	}
	if _, err := saveShipper(t, s, cat, `{"destinations": [{"name": "b", "password": {"secret": "password_bbbbbbbbbbbb", "unresolved": true}}]}`, "11"); err != nil {
		t.Fatalf("unresolved kept: %s", faultText(err))
	}
	if _, err := saveShipper(t, s, cat, `{"destinations": [{"name": "b", "password": {"secret": "password_cccccccccccc", "unresolved": true}}]}`, "11"); err == nil {
		t.Fatal("a new unresolved row secret was taken")
	}
}

// A trust reference may name a CA, which cannot be deleted while it does, but not a certificate a CA issued; a
// certificate it names needs no key at an apply.
func TestAddonTrustReferences(t *testing.T) {
	cat := shipperCatalog(t)
	s := seededState(t)
	ca, err := pki.NewCA(pki.CARequest{CommonName: "Andaru CA", KeyAlgorithm: "ecdsa-p256", ValidDays: 365}, nil)
	if err != nil {
		t.Fatal(err)
	}
	caID, p, err := pkiCreate(t, &s, "pki.cas", pkiBody(t, "root", ca, nil), "8")
	if err != nil {
		t.Fatalf("create CA: %s", faultText(err))
	}
	s, err = saveShipper(t, p.State, cat, `{"upstream": "`+caID+`", "destinations": [{"name": "a", "ca": "`+caID+`"}, {"name": "b", "ca": "`+caID+`"}]}`, "9")
	if err != nil {
		t.Fatalf("trust a CA: %s", faultText(err))
	}
	if refs := addonCertificateRefs(&s.Config.Addons[0]); len(refs) != 1 || refs[0] != caID {
		t.Fatalf("refs %v", refs)
	}
	v := s.Versions[objectKey{"pki.cas", caID}].Version
	c, _ := ObjectChange("delete", "pki.cas", caID, &v, nil)
	// Refused once for each setting that names it, not once for each row.
	_, err = prepareChangesWithCatalog(&s, c, "10", fixedTime, cat, nil)
	f, _ := err.(*Fault)
	if f == nil {
		t.Fatalf("delete a trusted CA: %v", err)
	}
	var used []string
	for _, d := range f.Details {
		if d.Key == string(changesAddonStillUsing) && d.Params["addon"] == shipperID {
			used = append(used, d.Params["setting"].(string))
		}
	}
	if len(f.Details) != 2 || !slices.Equal(used, []string{"destinations", "upstream"}) && !slices.Equal(used, []string{"upstream", "destinations"}) {
		t.Fatalf("delete a trusted CA: %s", faultText(err))
	}
	// Refused once, by the manifest's check.
	if _, err := saveShipper(t, s, cat, `{"upstream": "ca_6c1f5d0e-2b3a-4c5d-8e9f-0a1b2c3d4e50"}`, "10"); err == nil || len(err.(*Fault).Details) != 1 {
		t.Fatalf("an unknown CA was trusted: %s", faultText(err))
	}
	// A certificate the CA issued is not its own root: a trust reference names the CA instead.
	issuer, err := pki.ParseIssuer(ca.CertPEM, ca.KeyPEM)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := pki.NewLeaf(pki.LeafRequest{CommonName: "web.example", Usage: "server", KeyAlgorithm: "ecdsa-p256", ValidDays: 30}, issuer)
	if err != nil {
		t.Fatal(err)
	}
	leafID, p, err := pkiCreate(t, &s, "pki.certificates", pkiBody(t, "web", leaf, map[string]any{"caId": caID, "sans": leaf.Info.SANs,
		"keyAlgorithm": leaf.Info.KeyAlgorithm, "keyRef": keyWrite("pki_web", leaf.KeyPEM)}), "10")
	if err != nil {
		t.Fatalf("create certificate: %s", faultText(err))
	}
	_, err = saveShipper(t, p.State, cat, `{"upstream": "`+leafID+`"}`, "11")
	if f, _ := err.(*Fault); f == nil || len(f.Details) != 1 || f.Details[0].Path != "/settings/upstream" || f.Details[0].Key != "addon.settings.trustCertificateNotRoot" {
		t.Fatalf("a CA-issued certificate was trusted: %s", faultText(err))
	}
	// Nor is an intermediate CA a root: an OpenSSL client trusts no chain through it alone (#482).
	sub := fixedCA(t, "Andaru Intermediate", &issuer)
	subID, ip, err := pkiCreate(t, &s, "pki.cas", pkiBody(t, "intermediate", sub, map[string]any{"parentCaId": caID}), "10")
	if err != nil {
		t.Fatalf("create intermediate CA: %s", faultText(err))
	}
	_, err = saveShipper(t, ip.State, cat, `{"upstream": "`+subID+`"}`, "11")
	if f, _ := err.(*Fault); f == nil || len(f.Details) != 1 || f.Details[0].Path != "/settings/upstream" || f.Details[0].Key != "addon.settings.trustCertificateNotRoot" {
		t.Fatalf("an intermediate CA was trusted: %s", faultText(err))
	}
	// Nor may a trusted root CA be replaced by an intermediate, though the add-on is not written; the intermediate,
	// which reaches no root, is refused as well (#518).
	cv := s.Versions[objectKey{"pki.cas", caID}].Version
	swapCA, _ := ObjectChange("replace", "pki.cas", caID, &cv, pkiBody(t, "root", sub, nil))
	_, err = prepareChangesWithCatalog(&s, swapCA, "11", fixedTime, cat, nil)
	if f, _ := err.(*Fault); f == nil || len(f.Details) == 0 ||
		slices.ContainsFunc(f.Details, func(d FieldError) bool {
			return d.Key != string(changesAddonTrustsCertificate) && d.Key != string(fieldCaNoRoot)
		}) {
		t.Fatalf("a trusted root CA replaced by an intermediate: %s", faultText(err))
	}
	// Nor may a trusted self-signed certificate be replaced by one a CA issued, though the add-on is not written.
	self := selfSignedLeaf(t)
	selfID, p, err := pkiCreate(t, &p.State, "pki.certificates", pkiBody(t, "self", self, map[string]any{"sans": self.Info.SANs,
		"keyAlgorithm": self.Info.KeyAlgorithm, "keyRef": keyWrite("pki_self", self.KeyPEM)}), "11")
	if err != nil {
		t.Fatalf("create self-signed certificate: %s", faultText(err))
	}
	trusting, err := saveShipper(t, p.State, cat, `{"upstream": "`+selfID+`"}`, "12")
	if err != nil {
		t.Fatalf("trust a self-signed certificate: %s", faultText(err))
	}
	sv := trusting.Versions[objectKey{"pki.certificates", selfID}].Version
	swap, _ := ObjectChange("replace", "pki.certificates", selfID, &sv, pkiBody(t, "self", leaf, map[string]any{"sans": leaf.Info.SANs,
		"keyAlgorithm": leaf.Info.KeyAlgorithm, "keyRef": map[string]any{"secret": "pki_self", "set": string(leaf.KeyPEM), "expectedVersion": string(trusting.Secrets.Scopes["core"]["pki_self"].Version)}}))
	_, err = prepareChangesWithCatalog(&trusting, swap, "13", fixedTime, cat, nil)
	if f, _ := err.(*Fault); f == nil || len(f.Details) != 1 || f.Details[0].Key != string(changesAddonTrustsCertificate) || f.Details[0].Params["setting"] != "upstream" {
		t.Fatalf("a trusted certificate replaced by a CA-issued one: %s", faultText(err))
	}
	// Without the manifest, a CA's delete is refused all the same.
	if _, err := prepareChanges(&s, c, "10", fixedTime); !strings.Contains(faultText(err), string(changesAddonStillUsing)) {
		t.Fatalf("delete a CA without the catalog: %s", faultText(err))
	}
	// A setting that is no certificate reference may hold any text, a CA's ID in its shape too.
	d0 := s.Config
	d0.Addons = []addonConfig{{ID: shipperID, Enabled: true, Settings: map[string]any{"destinations": []any{map[string]any{"name": "ca_6c1f5d0e-2b3a-4c5d-8e9f-0a1b2c3d4e50"}}}}}
	if errs := validatePKI(&d0); len(errs) > 0 {
		t.Fatalf("a name shaped like a CA ID: %+v", errs)
	}
	if errs := validateAddonTrustRefs(cat, &d0, nil); len(errs) > 0 {
		t.Fatalf("a name shaped like a CA ID: %+v", errs)
	}

	// A trusted certificate with its key unresolved does not block an apply; a keyed reference to it would.
	d := s.Config
	crt := "crt_6c1f5d0e-2b3a-4c5d-8e9f-0a1b2c3d4e5f"
	d.PKI.Certificates = []pkiCertificate{{identity: identity{ID: crt, Name: "web"}, KeyRef: secretReference{Secret: "pki_web", Unresolved: true}}}
	d.Addons = []addonConfig{{ID: shipperID, Enabled: true, Settings: map[string]any{"destinations": []any{map[string]any{"name": "a", "ca": crt}}}}}
	if err := checkResolvedReferences(&d, cat); err != nil {
		t.Fatalf("trusted certificate blocked an apply: %s", faultText(err))
	}
	if err := checkResolvedReferences(&d, nil); !strings.Contains(faultText(err), "/addons/0/settings") {
		t.Fatalf("without the manifest every certificate needs its key: %s", faultText(err))
	}
}

// shipperSecrets are the secrets the shipper's settings hold.
func shipperSecrets(d *declaration) []heldSecret {
	var out []heldSecret
	for _, h := range heldSecrets(d) {
		if h.key.Collection == "addons" {
			out = append(out, h)
		}
	}
	return out
}
