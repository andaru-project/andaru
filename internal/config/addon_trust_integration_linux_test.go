//go:build integration

package config

import (
	"encoding/json"
	"testing"

	"github.com/andaru-project/andaru/internal/addon"
	"github.com/andaru-project/andaru/internal/authz"
	"github.com/andaru-project/andaru/internal/pki"
)

// cert-sync rewrites what an add-on trusts: a CA a trust reference names is a consumer, with the CA's certificate.
func TestCertificateBindingsTrustedCA(t *testing.T) {
	ctx := t.Context()
	store := openAddonTestStore(t)
	store.SetCatalog(addon.NewCatalogSource(shipperCatalog(t)))
	actor := authz.Actor{Kind: "system", ID: "root"}
	ca, err := pki.NewCA(pki.CARequest{CommonName: "Andaru CA", KeyAlgorithm: "ecdsa-p256", ValidDays: 365}, nil)
	if err != nil {
		t.Fatal(err)
	}
	res, err := store.Save(ctx, actor, Changes{Operations: []Operation{{Op: "create", Collection: "pki.cas", LocalID: "ca", Value: pkiBody(t, "root", ca, nil)}}})
	if err != nil {
		t.Fatalf("create CA: %s", faultText(err))
	}
	caID := res.Created["ca"]
	res, err = store.Save(ctx, actor, Changes{Operations: []Operation{{Op: "create", Collection: "addons",
		Value: json.RawMessage(`{"id":"` + shipperID + `","enabled":true,"settings":{"destinations":[{"name":"a","ca":"` + caID + `"}]}}`)}}})
	if err != nil {
		t.Fatalf("create add-on: %s", faultText(err))
	}
	consumers, material, err := store.CertificateBindings(ctx, Version(res.SavedVersion))
	if err != nil {
		t.Fatal(err)
	}
	if len(consumers) != 1 || consumers[0].Kind != "addon" || consumers[0].Setting != "destinations" || consumers[0].CertificateID != caID {
		t.Fatalf("consumers %+v", consumers)
	}
	if m := material[caID]; m.CertPEM != string(ca.CertPEM) || m.Key != "" {
		t.Fatalf("material %+v", m)
	}
}
