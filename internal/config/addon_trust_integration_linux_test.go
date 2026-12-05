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

// An apply is given the key of a certificate an add-on names with its key, never of one it only trusts.
func TestApplyInputLeavesTrustedKeys(t *testing.T) {
	ctx := t.Context()
	store := openAddonTestStore(t)
	store.SetCatalog(addon.NewCatalogSource(shipperCatalog(t)))
	actor := authz.Actor{Kind: "system", ID: "root"}
	ca, err := pki.NewCA(pki.CARequest{CommonName: "Andaru CA", KeyAlgorithm: "ecdsa-p256", ValidDays: 365}, nil)
	if err != nil {
		t.Fatal(err)
	}
	issuer, _ := pki.ParseIssuer(ca.CertPEM, ca.KeyPEM)
	leaf, err := pki.NewLeaf(pki.LeafRequest{CommonName: "client.example.com", Usage: "client", KeyAlgorithm: "ecdsa-p256", ValidDays: 30}, issuer)
	if err != nil {
		t.Fatal(err)
	}
	res, err := store.Save(ctx, actor, Changes{Operations: []Operation{{Op: "create", Collection: "pki.certificates", LocalID: "crt",
		Value: pkiBody(t, "client", leaf, map[string]any{"sans": leaf.Info.SANs, "keyAlgorithm": "ecdsa-p256", "keyRef": keyWrite("pki_client", leaf.KeyPEM)})}}})
	if err != nil {
		t.Fatalf("create certificate: %s", faultText(err))
	}
	crt := res.Created["crt"]
	var written *Version
	keys := func(row string) map[string]string {
		t.Helper()
		op := Operation{Op: "create", Collection: "addons"}
		if written != nil {
			op = Operation{Op: "replace", Collection: "addons", ID: shipperID, ExpectedVersion: written}
		}
		op.Value = json.RawMessage(`{"id":"` + shipperID + `","enabled":true,"settings":{"destinations":[` + row + `]}}`)
		saved, err := store.Save(ctx, actor, Changes{Operations: []Operation{op}})
		if err != nil {
			t.Fatalf("save %s: %s", row, faultText(err))
		}
		written = &saved.SavedVersion
		in, err := store.ApplyInput(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		return in.CertificateKeys
	}
	if got := keys(`{"name":"a","ca":"` + crt + `"}`); got[crt] != "" {
		t.Fatal("a key only trusted reached the apply")
	}
	if got := keys(`{"name":"a","ca":"` + crt + `","client":"` + crt + `"}`); got[crt] != string(leaf.KeyPEM) {
		t.Fatalf("a keyed certificate's key missing: %v", got)
	}
}
