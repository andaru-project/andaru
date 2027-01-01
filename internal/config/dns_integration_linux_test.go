//go:build integration

package config

import (
	"encoding/json"
	"testing"

	"github.com/andaru-project/andaru/internal/authz"
)

// The DNS service's certificate reaches an apply with its key, and the certificate sync, while encrypted DNS is on. A save
// needs no port for DNS over HTTPS.
func TestEncryptedDNSCertificate(t *testing.T) {
	ctx := t.Context()
	store := openAddonTestStore(t)
	actor := authz.Actor{Kind: "system", ID: "root"}
	leaf := selfSignedLeaf(t)
	res, err := store.Save(ctx, actor, Changes{Operations: []Operation{{Op: "create", Collection: "pki.certificates", LocalID: "crt",
		Value: pkiBody(t, "dns", leaf, map[string]any{"sans": leaf.Info.SANs, "keyAlgorithm": "ecdsa-p256", "keyRef": keyWrite("pki_dns", leaf.KeyPEM)})}}})
	if err != nil {
		t.Fatalf("create certificate: %s", faultText(err))
	}
	crt := res.Created["crt"]
	version := Version("0")
	for _, on := range []string{"true", "false"} {
		res, err = store.Save(ctx, actor, Changes{Operations: []Operation{{Op: "replace", Collection: "dns", ExpectedVersion: &version,
			Value: json.RawMessage(`{"mode":"recursive","segments":[],"encrypted":{"dot":false,"doh":` + on + `,"doq":false,"name":"client.example.com","certificate":"` + crt + `"}}`)}}})
		if err != nil {
			t.Fatalf("save: %s", faultText(err))
		}
		version = res.SavedVersion
		in, err := store.ApplyInput(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		if got := string(in.CertificateKeys[crt]); (got == string(leaf.KeyPEM)) != (on == "true") {
			t.Errorf("on %s: the apply has the key %q", on, got)
		}
		consumers, _, err := store.CertificateBindings(ctx, res.SavedVersion)
		if err != nil {
			t.Fatal(err)
		}
		if on == "true" && (len(consumers) != 1 || consumers[0] != (CertificateConsumer{Kind: "dns", CertificateID: crt, Name: "client.example.com"})) || on == "false" && len(consumers) != 0 {
			t.Errorf("on %s: consumers %+v", on, consumers)
		}
	}
}
