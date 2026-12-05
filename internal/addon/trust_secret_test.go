package addon

import (
	"maps"
	"strings"
	"testing"
)

const (
	trustCA   = "ca_6c1f5d0e-2b3a-4c5d-8e9f-0a1b2c3d4e5f"
	trustCert = "crt_6c1f5d0e-2b3a-4c5d-8e9f-0a1b2c3d4e5f"
)

// trustManifest is listsManifest with a trust reference at the top level and, in the frontends' rows, a trust
// reference and a secret.
func trustManifest(t *testing.T, mutate ...string) (*Manifest, error) {
	t.Helper()
	raw := strings.Replace(listsManifest, `{ "name": "certificate", "type": "certificate-reference", "title": "Certificate" },`,
		`{ "name": "certificate", "type": "certificate-reference", "title": "Certificate" },
        { "name": "ca", "type": "certificate-reference", "format": "trust", "title": "CA" },
        { "name": "password", "type": "secret-reference", "title": "Password" },`, 1)
	raw = strings.Replace(raw, `{ "name": "globalExtra", "type": "text", "title": "Global lines" }`,
		`{ "name": "globalExtra", "type": "text", "title": "Global lines" },
    { "name": "upstream", "type": "certificate-reference", "format": "trust", "title": "Upstream CA",
      "binding": { "type": "certificate", "name": "upstream", "certEnv": "UPSTREAM_CA" } }`, 1)
	for i := 0; i+1 < len(mutate); i += 2 {
		next := strings.Replace(raw, mutate[i], mutate[i+1], 1)
		if next == raw {
			t.Fatalf("mutation %q did not apply", mutate[i])
		}
		raw = next
	}
	return ParseManifest([]byte(raw))
}

// A certificate-reference may be trusted only, at the top level or in a list's rows, and a secret-reference may sit
// in a list's rows.
func TestTrustAndListSecretManifest(t *testing.T) {
	m, err := trustManifest(t)
	if err != nil {
		t.Fatal(err)
	}
	if m.Properties[6].Format != "trust" || m.Properties[1].Items[3].Format != "trust" || m.Properties[1].Items[4].Type != "secret-reference" {
		t.Fatalf("properties %+v", m.Properties)
	}
	cases := []struct{ name, old, new, want string }{
		{"unknown certificate format", `"format": "trust", "title": "CA"`, `"format": "ca", "title": "CA"`, "/properties/1/items/3/format"},
		{"trust binding with a format", `"name": "upstream", "certEnv"`, `"name": "upstream", "format": "split", "certEnv"`, "/properties/6/binding/format"},
		{"trust binding with keyEnv", `"certEnv": "UPSTREAM_CA"`, `"keyEnv": "UPSTREAM_KEY"`, "/properties/6/binding/keyEnv"},
		{"trust binding with bundleEnv", `"certEnv": "UPSTREAM_CA"`, `"bundleEnv": "UPSTREAM_PEM"`, "/properties/6/binding/bundleEnv"},
		{"trust without binding", `,
      "binding": { "type": "certificate", "name": "upstream", "certEnv": "UPSTREAM_CA" }`, ``, "/properties/6/binding"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := trustManifest(t, tc.old, tc.new)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error %v, want path %s", err, tc.want)
			}
		})
	}
}

// A trust reference names a CA or a self-signed certificate; any other names a certificate. A row's secret is a reference.
func TestTrustAndListSecretSettings(t *testing.T) {
	m, err := trustManifest(t)
	if err != nil {
		t.Fatal(err)
	}
	row := map[string]any{"name": "web", "backend": "pool", "ca": trustCA, "password": map[string]any{"secret": "password_0a1b2c3d4e5f"}}
	settings := map[string]any{
		"backends":  []any{map[string]any{"name": "pool", "servers": []any{map[string]any{"name": "a"}}}},
		"frontends": []any{row},
		"upstream":  trustCert,
	}
	certs := map[string]bool{trustCA: true, trustCert: true}
	if _, errs := ValidateSettings(m, settings, nil, certs); len(errs) != 0 {
		t.Fatalf("errors %+v", errs)
	}
	refused := func(name string, mutate func(s, row map[string]any), want string) {
		t.Run(name, func(t *testing.T) {
			s, r := maps.Clone(settings), maps.Clone(row)
			s["frontends"] = []any{r}
			mutate(s, r)
			_, errs := ValidateSettings(m, s, nil, certs)
			if len(errs) == 0 || errs[0].Path != want {
				t.Fatalf("errors %+v, want %s", errs, want)
			}
		})
	}
	refused("CA in a keyed reference", func(_, r map[string]any) { r["certificate"] = trustCA }, "/frontends/0/certificate")
	refused("unknown CA", func(s, _ map[string]any) { s["upstream"] = "ca_6c1f5d0e-2b3a-4c5d-8e9f-0a1b2c3d4e50" }, "/upstream")
	refused("not an ID", func(_, r map[string]any) { r["ca"] = "zon_x" }, "/frontends/0/ca")
	refused("row secret not a reference", func(_, r map[string]any) { r["password"] = "plain" }, "/frontends/0/password")
	refused("row secret unknown field", func(_, r map[string]any) { r["password"] = map[string]any{"secret": "x", "set": "y"} }, "/frontends/0/password/set")

	// A certificate that is not its own root cannot be trusted: its chain gives a TLS client no root to stop at.
	notRoot := map[string]bool{trustCA: true, trustCert: false}
	_, errs := ValidateSettings(m, settings, nil, notRoot)
	if len(errs) != 1 || errs[0].Path != "/upstream" || errs[0].Key != string(settingsTrustCertificateNotRoot) {
		t.Fatalf("errors %+v, want the trusted certificate refused at /upstream", errs)
	}
	s, r := maps.Clone(settings), maps.Clone(row)
	r["certificate"], s["frontends"], s["upstream"] = trustCert, []any{r}, trustCA
	if _, errs := ValidateSettings(m, s, nil, notRoot); len(errs) != 0 {
		t.Fatalf("errors %+v, want a keyed reference to any certificate", errs)
	}

	refs := m.CertificateRefs(map[string]any{"upstream": trustCA, "frontends": []any{
		map[string]any{"ca": trustCA, "certificate": trustCert},
		map[string]any{"ca": trustCert},
	}})
	if len(refs) != 2 || refs[trustCA] || !refs[trustCert] {
		t.Fatalf("certificate refs %v, want the CA trusted only and the certificate keyed", refs)
	}
}
