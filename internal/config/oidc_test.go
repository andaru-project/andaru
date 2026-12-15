package config

import (
	"bytes"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/andaru-project/andaru/internal/pki"
)

const oidcRole = "rol_00000000-0000-4000-8000-0000000000a1"

// oidcMap is a sign-in section with fields over it; a nil field is left out.
func oidcMap(fields map[string]any) map[string]any {
	m := map[string]any{
		"issuer": "https://auth.example.net/application/o/andaru/", "clientId": "andaru",
		"clientSecret": map[string]any{"secret": "oidc_client"},
		"roles":        []any{map[string]any{"group": "network-admins", "role": "administrator"}},
	}
	for k, v := range fields {
		if v == nil {
			delete(m, k)
		} else {
			m[k] = v
		}
	}
	return m
}

func oidcFixture(t *testing.T, fields map[string]any) map[string]any {
	t.Helper()
	d := fixtureMap(t)
	d["roles"] = []any{map[string]any{"id": oidcRole, "name": "Operator", "capabilities": []any{"status.read"}}}
	d["oidc"] = oidcMap(fields)
	return d
}

func TestOIDCAccepted(t *testing.T) {
	got := accepted(t, oidcFixture(t, nil)).OIDC
	if got == nil || got.Issuer != "https://auth.example.net/application/o/andaru/" || got.ClientSecret.Secret != "oidc_client" ||
		!slices.Equal(got.Scopes, []string{"openid", "profile", "groups"}) || got.GroupsClaim != "groups" {
		t.Fatalf("oidc %+v", got)
	}
	root := fixedCA(t, "Root", nil)
	got = accepted(t, oidcFixture(t, map[string]any{
		"issuer": "https://[2001:db8::1]:9443", "scopes": []any{"openid", "email"}, "groupsClaim": "https://example.com/groups",
		"roles": []any{
			map[string]any{"group": "Ops", "role": oidcRole}, map[string]any{"group": "ops", "role": oidcRole},
			map[string]any{"group": "ops", "role": "read-only"},
		},
		"caCertificate": string(root.CertPEM) + string(fixedCA(t, "Other", nil).CertPEM),
	})).OIDC
	if len(got.Roles) != 3 || got.Roles[0].Group != "Ops" || !slices.Equal(got.Scopes, []string{"openid", "email"}) {
		t.Fatalf("oidc %+v", got)
	}
	if d := accepted(t, fixtureMap(t)); d.OIDC != nil {
		t.Fatalf("absent by default, got %+v", d.OIDC)
	}
}

func TestOIDCValidation(t *testing.T) {
	ca := fixedCA(t, "Root", nil)
	issuer, err := pki.ParseIssuer(ca.CertPEM, ca.KeyPEM)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := pki.NewLeaf(pki.LeafRequest{CommonName: "auth.example.net", Usage: "server", KeyAlgorithm: "ecdsa-p256", ValidDays: 30}, issuer)
	if err != nil {
		t.Fatal(err)
	}
	pair := func(group, role string) map[string]any { return map[string]any{"group": group, "role": role} }
	var scopes, roles []any
	for i := range 65 {
		scopes, roles = append(scopes, fmt.Sprintf("s%d", i)), append(roles, pair(fmt.Sprintf("g%d", i), "read-only"))
	}
	for name, c := range map[string]struct {
		field string
		value any
		path  string
	}{
		"http issuer":               {"issuer", "http://auth.example.net", "/issuer"},
		"issuer without a host":     {"issuer", "https:///o/andaru", "/issuer"},
		"issuer with only a port":   {"issuer", "https://:443/", "/issuer"},
		"issuer with user info":     {"issuer", "https://user@auth.example.net", "/issuer"},
		"issuer with a query":       {"issuer", "https://auth.example.net/?a=b", "/issuer"},
		"issuer with empty query":   {"issuer", "https://auth.example.net/?", "/issuer"},
		"issuer with a fragment":    {"issuer", "https://auth.example.net/#a", "/issuer"},
		"issuer with empty one":     {"issuer", "https://auth.example.net/#", "/issuer"},
		"issuer with a space":       {"issuer", "https://auth.example.net/a b", "/issuer"},
		"issuer beyond ASCII":       {"issuer", "https://auth.example.net/é", "/issuer"},
		"issuer too long":           {"issuer", "https://auth.example.net/" + strings.Repeat("a", 512), "/issuer"},
		"no issuer":                 {"issuer", nil, ""},
		"empty client ID":           {"clientId", "", "/clientId"},
		"client ID too long":        {"clientId", strings.Repeat("a", 256), "/clientId"},
		"client ID beyond ASCII":    {"clientId", "é", "/clientId"},
		"no client secret":          {"clientSecret", nil, ""},
		"no scopes":                 {"scopes", []any{}, "/scopes"},
		"too many scopes":           {"scopes", append([]any{"openid"}, scopes[:16]...), "/scopes"},
		"scopes without openid":     {"scopes", []any{"profile"}, "/scopes"},
		"offline_access":            {"scopes", []any{"openid", "offline_access"}, "/scopes/1"},
		"a scope twice":             {"scopes", []any{"openid", "openid"}, "/scopes"},
		"a scope with a space":      {"scopes", []any{"openid", "a b"}, "/scopes/1"},
		"a scope with a quote":      {"scopes", []any{"openid", `a"b`}, "/scopes/1"},
		"empty groups claim":        {"groupsClaim", "", "/groupsClaim"},
		"groups claim too long":     {"groupsClaim", strings.Repeat("a", 129), "/groupsClaim"},
		"no roles":                  {"roles", []any{}, "/roles"},
		"too many roles":            {"roles", roles, "/roles"},
		"a pair twice":              {"roles", []any{pair("a", "read-only"), pair("a", "read-only")}, "/roles"},
		"an empty group":            {"roles", []any{pair("", "read-only")}, "/roles/0/group"},
		"an unknown role":           {"roles", []any{pair("a", "read-only"), pair("b", "rol_00000000-0000-4000-8000-0000000000ff")}, "/roles/1/role"},
		"a role by name":            {"roles", []any{pair("a", "Operator")}, "/roles/0/role"},
		"a certificate of no CA":    {"caCertificate", string(leaf.CertPEM), "/caCertificate"},
		"a CA beside a certificate": {"caCertificate", string(ca.CertPEM) + string(leaf.CertPEM), "/caCertificate"},
		"a private key":             {"caCertificate", string(ca.CertPEM) + string(ca.KeyPEM), "/caCertificate"},
		"no PEM":                    {"caCertificate", "certificate", "/caCertificate"},
		"CA certificates too long":  {"caCertificate", string(ca.CertPEM) + strings.Repeat("\n", 65536), "/caCertificate"},
		"an enabled switch":         {"enabled", true, "/enabled"},
	} {
		t.Run(name, func(t *testing.T) {
			path := "/oidc" + c.path
			if c.field == "enabled" {
				path = "/oidc/enabled"
			}
			refusedAt(t, oidcFixture(t, map[string]any{c.field: c.value}), path)
		})
	}
}

// The client secret is set, kept as {} and dropped with the section, and no view returns it.
func TestOIDCSecret(t *testing.T) {
	s := seededState(t)
	save := func(s savedState, op string, value map[string]any, next Version) (savedState, error) {
		t.Helper()
		v := versionOf(&s, listKey("oidc")).Version
		var raw []byte
		if value != nil {
			raw, _ = json.Marshal(value)
		}
		c, err := ObjectChange(op, "oidc", "oidc", &v, raw)
		if err != nil {
			t.Fatal(err)
		}
		p, err := prepareChanges(&s, c, next, fixedTime)
		return p.State, err
	}
	if _, err := save(s, "replace", oidcMap(map[string]any{"clientSecret": map[string]any{}}), "8"); !strings.Contains(faultText(err), "No secret is stored to keep") {
		t.Fatalf("keeping nothing: %s", faultText(err))
	}
	if _, err := save(s, "replace", oidcMap(map[string]any{"clientSecret": map[string]any{"secret": "oidc_client", "unresolved": true}}), "8"); !strings.Contains(faultText(err), "/clientSecret") {
		t.Fatalf("a new unresolved secret: %s", faultText(err))
	}
	s, err := save(s, "replace", oidcMap(map[string]any{"clientSecret": secretSet("oidc_client", "s3cret")}), "8")
	if err != nil {
		t.Fatalf("create: %s", faultText(err))
	}
	if e := s.Secrets.Scopes["core"]["oidc_client"]; e.Kind != "oidc" || e.Value != "s3cret" {
		t.Fatalf("secret %+v", e)
	}
	snap, err := publicSnapshot(s)
	if err != nil || bytes.Contains(snap.Value, []byte("s3cret")) || !bytes.Contains(snap.Value, []byte(`"clientSecret":{"secret":"oidc_client","isSet":true`)) {
		t.Fatalf("snapshot %s %v", snap.Value, err)
	}
	view, err := viewObject(s.Config.OIDC, "8", s.Secrets)
	if err != nil || bytes.Contains(view.Value, []byte("s3cret")) || !bytes.Contains(view.Value, []byte(`"isSet":true`)) {
		t.Fatalf("view %s %v", view.Value, err)
	}
	s, err = save(s, "replace", oidcMap(map[string]any{"clientId": "fw", "clientSecret": map[string]any{}}), "9")
	if err != nil || s.Config.OIDC.ClientID != "fw" || s.Secrets.Scopes["core"]["oidc_client"].Value != "s3cret" {
		t.Fatalf("keeping the secret: %s %+v", faultText(err), s.Config.OIDC)
	}
	s, err = save(s, "delete", nil, "10")
	if err != nil || s.Config.OIDC != nil {
		t.Fatalf("remove: %s %+v", faultText(err), s.Config.OIDC)
	}
	if _, ok := s.Secrets.Scopes["core"]["oidc_client"]; ok {
		t.Fatal("the secret outlived the section")
	}
}

// A role created in the same save can be mapped, and a mapped role cannot be deleted until the mapping lets it go.
func TestOIDCMappedRoleStays(t *testing.T) {
	s := seededState(t)
	op := func(v any) Changes {
		t.Helper()
		raw, _ := json.Marshal(map[string]any{"operations": []any{v}})
		c, err := DecodeChanges(raw)
		if err != nil {
			t.Fatal(faultText(err))
		}
		return c
	}
	both := op(map[string]any{"op": "create", "collection": "roles", "localId": "ops", "value": map[string]any{"name": "Operator", "capabilities": []any{"status.read"}}})
	both.Operations = append(both.Operations, op(map[string]any{"op": "replace", "collection": "oidc", "expectedVersion": "0",
		"value": oidcMap(map[string]any{"clientSecret": secretSet("oidc_client", "s3cret"), "roles": []any{map[string]any{"group": "ops", "role": "@ops"}}})}).Operations...)
	s = mustSave(t, s, both, "8")
	role := s.Config.Roles[0].ID
	if s.Config.OIDC.Roles[0].Role != role {
		t.Fatalf("mapped %+v, created %s", s.Config.OIDC.Roles, role)
	}
	remove, err := ObjectChange("delete", "roles", role, new(Version("8")), nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = prepareChanges(&s, remove, "9", fixedTime); !strings.Contains(faultText(err), string(changesObjectStillReferenced)) {
		t.Fatalf("deleting a mapped role: %s", faultText(err))
	}
	s = mustSave(t, s, op(map[string]any{"op": "delete", "collection": "oidc", "expectedVersion": "8"}), "9")
	mustSave(t, s, remove, "10")
}

// The section takes effect when saved: it never makes the head differ from what was applied.
func TestOIDCIsNotRealized(t *testing.T) {
	raw, _ := json.Marshal(map[string]any{"oidc": oidcMap(nil), "links": []any{}})
	if bytes.Contains(realized(raw), []byte("oidc")) {
		t.Fatal("oidc is realized")
	}
}

// A sign-in reads the settings with the secret's value, and tells them from any others by their digest.
func TestOIDCProvider(t *testing.T) {
	s := seededState(t)
	if p, err := providerOf(s); p != nil || err != nil {
		t.Fatalf("without the section: %+v %v", p, err)
	}
	save := func(fields map[string]any, next Version) *Provider {
		t.Helper()
		raw, _ := json.Marshal(oidcMap(fields))
		v := versionOf(&s, listKey("oidc")).Version
		c, err := ObjectChange("replace", "oidc", "oidc", &v, raw)
		if err != nil {
			t.Fatal(err)
		}
		s = mustSave(t, s, c, next)
		p, err := providerOf(s)
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	pair := func(group, role string) map[string]any { return map[string]any{"group": group, "role": role} }
	roles := []any{pair("ops", "read-only"), pair("admins", "administrator"), pair("Ops", "administrator"), pair("all", "read-only")}
	first := save(map[string]any{"clientSecret": secretSet("oidc_client", "s3cret"), "roles": roles}, "8")
	if string(first.ClientSecret) != "s3cret" || first.ClientID != "andaru" || first.GroupsClaim != "groups" || !slices.Contains(first.Scopes, "openid") {
		t.Fatalf("provider %+v", first)
	}
	for _, c := range []struct{ groups, want []string }{
		{nil, nil}, {[]string{"OPS", ""}, nil}, {[]string{"all", "ops"}, []string{"read-only"}}, {[]string{"ops", "Ops"}, []string{"read-only", "administrator"}},
	} {
		if got := first.Roles(c.groups); !slices.Equal(got, c.want) {
			t.Errorf("groups %q map to %q, want %q", c.groups, got, c.want)
		}
	}
	if again, err := providerOf(s); err != nil || again.Digest != first.Digest {
		t.Fatal("the same settings have two digests")
	}
	if other := save(map[string]any{"clientSecret": map[string]any{}, "roles": roles[:3]}, "9"); other.Digest == first.Digest {
		t.Fatal("another mapping has the same digest")
	}
	// A restore that left the secret unresolved keeps a local one of that name, which is not this provider's.
	s.Config.OIDC.ClientSecret.Unresolved = true
	if restored, err := providerOf(s); err != nil || restored.ClientSecret != "" {
		t.Fatalf("an unresolved secret has a value (%v)", err)
	}
}
