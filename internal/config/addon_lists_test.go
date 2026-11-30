package config

import (
	"reflect"
	"testing"
)

// Certificates and zones a settings list's rows name count as the add-on's references, as top-level ones do.
func TestAddonListReferences(t *testing.T) {
	const (
		crtA = "crt_6c1f5d0e-2b3a-4c5d-8e9f-0a1b2c3d4e5a"
		crtB = "crt_6c1f5d0e-2b3a-4c5d-8e9f-0a1b2c3d4e5b"
		crtC = "crt_6c1f5d0e-2b3a-4c5d-8e9f-0a1b2c3d4e5c"
		zone = "zon_6c1f5d0e-2b3a-4c5d-8e9f-0a1b2c3d4e5f"
	)
	settings := func() map[string]any {
		return map[string]any{
			"tls": crtA,
			"frontends": []any{map[string]any{"name": "www", "certificate": crtB, "zone": zone,
				"servers": []any{map[string]any{"ca": crtA}}}},
			"names": []any{crtC}, // a string-list holds no certificate reference
		}
	}
	a := addonConfig{ID: "org.andaru.haproxy", Enabled: true, Settings: settings()}
	if got := addonCertificateRefs(&a); !reflect.DeepEqual(got, []string{crtA, crtB}) {
		t.Fatalf("refs = %v", got)
	}

	// cert-sync renews each certificate a row names, under the setting that holds it.
	want := []CertificateConsumer{
		{Kind: "addon", AddonID: a.ID, Setting: "frontends", CertificateID: crtB},
		{Kind: "addon", AddonID: a.ID, Setting: "frontends", CertificateID: crtA},
		{Kind: "addon", AddonID: a.ID, Setting: "tls", CertificateID: crtA},
	}
	if got := addonCertificateConsumers(&a); !reflect.DeepEqual(got, want) {
		t.Fatalf("consumers = %+v", got)
	}

	d := &declaration{Addons: []addonConfig{a}}
	var paths []string
	for _, fe := range validatePKI(d) {
		paths = append(paths, fe.Path)
	}
	if want := []string{"/addons/0/settings/frontends/0/certificate", "/addons/0/settings/frontends/0/servers/0/ca", "/addons/0/settings/tls"}; !reflect.DeepEqual(paths, want) {
		t.Fatalf("PKI errors at %v, want %v", paths, want)
	}

	paths = nil
	for _, fe := range validateAddons(d) {
		paths = append(paths, fe.Path)
	}
	if want := []string{"/addons/0/settings/frontends/0/zone"}; !reflect.DeepEqual(paths, want) {
		t.Fatalf("zone errors at %v, want %v", paths, want)
	}

	// A recovery copy holds no certificate: each reference goes, in rows too.
	s := settings()
	if !stripAddonCertificates(s) {
		t.Fatal("nothing stripped")
	}
	want2 := map[string]any{
		"frontends": []any{map[string]any{"name": "www", "zone": zone, "servers": []any{map[string]any{}}}},
		"names":     []any{crtC},
	}
	if !reflect.DeepEqual(s, want2) {
		t.Fatalf("stripped = %#v", s)
	}
}
