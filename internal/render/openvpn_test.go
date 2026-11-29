package render

import (
	"strings"
	"testing"
)

// Secrets are only in Real: keys, tls-crypt keys and passwords are redacted in the preview and reach no other file.
func TestOpenVPNSecretsRedacted(t *testing.T) {
	in := fixture(t, "openvpn")
	result := render(t, in)
	for _, f := range result.Files {
		if strings.Contains(f.Content, in.Secrets["OVPN_HQ"]) || strings.Contains(f.Content, "PRIVATE KEY") || strings.Contains(f.Content, "Static key") {
			t.Fatalf("%s shows a secret:\n%s", f.Path, f.Content)
		}
	}
	for _, path := range []string{"/run/andaru-openvpn/ovpn0/cert.key", "/run/andaru-openvpn/ovpn0/tls-crypt.key", "/run/andaru-openvpn/ovpn1/auth.txt"} {
		if f := fileEnding(t, result, path); !f.Secret || f.Mode != "0400" || strings.Contains(f.Real(), redacted) {
			t.Fatalf("%s: %+v", path, f)
		}
	}
	if auth := fileEnding(t, result, "/run/andaru-openvpn/ovpn1/auth.txt"); auth.Real() != "branch\nhq-pw\n" {
		t.Fatalf("auth.txt: %q", auth.Real())
	}
	if hasFile(result, "andaru-openvpn-ovpn2.service") || hasFile(result, "/run/andaru-openvpn/ovpn2/openvpn.conf") || strings.Contains(golden(result), "1195") {
		t.Fatal("a disabled instance rendered")
	}
}

func TestOpenVPNFindings(t *testing.T) {
	missing := fixture(t, "openvpn")
	delete(missing.Secrets, "OVPN_HQ")
	delete(missing.Secrets, "pki_tck_1")
	missing.CertificateKeys = nil
	r := render(t, missing)
	for _, path := range []string{"/vpn/openvpn/0/certId", "/vpn/openvpn/0/tlsCryptKeyId", "/vpn/openvpn/1/passwordRef"} {
		if r.Realizable || !hasFinding(r, "error", "SECRET_UNAVAILABLE", path) {
			t.Fatalf("missing %s: %+v", path, r.Findings)
		}
	}
	taken := fixture(t, "openvpn")
	taken.Links = append(taken.Links, links(observed{Name: "ovpn0", Kind: "dummy"})...)
	r = render(t, taken)
	if r.Realizable || !hasFinding(r, "error", "NAME_COLLISION", "/vpn/openvpn/0/ifname") || hasFile(r, "andaru-openvpn-ovpn0.service") {
		t.Fatalf("name taken: %+v", r.Findings)
	}
	if nft := fileEnding(t, r, nftPath).Content; strings.Contains(nft, `"ovpn0"`) || strings.Contains(nft, "dport 1194") {
		t.Fatal("an instance whose interface is taken is in the filter")
	}
	// OpenVPN's own interface, a tun device or with DCO an ovpn one, is not a collision.
	for _, kind := range []string{"tun", "ovpn"} {
		own := fixture(t, "openvpn")
		own.Links = append(own.Links, links(observed{Name: "ovpn0", Kind: kind})...)
		if r := render(t, own); !r.Realizable {
			t.Fatalf("own %s interface: %+v", kind, r.Findings)
		}
	}
	unfiltered := change(t, fixture(t, "openvpn"), func(d map[string]any) { delete(d, "management"); d["nat"] = map[string]any{}; d["rules"] = []any{} })
	if r := render(t, unfiltered); r.Realizable || !hasFinding(r, "error", "MANAGEMENT_REQUIRED", "/management") {
		t.Fatalf("without the filter: %+v", r.Findings)
	}
}

func TestOpenVPNListeners(t *testing.T) {
	r := render(t, change(t, fixture(t, "openvpn"), func(d map[string]any) {
		server := d["vpn"].(map[string]any)["openvpn"].([]any)[0].(map[string]any)
		server["allowListenSegments"] = []any{"seg_00000002-0000-4000-8000-000000000002"}
		client := d["vpn"].(map[string]any)["openvpn"].([]any)[1].(map[string]any)
		client["uplinkNat"] = false
	}))
	nft := fileEnding(t, r, nftPath).Content
	if !strings.Contains(nft, `iifname { "ens19" } udp dport 1194 accept`) || strings.Contains(nft, "@uplinks udp dport 1194") {
		t.Fatalf("listen segments:\n%s", nft)
	}
	if strings.Contains(nft, `elements = { "ens18", "ovpn1" }`) {
		t.Fatal("a client without uplinkNat is an uplink")
	}
	closed := render(t, change(t, fixture(t, "openvpn"), func(d map[string]any) {
		d["vpn"].(map[string]any)["openvpn"].([]any)[0].(map[string]any)["allowListenPort"] = false
	}))
	if strings.Contains(fileEnding(t, closed, nftPath).Content, "dport 1194") {
		t.Fatal("allowListenPort false opens the port")
	}
}
