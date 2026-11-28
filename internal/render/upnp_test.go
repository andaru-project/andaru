package render

import (
	"strings"
	"testing"
)

func withUPnP(d map[string]any) {
	d["upnp"] = map[string]any{"enabled": true, "externalSegment": "seg_00000001-0000-4000-8000-000000000001",
		"listenSegments": []any{"seg_00000002-0000-4000-8000-000000000002"}, "upnp": true, "natpmp": true,
		"acl": []any{map[string]any{"action": "allow", "address": "192.0.2.0/24", "ports": "1024-65535"}}}
}

func upnpConf(t *testing.T, r Result) string {
	t.Helper()
	for _, f := range r.Files {
		if f.Path == UPnPConf {
			return f.Content
		}
	}
	t.Fatalf("no %s: %s", UPnPConf, golden(r))
	return ""
}

// The firewall's own listeners on the uplink are denied to mappings: WireGuard's ports, and IPsec's NAT-T.
func TestUPnPDeniesFirewallListeners(t *testing.T) {
	conf := upnpConf(t, render(t, change(t, fixture(t, "wireguard"), withUPnP)))
	for _, port := range []string{"51820", "51821", "51822"} {
		if !strings.Contains(conf, "deny "+port+" 0.0.0.0/0 0-65535\n") {
			t.Errorf("WireGuard port %s not denied:\n%s", port, conf)
		}
	}
	if strings.Contains(conf, "deny 51823 ") {
		t.Error("a disabled WireGuard interface's port was denied")
	}
	r := render(t, change(t, fixture(t, "ipsec"), withUPnP))
	if conf := upnpConf(t, r); !strings.Contains(conf, "deny 4500 0.0.0.0/0 0-65535\n") {
		t.Errorf("NAT-T not denied:\n%s", conf)
	}
	// Decrypted policy-based traffic keeps the uplink as its interface; it is never handed to a mapping.
	f, _ := nftFile(t, r)
	if !strings.Contains(f.Content, `meta mark & 0x10000000 == 0 iifname "ens18" meta nfproto ipv4 fib daddr . iif type local meta mark set meta mark | 0x40000000`) {
		t.Errorf("the mark does not skip policy-based IPsec traffic:\n%s", f.Content)
	}
}

func TestUPnPNeedsManagement(t *testing.T) {
	r := render(t, change(t, fixture(t, "wireguard"), func(d map[string]any) {
		withUPnP(d)
		d["vpn"] = map[string]any{}
		delete(d, "management")
	}))
	if r.Realizable || !strings.Contains(golden(r), `MANAGEMENT_REQUIRED "/management" UPnP and NAT-PMP`) {
		t.Fatalf("rendered without a packet filter: %s", golden(r))
	}
}
