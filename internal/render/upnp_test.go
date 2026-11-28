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
	// A port a policy-based connection's zone opens on the firewall too: its traffic is decrypted on the uplink, and a
	// mapping would translate it before the input chain. One a route-based connection's zone opens is not.
	r := render(t, change(t, fixture(t, "ipsec"), func(d map[string]any) {
		withUPnP(d)
		rules := d["rules"].([]any)
		rules[2].(map[string]any)["ports"] = []any{"tcp/8443"}
		vpn := map[string]any{}
		for k, v := range rules[2].(map[string]any) {
			vpn[k] = v
		}
		vpn["id"], vpn["name"], vpn["ports"] = "rul_00000009-0000-4000-8000-000000000009", "vpn web", []any{"tcp/9443"}
		vpn["from"] = map[string]any{"zones": []any{"zon_00000003-0000-4000-8000-000000000003"}, "addresses": []any{}}
		d["rules"] = append(rules, vpn)
	}))
	if conf := upnpConf(t, r); !strings.Contains(conf, "deny 4500 0.0.0.0/0 0-65535\n") || !strings.Contains(conf, "deny 8443 ") || strings.Contains(conf, "deny 9443 ") {
		t.Errorf("NAT-T or the IPsec zones' ports:\n%s", conf)
	}
	// An enabled OpenVPN server's port too; a client's and a disabled server's are not.
	conf = upnpConf(t, render(t, change(t, fixture(t, "openvpn"), withUPnP)))
	if !strings.Contains(conf, "deny 1194 0.0.0.0/0 0-65535\n") || strings.Contains(conf, "deny 443 ") || strings.Contains(conf, "deny 1195 ") {
		t.Errorf("OpenVPN ports:\n%s", conf)
	}
	// Decrypted policy-based traffic keeps the uplink as its interface; it is never handed to a mapping.
	f, _ := nftFile(t, r)
	if !strings.Contains(f.Content, `meta mark & 0x10000000 == 0 iifname "ens18" meta nfproto ipv4 fib daddr . iif type local ct mark set ct mark | 0x08000000`) {
		t.Errorf("the mark does not skip policy-based IPsec traffic:\n%s", f.Content)
	}
}

// A listen segment's new address changes the file, which restarts miniupnpd: it reads the address only as it starts.
func TestUPnPNamesListenAddresses(t *testing.T) {
	conf := upnpConf(t, render(t, change(t, fixture(t, "wireguard"), func(d map[string]any) {
		withUPnP(d)
		d["segments"].([]any)[1].(map[string]any)["addressing"].(map[string]any)["ipv4"] = map[string]any{"mode": "static", "addresses": []any{"10.0.2.1/24"}}
	})))
	if !strings.Contains(conf, " serves 10.0.2.1/24\n") {
		t.Fatalf("no listen address:\n%s", conf)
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

// A static uplink with a public address beside a private one names it: miniupnpd would take the first.
func TestUPnPPublicAddressOfAStaticUplink(t *testing.T) {
	conf := upnpConf(t, render(t, change(t, fixture(t, "wireguard"), func(d map[string]any) {
		withUPnP(d)
		d["segments"].([]any)[0].(map[string]any)["addressing"].(map[string]any)["ipv4"] = map[string]any{"mode": "static", "addresses": []any{"192.168.100.2/24", "81.2.69.2/29"}, "gateway": "81.2.69.1"}
	})))
	if !strings.Contains(conf, "ext_ip=81.2.69.2\n") {
		t.Fatalf("no ext_ip:\n%s", conf)
	}
}

// A rule opening every port from any network takes every port, sources named or not: the render says why nothing
// maps. One narrowed to an inside zone takes none.
func TestUPnPRuleTakingEveryPort(t *testing.T) {
	rule := func(zones, addresses []any) func(map[string]any) {
		return func(d map[string]any) {
			withUPnP(d)
			d["rules"] = []any{map[string]any{"id": "rul_00000009-0000-4000-8000-000000000009", "name": "all", "enabled": true, "action": "accept",
				"from": map[string]any{"zones": zones, "addresses": addresses}, "to": map[string]any{"zones": []any{"zon_firewall"}, "addresses": []any{}}, "ports": []any{}, "log": false}}
		}
	}
	for _, addresses := range [][]any{{}, {"203.0.113.7/32"}} {
		r := render(t, change(t, fixture(t, "wireguard"), rule([]any{}, addresses)))
		if !strings.Contains(upnpConf(t, r), "deny 1-65535 ") || !strings.Contains(golden(r), "UPNP_NO_PORTS") {
			t.Fatalf("%v: %s", addresses, golden(r))
		}
	}
	r := render(t, change(t, fixture(t, "wireguard"), rule([]any{"zon_00000002-0000-4000-8000-000000000002"}, []any{"192.0.2.0/24"})))
	if strings.Contains(upnpConf(t, r), "deny 1-65535 ") || strings.Contains(golden(r), "UPNP_NO_PORTS") {
		t.Fatalf("%s", golden(r))
	}
}
