package render

import (
	"strings"
	"testing"
)

func lanAddressing(ipv4, ipv6 map[string]any) func(d map[string]any) {
	return func(d map[string]any) {
		lan := d["segments"].([]any)[1].(map[string]any)
		lan["addressing"] = map[string]any{"ipv4": ipv4, "ipv6": ipv6}
	}
}

// The web interface listens on each static IPv4 management address, with an origin for each, and the filter opens its
// port there with SSH's.
func TestWebListensOnTheManagementAddresses(t *testing.T) {
	r := render(t, change(t, fixture(t, "filter-two-zones"), lanAddressing(
		map[string]any{"mode": "static", "addresses": []any{"192.0.2.1/24"}},
		map[string]any{"mode": "none"})))
	conf := metricsFile(t, r, WebConf)
	want := "ANDARU_WEB_ARGS=--listen 192.0.2.1:8443 --origin https://192.0.2.1:8443\n" +
		"ANDARU_WEB_TLS_CERT=/etc/andaru/tls/web.crt\nANDARU_WEB_TLS_KEY=/etc/andaru/tls/web.key\n"
	if !strings.HasSuffix(conf.Content, want) || conf.Mode != "0644" {
		t.Fatalf("web.conf %+v", conf)
	}
	engine := metricsFile(t, r, EngineWebConf)
	if !strings.HasSuffix(engine.Content, "ANDARU_ENGINE_WEB_ARGS=--web-socket /run/andaru-web/engine.sock --web-origin https://192.0.2.1:8443\n") {
		t.Fatalf("engine-web.conf %s", engine.Content)
	}
	if f, _ := nftFile(t, r); !strings.Contains(f.Content, `iifname "ens19" tcp dport { 22, 8443 } accept`) {
		t.Fatalf("no web rule:\n%s", f.Content)
	}
}

// A management segment with no static address has nowhere to listen: no web interface, and SSH's port alone.
func TestWebNeedsAStaticManagementAddress(t *testing.T) {
	r := render(t, change(t, fixture(t, "filter-two-zones"), lanAddressing(map[string]any{"mode": "dhcp"}, map[string]any{"mode": "none"})))
	if strings.Contains(golden(r), "/run/andaru-web/") {
		t.Fatalf("web files without an address:\n%s", golden(r))
	}
	if f, _ := nftFile(t, r); !strings.Contains(f.Content, `iifname "ens19" tcp dport 22 accept`) || strings.Contains(f.Content, "8443") {
		t.Fatalf("filter:\n%s", f.Content)
	}
}

// IPv6 on management: the web interface keeps to the static IPv4 address, and the filter admits management over IPv6
// as allowed sources say, as for IPv4.
func TestManagementWithIPv6(t *testing.T) {
	v6 := lanAddressing(map[string]any{"mode": "static", "addresses": []any{"192.0.2.1/24"}},
		map[string]any{"mode": "static", "addresses": []any{"2001:db8:1::1/64"}})
	r := render(t, change(t, fixture(t, "filter-two-zones"), v6))
	if conf := metricsFile(t, r, WebConf); !strings.Contains(conf.Content, "ANDARU_WEB_ARGS=--listen 192.0.2.1:8443 --origin https://192.0.2.1:8443\n") {
		t.Fatalf("web.conf %s", conf.Content)
	}
	// Without allowed sources, every host there may manage, over either family.
	if f, _ := nftFile(t, r); !strings.Contains(f.Content, `iifname "ens19" tcp dport { 22, 8443 } accept`) || strings.Contains(f.Content, "mgmt_6") {
		t.Fatalf("filter:\n%s", f.Content)
	}
	for name, tc := range map[string]struct {
		sources []any
		want    []string
	}{
		// An IPv4 source alone keeps every IPv6 host off.
		"IPv4 only": {[]any{"192.0.2.10"}, []string{
			`iifname "ens19" ip saddr @mgmt_4 tcp dport { 22, 8443 } accept`,
			`ip saddr != @mgmt_4 tcp dport 22 drop`,
			`ip saddr != @mgmt_4 ip daddr { 192.0.2.1 } tcp dport 8443 drop`,
			`meta nfproto ipv6 tcp dport 22 drop`,
		}},
		"both families": {[]any{"192.0.2.10", "2001:db8:1::10"}, []string{
			"set mgmt_6 { type ipv6_addr; flags interval; auto-merge; elements = { 2001:db8:1::10 }; }",
			`iifname "ens19" ip saddr @mgmt_4 tcp dport { 22, 8443 } accept`,
			`iifname "ens19" ip6 saddr @mgmt_6 tcp dport { 22, 8443 } accept`,
			`ip saddr != @mgmt_4 tcp dport 22 drop`,
			`ip saddr != @mgmt_4 ip daddr { 192.0.2.1 } tcp dport 8443 drop`,
			`ip6 saddr != @mgmt_6 tcp dport 22 drop`,
		}},
	} {
		t.Run(name, func(t *testing.T) {
			f, _ := nftFile(t, render(t, change(t, fixture(t, "filter-two-zones"), func(d map[string]any) {
				v6(d)
				d["management"].(map[string]any)["allowedSources"] = tc.sources
			})))
			for _, line := range tc.want {
				// Whole lines: a drop on every interface must not pass as one on the management interface alone.
				if !strings.Contains(f.Content, "\t"+line+"\n") {
					t.Fatalf("missing %q:\n%s", line, f.Content)
				}
			}
			if name == "IPv4 only" && strings.Contains(f.Content, "mgmt_6") {
				t.Fatalf("an IPv6 set without an IPv6 source:\n%s", f.Content)
			}
		})
	}
}
