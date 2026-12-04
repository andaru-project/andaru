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

// The web interface listens on each static management address, with an origin for each, and the filter opens its
// port there with SSH's.
func TestWebListensOnTheManagementAddresses(t *testing.T) {
	r := render(t, change(t, fixture(t, "filter-two-zones"), lanAddressing(
		map[string]any{"mode": "static", "addresses": []any{"192.0.2.1/24"}},
		map[string]any{"mode": "static", "addresses": []any{"fd00::1/64"}, "ra": map[string]any{"mode": "router"}})))
	conf := metricsFile(t, r, WebConf)
	want := "ANDARU_WEB_ARGS=--listen 192.0.2.1:8443 --listen [fd00::1]:8443 --origin https://192.0.2.1:8443 --origin https://[fd00::1]:8443\n" +
		"ANDARU_WEB_TLS_CERT=/etc/andaru/tls/web.crt\nANDARU_WEB_TLS_KEY=/etc/andaru/tls/web.key\n"
	if !strings.HasSuffix(conf.Content, want) || conf.Mode != "0644" {
		t.Fatalf("web.conf %+v", conf)
	}
	engine := metricsFile(t, r, EngineWebConf)
	if !strings.HasSuffix(engine.Content, "ANDARU_ENGINE_WEB_ARGS=--web-socket /run/andaru-web/engine.sock --web-origin https://192.0.2.1:8443 --web-origin https://[fd00::1]:8443\n") {
		t.Fatalf("engine-web.conf %s", engine.Content)
	}
	if f, _ := nftFile(t, r); !strings.Contains(f.Content, `iifname "ens19" tcp dport { 22, 8443 } accept`) {
		t.Fatalf("no web rule:\n%s", f.Content)
	}
}

// A dynamically addressed management segment names its interface for realize to follow, and opens the web port; with
// no static address the engine gets no web socket until realize finds one.
func TestWebFollowsADynamicManagementSegment(t *testing.T) {
	r := render(t, change(t, fixture(t, "filter-two-zones"), lanAddressing(map[string]any{"mode": "dhcp"}, map[string]any{"mode": "none"})))
	if conf := metricsFile(t, r, WebConf); !strings.Contains(conf.Content, "\nANDARU_WEB_ARGS=\nANDARU_WEB_INTERFACE=ens19\n") {
		t.Fatalf("web.conf %s", conf.Content)
	}
	if engine := metricsFile(t, r, EngineWebConf); !strings.HasSuffix(engine.Content, "\nANDARU_ENGINE_WEB_ARGS=\n") {
		t.Fatalf("engine-web.conf %s", engine.Content)
	}
	if f, _ := nftFile(t, r); !strings.Contains(f.Content, `iifname "ens19" tcp dport { 22, 8443 } accept`) {
		t.Fatalf("filter:\n%s", f.Content)
	}
	// DHCPv6 alone is followed as well.
	r = render(t, change(t, fixture(t, "filter-two-zones"), lanAddressing(map[string]any{"mode": "none"}, map[string]any{"mode": "dhcp6"})))
	if conf := metricsFile(t, r, WebConf); !strings.Contains(conf.Content, "ANDARU_WEB_INTERFACE=ens19\n") {
		t.Fatalf("web.conf %s", conf.Content)
	}
	// A static IPv4 address beside SLAAC: listened on from the start, and the interface followed for the rest.
	r = render(t, change(t, fixture(t, "filter-two-zones"), lanAddressing(
		map[string]any{"mode": "static", "addresses": []any{"192.0.2.1/24"}}, map[string]any{"mode": "slaac"})))
	if conf := metricsFile(t, r, WebConf); !strings.Contains(conf.Content, "ANDARU_WEB_ARGS=--listen 192.0.2.1:8443 --origin https://192.0.2.1:8443\nANDARU_WEB_INTERFACE=ens19\n") {
		t.Fatalf("web.conf %s", conf.Content)
	}
}

// An IPv6 link-local management address cannot be bound without its zone, nor named by a browser: the web interface
// leaves it out and listens on the others, an IPv4 link-local one included.
func TestWebSkipsLinkLocal(t *testing.T) {
	r := render(t, change(t, fixture(t, "filter-two-zones"), lanAddressing(
		map[string]any{"mode": "static", "addresses": []any{"169.254.10.1/16"}},
		map[string]any{"mode": "static", "addresses": []any{"fe80::1/64"}, "ra": map[string]any{"mode": "router"}})))
	if conf := metricsFile(t, r, WebConf); strings.Contains(conf.Content, "fe80") || !strings.Contains(conf.Content, "--listen 169.254.10.1:8443 --origin") {
		t.Fatalf("web.conf %s", conf.Content)
	}
}
