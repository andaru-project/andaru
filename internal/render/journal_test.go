package render

import (
	"slices"
	"testing"
)

// The drop-in comes with a retention setting only: without one the image's 30 days apply.
func TestJournalRetention(t *testing.T) {
	has := func(r Result) bool {
		return slices.ContainsFunc(r.Files, func(f File) bool { return f.Path == JournaldDropIn })
	}
	if has(render(t, fixture(t, "openvpn"))) {
		t.Fatal("a drop-in without a setting")
	}
	r := render(t, change(t, fixture(t, "openvpn"), func(d map[string]any) { d["logs"] = map[string]any{"retentionDays": 7} }))
	f := metricsFile(t, r, JournaldDropIn)
	if f.Content != "[Journal]\nMaxRetentionSec=7day\n" || f.Mode != "0644" || !slices.Equal(f.Sources, []string{"/logs"}) {
		t.Fatalf("drop-in %+v", f)
	}
}

// Forwarding renders rsyslog's configuration while it is enabled, with the sources it names in the Logs screen's
// order, the transport's default port, and for TLS the chosen CA or else the system's.
func TestSyslogForwarding(t *testing.T) {
	const ca = "ca_00000001-0000-4000-8000-000000000001"
	with := func(f map[string]any) Result {
		return render(t, change(t, fixture(t, "openvpn"), func(d map[string]any) { d["logs"] = map[string]any{"forwarding": f} }))
	}
	has := func(r Result, path string) bool {
		return slices.ContainsFunc(r.Files, func(f File) bool { return f.Path == path })
	}
	off := with(map[string]any{"enabled": false, "host": "logs.example.com", "transport": "udp", "sources": []any{"dns"}})
	if has(off, SyslogConf) || has(off, JournaldDropIn) {
		t.Fatal("files for a disabled forwarding")
	}
	for name, c := range map[string]struct {
		f       map[string]any
		sources []string
	}{
		"syslog-udp":    {map[string]any{"host": "logs.example.com", "transport": "udp", "sources": []any{"andaru", "firewall", "dhcp", "dns"}}, []string{"/logs"}},
		"syslog-tcp":    {map[string]any{"host": "192.0.2.10", "port": 1514, "transport": "tcp", "sources": []any{"dns"}}, []string{"/logs"}},
		"syslog-tls":    {map[string]any{"host": "logs.example.com", "transport": "tls", "sources": []any{"dhcp"}}, []string{"/logs"}},
		"syslog-tls-ca": {map[string]any{"host": "logs.example.com", "transport": "tls", "sources": []any{"firewall"}, "caId": ca}, []string{"/logs", "/pki"}},
	} {
		c.f["enabled"] = true
		r := with(c.f)
		f := metricsFile(t, r, SyslogConf)
		if f.Mode != "0644" || !slices.Equal(f.Sources, c.sources) || len(r.Findings) != 0 {
			t.Fatalf("%s: %+v %+v", name, f, r.Findings)
		}
		matchGolden(t, name+".conf.golden", f.Content)
		if has(r, SyslogCA) != (c.f["caId"] != nil) {
			t.Fatalf("%s: CA file %v", name, has(r, SyslogCA))
		}
	}
}
