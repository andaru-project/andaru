package render

import (
	"slices"
	"strings"
	"testing"
)

const metricsLAN = "seg_00000002-0000-4000-8000-000000000002"

func withMetrics(fields map[string]any) func(d map[string]any) {
	return func(d map[string]any) {
		m := map[string]any{"enabled": true, "nodeExporter": true, "segments": []any{metricsLAN}, "port": 9100,
			"auth": map[string]any{"method": "basic", "username": "prometheus", "password": map[string]any{"secret": "METRICS_PW"}}}
		for k, v := range fields {
			m[k] = v
		}
		d["metrics"] = m
	}
}

func metricsInput(t *testing.T, name string, fields map[string]any) Input {
	t.Helper()
	in := change(t, fixture(t, name), withMetrics(fields))
	in.Secrets["METRICS_PW"] = "s3cret"
	return in
}

func metricsFile(t *testing.T, r Result, path string) File {
	t.Helper()
	for _, f := range r.Files {
		if f.Path == path {
			return f
		}
	}
	t.Fatalf("no %s: %s", path, golden(r))
	return File{}
}

func TestMetricsFiles(t *testing.T) {
	r := render(t, metricsInput(t, "openvpn", nil))
	if !r.Realizable {
		t.Fatalf("not realizable: %s", golden(r))
	}
	conf := metricsFile(t, r, MetricsConf)
	// sha256("s3cret"), never the password itself, and redacted where it is shown.
	if want := `{"interfaces":["ens19"],"addresses":null,"port":9100,"tls":false,"nodeExporter":true,"auth":{"method":"basic","username":"prometheus","digest":"1ec1c26b50d5d3c58d9583181af8076655fe00756bf7285940ba3670f99fcba0"}}` + "\n"; conf.Real() != want {
		t.Fatalf("metrics.json %s", conf.Real())
	}
	if conf.Mode != "0600" || !conf.Secret || !strings.Contains(conf.Content, `"digest":"<redacted>"`) {
		t.Fatalf("metrics.json %+v", conf)
	}
	// One saved before written secrets were trimmed hashes as the trimmed one, which the exporter compares.
	in := metricsInput(t, "openvpn", nil)
	in.Secrets["METRICS_PW"] = " s3cret\n"
	if older := metricsFile(t, render(t, in), MetricsConf); older.Real() != conf.Real() {
		t.Fatalf("metrics.json with white space around the password %s", older.Real())
	}
	env := metricsFile(t, r, NodeExporterEnv)
	if !strings.Contains(env.Content, "ARGS=--web.listen-address=127.0.0.1:9199 ") || !strings.Contains(env.Content, "|pfblockerng-core|pfblockerng-outpost") || !strings.Contains(env.Content, "--collector.textfile.directory=/run/andaru-textfile\n") {
		t.Fatalf("node-exporter.env %s", env.Content)
	}
	f, _ := nftFile(t, r)
	if !strings.Contains(f.Content, `iifname { "ens19" } tcp dport 9100 accept comment "metrics"`) {
		t.Fatalf("no input rule:\n%s", f.Content)
	}
	if !slices.Contains(f.Sources, "/metrics") || slices.Contains(f.Sources, "/virtualAddresses") {
		t.Fatalf("sources %q", f.Sources)
	}
	for _, p := range []string{MetricsCertificate, metricsKey} {
		if strings.Contains(golden(r), p) {
			t.Fatalf("%s without HTTPS", p)
		}
	}
}

func TestMetricsTLSBearerAndNoNodeExporter(t *testing.T) {
	in := metricsInput(t, "openvpn", map[string]any{"nodeExporter": false, "certificate": "crt_00000001-0000-4000-8000-000000000001",
		"auth": map[string]any{"method": "bearer", "token": map[string]any{"secret": "METRICS_PW"}}})
	r := render(t, in)
	if !r.Realizable {
		t.Fatalf("not realizable: %s", golden(r))
	}
	if conf := metricsFile(t, r, MetricsConf).Real(); !strings.Contains(conf, `"tls":true,"nodeExporter":false,"auth":{"method":"bearer","digest":"`) {
		t.Fatalf("metrics.json %s", conf)
	}
	if key := metricsFile(t, r, metricsKey); key.Mode != "0400" || !key.Secret || !strings.Contains(key.Real(), "S0VZ") {
		t.Fatalf("key %+v", key)
	}
	metricsFile(t, r, MetricsCertificate)
	if strings.Contains(golden(r), NodeExporterEnv) {
		t.Fatal("node_exporter's arguments while it is off")
	}
}

func TestMetricsNone(t *testing.T) {
	r := render(t, metricsInput(t, "openvpn", map[string]any{"auth": map[string]any{"method": "none"}}))
	if conf := metricsFile(t, r, MetricsConf).Real(); !strings.Contains(conf, `"auth":{"method":"none"}}`) {
		t.Fatalf("metrics.json %s", conf)
	}
}

func TestMetricsVirtualAddresses(t *testing.T) {
	r := render(t, metricsInput(t, "virtual", map[string]any{"segments": []any{},
		"virtualAddresses": []any{"vip_00000001-0000-4000-8000-000000000001", "vip_00000002-0000-4000-8000-000000000002"}}))
	f, _ := nftFile(t, r)
	for _, line := range []string{`iifname != @uplinks ip daddr 172.16.53.53/32 tcp dport 9100 accept comment "metrics"`, `iifname != @uplinks ip6 daddr fd00:53:53:53:53:53:53:53/128 tcp dport 9100 accept comment "metrics"`} {
		if !strings.Contains(f.Content, line) {
			t.Errorf("no %s:\n%s", line, f.Content)
		}
	}
	if conf := metricsFile(t, r, MetricsConf); !strings.HasPrefix(conf.Content, `{"interfaces":null,"addresses":["172.16.53.53","fd00:53:53:53:53:53:53:53"],`) {
		t.Errorf("metrics.json %s", conf.Content)
	}
	if !slices.Contains(f.Sources, "/virtualAddresses") {
		t.Errorf("sources %q", f.Sources)
	}
	if strings.Contains(f.Content, `iifname { } tcp dport 9100`) {
		t.Errorf("an empty interface set:\n%s", f.Content)
	}
}

func TestMetricsUnresolvedSecret(t *testing.T) {
	in := metricsInput(t, "openvpn", nil)
	delete(in.Secrets, "METRICS_PW")
	if r := render(t, in); r.Realizable || !strings.Contains(golden(r), `SECRET_UNRESOLVED "/metrics/auth/password"`) {
		t.Fatalf("rendered without its password: %s", golden(r))
	}
}

func TestMetricsNeedsManagement(t *testing.T) {
	in := metricsInput(t, "openvpn", nil)
	in = change(t, in, func(d map[string]any) {
		d["vpn"] = map[string]any{}
		delete(d, "management")
	})
	if r := render(t, in); r.Realizable || !strings.Contains(golden(r), `MANAGEMENT_REQUIRED "/management" The metrics listener`) {
		t.Fatalf("rendered without a packet filter: %s", golden(r))
	}
}

func TestMetricsDisabledRendersNothing(t *testing.T) {
	r := render(t, metricsInput(t, "openvpn", map[string]any{"enabled": false}))
	if g := golden(r); strings.Contains(g, "andaru-metrics") || strings.Contains(g, `"metrics"`) {
		t.Fatalf("a disabled listener rendered: %s", g)
	}
}
