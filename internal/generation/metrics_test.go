package generation

import (
	"os"
	"slices"
	"strings"
	"testing"
)

func TestMetricsPaths(t *testing.T) {
	for path, mode := range map[string]string{metricsConf: "0600", metricsCert: "0644", metricsKey: "0400", nodeExporterEnv: "0644"} {
		if !allowed(path) || modeFor(path) != mode {
			t.Errorf("%s: allowed %v, mode %s", path, allowed(path), modeFor(path))
		}
	}
	if allowed("/run/andaru-metrics/listener/other.json") || allowed("/run/andaru-metrics/engine.sock") {
		t.Fatal("only the listener's files and node_exporter's arguments")
	}
}

// The listener and node_exporter start with their files, keep running across an apply that leaves them alone, restart
// on a changed file, a certificate included, and stop when their main file goes.
func TestMetricsLifecycle(t *testing.T) {
	b := newBench(t)
	b.live(one)
	files := func(conf, env, cert string) map[string]string {
		m := map[string]string{"50-andaru-eth0.network": uplinkDHCP, metricsConf: conf}
		if env != "" {
			m[nodeExporterEnv] = env
		}
		if cert != "" {
			m[metricsCert], m[metricsKey] = cert, "KEY"
		}
		return m
	}
	step := func(set map[string]string) {
		t.Helper()
		b.net.argv = nil
		id := b.gen(set)
		if err := b.r.Activate(t.Context(), id); err != nil {
			t.Fatal(err)
		}
		if err := b.r.Confirm(t.Context(), id); err != nil {
			t.Fatal(err)
		}
	}
	touched := func(unit string) bool {
		return slices.ContainsFunc(b.net.argv, func(a string) bool { return strings.Contains(a, unit) && !strings.Contains(a, "is-active") })
	}
	step(files(`{"port":9100}`, "ARGS=a", ""))
	if b.net.ran("systemctl restart --no-block "+metricsUnit) != 1 || b.net.ran("systemctl restart --no-block "+nodeExporterUnit) != 1 {
		t.Fatalf("not started: %q", b.net.argv)
	}
	same := files(`{"port":9100}`, "ARGS=a", "")
	same["50-andaru-eth0.network"] = uplinkStatic
	step(same)
	if touched(metricsUnit) || touched(nodeExporterUnit) {
		t.Fatalf("unchanged files touched a unit: %q", b.net.argv)
	}
	// A listener that died is started again by the next apply, even with its files unchanged.
	b.net.metrics[metricsUnit] = false
	step(files(`{"port":9100}`, "ARGS=a", ""))
	if b.net.ran("systemctl restart --no-block "+metricsUnit) != 1 || touched(nodeExporterUnit) {
		t.Fatalf("an inactive listener: %q", b.net.argv)
	}
	step(files(`{"port":9100}`, "ARGS=a", "CERT"))
	if b.net.ran("systemctl restart --no-block "+metricsUnit) != 1 || touched(nodeExporterUnit) {
		t.Fatalf("a new certificate: %q", b.net.argv)
	}
	step(files(`{"port":9100}`, "", "CERT"))
	if b.net.ran("systemctl stop "+nodeExporterUnit) != 1 || touched(metricsUnit) || b.exists(nodeExporterEnv[1:]) {
		t.Fatalf("node_exporter not stopped alone: %q", b.net.argv)
	}
	step(one)
	if b.net.ran("systemctl stop "+metricsUnit) != 1 || b.exists(metricsConf[1:]) || b.exists(metricsKey[1:]) {
		t.Fatalf("listener not stopped: %q", b.net.argv)
	}
}

// Boot queues both units behind the boot that placed their files.
func TestMetricsBoot(t *testing.T) {
	b := newBench(t)
	b.live(map[string]string{"50-andaru-eth0.network": uplinkDHCP, metricsConf: `{"port":9100}`, nodeExporterEnv: "ARGS=a"})
	b.reboot()
	b.net.argv = nil
	if err := b.r.Boot(t.Context()); err != nil {
		t.Fatal(err)
	}
	if b.net.ran("systemctl start --no-block "+metricsUnit) != 1 || b.net.ran("systemctl start --no-block "+nodeExporterUnit) != 1 {
		t.Fatalf("not queued: %q", b.net.argv)
	}
}

// cert-sync rewrites a realized listener's certificate and restarts it; one without HTTPS is left alone.
func TestMetricsCertificateSync(t *testing.T) {
	b := newBench(t)
	pair := &CertPair{Cert: "NEW CERT\n", Key: "NEW KEY\n"}
	if err := b.r.syncMetricsCertificate(t.Context(), pair); err != nil || b.exists(metricsCert[1:]) || b.net.ran("systemctl try-restart --no-block "+metricsUnit) != 0 {
		t.Fatalf("a listener without HTTPS: %v %q", err, b.net.argv)
	}
	if err := os.MkdirAll(b.r.Root+"/run/andaru-metrics/listener", 0o700); err != nil {
		t.Fatal(err)
	}
	for path, content := range map[string]string{metricsCert: "OLD CERT\n", metricsKey: "OLD KEY\n"} {
		if err := os.WriteFile(b.r.Root+path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := b.r.syncMetricsCertificate(t.Context(), pair); err != nil || b.net.ran("systemctl try-restart --no-block "+metricsUnit) != 1 {
		t.Fatalf("not restarted: %v %q", err, b.net.argv)
	}
	if got, _ := os.ReadFile(b.r.Root + metricsKey); string(got) != "NEW KEY\n" {
		t.Fatalf("key %q", got)
	}
	b.net.argv = nil
	if err := b.r.syncMetricsCertificate(t.Context(), pair); err != nil || b.net.ran("systemctl try-restart --no-block "+metricsUnit) != 0 {
		t.Fatalf("an unchanged certificate restarted it: %v %q", err, b.net.argv)
	}
}

// rsyslog starts with forwarding, restarts when its configuration or CA changed, stops when forwarding goes, and is
// queued at boot behind the generation that forwards.
func TestSyslogLifecycle(t *testing.T) {
	for path, mode := range map[string]string{syslogConf: "0644", syslogCA: "0644"} {
		if !allowed(path) || modeFor(path) != mode {
			t.Errorf("%s: allowed %v, mode %s", path, allowed(path), modeFor(path))
		}
	}
	b := newBench(t)
	b.live(one)
	step := func(set map[string]string) {
		t.Helper()
		b.net.argv = nil
		id := b.gen(set)
		if err := b.r.Activate(t.Context(), id); err != nil {
			t.Fatal(err)
		}
		if err := b.r.Confirm(t.Context(), id); err != nil {
			t.Fatal(err)
		}
	}
	forward := func(conf, ca string) map[string]string {
		m := map[string]string{"50-andaru-eth0.network": uplinkDHCP, syslogConf: conf}
		if ca != "" {
			m[syslogCA] = ca
		}
		return m
	}
	step(forward("a", ""))
	if b.net.ran("systemctl restart --no-block "+syslogUnit) != 1 {
		t.Fatalf("not started: %q", b.net.argv)
	}
	step(forward("a", ""))
	if slices.ContainsFunc(b.net.argv, func(a string) bool { return strings.Contains(a, syslogUnit) && !strings.Contains(a, "is-active") }) {
		t.Fatalf("unchanged configuration touched rsyslog: %q", b.net.argv)
	}
	step(forward("a", "CA"))
	if b.net.ran("systemctl restart --no-block "+syslogUnit) != 1 {
		t.Fatalf("a new CA: %q", b.net.argv)
	}
	b.reboot()
	b.net.argv = nil
	if err := b.r.Boot(t.Context()); err != nil {
		t.Fatal(err)
	}
	if b.net.ran("systemctl start --no-block "+syslogUnit) != 1 {
		t.Fatalf("not queued at boot: %q", b.net.argv)
	}
	step(one)
	if b.net.ran("systemctl stop "+syslogUnit) != 1 || b.exists(syslogConf[1:]) || b.exists(syslogCA[1:]) {
		t.Fatalf("not stopped: %q", b.net.argv)
	}
}
