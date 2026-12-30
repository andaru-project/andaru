package generation

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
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
		return slices.ContainsFunc(b.net.argv, func(a string) bool {
			return strings.Contains(a, unit) && !strings.Contains(a, "is-active") && !strings.Contains(a, "show -p ActiveState")
		})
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
	// A restart that could not be asked for is asked for again, though the files already match.
	newer := &CertPair{Cert: "NEWER CERT\n", Key: "NEWER KEY\n"}
	b.net.fail = "systemctl try-restart"
	if err := b.r.syncMetricsCertificate(t.Context(), newer); err == nil || !b.exists(metricsRestartPending[1:]) {
		t.Fatalf("a failed restart: %v", err)
	}
	b.net.fail, b.net.argv = "", nil
	if err := b.r.syncMetricsCertificate(t.Context(), newer); err != nil || b.net.ran("systemctl try-restart --no-block "+metricsUnit) != 1 || b.exists(metricsRestartPending[1:]) {
		t.Fatalf("pending restart not retried: %v %q", err, b.net.argv)
	}
}

// Each rsyslog starts with forwarding, restarts when its configuration or CA changed, stops when forwarding goes, and is
// queued at boot behind the generation that forwards.
func TestSyslogLifecycle(t *testing.T) {
	for path, mode := range map[string]string{syslogConf: "0644", syslogFirewallConf: "0644", syslogDNSConf: "0644", syslogCA: "0644"} {
		if !allowed(path) || modeFor(path) != mode {
			t.Errorf("%s: allowed %v, mode %s", path, allowed(path), modeFor(path))
		}
	}
	for _, s := range syslogs {
		t.Run(filepath.Base(s.conf), func(t *testing.T) {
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
				m := map[string]string{"50-andaru-eth0.network": uplinkDHCP, s.conf: conf}
				if ca != "" {
					m[syslogCA] = ca
				}
				return m
			}
			state := func(names ...string) {
				t.Helper()
				if err := os.MkdirAll(b.r.Root+s.state, 0o700); err != nil {
					t.Fatal(err)
				}
				for _, n := range names {
					if err := os.WriteFile(b.r.Root+s.state+n, nil, 0o600); err != nil {
						t.Fatal(err)
					}
				}
			}
			// A position and queues from an earlier forwarding: only the current destination's queue stays.
			state("imjournal.state", "forward-aa.qi", "forward-aa.00000001", "forward-bb.qi")
			step(forward(`action(queue.filename="forward-aa")`, ""))
			if b.net.ran("systemctl restart --no-block "+s.unit) != 1 {
				t.Fatalf("not started: %q", b.net.argv)
			}
			if !b.exists(s.state[1:]+"imjournal.state") || !b.exists(s.state[1:]+"forward-aa.qi") || !b.exists(s.state[1:]+"forward-aa.00000001") || b.exists(s.state[1:]+"forward-bb.qi") {
				t.Fatal("queues not kept for the current destination only")
			}
			step(forward(`action(queue.filename="forward-aa")`, ""))
			if slices.ContainsFunc(b.net.argv, func(a string) bool {
				return strings.Contains(a, s.unit) && !strings.Contains(a, "is-active") && !strings.Contains(a, "show -p ActiveState")
			}) {
				t.Fatalf("unchanged configuration touched rsyslog: %q", b.net.argv)
			}
			step(forward(`action(queue.filename="forward-aa")`, "CA"))
			if b.net.ran("systemctl restart --no-block "+s.unit) != 1 || b.net.ran("systemctl stop "+s.unit) != 0 {
				t.Fatalf("a new CA: %q", b.net.argv)
			}
			// A new destination: the old rsyslog stops, writing its queue, before that queue goes.
			state("forward-aa.qi")
			step(forward(`action(queue.filename="forward-cc")`, "CA"))
			stop, restart := slices.Index(b.net.argv, "systemctl stop "+s.unit), slices.Index(b.net.argv, "systemctl restart --no-block "+s.unit)
			if stop < 0 || restart < stop || b.net.ran("systemctl restart --no-block "+s.unit) != 1 || b.exists(s.state[1:]+"forward-aa.qi") {
				t.Fatalf("a new destination: %q", b.net.argv)
			}
			b.reboot()
			b.net.argv = nil
			if err := b.r.Boot(t.Context()); err != nil {
				t.Fatal(err)
			}
			if b.net.ran("systemctl start --no-block "+s.unit) != 1 {
				t.Fatalf("not queued at boot: %q", b.net.argv)
			}
			state("imjournal.state", "forward-cc.qi", "forward-cc.00000001")
			step(one)
			if b.net.ran("systemctl stop "+s.unit) != 1 || b.exists(s.conf[1:]) || b.exists(syslogCA[1:]) {
				t.Fatalf("not stopped: %q", b.net.argv)
			}
			// Stopped, it forgets its position and its queues.
			if b.exists(s.state[1:]+"imjournal.state") || b.exists(s.state[1:]+"forward-cc.qi") || b.exists(s.state[1:]+"forward-cc.00000001") {
				t.Fatal("state kept after forwarding stopped")
			}
		})
	}
}

// A change of destination keeps the confirmed destination's queue until it is confirmed: a rollback finds its entries,
// and the abandoned destination's queue goes.
func TestSyslogQueueKeptUntilConfirmed(t *testing.T) {
	for _, s := range syslogs {
		t.Run(filepath.Base(s.conf), func(t *testing.T) {
			b := newBench(t)
			forward := func(queue string) map[string]string {
				return map[string]string{"50-andaru-eth0.network": uplinkDHCP, s.conf: `action(queue.filename="` + queue + `")`}
			}
			b.live(forward("forward-aa"))
			queues := func(names ...string) {
				t.Helper()
				if err := os.MkdirAll(b.r.Root+s.state, 0o700); err != nil {
					t.Fatal(err)
				}
				for _, n := range names {
					if err := os.WriteFile(b.r.Root+s.state+n+".qi", nil, 0o600); err != nil {
						t.Fatal(err)
					}
				}
			}
			held := func(want ...string) {
				t.Helper()
				for _, n := range []string{"forward-aa", "forward-bb", "forward-cc"} {
					if b.exists(s.state[1:]+n+".qi") != slices.Contains(want, n) {
						t.Fatalf("%s: held %v, want only %q", n, b.exists(s.state[1:]+n+".qi"), want)
					}
				}
			}
			queues("forward-aa")
			id := b.gen(forward("forward-bb"))
			if err := b.r.Activate(t.Context(), id); err != nil {
				t.Fatal(err)
			}
			queues("forward-bb")
			held("forward-aa", "forward-bb")
			if err := b.r.Confirm(t.Context(), id); err != nil {
				t.Fatal(err)
			}
			held("forward-bb")
			id = b.gen(forward("forward-cc"))
			if err := b.r.Activate(t.Context(), id); err != nil {
				t.Fatal(err)
			}
			queues("forward-cc")
			held("forward-bb", "forward-cc")
			if err := b.r.Rollback(t.Context(), id, "requested"); err != nil {
				t.Fatal(err)
			}
			// A rollback keeps only the restored destination's queue.
			held("forward-bb")
		})
	}
}

// cert-sync rewrites a forwarding's renewed CA and restarts rsyslog; one forwarding without a CA file is left alone.
func TestSyslogCASync(t *testing.T) {
	b := newBench(t)
	if err := b.r.syncSyslogCA(t.Context(), "NEW CA\n"); err != nil || b.exists(syslogCA[1:]) || b.net.ran("systemctl try-restart --no-block "+syslogUnit+" "+syslogFirewallUnit+" "+syslogDNSUnit) != 0 {
		t.Fatalf("a forwarding without a CA: %v %q", err, b.net.argv)
	}
	if err := os.MkdirAll(b.r.Root+"/run/andaru-syslog", 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(b.r.Root+syslogCA, []byte("OLD CA\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := b.r.syncSyslogCA(t.Context(), "NEW CA\n"); err != nil || b.net.ran("systemctl try-restart --no-block "+syslogUnit+" "+syslogFirewallUnit+" "+syslogDNSUnit) != 1 {
		t.Fatalf("not restarted: %v %q", err, b.net.argv)
	}
	if got, _ := os.ReadFile(b.r.Root + syslogCA); string(got) != "NEW CA\n" || b.exists(syslogRestartPending[1:]) {
		t.Fatalf("CA %q, or the restart left pending", got)
	}
	// A restart that could not be asked for is asked for again, though the CA already matches.
	b.net.fail = "systemctl try-restart"
	if err := b.r.syncSyslogCA(t.Context(), "NEWER CA\n"); err == nil || !b.exists(syslogRestartPending[1:]) {
		t.Fatalf("a failed restart: %v", err)
	}
	b.net.fail, b.net.argv = "", nil
	if err := b.r.syncSyslogCA(t.Context(), "NEWER CA\n"); err != nil || b.net.ran("systemctl try-restart --no-block "+syslogUnit+" "+syslogFirewallUnit+" "+syslogDNSUnit) != 1 || b.exists(syslogRestartPending[1:]) {
		t.Fatalf("pending restart not retried: %v %q", err, b.net.argv)
	}
	b.net.argv = nil
	if err := b.r.syncSyslogCA(t.Context(), "NEWER CA\n"); err != nil || b.net.ran("systemctl try-restart --no-block "+syslogUnit+" "+syslogFirewallUnit+" "+syslogDNSUnit) != 0 {
		t.Fatalf("an unchanged CA restarted it: %v %q", err, b.net.argv)
	}
}

// Each rsyslog has its own queues: one that stops, or moves to another destination, leaves the others' alone.
func TestSyslogsKeepTheirOwnState(t *testing.T) {
	b := newBench(t)
	const aa, bb = `action(queue.filename="forward-aa")`, `action(queue.filename="forward-bb")`
	step := func(files map[string]string) {
		t.Helper()
		files["50-andaru-eth0.network"] = uplinkDHCP
		id := b.gen(files)
		if err := errors.Join(b.r.Activate(t.Context(), id), b.r.Confirm(t.Context(), id)); err != nil {
			t.Fatal(err)
		}
	}
	held := func(want ...string) {
		t.Helper()
		for _, s := range syslogs {
			for _, n := range []string{"imjournal.state", "forward-aa.qi"} {
				if got := b.exists(s.state[1:] + n); got != slices.Contains(want, s.unit) {
					t.Fatalf("%s%s is held: %v", s.state, n, got)
				}
			}
		}
	}
	b.live(one)
	step(map[string]string{syslogConf: aa, syslogFirewallConf: aa, syslogDNSConf: aa})
	for _, s := range syslogs {
		if err := os.MkdirAll(b.r.Root+s.state, 0o700); err != nil {
			t.Fatal(err)
		}
		for _, n := range []string{"imjournal.state", "forward-aa.qi"} {
			if err := os.WriteFile(b.r.Root+s.state+n, nil, 0o600); err != nil {
				t.Fatal(err)
			}
		}
	}
	held(syslogUnit, syslogFirewallUnit, syslogDNSUnit)
	step(map[string]string{syslogFirewallConf: aa, syslogDNSConf: aa})
	held(syslogFirewallUnit, syslogDNSUnit)
	step(map[string]string{syslogDNSConf: aa})
	held(syslogDNSUnit)
	step(map[string]string{syslogConf: bb})
	held()
}

// The queue name generation keeps is the one render writes.
func TestSyslogQueueOfRender(t *testing.T) {
	conf, err := os.ReadFile("../render/testdata/syslog-tls-ca.conf.golden")
	if errors.Is(err, fs.ErrNotExist) {
		t.Skip("no source tree:", err) // root integration runs carry no source tree
	}
	if err != nil {
		t.Fatal(err)
	}
	if m := syslogQueue.FindSubmatch(conf); m == nil {
		t.Fatalf("no queue name in %s", conf)
	}
}

// The listener finds its interfaces by name: at a boot that names a card differently it is given the name of now, and no
// other card for one that is gone, whatever brings the generation back. A username that reads like a card's name stays.
func TestMetricsGetsTheCardsNames(t *testing.T) {
	b := newBench(t)
	const conf = `{"interfaces":["br0",%s],"addresses":null,"port":9100,"auth":{"method":"basic","username":"eth7"}}`
	id := b.gen(map[string]string{"50-andaru-eth0.network": uplinkDHCP, metricsConf: fmt.Sprintf(conf, `"eth7","eth9"`),
		filterEntry: "# interface eth7 02:00:00:00:00:01\n# interface eth9 02:00:00:00:00:99\n" + script("aa")})
	if err := b.r.Activate(t.Context(), id); err != nil {
		t.Fatal(err)
	}
	if err := b.r.Confirm(t.Context(), id); err != nil {
		t.Fatal(err)
	}
	b.reboot()
	if err := b.r.Boot(t.Context()); err != nil {
		t.Fatal(err)
	}
	named := func(when string) {
		t.Helper()
		if got, err := os.ReadFile(b.r.Root + metricsConf); err != nil || string(got) != fmt.Sprintf(conf, `"eth0","gone:1"`) {
			t.Fatalf("%s: metrics.json = %s, %v", when, got, err)
		}
	}
	named("booted")
	// The generation from before the rename comes back with the names of now, after a rollback and after an apply that fails.
	next := map[string]string{"50-andaru-eth0.network": uplinkStatic, metricsConf: fmt.Sprintf(conf, `"eth0"`), filterEntry: script("bb")}
	id = b.gen(next)
	if err := b.r.Activate(t.Context(), id); err != nil {
		t.Fatal(err)
	}
	if err := b.r.Rollback(t.Context(), id, "requested"); err != nil {
		t.Fatal(err)
	}
	named("rolled back")
	b.net.crashes = map[string]bool{sshUnit: true}
	next[sshConf] = "Port 22\n"
	if err := b.r.Activate(t.Context(), b.gen(next)); err == nil {
		t.Fatal("the apply did not fail")
	}
	named("apply failed")
}
