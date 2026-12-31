package generation

import (
	"errors"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"

	"github.com/andaru-project/andaru/internal/authz"
)

// target is a stored generation's files, as a converge takes them.
func (b *bench) target(files map[string]string) []placed {
	b.t.Helper()
	g, err := read(b.dir, b.gen(files), b.pointers())
	if err != nil {
		b.t.Fatal(err)
	}
	set, err := b.r.files(g)
	if err != nil {
		b.t.Fatal(err)
	}
	return set
}

// heldPaths are the paths of Andaru's files the box holds.
func (b *bench) heldPaths() []string {
	b.t.Helper()
	held, err := b.r.held()
	if err != nil {
		b.t.Fatal(err)
	}
	var paths []string
	for _, f := range held {
		paths = append(paths, f.path)
	}
	slices.Sort(paths)
	return paths
}

func paths(set []placed) []string {
	var out []string
	for _, f := range set {
		out = append(out, f.path)
	}
	slices.Sort(out)
	return out
}

// A box a rejected apply left half-way (some of its files placed, some of what ran before removed, and a file no
// generation names) converges to exactly the target's files, whatever the pointers say.
func TestConvergeLeavesExactlyTheTargetsFiles(t *testing.T) {
	b := newBench(t)
	b.live(one)
	target := b.target(withUPnP("ext_ifname=eth0\nlistening_ip=eth1\n"))
	// The rejected generation's: a second link, metrics, and a device; the target's UPnP file is not there yet.
	for path, body := range map[string]string{
		netDir + "50-andaru-eth1.network": "[Match]\nName=eth1\n", netDir + "50-andaru-br9.netdev": "[NetDev]\nName=br9\nKind=bridge\n",
		metricsConf: "{}\n", sshConf: "Port 22\n",
	} {
		writeFile(t, filepath.Join(b.net.root, path), body)
	}
	if err := b.r.converge(t.Context(), target, nil); err != nil {
		t.Fatal(err)
	}
	if got, want := b.heldPaths(), paths(target); !slices.Equal(got, want) {
		t.Fatalf("held %q, want %q", got, want)
	}
	for _, f := range target {
		if data, _ := os.ReadFile(filepath.Join(b.net.root, f.path)); string(data) != string(f.data) {
			t.Fatalf("%s holds %q", f.path, data)
		}
	}
	for _, want := range []string{"networkctl delete br9", "systemctl stop andaru-metrics.service", "systemctl stop sshd.service",
		"systemctl restart --no-block andaru-upnp.service"} {
		if b.net.ran(want) != 1 {
			t.Fatalf("%s did not run: %q", want, b.net.argv)
		}
	}
}

// A converge that recovers from one that stopped part-way stops what only the rejected generation ran, though its
// file is already gone: the generation names it.
func TestRecoveringConvergeStopsWhatRunsWithoutAFile(t *testing.T) {
	b := newBench(t)
	b.live(one)
	base := b.target(one)
	rejected := b.target(withUPnP("ext_ifname=eth0\nlistening_ip=eth1\n"))
	if err := b.r.converge(t.Context(), rejected, nil); err != nil {
		t.Fatal(err)
	}
	chain := [][]placed{rejected, base}
	b.net.fail = "networkctl reload"
	if err := b.r.converge(t.Context(), base, chain); err == nil {
		t.Fatal("a converge whose reload failed succeeded")
	}
	if b.exists(upnpConf[1:]) || !b.net.upnp {
		t.Fatalf("upnp file there %v, miniupnpd running %v", b.exists(upnpConf[1:]), b.net.upnp)
	}
	b.net.fail, b.net.argv = "", nil
	if err := b.r.converge(t.Context(), base, chain); err != nil {
		t.Fatal(err)
	}
	if b.net.upnp || b.net.ran("systemctl stop andaru-upnp.service") != 1 {
		t.Fatalf("miniupnpd kept running the rejected file: %q", b.net.argv)
	}
}

// Every settle step, recovering, stops what a generation of the chain ran though its file is gone.
func TestEveryStepStopsWhatTheChainRan(t *testing.T) {
	for _, c := range []struct {
		name  string
		paths []string
		want  string
	}{
		{"device", []string{netDir + "50-andaru-br9.netdev"}, "networkctl delete br9"},
		{"sessions", []string{pppUnitPath, pppOptionsPath}, "systemctl stop " + pppUnit0},
		{"openvpn", []string{openvpnUnitPrefix + "ovpn0.service", openvpnDir + "ovpn0/openvpn.conf"}, "systemctl stop andaru-openvpn-ovpn0.service"},
		{"dhcp", []string{keaFile}, "systemctl stop kea-dhcp4.service"},
		{"dns", []string{unboundFile}, "systemctl restart unbound.service"},
		{"resolver", []string{resolvedFile}, "systemctl try-reload-or-restart systemd-resolved.service"},
		{"ipsec", []string{ipsecConf}, "systemctl stop strongswan.service"},
		{"upnp", []string{upnpConf}, "systemctl stop andaru-upnp.service"},
		{"metrics", []string{metricsConf}, "systemctl stop andaru-metrics.service"},
		{"ssh", []string{sshConf}, "systemctl stop sshd.service"},
		{"journal", []string{journaldDropIn}, "systemctl reload systemd-journald.service"},
		{"journal of the firewall log", []string{journaldFirewallDropIn}, "systemctl try-restart systemd-journald@firewall.service"},
		{"journal of the DNS log", []string{journaldDNSDropIn}, "systemctl try-restart systemd-journald@dns.service"},
		{"syslog", []string{syslogConf}, "systemctl stop rsyslog.service"},
		{"syslog of the firewall log", []string{syslogFirewallConf}, "systemctl stop andaru-syslog@firewall.service"},
		{"syslog of the DNS log", []string{syslogDNSConf}, "systemctl stop andaru-syslog@dns.service"},
		{"addons", []string{addonQuadletPrefix + "x.container"}, "systemctl stop andaru-addon-x.service"},
		{"web", []string{webConf}, "systemctl stop andaru-web.service"},
	} {
		t.Run(c.name, func(t *testing.T) {
			b := newBench(t)
			b.live(one)
			var rejected []placed
			for _, path := range c.paths {
				rejected = append(rejected, placed{path: path, sha256: "aa"})
			}
			if err := b.r.converge(t.Context(), b.target(one), [][]placed{rejected}); err != nil {
				t.Fatal(err)
			}
			if b.net.ran(c.want) != 1 {
				t.Fatalf("%s did not run: %q", c.want, b.net.argv)
			}
		})
	}
}

// An apply leaves the daemon of an unchanged file alone. A recovering converge cannot tell what runs, so it restarts
// or reloads every daemon the target runs and recreates its devices, whatever the chain: only andaru-engine, which
// answers for the converge, waits for a generation that has its file otherwise.
func TestRecoveringConvergeRestartsEverythingTheTargetRuns(t *testing.T) {
	for _, c := range []struct {
		name  string
		files map[string]string
		want  string
	}{
		{"wireguard", withWireGuard, "networkctl delete wg0"},
		{"upnp", map[string]string{upnpConf: "ext_ifname=eth0\n"}, "systemctl restart --no-block andaru-upnp.service"},
		{"metrics", map[string]string{metricsConf: "{}\n"}, "systemctl restart --no-block andaru-metrics.service"},
		{"ssh", map[string]string{sshConf: "Port 22\n"}, "systemctl restart --no-block sshd.service"},
		{"journal", map[string]string{journaldDropIn: "[Journal]\n"}, "systemctl reload systemd-journald.service"},
		{"journal of the firewall log", map[string]string{journaldFirewallDropIn: "[Journal]\n"}, "systemctl try-restart systemd-journald@firewall.service"},
		{"journal of the DNS log", map[string]string{journaldDNSDropIn: "[Journal]\n"}, "systemctl try-restart systemd-journald@dns.service"},
		{"syslog", map[string]string{syslogConf: "x\n"}, "systemctl restart --no-block rsyslog.service"},
		{"syslog of the firewall log", map[string]string{syslogFirewallConf: "x\n"}, "systemctl restart --no-block andaru-syslog@firewall.service"},
		{"syslog of the DNS log", map[string]string{syslogDNSConf: "x\n"}, "systemctl restart --no-block andaru-syslog@dns.service"},
		{"engine", map[string]string{engineWebConf: "ANDARU_ENGINE_ARGS=\n"}, "systemctl try-restart --no-block andaru-engine.service"},
		{"dhcp", map[string]string{keaFile: `{"Dhcp4":{}}`}, "systemctl restart kea-dhcp4.service"},
		{"dhcpv6", map[string]string{kea6File: `{"Dhcp6":{}}`}, "systemctl restart kea-dhcp6.service"},
		{"dns", map[string]string{unboundFile: "server:\n"}, "systemctl restart unbound.service"},
		{"resolver", map[string]string{resolvedFile: "[Resolve]\n"}, "systemctl try-reload-or-restart systemd-resolved.service"},
	} {
		t.Run(c.name, func(t *testing.T) {
			b := newBench(t)
			b.r.networkGID = func() (int, error) { return 998, nil }
			files := maps.Clone(c.files)
			files["50-andaru-eth0.network"] = uplinkDHCP
			b.live(files)
			target := b.target(files)
			other := slices.Clone(target)
			for i := range other {
				other[i] = placed{path: other[i].path, sha256: "aa"}
			}
			// A generation without the file ran without it: the engine on no web arguments.
			without := slices.DeleteFunc(slices.Clone(target), func(f placed) bool {
				_, abs := c.files[f.path]
				_, rel := c.files[strings.TrimPrefix(f.path, netDir)]
				return abs || rel
			})
			engine := c.name == "engine"
			for _, unit := range []string{"kea-dhcp4.service", "kea-dhcp6.service"} {
				_, _ = b.r.Run(t.Context(), "/usr/bin/systemctl", "restart", unit) // Kea serves
			}
			// sshd listens where an apply had it listen.
			writeFile(t, b.r.Root+sshListen, "# Andaru: the addresses followed at runtime.\n")
			for _, step := range []struct {
				chain [][]placed
				runs  bool
			}{{nil, false}, {[][]placed{target}, !engine}, {[][]placed{target, other}, true}, {[][]placed{target, without}, true}} {
				// Every daemon runs on what it read before, and wg0 exists.
				b.net.argv, b.net.upnp, b.net.devices["wg0"] = nil, true, true
				b.net.metrics = map[string]bool{metricsUnit: true, nodeExporterUnit: true, sshUnit: true, syslogUnit: true, syslogFirewallUnit: true, syslogDNSUnit: true}
				if err := b.r.converge(t.Context(), target, step.chain); err != nil {
					t.Fatal(err)
				}
				if runs := b.net.ran(c.want) == 1; runs != step.runs {
					t.Fatalf("chain of %d: %s ran %v: %q", len(step.chain), c.want, runs, b.net.argv)
				}
			}
		})
	}
}

// Recovering, a tunnel whose files the box no longer holds may still run what a generation of the chain had: the
// WireGuard device is recreated and every IPsec SA ended, though the target's files are placed anew.
func TestRecoveringConvergeRecreatesTunnelsWithoutFiles(t *testing.T) {
	t.Run("wireguard", func(t *testing.T) {
		b := newBench(t)
		b.r.networkGID = func() (int, error) { return 998, nil }
		files := maps.Clone(withWireGuard)
		b.live(files)
		target := b.target(files)
		rejected := maps.Clone(files)
		rejected["50-andaru-wg0.key"] = "OTHER\n"
		// The rejected generation, or none readable: what ran the device is unknown.
		for _, chain := range [][][]placed{{b.target(rejected), target}, {}} {
			for path := range withWireGuard {
				if strings.Contains(path, "wg") {
					if err := os.Remove(filepath.Join(b.net.root, netDir, path)); err != nil && !errors.Is(err, fs.ErrNotExist) {
						t.Fatal(err)
					}
				}
			}
			b.net.devices["wg0"], b.net.argv = true, nil
			if err := b.r.converge(t.Context(), target, chain); err != nil {
				t.Fatal(err)
			}
			if b.net.ran("networkctl delete wg0") != 1 {
				t.Fatalf("chain of %d: wg0 kept the rejected key: %q", len(chain), b.net.argv)
			}
		}
	})
	t.Run("ipsec", func(t *testing.T) {
		b := newBench(t)
		files := withIPsec(swanctlConf(ipsA))
		b.live(files)
		target := b.target(files)
		rejected := withIPsec(strings.Replace(swanctlConf(ipsA), "version = 2", "version = 2\n\t\tproposals = aes128-sha256-modp2048", 1))
		chain := [][]placed{b.target(rejected), target}
		if err := os.Remove(filepath.Join(b.net.root, ipsecConf)); err != nil {
			t.Fatal(err)
		}
		b.net.strongswan, b.net.sas, b.net.argv = true, sasOf(ipsA), nil
		if err := b.r.converge(t.Context(), target, chain); err != nil {
			t.Fatal(err)
		}
		if b.net.ran("swanctl --terminate --ike "+ipsA) != 1 {
			t.Fatalf("the SA kept the rejected proposals: %q", b.net.argv)
		}
	})
}

// failReloads fails the next n networkctl reloads.
func (b *bench) failReloads(n int) {
	b.net.onRun = func(command string) {
		b.net.fail = ""
		if command == "networkctl reload" && n > 0 {
			n--
			b.net.fail = command
		}
	}
}

// A rollback whose previous generation cannot be restored falls back to last-known-good, converging from what the box
// holds: what only the rejected generation ran stops, even though the previous generation's try already removed its
// file (#596). A last-known-good try that fails too leaves nothing behind for the next try of the previous one.
func TestRollbackFallsBackToLastKnownGoodWhenThePreviousCannotBeRestored(t *testing.T) {
	for _, lkgFails := range []bool{false, true} {
		b := newBench(t)
		lkgFiles := map[string]string{"50-andaru-eth0.network": uplinkDHCP, sshConf: "Port 22\n"}
		lkg := b.gen(lkgFiles)
		b.live(one)
		previous := *b.pointers().Live
		if err := writeJSON(filepath.Join(b.dir, "pointers.json"), Pointers{Confirmed: &previous, Live: &previous, LastKnownGood: &lkg}); err != nil {
			t.Fatal(err)
		}
		rejected := b.gen(withUPnP("ext_ifname=eth0\nlistening_ip=eth1\n"))
		if err := b.r.Activate(t.Context(), rejected); err != nil || !b.net.upnp {
			t.Fatalf("activate = %v, miniupnpd %v", err, b.net.upnp)
		}
		if !lkgFails {
			b.failReloads(1)
			if err := b.timerFires(rejected); err != nil {
				t.Fatal(err)
			}
			if p := b.pointers(); !is(p.Live, lkg) || p.Pending != nil {
				t.Fatalf("pointers %+v, want last-known-good %d live", p, lkg)
			}
			if g := b.read(rejected); g.State.State != RolledBack || !g.ReasonIs(ReasonDeadlineLastKnownGood) {
				t.Fatalf("state %+v", g.State)
			}
			if b.net.upnp {
				t.Fatalf("miniupnpd kept running the rejected file: %q", b.net.argv)
			}
			if got, want := b.heldPaths(), paths(b.target(lkgFiles)); !slices.Equal(got, want) {
				t.Fatalf("held %q, want %q", got, want)
			}
			continue
		}
		b.failReloads(2)
		if err := b.timerFires(rejected); err == nil || !is(b.pointers().Pending, rejected) {
			t.Fatalf("rollback = %v with neither restorable, pointers %+v", err, b.pointers())
		}
		b.net.onRun, b.net.fail = nil, ""
		if err := b.timerFires(rejected); err != nil {
			t.Fatal(err)
		}
		if p := b.pointers(); !is(p.Live, previous) || p.Pending != nil {
			t.Fatalf("pointers %+v, want %d live", p, previous)
		}
		if got, want := b.heldPaths(), paths(b.target(one)); !slices.Equal(got, want) || b.net.upnp {
			t.Fatalf("held %q, want %q; miniupnpd %v", got, want, b.net.upnp)
		}
	}
}

// landsThenFails makes the pointers write at step land as change makes it, then fail as a directory sync does.
func (b *bench) landsThenFails(step string, change func(*Pointers)) {
	b.r.failAt = func(at string) error {
		if at != step {
			return nil
		}
		p := b.pointers()
		change(&p)
		if err := writeJSON(filepath.Join(b.dir, "pointers.json"), p); err != nil {
			b.t.Fatal(err)
		}
		return errors.New("sync the directory: input/output error")
	}
}

// A pointers write whose rename landed committed, wherever it happens: the verb records what it did (#596).
func TestLandedPointersAreCommitted(t *testing.T) {
	t.Run("nothing to restore", func(t *testing.T) {
		b := newBench(t)
		b.live(one)
		id := b.gen(two)
		if err := b.r.Activate(t.Context(), id); err != nil {
			t.Fatal(err)
		}
		writeFile(t, filepath.Join(b.dir, "1", "files", storedName(netDir+"50-andaru-eth0.network")), "evil")
		b.landsThenFails("rollback:pointers", func(p *Pointers) { p.Pending = nil })
		if err := b.timerFires(id); err == nil || !strings.Contains(err.Error(), "nothing to restore") {
			t.Fatalf("rollback = %v", err)
		}
		if g := b.read(id); g.State.State != Failed {
			t.Fatalf("state = %+v", g.State)
		}
	})
	t.Run("boot", func(t *testing.T) {
		b := newBench(t)
		id := b.first()
		b.reboot()
		b.landsThenFails("boot:pointers-pending", func(p *Pointers) { p.Pending, p.Live = nil, p.Confirmed })
		if err := b.r.Boot(t.Context()); err != nil {
			t.Fatal(err)
		}
		if g := b.read(id); g.State.State != RolledBack || !g.ReasonIs(ReasonReboot) {
			t.Fatalf("state = %+v", g.State)
		}
	})
}

// Last-known-good that is the previous generation is not tried twice, and a generation a later try may restore is
// never given up for the bare set: the rollback stays pending.
func TestRollbackRetriesWhatMayStillBeRestored(t *testing.T) {
	t.Run("last-known-good is the previous", func(t *testing.T) {
		b := newBench(t)
		b.live(one)
		previous := *b.pointers().Live
		if err := writeJSON(filepath.Join(b.dir, "pointers.json"), Pointers{Confirmed: &previous, Live: &previous, LastKnownGood: &previous}); err != nil {
			t.Fatal(err)
		}
		rejected := b.gen(two)
		if err := b.r.Activate(t.Context(), rejected); err != nil {
			t.Fatal(err)
		}
		b.failReloads(1)
		b.net.argv = nil
		if err := b.timerFires(rejected); err == nil || !is(b.pointers().Pending, rejected) {
			t.Fatalf("rollback = %v, pointers %+v", err, b.pointers())
		}
		if n := b.net.ran("networkctl reload"); n != 1 {
			t.Fatalf("restored the same generation %d times", n)
		}
	})
	t.Run("no previous", func(t *testing.T) {
		b := newBench(t)
		b.net.apply()
		lkg := b.gen(one)
		if err := writeJSON(filepath.Join(b.dir, "pointers.json"), Pointers{LastKnownGood: &lkg}); err != nil {
			t.Fatal(err)
		}
		rejected := b.gen(one)
		if err := b.r.Activate(t.Context(), rejected); err != nil {
			t.Fatal(err)
		}
		b.failReloads(1)
		if err := b.timerFires(rejected); err == nil || !is(b.pointers().Pending, rejected) {
			t.Fatalf("rollback = %v, pointers %+v: gave up on last-known-good", err, b.pointers())
		}
		b.net.onRun, b.net.fail = nil, ""
		if err := b.timerFires(rejected); err != nil || !is(b.pointers().Live, lkg) {
			t.Fatalf("rollback = %v, pointers %+v", err, b.pointers())
		}
	})
}

// An add-on's user owns its runtime directory: held reads there only the files a generation names, and one larger
// than any generation writes counts as changed unread. Whatever else the user puts there is never walked or hashed.
func TestHeldBoundsWhatItReads(t *testing.T) {
	b := newBench(t)
	dir := filepath.Join(b.net.root, addonRuntimeDir, "evil", "settings")
	writeFile(t, filepath.Join(dir, "other"), "x")
	writeFile(t, filepath.Join(dir, "big"), "")
	if err := os.Truncate(filepath.Join(dir, "big"), heldLimit+1); err != nil {
		t.Fatal(err)
	}
	big := addonRuntimeDir + "evil/settings/big"
	held, err := b.r.held([]placed{{path: big}})
	if err != nil {
		t.Fatal(err)
	}
	if i := slices.IndexFunc(held, func(f placed) bool { return f.path == big }); i < 0 || placedDigest(held[i]) != "" {
		t.Fatalf("held %+v", held)
	}
	if slices.ContainsFunc(held, func(f placed) bool { return f.path == addonRuntimeDir+"evil/settings/other" }) {
		t.Fatalf("held walked the add-on's directory: %+v", held)
	}
}

// held keeps a CRL's content: a CRL issued again with the same revocations ends no SA.
func TestHeldKeepsTheCRLsContent(t *testing.T) {
	b := newBench(t)
	ca := ipsecDir + "/x509ca/ca_00000001-0000-4000-8000-000000000001"
	crl := ipsecDir + "/x509crl/ca_00000001-0000-4000-8000-000000000001.crl"
	conf := "connections {\n\t" + ipsA + " {\n\t\tremote {\n\t\t\tcacerts = " + ca + ".pem\n\t\t}\n\t}\n}\n"
	writeFile(t, filepath.Join(b.net.root, ipsecConf), conf)
	writeFile(t, filepath.Join(b.net.root, ca+".pem"), "CA\n")
	writeFile(t, filepath.Join(b.net.root, crl), testCRL(t, 1, 7))
	held, err := b.r.held()
	if err != nil {
		t.Fatal(err)
	}
	was, _ := ipsecConnectionFingerprints(held)
	is, _ := ipsecConnectionFingerprints([]placed{{path: ipsecConf, data: []byte(conf)}, {path: ca + ".pem", data: []byte("CA\n")}, {path: crl, data: []byte(testCRL(t, 2, 7))}})
	if was[ipsA] == "" || was[ipsA] != is[ipsA] {
		t.Fatalf("held %q, target %q", was[ipsA], is[ipsA])
	}
}

// A file swapped since the walk saw it for a link, out of the root or in it, or for a FIFO, reads as gone.
func TestHeldFileRefusesWhatWasSwappedIn(t *testing.T) {
	dir, outside := t.TempDir(), filepath.Join(t.TempDir(), "secret")
	writeFile(t, outside, "secret\n")
	writeFile(t, filepath.Join(dir, "other"), "other\n")
	for _, swap := range []func(path string) error{
		func(path string) error { return os.Symlink(outside, path) },
		func(path string) error { return os.Symlink("other", path) },
		func(path string) error { return syscall.Mkfifo(path, 0o600) },
	} {
		path := filepath.Join(dir, "x")
		writeFile(t, path, "walked\n")
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
		if err := swap(path); err != nil {
			t.Fatal(err)
		}
		root, err := os.OpenRoot(dir)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := heldFile(root, "x", false); !errors.Is(err, fs.ErrNotExist) {
			t.Fatalf("heldFile = %v", err)
		}
		_ = root.Close()
		_ = os.Remove(path)
	}
}

// A rollback that nothing can be restored for leaves the box as it is: converging the rejected generation would
// install files that may never have run.
func TestNothingToRestoreLeavesTheBox(t *testing.T) {
	b := newBench(t)
	b.live(withUPnP("ext_ifname=eth0\nlistening_ip=eth1\n"))
	writeFile(t, filepath.Join(b.dir, "1", "files", storedName(netDir+"50-andaru-eth0.network")), "evil")
	id := b.gen(withUPnP("ext_ifname=eth0\nlistening_ip=eth2\n"))
	b.net.fail = "networkctl reload"
	if err := b.r.Activate(t.Context(), id); err == nil || !is(b.pointers().Pending, id) {
		t.Fatalf("activate = %v, pointers %+v", err, b.pointers())
	}
	b.net.fail, b.net.argv = "", nil
	if err := b.timerFires(id); err == nil || !strings.Contains(err.Error(), "nothing to restore") {
		t.Fatalf("rollback = %v", err)
	}
	if b.net.ran("networkctl reload") != 0 || b.net.ran("systemctl restart --no-block andaru-upnp.service") != 0 {
		t.Fatalf("the rollback changed what runs: %q", b.net.argv)
	}
	if g := b.read(id); g.State.State != Failed || b.pointers().Pending != nil {
		t.Fatalf("state = %+v, pointers %+v", g.State, b.pointers())
	}
}

// An apply goes by what the box holds: strongSwan reloads and ends only the connection that goes.
func TestApplyEndsOnlyTheConnectionsThatChange(t *testing.T) {
	b := newBench(t)
	b.live(withIPsec(swanctlConf(ipsA, ipsB)))
	b.net.strongswan, b.net.sas, b.net.argv = true, sasOf(ipsA, ipsB), nil
	if err := b.r.converge(t.Context(), b.target(withIPsec(swanctlConf(ipsA))), nil); err != nil {
		t.Fatal(err)
	}
	if b.net.ran("swanctl --terminate --ike "+ipsB) != 1 || b.net.ran("swanctl --terminate --ike "+ipsA) != 0 {
		t.Fatalf("reload: %q", b.net.argv)
	}
}

// A rollback whose try stopped part-way may leave what the box runs between generations: the generation can no longer
// be confirmed, only rolled back.
func TestConfirmIsRefusedOnceARollbackStarted(t *testing.T) {
	b := newBench(t)
	b.live(one)
	staged := os.Geteuid() == 0
	if staged {
		initializeAuthorization(t, b.r.StateDir, b.read(1).AuthorizationDigest)
	}
	id := b.gen(two)
	if err := b.r.Activate(t.Context(), id); err != nil {
		t.Fatal(err)
	}
	b.net.fail = "networkctl reload"
	if err := b.r.Rollback(t.Context(), id, "requested"); err == nil || !is(b.pointers().Pending, id) {
		t.Fatalf("rollback = %v, pointers %+v", err, b.pointers())
	}
	b.net.fail = ""
	// The API stages an authorization transition before it asks: a refused confirmation takes it away.
	if staged {
		lock, err := authz.Acquire(t.Context(), b.r.StateDir)
		if err != nil {
			t.Fatal(err)
		}
		err = lock.SetPending(authz.PendingTransition{GenerationID: id, Phase: authz.TransitionConfirm, AuthorizationDigest: b.read(id).AuthorizationDigest})
		_ = lock.Close()
		if err != nil {
			t.Fatal(err)
		}
	}
	if err := b.r.Confirm(t.Context(), id); !errors.Is(err, ErrWrongState) {
		t.Fatalf("confirm = %v", err)
	}
	if staged {
		lock, err := authz.Acquire(t.Context(), b.r.StateDir)
		if err != nil {
			t.Fatal(err)
		}
		_, found, err := lock.Pending()
		_ = lock.Close()
		if err != nil || found {
			t.Fatalf("the staged transition stayed: %v", err)
		}
	}
	if err := b.r.Rollback(t.Context(), id, "requested"); err != nil {
		t.Fatal(err)
	}
}

// A device the restored generation drops that networkd will not delete still runs: the rollback stays pending.
func TestRollbackStaysPendingWhileADroppedDeviceRemains(t *testing.T) {
	b := newBench(t)
	b.live(one)
	id := b.gen(two)
	if err := b.r.Activate(t.Context(), id); err != nil {
		t.Fatal(err)
	}
	b.net.fail = "networkctl delete vl0"
	if err := b.timerFires(id); err == nil || !is(b.pointers().Pending, id) {
		t.Fatalf("rollback = %v, pointers %+v", err, b.pointers())
	}
}

// A session restart that stops part-way leaves no stamp: the session may run either file, so the next converge
// restarts it whichever it goes back to.
func TestAnInterruptedSessionRestartLeavesNoStamp(t *testing.T) {
	b := newBench(t)
	b.live(one)
	b.dialer()
	if err := b.applyConfirmed(session("password \"one\"\n")); err != nil {
		t.Fatal(err)
	}
	b.net.fail = "systemctl start --no-block " + pppUnit0
	if err := b.r.converge(t.Context(), b.target(session("password \"two\"\n")), nil); err == nil {
		t.Fatalf("a converge whose start failed succeeded: %q", b.net.argv)
	}
	if b.exists(pppStamp("pp0")[1:]) {
		t.Fatal("the old stamp outlived the restart")
	}
	b.net.fail, b.net.argv = "", nil
	if err := b.r.converge(t.Context(), b.target(session("password \"one\"\n")), nil); err != nil {
		t.Fatal(err)
	}
	if b.net.ran("systemctl stop "+pppUnit0) != 1 {
		t.Fatalf("the session was not restarted: %q", b.net.argv)
	}
}

// An apply undone recovers from what can have run since the last settled converge, the new generation and the live
// one: a last-known-good with other engine arguments does not restart the engine answering for the apply.
func TestUndoLeavesTheEngineToTheGenerationsThatRan(t *testing.T) {
	b := newBench(t)
	files := map[string]string{"50-andaru-eth0.network": uplinkDHCP, engineWebConf: "ANDARU_ENGINE_ARGS=--web\n"}
	older := maps.Clone(files)
	older[engineWebConf] = "ANDARU_ENGINE_ARGS=\n"
	lkg := b.gen(older)
	b.live(files)
	p := b.pointers()
	p.LastKnownGood = &lkg
	if err := b.r.writePointers("test", p); err != nil {
		t.Fatal(err)
	}
	next := maps.Clone(files)
	next[upnpConf] = "ext_ifname=eth0\n"
	id := b.gen(next)
	b.failReloads(1)
	b.net.argv = nil
	if err := b.r.Activate(t.Context(), id); err == nil {
		t.Fatal("an apply whose reload failed succeeded")
	}
	if b.net.ran("systemctl try-restart --no-block andaru-engine.service") != 0 {
		t.Fatalf("the engine restarted: %q", b.net.argv)
	}
}

// A session may restart on files placed after its stamp was written, so a recovering converge restarts every session
// the target runs; an apply restarts only a changed one.
func TestRecoveringConvergeRestartsSessions(t *testing.T) {
	b := newBench(t)
	b.live(one)
	b.dialer()
	files := session("password \"one\"\n")
	if err := b.applyConfirmed(files); err != nil {
		t.Fatal(err)
	}
	target := b.target(files)
	for _, step := range []struct {
		chain [][]placed
		stops int
	}{{nil, 0}, {[][]placed{target}, 1}} {
		b.net.argv = nil
		if err := b.r.converge(t.Context(), target, step.chain); err != nil {
			t.Fatal(err)
		}
		if got := b.net.ran("systemctl stop " + pppUnit0); got != step.stops {
			t.Fatalf("chain of %d: %d stops: %q", len(step.chain), got, b.net.argv)
		}
	}
}

// An add-on's settings file spelled as an Andaru .netdev names no device.
func TestAnAddOnsSettingsNameNoDevice(t *testing.T) {
	b := newBench(t)
	b.live(one)
	settings := addonRuntimeDir + "x/settings/50-andaru-br9.netdev"
	writeFile(t, filepath.Join(b.net.root, settings), "[NetDev]\nName=br9\n")
	b.net.devices["br9"], b.net.argv = true, nil
	if err := b.r.converge(t.Context(), b.target(one), [][]placed{{{path: settings}}}); err != nil {
		t.Fatal(err)
	}
	if b.net.ran("networkctl delete br9") != 0 {
		t.Fatalf("deleted br9: %q", b.net.argv)
	}
}
