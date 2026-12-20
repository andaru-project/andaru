package generation

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
)

// sshd starts with its configuration, keeps running across an apply that leaves it alone or changes only admin's keys,
// restarts when its configuration changed and stops when it goes; a boot queues it behind the boot that placed it.
func TestSSHLifecycle(t *testing.T) {
	for _, path := range []string{sshConf, sshKeys} {
		if !allowed(path) || modeFor(path) != "0644" {
			t.Fatalf("%s: allowed %v, mode %s", path, allowed(path), modeFor(path))
		}
	}
	b := newBench(t)
	b.live(one)
	keys := "ssh-ed25519 AAAA a@b\n"
	step := func(conf string) {
		t.Helper()
		b.net.argv = nil
		set := map[string]string{"50-andaru-eth0.network": uplinkDHCP}
		if conf != "" {
			set[sshConf], set[sshKeys] = conf, keys
		}
		id := b.gen(set)
		if err := b.r.Activate(t.Context(), id); err != nil {
			t.Fatal(err)
		}
		if err := b.r.Confirm(t.Context(), id); err != nil {
			t.Fatal(err)
		}
	}
	touched := func() bool {
		return slices.ContainsFunc(b.net.argv, func(a string) bool {
			return strings.Contains(a, sshUnit) && !strings.Contains(a, "is-active") && !strings.Contains(a, "show -p ActiveState")
		})
	}
	step("Port 22\n")
	if b.net.ran("systemctl restart --no-block "+sshUnit) != 1 {
		t.Fatalf("not started: %q", b.net.argv)
	}
	step("Port 22\n")
	if touched() {
		t.Fatalf("an unchanged configuration touched sshd: %q", b.net.argv)
	}
	keys = "ssh-ed25519 BBBB c@d\n"
	step("Port 22\n")
	if got, _ := os.ReadFile(filepath.Join(b.net.root, sshKeys)); touched() || string(got) != keys {
		t.Fatalf("new keys: %q placed, sshd %q", got, b.net.argv)
	}
	step("Port 2222\n")
	if b.net.ran("systemctl restart --no-block "+sshUnit) != 1 {
		t.Fatalf("a new port did not restart sshd: %q", b.net.argv)
	}
	b.reboot()
	b.net.argv = nil
	if err := b.r.Boot(t.Context()); err != nil {
		t.Fatal(err)
	}
	if b.net.ran("systemctl start --no-block "+sshUnit) != 1 {
		t.Fatalf("not queued at boot: %q", b.net.argv)
	}
	step("")
	if b.net.ran("systemctl stop "+sshUnit) != 1 || b.exists(sshConf[1:]) || b.exists(sshKeys[1:]) {
		t.Fatalf("not stopped: %q", b.net.argv)
	}
}

// An sshd that cannot run on its configuration, as on a port another service holds, fails the apply (#605), and so
// does one whose restart systemd has not yet run, while the old sshd still reads active.
func TestSSHThatDoesNotRunFailsTheApply(t *testing.T) {
	for name, set := range map[string]func(*fakeNetworkd){
		"crashes": func(f *fakeNetworkd) { f.crashes = map[string]bool{sshUnit: true} },
		"queued":  func(f *fakeNetworkd) { f.queued = map[string]bool{sshUnit: true} },
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				b := newBench(t)
				b.live(one)
				set(b.net)
				id := b.gen(map[string]string{"50-andaru-eth0.network": uplinkDHCP, sshConf: "Port 2222\n", sshKeys: "ssh-ed25519 AAAA a@b\n"})
				if err := b.r.Activate(t.Context(), id); err == nil {
					t.Fatal("activation succeeded although sshd does not run")
				}
				if g := b.read(id); g.State.State != Failed || g.Reason == nil || g.Reason.Key != verifyNotRunning || g.Reason.Params["unit"] != sshUnit {
					t.Fatalf("state = %+v", g.State)
				}
			})
		})
	}
}

const sshManaged = "# listen-interfaces [\"eth0\"]\nPort 22\nListenAddress 127.0.0.1\nListenAddress 192.0.2.1\nInclude /run/andaru-ssh/listen.conf\n"

// sshBench is a zoneBench whose live generation also runs SSH, where eth0 is the management segment.
func sshBench(t *testing.T, zone ...string) *bench {
	t.Helper()
	b := zoneBench(t, zone...)
	b.net.held["eth0"] = []string{"192.0.2.1"}
	b.applySSH(t, `# management-zones ["tailscale0"]`)
	return b
}

// applySSH activates and confirms a generation with SSH on, whose filter starts with line.
func (b *bench) applySSH(t *testing.T, line string) {
	t.Helper()
	b.applySSHConf(t, line, sshManaged)
}

func (b *bench) applySSHConf(t *testing.T, line, conf string) {
	t.Helper()
	id := b.gen(map[string]string{"50-andaru-eth0.network": uplinkDHCP, filterEntry: line + "\n" + script("aa"), sshConf: conf,
		webConf: "ANDARU_WEB_ARGS=--listen 192.0.2.1:8443 --origin https://192.0.2.1:8443\n"})
	if err := b.r.Activate(t.Context(), id); err != nil {
		t.Fatal(err)
	}
	if err := b.r.Confirm(t.Context(), id); err != nil {
		t.Fatal(err)
	}
}

func (b *bench) sync(t *testing.T) {
	t.Helper()
	if err := b.r.SyncPrefixes(t.Context()); err != nil {
		t.Fatal(err)
	}
}

// listens fails unless sshd listens on loopback and exactly want besides.
func (b *bench) listens(t *testing.T, when string, want ...string) {
	t.Helper()
	got := slices.Sorted(slices.Values(b.net.sshBound))
	if want = slices.Sorted(slices.Values(append(want, "127.0.0.1"))); !slices.Equal(got, want) {
		t.Fatalf("%s: sshd listens on %v, want %v", when, got, want)
	}
}

func (b *bench) sshRestarts() int { return b.net.ran("systemctl restart " + sshUnit) }

// sshd listens on the management segment's addresses, IPv6 among them, and where the web interface does in the
// management zones, from the apply on. The sync follows each address that comes, goes or becomes ready, and restarts
// sshd for nothing else.
func TestSSHFollowsTheAddresses(t *testing.T) {
	b := sshBench(t, "100.64.0.1", "fe80::1")
	b.listens(t, "applied", "192.0.2.1", "100.64.0.1")
	before := b.sshRestarts()
	b.sync(t)
	if b.sshRestarts() != before {
		t.Fatal("an unchanged sync restarted sshd")
	}

	b.net.held["tailscale0"] = []string{"100.64.0.2"}
	b.sync(t)
	b.listens(t, "new zone address", "192.0.2.1", "100.64.0.2")

	// A delegated address on management: not yet usable, it is left out without a restart for each sync meanwhile.
	b.net.tentative = map[string]bool{"2001:db8::1": true}
	b.net.held["eth0"] = []string{"192.0.2.1", "2001:db8::1"}
	b.sync(t)
	before = b.sshRestarts()
	b.sync(t)
	b.listens(t, "tentative address", "192.0.2.1", "100.64.0.2")
	if b.sshRestarts() != before {
		t.Fatal("a tentative address restarts sshd at each sync")
	}
	b.net.tentative = nil
	b.sync(t)
	b.listens(t, "address ready", "192.0.2.1", "100.64.0.2", "2001:db8::1")

	b.net.held["tailscale0"] = nil
	b.sync(t)
	b.listens(t, "zone address gone", "192.0.2.1", "2001:db8::1")
}

// A static management address that is not there when sshd starts, as at boot, stops neither sshd nor its other
// listeners, and is listened on once it comes.
func TestSSHListensOnALateManagementAddress(t *testing.T) {
	b := sshBench(t, "100.64.0.1")
	b.net.held["eth0"] = nil
	b.reboot()
	for _, dir := range []string{"/run/andaru-web", "/run/andaru-ssh"} { // tmpfiles.d
		if err := os.MkdirAll(b.r.Root+dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := b.r.Boot(t.Context()); err != nil {
		t.Fatal(err)
	}
	b.listens(t, "booted", "100.64.0.1")
	b.net.held["eth0"] = []string{"192.0.2.1"}
	b.sync(t)
	b.listens(t, "address came", "192.0.2.1", "100.64.0.1")
}

// sshd also listens on every address of a segment chosen for it, followed as the others, and no longer once it is not
// chosen.
func TestSSHListensOnAChosenSegment(t *testing.T) {
	b := sshBench(t, "100.64.0.1")
	b.net.held["eth1"] = []string{"198.51.100.1"}
	b.sync(t)
	b.listens(t, "not chosen", "192.0.2.1", "100.64.0.1")
	b.applySSHConf(t, `# management-zones ["tailscale0"]`, strings.Replace(sshManaged, "Port", "# listen-further [\"eth1\"]\nPort", 1))
	b.listens(t, "chosen", "192.0.2.1", "100.64.0.1", "198.51.100.1")
	b.net.held["eth1"] = []string{"198.51.100.7", "2001:db8::7"}
	b.sync(t)
	b.listens(t, "new address", "192.0.2.1", "100.64.0.1", "198.51.100.7", "2001:db8::7")
	b.applySSH(t, `# management-zones ["tailscale0"]`)
	b.listens(t, "no longer chosen", "192.0.2.1", "100.64.0.1")
}

// sshd ends on more than 16 addresses, so it is given no more: management's come first, then the zones', then those of
// the segments chosen for SSH, IPv4 before IPv6 in each.
func TestSSHListensOnNoMoreThanSshdTakes(t *testing.T) {
	b := sshBench(t, "100.64.0.1")
	b.net.held["eth0"] = []string{"2001:db8::1", "192.0.2.1", "169.254.7.1", "fe80::1"}
	b.net.held["eth1"] = []string{"2001:db8:1::1"}
	want := []string{"192.0.2.1", "169.254.7.1", "2001:db8::1", "100.64.0.1"}
	for i := range 20 {
		a := fmt.Sprintf("10.0.0.%d", 100+i)
		b.net.held["eth1"] = append(b.net.held["eth1"], a)
		if len(want) < 15 { // loopback is the sixteenth
			want = append(want, a)
		}
	}
	b.applySSHConf(t, `# management-zones ["tailscale0"]`, strings.Replace(sshManaged, "Port", "# listen-further [\"eth1\"]\nPort", 1))
	b.listens(t, "applied", want...)
	before := b.sshRestarts()
	b.sync(t)
	if b.sshRestarts() != before {
		t.Fatal("the addresses left out restart sshd at each sync")
	}
	b.net.held["eth1"] = b.net.held["eth1"][:2]
	b.sync(t)
	b.listens(t, "room again", "192.0.2.1", "169.254.7.1", "2001:db8::1", "100.64.0.1", "10.0.0.100", "2001:db8:1::1")
}

// sshd follows a card the kernel names differently since the reboot by its MAC, as the filter does, and takes no other
// card for one that is gone.
func TestSSHFollowsARenamedCard(t *testing.T) {
	b := sshBench(t, "100.64.0.1")
	b.net.held["eth0"] = []string{"192.0.2.7"}
	for cards, want := range map[string][]string{
		"# listen-interfaces [\"eth7\"]\n# interface eth7 02:00:00:00:00:01\n": {"100.64.0.1", "192.0.2.7"},
		"# listen-interfaces [\"eth0\"]\n# interface eth0 02:00:00:00:00:99\n": {"100.64.0.1"},
	} {
		b.applySSHConf(t, `# management-zones ["tailscale0"]`, cards+"Port 22\nListenAddress 127.0.0.1\nInclude /run/andaru-ssh/listen.conf\n")
		b.listens(t, cards, want...)
	}
}

// A restart that fails is tried again, and addresses that cannot be read change nothing.
func TestSSHRetriesAFailedRestart(t *testing.T) {
	b := sshBench(t, "100.64.0.1")
	b.net.held["tailscale0"] = []string{"100.64.0.2"}
	b.net.fail = "systemctl restart " + sshUnit
	if err := b.r.SyncPrefixes(t.Context()); err == nil {
		t.Fatal("a failed restart is not reported")
	}
	b.net.fail = ""
	b.sync(t)
	b.listens(t, "retried", "192.0.2.1", "100.64.0.2")
	b.net.fail = "ip -j address show"
	before := b.sshRestarts()
	if err := b.r.SyncPrefixes(t.Context()); err == nil || b.sshRestarts() != before {
		t.Fatalf("unreadable addresses: %v, %d restarts", err, b.sshRestarts()-before)
	}
	b.listens(t, "unreadable", "192.0.2.1", "100.64.0.2")

	// An address only went: nothing is missing, yet sshd still listens on it until it is restarted.
	b.net.held["tailscale0"] = nil
	b.net.fail = "systemctl restart " + sshUnit
	if err := b.r.SyncPrefixes(t.Context()); err == nil {
		t.Fatal("a failed restart is not reported")
	}
	b.net.fail = ""
	b.sync(t)
	b.listens(t, "address gone, retried", "192.0.2.1")
}

// In recovery sshd also listens on every address of the recovery segments, and no longer after it. A
// rollback brings back the listeners of the generation before, and SSH turned off leaves nothing behind.
func TestSSHListensThroughRecoveryAndRollback(t *testing.T) {
	b := sshBench(t, "100.64.0.1")
	b.net.devices["eth1"] = true
	b.net.held["eth0"], b.net.held["eth1"] = nil, []string{"192.168.2.1", "192.168.3.7"}
	id := b.gen(map[string]string{"50-andaru-eth0.network": uplinkDHCP, sshConf: sshManaged,
		filterEntry: "# interface eth9 02:00:00:00:00:99\n" +
			`# recovery {"management":["eth9"],"segments":[{"interface":"eth1","cards":["eth1"],"listen":"192.168.2.1"}]}` + "\n" + script("bb"),
		webConf: "ANDARU_WEB_ARGS=--listen 192.0.2.1:8443 --origin https://192.0.2.1:8443\n"})
	if err := b.r.Activate(t.Context(), id); err != nil {
		t.Fatal(err)
	}
	b.listens(t, "recovery", "192.168.2.1", "192.168.3.7")
	b.net.held["eth0"] = []string{"192.0.2.1"}
	if err := b.r.Rollback(t.Context(), id, "requested"); err != nil {
		t.Fatal(err)
	}
	b.listens(t, "rolled back", "192.0.2.1", "100.64.0.1")

	off := b.gen(map[string]string{"50-andaru-eth0.network": uplinkDHCP})
	if err := b.r.Activate(t.Context(), off); err != nil {
		t.Fatal(err)
	}
	if b.net.sshBound != nil || b.exists("run/andaru-ssh/listen.conf") {
		t.Fatalf("SSH off: listens on %v", b.net.sshBound)
	}
}
