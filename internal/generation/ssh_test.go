package generation

import (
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
		return slices.ContainsFunc(b.net.argv, func(a string) bool { return strings.Contains(a, sshUnit) && !strings.Contains(a, "is-active") && !strings.Contains(a, "show -p ActiveState") })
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
// does one whose restart systemd has not yet run, while the old sshd still reads active. So does andaru-web.
func TestUnitThatDoesNotRunFailsTheApply(t *testing.T) {
	for name, tc := range map[string]struct {
		unit string
		set  func(*fakeNetworkd)
	}{
		"sshd crashes": {sshUnit, func(f *fakeNetworkd) { f.crashes = map[string]bool{sshUnit: true} }},
		"sshd queued":  {sshUnit, func(f *fakeNetworkd) { f.queued = map[string]bool{sshUnit: true} }},
		"web crashes":  {webUnit, func(f *fakeNetworkd) { f.crashes = map[string]bool{webUnit: true} }},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				b := newBench(t)
				b.live(one)
				tc.set(b.net)
				set := map[string]string{"50-andaru-eth0.network": uplinkDHCP}
				if tc.unit == sshUnit {
					set[sshConf], set[sshKeys] = "Port 5355\n", "ssh-ed25519 AAAA a@b\n"
				} else {
					saved := lookupWebUser
					lookupWebUser = func() (int, int, error) { return os.Getuid(), os.Getgid(), nil }
					t.Cleanup(func() { lookupWebUser = saved })
					if err := os.MkdirAll(b.net.root+"/run/andaru-web", 0o710); err != nil {
						t.Fatal(err)
					}
					set[webConf] = "ANDARU_WEB_ARGS=--listen 192.0.2.1:8443 --origin https://192.0.2.1:8443\n"
				}
				id := b.gen(set)
				if err := b.r.Activate(t.Context(), id); err == nil {
					t.Fatalf("activation succeeded although %s does not run", tc.unit)
				}
				if g := b.read(id); g.State.State != Failed || g.Reason == nil || g.Reason.Key != verifyNotRunning || g.Reason.Params["unit"] != tc.unit {
					t.Fatalf("state = %+v", g.State)
				}
			})
		})
	}
}
