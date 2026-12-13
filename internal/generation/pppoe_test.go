package generation

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

const (
	pppUnitPath    = "/run/systemd/system/andaru-pppoe-pp0.service"
	pppOptionsPath = "/run/andaru-ppp/pp0.options"
	pppNetworkBody = "[Match]\nName=pp0\nType=ppp\n\n[Network]\nKeepConfiguration=yes\n"
	pppUnit0       = "andaru-pppoe-pp0.service"
)

func session(options string) map[string]string {
	return map[string]string{
		"50-andaru-eth0.network": uplinkDHCP, "50-andaru-pp0.network": pppNetworkBody,
		pppUnitPath: "[Service]\nExecStart=/usr/sbin/pppd file " + pppOptionsPath + "\n", pppOptionsPath: options,
	}
}

// sessionCommands is what a step asked systemd about PPPoE sessions.
func (b *bench) sessionCommands(from int) []string {
	b.net.mu.Lock()
	defer b.net.mu.Unlock()
	return slices.DeleteFunc(slices.Clone(b.net.argv[from:]), func(c string) bool {
		return !strings.HasPrefix(c, "systemctl ") || !strings.Contains(c, "andaru-pppoe-") && c != "systemctl daemon-reload"
	})
}

// dialer makes the fake pppd: a stop takes pp0 away, and a start brings it up only on the password "one".
func (b *bench) dialer() {
	b.net.devices["pp0"] = true
	b.net.ppp = map[string]string{"pp0": "203.0.113.7/32"}
	b.net.apply()
	b.net.onRun = func(command string) {
		switch command {
		case "systemctl stop " + pppUnit0:
			delete(b.net.ppp, "pp0")
			delete(b.net.devices, "pp0")
			delete(b.net.address, "pp0")
		case "systemctl start --no-block " + pppUnit0:
			// A session rendered with noip negotiates no IPv4: the fake never brings it up.
			if data, _ := os.ReadFile(filepath.Join(b.net.root, pppOptionsPath)); strings.Contains(string(data), `"one"`) &&
				!strings.Contains(string(data), "\nnoip\n") {
				b.net.devices["pp0"] = true
				b.net.ppp["pp0"] = "203.0.113.7/32"
				b.net.address["pp0"] = []string{"203.0.113.7/32"}
			}
		}
	}
}

func (b *bench) applyConfirmed(files map[string]string) error {
	b.t.Helper()
	id := b.gen(files)
	if err := b.r.Activate(b.t.Context(), id); err != nil {
		return err
	}
	return b.r.Confirm(b.t.Context(), id)
}

func TestSessionsRestartOnlyWhenTheirFilesChange(t *testing.T) {
	b := newBench(t)
	b.live(one)
	reload, stop, start := "systemctl daemon-reload", "systemctl stop "+pppUnit0, "systemctl start --no-block "+pppUnit0
	for _, s := range []struct {
		name  string
		files map[string]string
		want  []string
	}{
		{"new", session("password \"one\"\n"), []string{reload, stop, start}},
		{"unchanged", session("password \"one\"\n"), []string{reload, start}},
		// The old pppd is stopped and gone before the new one starts, so verification never sees the old session.
		{"new password", session("password \"two\"\n"), []string{reload, stop, start}},
		{"dropped", one, []string{stop, reload}},
		{"none before or after", one, nil},
	} {
		from := len(b.net.argv)
		if err := b.applyConfirmed(s.files); err != nil {
			t.Fatalf("%s: %v", s.name, err)
		}
		// The session's interface does not exist in the fake: its .network is not waited for.
		if got := b.sessionCommands(from); !slices.Equal(got, s.want) {
			t.Fatalf("%s: commands = %q, want %q", s.name, got, s.want)
		}
		if s.name == "new" {
			info, err := os.Stat(filepath.Join(b.net.root, pppOptionsPath))
			if err != nil || info.Mode().Perm() != 0o600 {
				t.Fatalf("options: %v %v; they hold the password", info, err)
			}
		}
	}
	for _, path := range []string{pppUnitPath, pppOptionsPath, pppStamp("pp0")} {
		if b.exists(path) {
			t.Fatalf("%s is still there after the session was dropped", path)
		}
	}
}

func TestSessionThatWasUpMustComeBack(t *testing.T) {
	b := newBench(t)
	b.live(session("password \"one\"\n"))
	b.dialer()
	b.r.VerifyWait = 100 * b.r.Poll
	id := b.gen(session("password \"wrong\"\n"))
	if err := b.r.Activate(t.Context(), id); err == nil || !strings.Contains(err.Error(), "pp0 lost its IPv4 address") {
		t.Fatalf("activate = %v, want a failure for the lost session", err)
	}
	// Restored: the old options are back and the session redialled on them.
	data, _ := os.ReadFile(filepath.Join(b.net.root, pppOptionsPath))
	if string(data) != "password \"one\"\n" || b.net.ppp["pp0"] == "" {
		t.Fatalf("options after the restore = %q, session %q", data, b.net.ppp["pp0"])
	}
}

func TestSessionThatWasUpMayBeDropped(t *testing.T) {
	b := newBench(t)
	b.live(session("password \"one\"\n"))
	b.dialer()
	if err := b.applyConfirmed(one); err != nil {
		t.Fatalf("dropping a session that was up: %v", err)
	}
	if b.net.devices["pp0"] {
		t.Fatal("pp0 is still up")
	}
}

// The default route goes with the session on purpose when the new set gives none (#603); one it gives still has to come.
func TestDroppedSessionTakesItsDefaultRoute(t *testing.T) {
	static := "[Match]\nName=eth0\n\n[Network]\nAddress=192.168.1.1/24\n"
	for name, c := range map[string]struct{ next, want string }{
		"no route next": {static, ""},
		"a lease next":  {uplinkDHCP, "the IPv4 default route is gone"},
	} {
		t.Run(name, func(t *testing.T) {
			b := newBench(t)
			b.r.VerifyWait = 100 * b.r.Poll
			files := session("password \"one\"\n")
			files["50-andaru-eth0.network"] = "[Match]\nName=eth0\n\n[Network]\nLLDP=no\n"
			b.live(files)
			b.dialer()
			b.net.leaseRoute, b.net.noLease = true, true
			if got, err := b.r.observe(t.Context(), false); err != nil || !slices.Equal(got.routes, []string{"pp0"}) {
				t.Fatalf("routes before = %v %v", got.routes, err)
			}
			err := b.applyConfirmed(map[string]string{"50-andaru-eth0.network": c.next})
			if c.want == "" && err != nil || c.want != "" && (err == nil || !strings.Contains(err.Error(), c.want)) {
				t.Fatalf("apply = %v, want %q", err, c.want)
			}
		})
	}
}

// An IPv6-only session negotiates no IPv4: it gives no IPv4 default route, nor an address to wait for (#603).
func TestIPv6OnlySessionGivesNoIPv4Route(t *testing.T) {
	b := newBench(t)
	b.r.VerifyWait = 100 * b.r.Poll
	files := session("password \"one\"\n")
	files["50-andaru-eth0.network"] = "[Match]\nName=eth0\n\n[Network]\nLLDP=no\n"
	b.live(files)
	b.dialer()
	b.net.leaseRoute, b.net.noLease = true, true
	if got, err := b.r.observe(t.Context(), false); err != nil || !slices.Equal(got.routes, []string{"pp0"}) {
		t.Fatalf("routes before = %v %v", got.routes, err)
	}
	next := session("password \"one\"\nnoip\n")
	next["50-andaru-eth0.network"] = files["50-andaru-eth0.network"]
	if err := b.applyConfirmed(next); err != nil {
		t.Fatalf("apply = %v", err)
	}
}

// A unit systemd never loaded cannot be stopped, and is not running: as after a crash between placing the files and
// the reload, or a reset run again after one.
func TestStoppingAnUnloadedSessionIsNoError(t *testing.T) {
	for _, loaded := range []bool{false, true} {
		b := newBench(t)
		b.live(session("password \"one\"\n"))
		b.net.fail, b.net.pppLoaded = "systemctl stop "+pppUnit0, loaded
		err := b.applyConfirmed(one)
		if !loaded && err != nil {
			t.Fatalf("not loaded: apply = %v", err)
		}
		if loaded && (err == nil || !strings.Contains(err.Error(), "stop the PPPoE session "+pppUnit0)) {
			t.Fatalf("loaded: apply = %v, want the failed stop", err)
		}
	}
}

func TestBootStartsSessions(t *testing.T) {
	b := newBench(t)
	b.live(one)
	if err := b.applyConfirmed(session("password \"one\"\n")); err != nil {
		t.Fatal(err)
	}
	b.reboot()
	if err := b.r.Boot(t.Context()); err != nil {
		t.Fatal(err)
	}
	want := []string{"systemctl daemon-reload", "systemctl stop " + pppUnit0, "systemctl start --no-block " + pppUnit0}
	if got := b.sessionCommands(0); !slices.Equal(got, want) {
		t.Fatalf("commands = %q, want %q", got, want)
	}
	if info, err := os.Stat(filepath.Join(b.net.root, pppOptionsPath)); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("options: %v %v", info, err)
	}
}

// Moving a DHCP uplink to PPPoE on the same interface, from Andaru's own file or the factory one: the parent gives up
// its address, and the session must carry the default route instead.
func TestDHCPUplinkMovesToPPPoE(t *testing.T) {
	parent := "[Match]\nName=eth0\n\n[Network]\nLinkLocalAddressing=no\n"
	for _, s := range []struct {
		name, password, want string
		factory              bool
	}{
		{"up", "one", "", false},
		{"up from the factory file", "one", "", true},
		{"never up", "wrong", "the IPv4 default route is gone, and these PPPoE sessions are not up or have no IPv4 address: pp0.", false},
		// A parent that also takes a lease of its own must still get one.
		{"parent keeps DHCP", "one", "eth0 lost its IPv4 address", false},
	} {
		b := newBench(t)
		if s.factory {
			writeFile(t, filepath.Join(b.net.root, netDir, "99-andaru-factory.network"), uplinkDHCP)
		} else {
			b.live(one)
		}
		b.dialer()
		delete(b.net.ppp, "pp0")
		delete(b.net.devices, "pp0")
		b.net.apply()
		b.r.VerifyWait = 100 * b.r.Poll
		files := session("nic-eth0\npassword \"" + s.password + "\"\n")
		files["50-andaru-eth0.network"] = parent
		if s.name == "parent keeps DHCP" {
			files["50-andaru-eth0.network"] = uplinkDHCP
			b.net.noLease = true
		}
		err := b.applyConfirmed(files)
		if (err == nil) != (s.want == "") || err != nil && !strings.Contains(err.Error(), s.want) {
			t.Fatalf("%s: apply = %v, want %q", s.name, err, s.want)
		}
	}
}

// Only a PPPoE parent may give up its address: any other interface that loses its own is still rolled back.
func TestInterfaceThatIsNoParentKeepsItsAddress(t *testing.T) {
	b := newBench(t)
	b.net.devices["eth1"] = true
	lan := "[Match]\nName=eth1\n\n[Network]\nAddress=192.168.1.1/24\n"
	b.live(map[string]string{"50-andaru-eth0.network": uplinkDHCP, "50-andaru-eth1.network": lan})
	b.r.VerifyWait = 100 * b.r.Poll
	files := session("nic-eth0\npassword \"one\"\n")
	files["50-andaru-eth1.network"] = "[Match]\nName=eth1\n\n[Network]\nLinkLocalAddressing=no\n"
	id := b.gen(files)
	if err := b.r.Activate(t.Context(), id); err == nil || !strings.Contains(err.Error(), "eth1 lost its IPv4 address") {
		t.Fatalf("activate = %v, want eth1's lost address", err)
	}
}

func TestAsksIPv4(t *testing.T) {
	for data, want := range map[string]bool{
		"DHCP=yes\n": true, "DHCP=ipv4\n": true, "Address=192.0.2.1/24\n": true, "Address=nonsense\n": true,
		"DHCP=ipv6\n": false, "DHCP=no\n": false, "Address=2001:db8::1/64\n": false, "": false,
	} {
		if got := asksIPv4([]byte("[Network]\n" + data)); got != want {
			t.Errorf("asksIPv4(%q) = %v, want %v", data, got, want)
		}
	}
}
