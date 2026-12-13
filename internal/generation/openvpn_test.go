package generation

import (
	"context"
	"maps"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
)

const (
	ovpnUnitPath = "/run/systemd/system/andaru-openvpn-ovpn0.service"
	ovpnConf     = "/run/andaru-openvpn/ovpn0/openvpn.conf"
	ovpnCCD      = "/run/andaru-openvpn/ovpn0/ccd/laptop"
	ovpnKey      = "/run/andaru-openvpn/ovpn0/cert.key"
	ovpnUnit0    = "andaru-openvpn-ovpn0.service"
)

func instance(conf string) map[string]string {
	files := maps.Clone(one)
	files[ovpnUnitPath] = "[Service]\nExecStart=/usr/sbin/openvpn --config " + ovpnConf + "\n"
	files[ovpnConf] = conf
	files[ovpnCCD] = "ifconfig-push 10.8.0.9 255.255.255.0\n"
	files[ovpnKey] = "KEY\n"
	files["50-andaru-ovpn0.network"] = "[Match]\nName=ovpn0\n\n[Network]\nKeepConfiguration=yes\nIPv6AcceptRA=no\n"
	return files
}

func (b *bench) openvpnCommands(from int) []string {
	b.net.mu.Lock()
	defer b.net.mu.Unlock()
	return slices.DeleteFunc(slices.Clone(b.net.argv[from:]), func(c string) bool {
		return !strings.HasPrefix(c, "systemctl ") || strings.HasPrefix(c, "systemctl show ") || !strings.Contains(c, "andaru-openvpn-") && c != "systemctl daemon-reload"
	})
}

// An instance restarts only when its files change; one dropped is stopped and its directory goes. Its interface,
// which a client makes only once connected, is not waited for.
func TestOpenVPNRestartsOnlyWhenItsFilesChange(t *testing.T) {
	b := newBench(t)
	b.live(one)
	reload, stop, start := "systemctl daemon-reload", "systemctl stop "+ovpnUnit0, "systemctl start --no-block "+ovpnUnit0
	changedCCD := instance("dev ovpn0\n")
	changedCCD[ovpnCCD] = "ifconfig-push 10.8.0.10 255.255.255.0\n"
	for _, s := range []struct {
		name  string
		files map[string]string
		want  []string
	}{
		{"new", instance("dev ovpn0\n"), []string{reload, stop, start}},
		{"unchanged", instance("dev ovpn0\n"), []string{reload, start}},
		{"ccd changed", changedCCD, []string{reload, stop, start}},
		{"dropped", one, []string{stop, reload}},
		{"none before or after", one, nil},
	} {
		from := len(b.net.argv)
		if err := b.applyConfirmed(s.files); err != nil {
			t.Fatalf("%s: %v", s.name, err)
		}
		if got := b.openvpnCommands(from); !slices.Equal(got, s.want) {
			t.Fatalf("%s: commands = %q, want %q", s.name, got, s.want)
		}
		if s.name == "new" {
			info, err := os.Stat(filepath.Join(b.net.root, ovpnKey))
			dir, derr := os.Stat(filepath.Join(b.net.root, "/run/andaru-openvpn/ovpn0"))
			if err != nil || info.Mode().Perm() != 0o400 || derr != nil || dir.Mode().Perm() != 0o700 {
				t.Fatalf("key %v %v, directory %v %v", info, err, dir, derr)
			}
		}
	}
	for _, path := range []string{ovpnUnitPath, "/run/andaru-openvpn/ovpn0", openvpnStamp("ovpn0")} {
		if b.exists(path) {
			t.Fatalf("%s is still there after the instance was dropped", path)
		}
	}
}

// A server that does not start fails the apply (#615), also while it reads active before it binds its port; a client,
// which may wait for its server, does not.
func TestOpenVPNServerThatDoesNotRunFailsTheApply(t *testing.T) {
	for name, c := range map[string]struct {
		conf  string
		set   func(*fakeNetworkd)
		fails bool
	}{
		"server":            {"dev ovpn0\nserver 10.8.0.0 255.255.255.0\n", func(f *fakeNetworkd) { f.crashes = map[string]bool{ovpnUnit0: true} }, true},
		"server, not bound": {"dev ovpn0\nserver 10.8.0.0 255.255.255.0\n", func(f *fakeNetworkd) { f.preparing = map[string]bool{ovpnUnit0: true} }, true},
		"client":            {"dev ovpn0\nclient\n", func(f *fakeNetworkd) { f.crashes = map[string]bool{ovpnUnit0: true} }, false},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				b := newBench(t)
				b.live(one)
				c.set(b.net)
				id := b.gen(instance(c.conf))
				err := b.r.Activate(t.Context(), id)
				if !c.fails {
					if err != nil {
						t.Fatal(err)
					}
					return
				}
				if g := b.read(id); err == nil || g.State.State != Failed || g.Reason == nil || g.Reason.Key != verifyNotRunning || g.Reason.Params["unit"] != ovpnUnit0 {
					t.Fatalf("err %v, state = %+v", err, g.State)
				}
			})
		})
	}
}

// Boot starts the instances of the generation it copies into /run, labelled for OpenVPN.
func TestOpenVPNBootStartsInstances(t *testing.T) {
	b := newBench(t)
	b.live(one)
	if err := b.applyConfirmed(instance("dev ovpn0\n")); err != nil {
		t.Fatal(err)
	}
	b.reboot()
	writeFile(t, filepath.Join(b.net.root, restorecon), "")
	if err := b.r.Boot(t.Context()); err != nil {
		t.Fatal(err)
	}
	b.net.mu.Lock()
	defer b.net.mu.Unlock()
	if !slices.Contains(b.net.argv, "systemctl start --no-block "+ovpnUnit0) || !slices.Contains(b.net.argv, "restorecon -RF /run/andaru-openvpn") {
		t.Fatalf("boot: %q", b.net.argv)
	}
}

// With no live generation, a teardown still stops an instance left running and removes its files.
func TestOpenVPNTeardownWithoutLiveGeneration(t *testing.T) {
	b := newBench(t)
	for path, data := range map[string]string{ovpnUnitPath: "[Service]\n", ovpnConf: "dev ovpn0\n"} {
		full := filepath.Join(b.net.root, path)
		if err := os.MkdirAll(filepath.Dir(full), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	from := len(b.net.argv)
	if err := b.r.Teardown(t.Context()); err != nil {
		t.Fatal(err)
	}
	if got := b.openvpnCommands(from); !slices.Equal(got, []string{"systemctl stop " + ovpnUnit0, "systemctl daemon-reload"}) {
		t.Fatalf("commands = %q", got)
	}
	if b.exists(ovpnUnitPath) || b.exists("/run/andaru-openvpn/ovpn0") {
		t.Fatal("the instance's files stay")
	}
}

func TestOpenVPNCertificateSync(t *testing.T) {
	b := newBench(t)
	b.live(one)
	if err := b.applyConfirmed(instance("dev ovpn0\n")); err != nil {
		t.Fatal(err)
	}
	sync := CertSync{OpenVPN: map[string]map[string]string{"ovpn0": {"cert.key": "KEY\n"}, "ovpn1": {"cert.key": "NEW\n"}}}
	from := len(b.net.argv)
	if err := b.r.SyncCertificates(t.Context(), sync); err != nil {
		t.Fatal(err)
	}
	if got := b.openvpnCommands(from); len(got) != 0 {
		t.Fatalf("unchanged or unrealized: %q", got)
	}
	sync.OpenVPN["ovpn0"] = map[string]string{"cert.key": "NEW\n", "cert.crt": "CERT\n"}
	b.net.fail = "systemctl try-restart " + ovpnUnit0
	if err := b.r.SyncCertificates(t.Context(), sync); err == nil {
		t.Fatal("a failed restart is no error")
	}
	if data, _ := os.ReadFile(filepath.Join(b.net.root, ovpnKey)); string(data) != "NEW\n" || !b.exists(openvpnDir+"ovpn0.restart-pending") {
		t.Fatalf("key %q, pending %v", data, b.exists(openvpnDir+"ovpn0.restart-pending"))
	}
	// The files are in place already: the pending marker alone carries the restart, and the stamp follows it.
	b.net.fail = ""
	from = len(b.net.argv)
	if err := b.r.SyncCertificates(t.Context(), sync); err != nil {
		t.Fatal(err)
	}
	if got := b.openvpnCommands(from); !slices.Equal(got, []string{"systemctl try-restart " + ovpnUnit0}) || b.exists(openvpnDir+"ovpn0.restart-pending") {
		t.Fatalf("retry: %q", got)
	}
	// The next apply renders the files cert-sync placed: the instance, already running on them, is not restarted.
	renewed := instance("dev ovpn0\n")
	renewed[ovpnKey] = "NEW\n"
	renewed["/run/andaru-openvpn/ovpn0/cert.crt"] = "CERT\n"
	from = len(b.net.argv)
	if err := b.applyConfirmed(renewed); err != nil {
		t.Fatal(err)
	}
	if got := b.openvpnCommands(from); slices.Contains(got, "systemctl stop "+ovpnUnit0) {
		t.Fatalf("restarted again after cert-sync: %q", got)
	}
	// A client's restart is queued: it is ready only once connected.
	client := instance("client\ndev ovpn0\n")
	if err := b.applyConfirmed(client); err != nil {
		t.Fatal(err)
	}
	from = len(b.net.argv)
	sync.OpenVPN["ovpn0"] = map[string]string{"cert.key": "NEWER\n"}
	if err := b.r.SyncCertificates(t.Context(), sync); err != nil {
		t.Fatal(err)
	}
	if got := b.openvpnCommands(from); !slices.Equal(got, []string{"systemctl try-restart --no-block " + ovpnUnit0}) {
		t.Fatalf("client: %q", got)
	}
	for _, bad := range []CertSync{{OpenVPN: map[string]map[string]string{"ovpn0": {"openvpn.conf": "x"}}}, {OpenVPN: map[string]map[string]string{"../x": {"cert.key": "x"}}}} {
		if err := bad.Validate(); err == nil {
			t.Fatalf("%+v is valid", bad)
		}
	}
}

func TestParseOpenVPNStatus(t *testing.T) {
	lines := []string{
		"TITLE\tOpenVPN 2.7.0",
		"HEADER\tCLIENT_LIST\tCommon Name\tReal Address\tVirtual Address\tVirtual IPv6 Address\tBytes Received\tBytes Sent\tConnected Since\tConnected Since (time_t)\tUsername\tClient ID\tPeer ID\tData Channel Cipher",
		"CLIENT_LIST\talice\t198.51.100.4:51000\t10.8.0.6\tfd00:8::1000\t1200\t3400\t2026-11-28 10:00:00\t1795860000\tUNDEF\t7\t0\tAES-256-GCM",
		"HEADER\tROUTING_TABLE\tVirtual Address\tCommon Name",
		"ROUTING_TABLE\t10.8.0.6\talice",
		"GLOBAL_STATS\tdco_enabled\t1",
	}
	clients, dco := parseOpenVPNStatus(lines)
	want := OpenVPNClient{ID: "7", CommonName: "alice", RealAddress: "198.51.100.4:51000", VirtualAddress: "10.8.0.6", Virtual6: "fd00:8::1000",
		BytesReceived: 1200, BytesSent: 3400, ConnectedSince: 1795860000, Cipher: "AES-256-GCM"}
	if len(clients) != 1 || clients[0] != want || dco == nil || !*dco {
		t.Fatalf("%+v %v", clients, dco)
	}
	if clients, dco := parseOpenVPNStatus([]string{"TITLE\tOpenVPN"}); len(clients) != 0 || dco != nil {
		t.Fatalf("client mode: %+v %v", clients, dco)
	}
}

// fakeManagement answers one management connection: the greeting, then reply to whatever command arrives.
func fakeManagement(t *testing.T, reply string) *string {
	t.Helper()
	got := new(string)
	old := openvpnDial
	t.Cleanup(func() { openvpnDial = old })
	openvpnDial = func(ctx context.Context, path string) (net.Conn, error) {
		if path != "/root/run/andaru-openvpn/run/ovpn0.sock" {
			t.Errorf("socket %s", path)
		}
		// A pipe has no buffer: the command is read before the greeting, which a socket would have buffered, is written.
		client, server := net.Pipe()
		go func() {
			defer server.Close()
			buf := make([]byte, 256)
			n, _ := server.Read(buf)
			*got = string(buf[:n])
			_, _ = server.Write([]byte(">INFO:OpenVPN Management Interface Version 5\r\n" + reply))
		}()
		return client, nil
	}
	return got
}

func TestDisconnectOpenVPNClient(t *testing.T) {
	got := fakeManagement(t, ">CLIENT:DISCONNECT,7\r\nSUCCESS: client-kill command succeeded\r\n")
	if err := DisconnectOpenVPNClient(t.Context(), "/root", "ovpn0", "7"); err != nil || *got != "client-kill 7 HALT\n" {
		t.Fatalf("%v %q", err, *got)
	}
	fakeManagement(t, "ERROR: client-kill command failed\r\n")
	if err := DisconnectOpenVPNClient(t.Context(), "/root", "ovpn0", "8"); err == nil || !strings.Contains(err.Error(), "client-kill command failed") {
		t.Fatalf("refused: %v", err)
	}
	for _, c := range [][2]string{{"ovpn0", "7 \nsignal SIGTERM"}, {"ovpn0", "-1"}, {"ovpn0", "07"}, {"../x", "7"}} {
		if err := DisconnectOpenVPNClient(t.Context(), "/root", c[0], c[1]); err == nil {
			t.Fatalf("%q accepted", c)
		}
	}
}

// OpenVPNNotRunning names the placed servers systemd does not report running, as activation checks them; a client,
// which may wait for its server, is not asked about, and a server that cannot be read or asked about hides no other's
// outage (#622).
func TestOpenVPNNotRunning(t *testing.T) {
	root := t.TempDir() + "/"
	if down, err := OpenVPNNotRunning(t.Context(), root, nil); down != nil || err != nil {
		t.Fatalf("no units: down %v, err %v", down, err)
	}
	for name, conf := range map[string]string{"ovpn0": "dev ovpn0\nserver 10.8.0.0 255.255.255.0\n", "ovpn1": "dev ovpn1\nclient\n",
		"ovpn2": "dev ovpn2\nserver 10.9.0.0 255.255.255.0\n", "ovpn3": "dev ovpn3\nserver 10.10.0.0 255.255.255.0\n"} {
		writeFile(t, root+openvpnUnitPrefix+name+".service", "[Service]\n")
		writeFile(t, root+openvpnDir+name+"/openvpn.conf", conf)
	}
	running := map[string]bool{"andaru-openvpn-ovpn2.service": true, "andaru-openvpn-ovpn3.service": true}
	var asked []string
	var fails string
	run := func(_ context.Context, _ string, args ...string) ([]byte, error) {
		unit := args[len(args)-1]
		asked = append(asked, unit)
		if unit == fails {
			return nil, os.ErrDeadlineExceeded
		}
		if running[unit] {
			return []byte("ActiveState=active\nJob=\nStatusText=Initialization Sequence Completed\n"), nil
		}
		return []byte("ActiveState=failed\nJob=\nStatusText=\n"), nil
	}
	if down, err := OpenVPNNotRunning(t.Context(), root, run); err != nil || !slices.Equal(down, []string{ovpnUnit0}) || slices.Contains(asked, "andaru-openvpn-ovpn1.service") {
		t.Fatalf("down %v, err %v, asked %v", down, err, asked)
	}
	// A server systemd does not answer for leaves the other's outage named.
	fails = "andaru-openvpn-ovpn2.service"
	if down, err := OpenVPNNotRunning(t.Context(), root, run); err == nil || !slices.Equal(down, []string{ovpnUnit0}) {
		t.Fatalf("down %v, err %v", down, err)
	}
	fails = ""
	running[ovpnUnit0] = true
	if down, err := OpenVPNNotRunning(t.Context(), root, run); err != nil || len(down) != 0 {
		t.Fatalf("down %v, err %v", down, err)
	}
	// So does one whose file cannot be read.
	running[ovpnUnit0] = false
	if err := os.Chmod(root+openvpnDir+"ovpn3/openvpn.conf", 0); err != nil {
		t.Fatal(err)
	}
	if _, err := os.ReadFile(root + openvpnDir + "ovpn3/openvpn.conf"); err == nil {
		t.Skip("running as root: an unreadable file cannot be made")
	}
	if down, err := OpenVPNNotRunning(t.Context(), root, run); err == nil || !slices.Equal(down, []string{ovpnUnit0}) {
		t.Fatalf("down %v, err %v", down, err)
	}
}
