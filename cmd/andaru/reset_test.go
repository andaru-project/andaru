package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/andaru-project/andaru/internal/config"
	"github.com/andaru-project/andaru/internal/host"
	"github.com/andaru-project/andaru/internal/identity"
	"github.com/andaru-project/andaru/internal/kept"
	"github.com/andaru-project/andaru/internal/reset"
)

const resetTestPassword = "unique-reset-password-41"

// newResetBench points the reset at a box below a temporary directory, booted with the kernel argument quiet, and
// returns the seed of each reset that is started.
func newResetBench(t *testing.T) *[]config.InstallSeed {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("the reset requires root")
	}
	root, started := t.TempDir(), &[]config.InstallSeed{}
	old, oldLinks := resetBox, resetReadLinks
	t.Cleanup(func() { resetBox, resetReadLinks = old, oldLinks })
	resetBox = reset.Box{StateDir: filepath.Join(root, "state"), KeptRoot: filepath.Join(root, "kept"), UpdateDir: filepath.Join(root, "update"), Root: root,
		Run: func(_ context.Context, name string, args ...string) ([]byte, error) {
			switch filepath.Base(name) {
			case "ostree":
				return []byte(`{"deployments":[{"checksum":"c","stateroot":"default","serial":0,"booted":true}]}`), nil
			case "systemd-run":
				raw, err := os.ReadFile(filepath.Join(root, "state/.andaru-reset-seed.json"))
				seed, refused := config.ReadInstallSeed(raw)
				if err != nil || refused != nil {
					t.Errorf("the seed: %v %v", err, refused)
				}
				if strings.Contains(string(raw), resetTestPassword) {
					t.Error("the seed holds the password")
				}
				*started = append(*started, seed)
				return nil, nil
			}
			return nil, errors.New("not a command of the bench: " + name)
		}}
	resetReadLinks = func(context.Context) ([]host.LinkStatus, error) {
		return []host.LinkStatus{
			{Name: "eno1", LinkType: "ether", PermanentAddress: "52:54:00:aa:bb:01", OperState: "up"},
			{Name: "eno2", LinkType: "ether", PermanentAddress: "52:54:00:aa:bb:02", OperState: "up"},
		}, nil
	}
	const link = "/ostree/boot.0/default/k/0"
	for path, body := range map[string]string{
		"proc/cmdline": "quiet ostree=" + link, "boot/loader/entries/ostree-1.conf": "options quiet rw ostree=" + link + "\n",
		"sysroot/ostree/deploy/default/deploy/c.0/x": "", "sysroot/ostree/boot.0/default/k/x": "", "state/x": "", "kept/x": "",
	} {
		path = filepath.Join(root, path)
		if err := errors.Join(os.MkdirAll(filepath.Dir(path), 0o700), os.WriteFile(path, []byte(body), 0o600)); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink("../../../deploy/default/deploy/c.0", filepath.Join(root, "sysroot", link)); err != nil {
		t.Fatal(err)
	}
	return started
}

// keptTestLAN is a kept management LAN, 192.168.1.1/24 on the first port.
func keptTestLAN(t *testing.T) []byte {
	t.Helper()
	const lnk, seg, zon = "lnk_00000001-0000-4000-8000-000000000001", "seg_00000001-0000-4000-8000-000000000001", "zon_00000001-0000-4000-8000-000000000001"
	closure, err := config.LANClosure([]byte(`{"schemaVersion":5,"management":{"segment":"` + seg + `"},
		"links":[{"id":"` + lnk + `","name":"lan0","kind":"ethernet","permanentMac":"52:54:00:aa:bb:01","mtu":1500,"enabled":true}],
		"segments":[{"id":"` + seg + `","name":"Management LAN","link":"` + lnk + `","zone":"` + zon + `","addressing":{"ipv4":{"mode":"static","addresses":["192.168.1.1/24"]},"ipv6":{"mode":"none"}}}],
		"zones":[{"id":"` + zon + `","name":"LAN"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	return closure
}

func keepTestLAN(t *testing.T) {
	t.Helper()
	store, err := kept.OpenIn(resetBox.KeptRoot, resetBox.StateDir)
	if err == nil {
		err = store.Put(t.Context(), "last-lan", keptTestLAN(t), true)
	}
	if err != nil {
		t.Fatal(err)
	}
}

func TestResetUsage(t *testing.T) {
	for _, args := range [][]string{{}, {"run", "--yes"}, {"go"}, {"run", "now"}, {"status"}, {"abort"}} {
		var stderr bytes.Buffer
		if code := runFactoryReset(context.Background(), "/run/x.sock", args, &bytes.Buffer{}, &stderr); code != 2 {
			t.Fatalf("%q: code %d %s", args, code, stderr.String())
		}
	}
}

// answer types each line at its prompt on the test terminal and returns the CLI's exit code.
func answer(t *testing.T, args []string, lines ...[2]string) (int, string) {
	t.Helper()
	master, _, restore := withBackupPTY(t)
	defer restore()
	code := make(chan int, 1)
	var stdout, stderr bytes.Buffer
	go func() { code <- runFactoryReset(context.Background(), "/run/none.sock", args, &stdout, &stderr) }()
	for _, l := range lines {
		var transcript bytes.Buffer // of its own, as a refused answer is followed by the same prompt
		awaitBackupPromptOrExit(t, master, l[0], &transcript, code)
		master.Write([]byte(l[1] + "\n"))
	}
	select {
	case c := <-code:
		return c, stdout.String() + stderr.String()
	case <-time.After(10 * time.Second):
		t.Fatal("the CLI did not finish")
		return 0, ""
	}
}

var resetPasswordLines = [][2]string{{"New password for admin", resetTestPassword}, {"Repeat the new password", resetTestPassword}}

// On a box with a kept LAN the reset asks for its DHCP server only, and says which kernel arguments go.
func TestResetPrompts(t *testing.T) {
	started := newResetBench(t)
	keepTestLAN(t)
	code, out := answer(t, []string{"run"}, append(slices.Clone(resetPasswordLines),
		[2]string{"DHCP server", "10.0.0.1-10.0.0.9"}, [2]string{"DHCP server", "192.168.1.20-192.168.1.30"},
		[2]string{"portable backup", ""}, [2]string{"FACTORY RESET", "FACTORY RESET"})...)
	if code != 0 || len(*started) != 1 {
		t.Fatalf("code %d, %d started: %s", code, len(*started), out)
	}
	seed := (*started)[0]
	if seed.LAN == nil || seed.Management != nil || *seed.DHCP != (config.ManagementDHCP{Enabled: true, First: "192.168.1.20", Last: "192.168.1.30"}) {
		t.Errorf("seed %s %+v %+v", seed.LAN, seed.Management, seed.DHCP)
	}
	if r := seed.Reset; r == nil || r.Actor.ID != "root" || r.Source != "local" || *r.Backup {
		t.Errorf("record %+v", r)
	}
	if !identity.ValidConsoleHash([]byte(seed.AdminConsoleHash)) {
		t.Errorf("console hash %q", seed.AdminConsoleHash)
	}
	if !strings.Contains(out, "These kernel arguments go too: quiet\n") {
		t.Errorf("printed %s", out)
	}
}

// A box without a kept LAN is asked for one, so it always comes back reachable.
func TestResetAsksForALAN(t *testing.T) {
	started := newResetBench(t)
	code, out := answer(t, []string{"run"}, append(slices.Clone(resetPasswordLines),
		[2]string{"Management port", ""}, [2]string{"Management port", "2"}, [2]string{"[192.168.1.1/24]", "10.9.8.1/24"}, [2]string{"[10.9.8.100-10.9.8.199]", ""},
		[2]string{"portable backup", ""}, [2]string{"FACTORY RESET", "FACTORY RESET"})...)
	if code != 0 || len(*started) != 1 {
		t.Fatalf("code %d, %d started: %s", code, len(*started), out)
	}
	seed := (*started)[0]
	if seed.LAN != nil || *seed.Management != (config.SeedManagement{MAC: "52:54:00:aa:bb:02", Address: "10.9.8.1/24"}) ||
		*seed.DHCP != (config.ManagementDHCP{Enabled: true, First: "10.9.8.100", Last: "10.9.8.199"}) {
		t.Errorf("seed %s %+v %+v", seed.LAN, seed.Management, seed.DHCP)
	}
}

func TestResetCancelled(t *testing.T) {
	password := slices.Clip(append(slices.Clone(resetPasswordLines), [2]string{"DHCP server", ""}))
	for name, lines := range map[string][][2]string{
		"wrong phrase": append(password, [][2]string{{"portable backup", ""}, {"FACTORY RESET", "factory reset"}}...),
		// A refused password cancels the reset before its backup is written.
		"passwords differ":          {{"New password for admin", resetTestPassword}, {"Repeat the new password", "another-password-2026"}},
		"password refused":          {{"New password for admin", "admin-2026-box"}, {"Repeat the new password", "admin-2026-box"}},
		"backup that would be lost": append(password, [2]string{"portable backup", "/var/backup.zip"}),
	} {
		t.Run(name, func(t *testing.T) {
			started := newResetBench(t)
			keepTestLAN(t)
			if code, out := answer(t, []string{"run"}, lines...); code == 0 || len(*started) != 0 {
				t.Fatalf("not cancelled: code %d, %d started, %s", code, len(*started), out)
			}
		})
	}
}

// A backup goes neither beside /var, whatever its path is called, nor into memory.
func TestBackupPathAllowed(t *testing.T) {
	link := filepath.Join(t.TempDir(), "usb")
	if err := os.Symlink("/var", link); err != nil {
		t.Fatal(err)
	}
	for path, allowed := range map[string]bool{
		"/var/b.zip": false, "/var/lib/../b.zip": false, link + "/b.zip": false, "/etc/b.zip": false, "/dev/shm/b.zip": false, "/no/such/directory/b.zip": false,
		"/proc/b.zip": true, // a file system of its own, as a mounted disk is
	} {
		if err := backupPathAllowed(path); (err == nil) != allowed {
			t.Errorf("%s: %v", path, err)
		}
	}
}

// Each of the box's own file systems counts, though most hosts have two of them on one device.
func TestBackupPathOnEachFileSystem(t *testing.T) {
	old := fileSystemOf
	t.Cleanup(func() { fileSystemOf = old })
	usb := t.TempDir()
	for on, allowed := range map[string]bool{"/": false, "/sysroot": false, "/var": false, "/boot": false, "/mnt/other": true} {
		fileSystemOf = func(path string) (string, string, error) {
			if path == usb {
				path = on
			}
			return path, "xfs", nil // the device is named after its mount point
		}
		if err := backupPathAllowed(usb + "/b.zip"); (err == nil) != allowed {
			t.Errorf("on the file system of %s: %v", on, err)
		}
	}
	for _, memory := range []string{"tmpfs", "ramfs", "devtmpfs"} {
		fileSystemOf = func(path string) (string, string, error) { return path, memory, nil }
		if backupPathAllowed(usb+"/b.zip") == nil {
			t.Errorf("a backup in memory (%s) was accepted", memory)
		}
	}
	// A box's own file system that cannot be read allows nothing; one that is not there, as on another host, is passed over.
	for failure, allowed := range map[error]bool{errors.New("findmnt failed"): false, fs.ErrNotExist: true} {
		fileSystemOf = func(path string) (string, string, error) {
			if path == "/sysroot" {
				return "", "", failure
			}
			return path, "xfs", nil
		}
		if err := backupPathAllowed(usb + "/b.zip"); (err == nil) != allowed {
			t.Errorf("with /sysroot: %v: %v", failure, err)
		}
	}
}

func TestTopMount(t *testing.T) {
	for out, want := range map[string][2]string{
		"8:1 xfs\n":                {"8:1", "xfs"},
		"0:50 autofs\n8:17 vfat\n": {"8:17", "vfat"},
		"":                         {},
		"8:1\n":                    {},
	} {
		if device, kind := topMount(out); device != want[0] || kind != want[1] {
			t.Errorf("%q: %q %q", out, device, kind)
		}
	}
}

// An apply that moves the web interface's addresses restarts the engine, which answers activating and then goes away:
// the apply is waited for until it awaits confirmation, and confirmed, though the confirmation's answer is lost (#684).
// One that ends any other way is a failure, with its reason, and is not confirmed.
func TestEngineApplyOutlastsTheEnginesRestart(t *testing.T) {
	old := applyPoll
	applyPoll = time.Millisecond
	t.Cleanup(func() { applyPoll = old })
	reply := func(state string) string {
		return `{"id":"3","savedVersion":"7","state":"` + state + `","createdAt":"2026-12-19T12:00:00Z","confirmTimeoutSeconds":120,"files":[]}`
	}
	const down, failed = "", `"state":"failed","reason":{"message":"The network was not verified in time.","key":"generation.reason.failed"}`
	for _, row := range []struct {
		name  string
		apply string
		// gets are the answers to the reads of the apply, the last one repeated; down is a connection cut.
		gets     []string
		confirms []string
		up       bool
		err      string
		asked    int
	}{
		{"no restart", reply("awaiting_confirmation"), []string{reply("awaiting_confirmation")}, []string{reply("confirmed")}, true, "", 1},
		{"restart", reply("activating"), []string{reply("activating"), down, down, reply("activating"), reply("awaiting_confirmation")},
			[]string{reply("confirmed")}, true, "", 1},
		{"the old engine cut while confirming", reply("activating"), []string{reply("awaiting_confirmation"), down, reply("awaiting_confirmation")},
			[]string{down, reply("confirmed")}, true, "", 2},
		{"the confirmation's answer lost", reply("activating"), []string{reply("awaiting_confirmation"), reply("confirmed")}, []string{down}, true, "", 1},
		{"failed at once", strings.Replace(reply("failed"), `"state":"failed"`, failed, 1), []string{reply("failed")}, nil, false, "not verified in time", 0},
		{"failed after the restart", reply("activating"), []string{down, strings.Replace(reply("failed"), `"state":"failed"`, failed, 1)}, nil, false, "not verified in time", 0},
		{"rolled back", reply("activating"), []string{reply("activating"), reply("rolled_back")}, nil, false, "rolled_back", 0},
		{"rolled back after a lost confirmation", reply("activating"), []string{reply("awaiting_confirmation"), reply("rolled_back")}, []string{down}, false,
			"is rolled_back; confirm: response unavailable", 1},
		{"the apply's own answer lost", down, nil, nil, false, "outcome may be unknown", 0},
	} {
		t.Run(row.name, func(t *testing.T) {
			gets, confirms, asked := row.gets, row.confirms, 0
			answer := func(w http.ResponseWriter, body string) {
				if body == down {
					panic(http.ErrAbortHandler) // cuts the connection
				}
				_, _ = io.WriteString(w, body)
			}
			socket := replySocket(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.Method + " " + r.URL.Path {
				case "GET /api/v1/versions":
					answer(w, `{"state":"saved","items":[]}`)
				case "POST /api/v1/applies":
					answer(w, row.apply)
				case "GET /api/v1/applies/3":
					next := gets[0]
					if len(gets) > 1 {
						gets = gets[1:]
					}
					answer(w, next)
				case "POST /api/v1/applies/3/confirmation":
					asked++
					next := confirms[0]
					if len(confirms) > 1 {
						confirms = confirms[1:]
					}
					answer(w, next)
				default:
					t.Errorf("asked %s %s", r.Method, r.URL.Path)
				}
			}))
			up, err := engineApply(t.Context(), socket, "7")
			if up != row.up || (err == nil) != (row.err == "") || err != nil && !strings.Contains(err.Error(), row.err) || asked != row.asked {
				t.Fatalf("up %v, error %v, confirmed %d times", up, err, asked)
			}
		})
	}
}

// A reset told to stop while it waits for its apply returns, unconfirmed, long before the wait's own limit.
func TestEngineApplyEndsWithItsContext(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	socket := replySocket(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/api/v1/versions":
			_, _ = io.WriteString(w, `{"state":"saved","items":[]}`)
		case r.Method == http.MethodGet:
			cancel()
			fallthrough
		default:
			_, _ = io.WriteString(w, `{"id":"3","savedVersion":"7","state":"activating","files":[]}`)
		}
	}))
	ended := make(chan error, 1)
	go func() {
		up, err := engineApply(ctx, socket, "7")
		if up {
			err = nil
		}
		ended <- err
	}()
	select {
	case err := <-ended:
		if err == nil || !strings.Contains(err.Error(), "apply 3 did not end") {
			t.Fatalf("error %v", err)
		}
	case <-time.After(30 * time.Second): // only ends a wait that goes on
		t.Fatal("still waiting after its context ended")
	}
}

// An apply that never ends is given up, unconfirmed, with what to look at.
func TestEngineApplyGivesUp(t *testing.T) {
	oldPoll, oldLimit := applyPoll, applyLimit
	applyPoll, applyLimit = time.Millisecond, 0
	t.Cleanup(func() { applyPoll, applyLimit = oldPoll, oldLimit })
	socket := replySocket(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/v1/versions" {
			_, _ = io.WriteString(w, `{"state":"saved","items":[]}`)
			return
		}
		_, _ = io.WriteString(w, `{"id":"3","savedVersion":"7","state":"activating","files":[]}`)
	}))
	if up, err := engineApply(t.Context(), socket, "7"); up || err == nil || !strings.Contains(err.Error(), "andaru ctl applies get 3") {
		t.Fatalf("up %v, error %v", up, err)
	}
}
