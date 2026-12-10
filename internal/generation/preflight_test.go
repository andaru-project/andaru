package generation

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/andaru-project/andaru/internal/msg"
)

// Every service's checker judges the file the generation would place, as it would place it, before anything is placed;
// the copies and the staging directory are gone afterwards.
func TestPreflightChecksEachServicesFile(t *testing.T) {
	b := newBench(t)
	files := filtered(map[string]string{
		"50-andaru-ens18.network":            wanNetwork,
		"50-andaru-ens19.network":            lanNetwork,
		keaFile:                              `{"Dhcp4":{}}`,
		kea6File:                             kea6Base,
		kea6Template:                         templateBody,
		unboundFile:                          "server:\n",
		sshConf:                              "Port 2222\n",
		syslogConf:                           "global()\n",
		pppUnitPrefix + "pp0.service":        "[Service]\nExecStart=/usr/sbin/pppd\n",
		addonServicePrefix + "demo.service":  "[Service]\nExecStart=/usr/bin/podman\n",
		addonServicePrefix + "demo.socket":   "[Socket]\nListenStream=8080\n",
		addonQuadletPrefix + "box.container": "[Container]\nImage=example\n",
		openvpnUnitPrefix + "ovpn0.service":  "[Service]\nExecStart=/usr/sbin/openvpn\n",
		sshKeys:                              "",
	}, "aa")
	g := b.read(b.gen(files))
	next, err := b.r.files(g)
	if err != nil {
		t.Fatal(err)
	}
	checked := map[string]string{} // tool and flags: the file it was given
	var units []string
	b.net.onRun = func(command string) {
		fields := strings.Fields(command)
		switch fields[0] {
		case "systemd-analyze":
			for _, unit := range fields[3:] {
				data, _ := os.ReadFile(unit)
				units = append(units, filepath.Base(unit)+" "+string(data))
			}
		case "env":
			dir, _ := strings.CutPrefix(fields[1], "QUADLET_UNIT_DIRS=")
			data, _ := os.ReadFile(filepath.Join(dir, "andaru-addon-box.container"))
			checked[strings.Join(fields[2:], " ")] = string(data)
		default:
			data, _ := os.ReadFile(fields[len(fields)-1])
			checked[strings.Join(fields[:len(fields)-1], " ")] = string(data)
		}
	}
	if err := b.r.preflight(t.Context(), g, next); err != nil {
		t.Fatal(err)
	}
	want := map[string]string{
		"nft -c -f":                           script("aa"),
		"kea-dhcp4 -t":                        `{"Dhcp4":{}}`,
		"unbound-checkconf":                   "server:\n",
		"sshd -G -f":                          "Port 2222\n",
		"rsyslogd -N1 -f":                     "global()\n",
		"/usr/libexec/podman/quadlet -dryrun": "[Container]\nImage=example\n",
	}
	kea6 := checked["kea-dhcp6 -t"]
	delete(checked, "kea-dhcp6 -t")
	if !maps.Equal(checked, want) {
		t.Fatalf("checked %q\nwant %q", checked, want)
	}
	// The template is filled from the generation's own network files, not the live ones.
	if !strings.Contains(kea6, `"subnet": "2001:db8:0:1::/64"`) {
		t.Fatalf("DHCPv6 checked without its delegated subnets: %q", kea6)
	}
	slices.Sort(units)
	if wantUnits := []string{
		"andaru-addon-demo.service [Service]\nExecStart=/usr/bin/podman\n",
		"andaru-addon-demo.socket [Socket]\nListenStream=8080\n",
		"andaru-openvpn-ovpn0.service [Service]\nExecStart=/usr/sbin/openvpn\n",
		"andaru-pppoe-pp0.service [Service]\nExecStart=/usr/sbin/pppd\n",
	}; !slices.Equal(units, wantUnits) {
		t.Fatalf("systemd verified %q", units)
	}
	// Each copy sits beside the live file, where the service's SELinux type applies, and is gone afterwards.
	for _, command := range b.net.argv {
		fields := strings.Fields(command)
		path := fields[len(fields)-1]
		if fields[0] == "nft" || fields[0] == "systemd-analyze" || fields[0] == "env" {
			continue
		}
		if dir := strings.TrimPrefix(filepath.Dir(path), b.net.root); !slices.Contains([]string{"/run/andaru-kea", "/run/andaru-unbound", "/run/andaru-ssh", "/run/andaru-syslog"}, dir) || !strings.HasSuffix(path, ".preflight") {
			t.Fatalf("%q checked a copy elsewhere", command)
		}
		if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("%s left behind: %v", path, err)
		}
	}
	if left, _ := filepath.Glob(filepath.Join(b.net.root, "run", "andaru-preflight*")); len(left) > 0 {
		t.Fatalf("staging left behind: %q", left)
	}
}

// A refusal fails the apply before anything changes: the files, networkd and the pointers stay, and the reason names the
// service and carries its checker's words. Kea's refusal of an interface networkd has not created yet is no refusal.
func TestPreflightRefusalChangesNothing(t *testing.T) {
	for _, c := range []struct {
		fail, service string
		files         map[string]string
	}{
		{"nft -c", "nftables", filtered(two, "bb")},
		{"kea-dhcp4 -t", "Kea", served(`{"Dhcp4":{}}`)},
		{"unbound-checkconf", "Unbound", served(`{"Dhcp4":{}}`)},
		{"sshd -G", "OpenSSH", map[string]string{sshConf: "Port 2222\n"}},
		{"rsyslogd -N1", "rsyslog", map[string]string{syslogConf: "global()\n"}},
		{"systemd-analyze verify", "systemd", map[string]string{pppUnitPrefix + "pp0.service": "[Service]\n"}},
		{"env QUADLET_UNIT_DIRS", "Podman", map[string]string{addonQuadletPrefix + "box.container": "[Container]\n"}},
	} {
		t.Run(c.service, func(t *testing.T) {
			b := newBench(t)
			b.live(one)
			files := maps.Clone(c.files)
			maps.Copy(files, one)
			id := b.gen(files)
			b.net.fail, b.net.failWith = c.fail, "line 3: bad option"
			if c.service == "OpenSSH" {
				b.net.exit = exec.Command("/bin/sh", "-c", "exit 255").Run() // as sshd refuses
			}
			if c.service != "Kea" {
				// Only Kea's refusal of a missing interface waits for settle's check.
				b.net.failWith += ": interface 'vlan99' doesn't exist in the system"
			}
			// systemd also warns of the units the staged ones depend on, quoting any value of theirs.
			b.net.failWith += "\nother.service:2: Invalid environment assignment, ignoring: TOKEN=hunter2-not-in-the-store"
			err := b.r.Activate(t.Context(), id)
			reason := b.read(id).Reason
			if err == nil || reason == nil || reason.Key != preflightRefused || reason.Params["service"] != c.service {
				t.Fatalf("activation %v, reason %+v", err, reason)
			}
			detail, _ := reason.Params["detail"].(string)
			if !strings.Contains(detail, "line 3: bad option") || strings.Contains(detail, "/andaru-preflight/") ||
				c.service == "systemd" && strings.Contains(detail, "hunter2") {
				t.Fatalf("detail %q", detail)
			}
			if g := b.read(id); g.State.State != Failed || deref(g.Previous) != 1 {
				t.Fatalf("state = %+v", g.State)
			}
			left, _ := filepath.Glob(filepath.Join(b.net.root, "run", "*", "*.preflight"))
			if staging, _ := filepath.Glob(filepath.Join(b.net.root, "run", "andaru-preflight*")); len(left)+len(staging) > 0 {
				t.Fatalf("left behind: %q %q", left, staging)
			}
			b.wantDisk(one)
			b.wantPointers(1, 0, 0, 1)
			if b.index("networkctl reload") >= 0 || b.index("systemctl") >= 0 {
				t.Fatalf("a refused generation touched the box: %q", b.net.argv)
			}
		})
	}

	for _, c := range []struct{ file, tool, refusal string }{
		{keaFile, "kea-dhcp4", "interface 'vlan99' doesn't exist in the system"},
		{kea6File, "kea-dhcp6", "interface 'vlan99' is not present in the system"},
	} {
		b := newBench(t)
		b.net.fail, b.net.failWith = c.tool+" -t", c.refusal
		b.net.onRun = func(command string) {
			if command == c.tool+" -t "+c.file {
				b.net.fail = "" // networkd has made it by settle's check
			}
		}
		if err := b.r.Activate(t.Context(), b.gen(map[string]string{c.file: "{}"})); err != nil {
			t.Fatalf("%s: a missing interface refused the apply before networkd could make it: %v", c.tool, err)
		}
	}
}

// A checker that could not run judged nothing: the apply fails, but the generation is not recorded as refused, so it
// may be applied again.
func TestPreflightCheckerThatDidNotRunRefusesNothing(t *testing.T) {
	killed := exec.Command("/bin/sh", "-c", "kill -KILL $$").Run() // as runTool's deadline ends a checker
	for name, breakIt := range map[string]func(*fakeNetworkd){
		"missing":   func(f *fakeNetworkd) { f.noNft = true },
		"killed":    func(f *fakeNetworkd) { f.fail, f.exit = "nft -c", killed },
		"env's 127": func(f *fakeNetworkd) { f.fail, f.exit = "nft -c", exec.Command("/bin/sh", "-c", "exit 127").Run() },
	} {
		b := newBench(t)
		b.live(one)
		breakIt(b.net)
		id := b.gen(filtered(two, "bb"))
		if err := b.r.Activate(t.Context(), id); err == nil || errors.As(err, new(*msg.Error)) {
			t.Fatalf("%s: activation %v", name, err)
		}
		if _, err := os.Stat(filepath.Join(b.dir, itoa(id), "state.json")); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("%s: the generation was given a state: %v", name, err)
		}
		b.wantDisk(one)
		b.wantPointers(1, 0, 0, 1)
	}

	// Nor did one the apply's own deadline or cancellation ended, whatever it exited with.
	b := newBench(t)
	ctx, cancel := context.WithCancel(t.Context())
	b.net.fail = "nft -c"
	b.net.onRun = func(command string) {
		if strings.HasPrefix(command, "nft -c") {
			cancel()
		}
	}
	id := b.gen(filtered(two, "bb"))
	if err := b.r.Activate(ctx, id); err == nil || errors.As(err, new(*msg.Error)) {
		t.Fatalf("cancelled: activation %v", err)
	}
	if _, err := os.Stat(filepath.Join(b.dir, itoa(id), "state.json")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("cancelled: the generation was given a state: %v", err)
	}
}

// What a killed apply left (its staging, a copy) goes with the next preflight.
func TestPreflightReclaimsAKilledRunsLeftovers(t *testing.T) {
	b := newBench(t)
	stale := []string{filepath.Join(b.net.root, sshConf+".preflight"), filepath.Join(b.net.root, "run", "andaru-preflight", "run", "x")}
	for _, path := range stale {
		writeFile(t, path, "left")
	}
	if err := b.r.Activate(t.Context(), b.gen(one)); err != nil {
		t.Fatal(err)
	}
	for _, path := range stale {
		if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("%s kept: %v", path, err)
		}
	}
}

// systemd-analyze also warns of the live units the staged ones depend on, quoting their values: only its lines about a
// staged unit reach the refusal, and with none, its exit status. Its error reads as runTool reports it.
func TestPreflightKeepsOnlySystemdsLinesAboutStagedUnits(t *testing.T) {
	const own = "andaru-pppoe-pp0.service: Command /usr/bin/nosuch is not executable: No such file or directory"
	for stderr, want := range map[string]string{
		"/run/systemd/system/dep.service:3: Invalid syntax, ignoring: \"TOKEN=hunter2\"\n" + own:        own,
		"/run/systemd/system/x-andaru-pppoe-pp0.service:3: Invalid syntax, ignoring: \"TOKEN=hunter2\"": "exit status 1",
	} {
		b := newBench(t)
		b.r.Run = func(_ context.Context, name string, args ...string) ([]byte, error) {
			if filepath.Base(name) != "systemd-analyze" {
				return nil, nil
			}
			return nil, fmt.Errorf("%s %v: %w: %s", name, args, exitOne(), stderr)
		}
		g := b.read(b.gen(map[string]string{pppUnitPrefix + "pp0.service": "[Service]\n"}))
		next, err := b.r.files(g)
		if err != nil {
			t.Fatal(err)
		}
		err = b.r.preflight(t.Context(), g, next)
		if refused, ok := errors.AsType[*msg.Error](err); !ok || refused.Params["detail"] != want {
			t.Fatalf("refusal %v, want the detail %q", err, want)
		}
	}
}
