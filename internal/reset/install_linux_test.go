package reset

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/andaru-project/andaru/internal/authz"
	"github.com/andaru-project/andaru/internal/config"
	"github.com/andaru-project/andaru/internal/generation"
	"github.com/andaru-project/andaru/internal/kept"
	"github.com/andaru-project/andaru/internal/msg"
	"github.com/andaru-project/andaru/internal/update"
)

// disk is a fake installed disk below a temporary directory, with the few effects of ostree and the other commands
// that the reset's decisions rest on.
type disk struct {
	t        *testing.T
	box      Box
	list     []deployment
	commands []string
	layered  bool
	free     map[string]uint64
	fail     string // a command that starts so fails
	cut      int    // the command of this number fails, from 1
	mounted  string // what findmnt says of /var
	readOnly string // a directory that find makes writable
}

const kernelSize = 3 << 20

var diskArguments = []string{"root=UUID=r", "rw", "quiet"}

func newDisk(t *testing.T, list ...deployment) *disk {
	t.Helper()
	root := t.TempDir()
	d := &disk{t: t, free: map[string]uint64{"boot": 1 << 30, "sysroot": 1 << 30, "var": 1 << 30}}
	d.box = Box{StateDir: filepath.Join(root, "state"), KeptRoot: filepath.Join(root, "kept"), UpdateDir: filepath.Join(root, "update"), Root: root, Run: d.run,
		Free: func(path string) (uint64, error) { return d.free[filepath.Base(path)], nil }, Sync: d.sync}
	for _, dir := range []string{d.box.StateDir, d.box.KeptRoot} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	for _, v := range list {
		d.add(v)
		if v.Booted {
			d.mounted = "/dev/vda5 /" + v.Stateroot + " xfs\n"
			write(t, filepath.Join(root, "proc/cmdline"), "BOOT_IMAGE=(hd0,gpt3)/ostree/x/vmlinuz "+strings.Join(diskArguments, " ")+" "+d.link(v)+"\n")
		}
	}
	return d
}

func (d *disk) link(v deployment) string {
	return fmt.Sprintf("ostree=/ostree/boot.0/%s/k%s/%d", v.Stateroot, v.Checksum, v.Serial)
}

func (d *disk) entry(v deployment) string {
	return filepath.Join(d.box.Root, "boot/loader/entries", v.Stateroot+"-"+v.Checksum+"."+strconv.Itoa(v.Serial)+".conf")
}

// add puts v on the disk as ostree does: its directory, its kernel, the link between the two, and its menu entry.
func (d *disk) add(v deployment) {
	d.t.Helper()
	d.list = append(d.list, v)
	write(d.t, filepath.Join(d.box.at(v), "usr/file"), "x")
	write(d.t, filepath.Join(d.box.partition(), v.Stateroot, "data"), "x")
	if v.Staged {
		return
	}
	write(d.t, filepath.Join(d.box.kernels(), v.Stateroot+"-k"+v.Checksum, "vmlinuz"), strings.Repeat("k", kernelSize))
	link := filepath.Join(d.box.Root, "sysroot", strings.TrimPrefix(d.link(v), "ostree="))
	if err := os.MkdirAll(filepath.Dir(link), 0o700); err != nil {
		d.t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join("../../../deploy", v.path()), link); err != nil {
		d.t.Fatal(err)
	}
	write(d.t, d.entry(v), fmt.Sprintf("title x\noptions %s %s\nlinux /ostree/%s-k%s/vmlinuz\n", strings.Join(diskArguments, " "), d.link(v), v.Stateroot, v.Checksum))
}

func (d *disk) run(_ context.Context, name string, args ...string) ([]byte, error) {
	command := filepath.Base(name) + " " + strings.Join(args, " ")
	if d.fail != "" && strings.HasPrefix(command, d.fail) {
		return nil, errors.New("injected failure")
	}
	switch {
	case command == "ostree admin status --json":
		for i := range d.list {
			d.list[i].Index = i
		}
		return json.Marshal(map[string]any{"deployments": d.list})
	case command == "findmnt -nvro SOURCE,FSROOT,FSTYPE --mountpoint /var":
		return []byte(d.mounted), nil
	case command == "bootc status --json":
		return fmt.Appendf(nil, `{"status":{"booted":{"incompatible":%t}}}`, d.layered), nil
	}
	d.commands = append(d.commands, strings.ReplaceAll(command, d.box.Root, ""))
	if d.cut == len(d.commands) {
		return nil, errors.New("the power is cut")
	}
	if n, ok := strings.CutPrefix(command, "ostree admin undeploy "); ok {
		i, err := strconv.Atoi(n)
		if err != nil || d.list[i].Booted {
			d.t.Fatalf("%s: %v of %+v", command, err, d.list)
		}
		v := d.list[i]
		d.list = slices.Delete(d.list, i, i+1)
		_ = os.Remove(d.entry(v))
		return nil, os.RemoveAll(d.box.at(v))
	}
	if name, ok := strings.CutPrefix(command, "ostree admin stateroot-init "); ok {
		return nil, os.MkdirAll(filepath.Join(d.box.deployments(), name, "var"), 0o700)
	}
	if strings.HasPrefix(command, "find ") { // makes read-only subvolumes writable, and leaves out the running installation's
		if !strings.Contains(command, "-path "+filepath.Join(d.box.partition(), "andaru")+" -prune -o -inum 256 ") {
			d.t.Errorf("ran %s", command)
		}
		return nil, os.Chmod(d.readOnly, 0o700)
	}
	if dir, ok := strings.CutPrefix(command, "btrfs subvolume create "); ok {
		return nil, os.Mkdir(dir, 0o700)
	}
	return nil, nil
}

// sync is one of the commands: a cut there comes after everything before it.
func (d *disk) sync(dir string) error {
	_, err := d.run(d.t.Context(), "sync", dir)
	return err
}

// tree names what is on the disk: every stateroot, every kernel in /boot, and every directory on the partition of /var.
func (d *disk) tree() []string {
	d.t.Helper()
	var names []string
	for _, dir := range []string{d.box.deployments(), d.box.kernels(), d.box.partition()} {
		entries, err := os.ReadDir(dir)
		if err != nil {
			d.t.Fatal(err)
		}
		for _, e := range entries {
			names = append(names, filepath.Base(dir)+"/"+e.Name())
		}
	}
	return names
}

func testSeed(t *testing.T) config.InstallSeed {
	t.Helper()
	seed := NewSeed(testHashes(t), config.ManagementDHCP{}, authz.Actor{Kind: authz.ActorSystem, ID: "root"}, "local", false)
	seed.LAN = testLAN(t)
	return seed
}

func testLAN(t *testing.T) []byte {
	t.Helper()
	raw, err := json.Marshal(network(t))
	if err != nil {
		t.Fatal(err)
	}
	lan, err := config.LANClosure(raw)
	if err != nil {
		t.Fatal(err)
	}
	return lan
}

func (d *disk) leave(seed config.InstallSeed) []byte {
	d.t.Helper()
	raw, err := json.Marshal(seed)
	if err != nil {
		d.t.Fatal(err)
	}
	write(d.t, filepath.Join(d.box.StateDir, seedFile), string(raw))
	return raw
}

func wantKey(t *testing.T, err error, key msg.Key) {
	t.Helper()
	if m, ok := errors.AsType[*msg.Error](err); !ok || m.Key != key {
		t.Errorf("error %v, want %s", err, key)
	}
}

var (
	running  = deployment{Checksum: "new", Stateroot: "default", Booted: true}
	previous = deployment{Checksum: "old", Stateroot: "default"}
)

func TestSplitArguments(t *testing.T) {
	for _, c := range []struct{ args, keep, drop string }{
		{"rw $ignition_firstboot ostree=/ostree/boot.0/a/b/0 ignition.platform.id=metal", "rw ignition.platform.id=metal", ""},
		{"root=UUID=a rootflags=prjquota rootfstype=xfs boot=UUID=b", "root=UUID=a rootflags=prjquota rootfstype=xfs boot=UUID=b", ""},
		{"rd.luks.name=a=luks rd.luks.options=tpm2-device=auto rd.md.uuid=c rd.lvm.lv=v/l rd.dm=0 rd.auto", "rd.luks.name=a=luks rd.luks.options=tpm2-device=auto rd.md.uuid=c rd.lvm.lv=v/l rd.dm=0 rd.auto", ""},
		{"console=tty0 console=ttyS0,115200n8 mitigations=auto,nosmt panic=10", "console=tty0 console=ttyS0,115200n8 mitigations=auto,nosmt panic=10", ""},
		{"andaru.fs=btrfs andaru.btrfs.compress=lzo andaru.btrfs.atime=on andaru.btrfs.autodefrag=on", "andaru.fs=btrfs andaru.btrfs.compress=lzo andaru.btrfs.atime=on andaru.btrfs.autodefrag=on", ""},
		{"andaru.disk=/dev/vda andaru.btrfs=x", "", "andaru.disk=/dev/vda andaru.btrfs=x"},
		{"quiet rd.break rootwait roothash=x selinux=0 systemd.unit=rescue.target rd.luksish=1 consoleblank=0", "", "quiet rd.break rootwait roothash=x selinux=0 systemd.unit=rescue.target rd.luksish=1 consoleblank=0"},
	} {
		keep, drop := splitArguments(strings.Fields(c.args))
		if strings.Join(keep, " ") != c.keep || strings.Join(drop, " ") != c.drop || drop == nil {
			t.Errorf("%s:\nkept    %q\ndropped %q", c.args, keep, drop)
		}
	}
}

func TestDroppedArguments(t *testing.T) {
	d := newDisk(t, running, previous)
	if drop, err := d.box.DroppedArguments(t.Context()); err != nil || !slices.Equal(drop, []string{"quiet"}) || len(d.commands) != 0 {
		t.Errorf("dropped %q: %v, ran %q", drop, err, d.commands)
	}
}

// The steps, on a box that also has a previous image, a staged update, and what a cut reset left: a deployment, and a
// kernel copied in part, without an entry.
func TestInstall(t *testing.T) {
	d := newDisk(t, deployment{Checksum: "next", Stateroot: "default", Staged: true}, deployment{Checksum: "new", Stateroot: "andaru"}, running, previous)
	write(t, filepath.Join(d.box.kernels(), "andaru-kcut", "vmlinuz"), "k")
	write(t, filepath.Join(d.box.partition(), "andaru/andaru-install/install-seed.json"), "of the cut reset")
	raw := d.leave(testSeed(t))
	restarted := false
	if err := d.box.Install(t.Context(), func() error {
		restarted = update.Running(d.box.UpdateDir)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if !restarted {
		t.Error("not restarted under the update lock")
	}
	want := []string{
		"mount -o remount,rw /sysroot", "mount -o remount,rw /boot", "mount /dev/vda5 /run/andaru-var", "rpm-ostree cleanup -p -r",
		"ostree admin undeploy 3", "ostree admin undeploy 1", "ostree admin undeploy 0", "ostree admin cleanup", "sync /run/andaru-var",
		"ostree admin stateroot-init andaru", "sync /sysroot/ostree/deploy",
		"chcon system_u:object_r:var_t:s0 /run/andaru-var/andaru", "chcon system_u:object_r:var_lib_t:s0 /run/andaru-var/andaru/lib",
		"chcon system_u:object_r:var_t:s0 /run/andaru-var/andaru/andaru-install", "sync /run/andaru-var/andaru/andaru-install",
		"ostree admin deploy --stateroot=andaru --no-merge --origin-file=/sysroot/ostree/deploy/" + running.path() + ".origin --karg-append=root=UUID=r --karg-append=rw new",
	}
	if !slices.Equal(d.commands, want) {
		t.Errorf("ran\n%s\nwant\n%s", strings.Join(d.commands, "\n"), strings.Join(want, "\n"))
	}
	if got := d.tree(); !slices.Equal(got, []string{"deploy/andaru", "deploy/default", "ostree/default-knew", "andaru-var/andaru", "andaru-var/default"}) {
		t.Errorf("left %q", got)
	}
	seed := filepath.Join(d.box.partition(), "andaru/andaru-install/install-seed.json")
	got, err := os.ReadFile(seed)
	if err != nil || string(got) != string(raw) {
		t.Errorf("seed %s: %v", got, err)
	}
	if info, err := os.Stat(seed); err != nil || info.Mode().Perm() != 0o600 {
		t.Errorf("seed's mode: %v %v", info, err)
	}
	d.wantModes(map[string]os.FileMode{"andaru": 0o755, "andaru/lib": 0o755, "andaru/andaru-install": 0o700})
	if _, err = os.Stat(filepath.Join(d.box.partition(), "default/data")); err != nil {
		t.Errorf("the old installation's data: %v", err)
	}
	if _, err = os.Stat(filepath.Join(d.box.StateDir, seedFile)); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the seed stays in the old installation: %v", err)
	}
}

func (d *disk) wantModes(modes map[string]os.FileMode) {
	d.t.Helper()
	for name, mode := range modes {
		if info, err := os.Stat(filepath.Join(d.box.partition(), name)); err != nil || info.Mode().Perm() != mode {
			d.t.Errorf("mode of %s: %v %v, want %o", name, info, err, mode)
		}
	}
}

// On btrfs the state is a subvolume of the new installation, which others can pass through, whatever the unit's umask.
func TestInstallOnBtrfs(t *testing.T) {
	d := newDisk(t, running)
	d.mounted = "/dev/vda5 /default btrfs\n"
	d.leave(testSeed(t))
	if err := d.box.Install(t.Context(), func() error { return nil }); err != nil {
		t.Fatal(err)
	}
	want := []string{
		"chcon system_u:object_r:var_t:s0 /run/andaru-var/andaru",
		"chcon system_u:object_r:var_lib_t:s0 /run/andaru-var/andaru/lib",
		"btrfs subvolume create /run/andaru-var/andaru/lib/andaru",
		"chcon system_u:object_r:var_lib_t:s0 /run/andaru-var/andaru/lib/andaru",
		"chcon system_u:object_r:var_t:s0 /run/andaru-var/andaru/andaru-install",
		"sync /run/andaru-var/andaru/andaru-install",
	}
	if i := slices.Index(d.commands, want[0]); i < 0 || !slices.Equal(d.commands[i:len(d.commands)-1], want) {
		t.Errorf("ran\n%s\nwant\n%s", strings.Join(d.commands, "\n"), strings.Join(want, "\n"))
	}
	d.wantModes(map[string]os.FileMode{"andaru": 0o755, "andaru/lib": 0o755, "andaru/lib/andaru": 0o711, "andaru/andaru-install": 0o700})
}

// Wherever the power is cut, a directory on the partition is only left beside a stateroot, which says that something
// is left, and the next reset or cleanup gets to its end.
func TestEveryCut(t *testing.T) {
	fresh := deployment{Checksum: "new", Stateroot: "andaru", Booted: true}
	for name, c := range map[string]struct {
		list []deployment
		do   func(d *disk) error
	}{
		"reset": {[]deployment{{Checksum: "new", Stateroot: "andaru"}, running, previous}, func(d *disk) error {
			d.leave(testSeed(t))
			return d.box.Install(t.Context(), func() error { return nil })
		}},
		"cleanup": {[]deployment{fresh, {Checksum: "new", Stateroot: "default"}}, func(d *disk) error { return d.box.Cleanup(t.Context()) }},
	} {
		whole := newDisk(t, c.list...)
		whole.mounted = strings.Replace(whole.mounted, "xfs", "btrfs", 1)
		if err := c.do(whole); err != nil {
			t.Fatal(name, err)
		}
		between := 0
		for cut := 1; cut <= len(whole.commands); cut++ {
			at := name + " cut at " + whole.commands[cut-1]
			d := newDisk(t, c.list...)
			d.mounted, d.cut = whole.mounted, cut
			err := c.do(d)
			if last := strings.HasPrefix(whole.commands[cut-1], "auditctl"); (err == nil) != last {
				t.Errorf("%s: %v", at, err)
			}
			// The sync between the two deletions: the partition's directory is gone, and the stateroot still says so.
			if whole.commands[cut-1] == "sync /run/andaru-var" {
				between++
				other := c.list[len(c.list)-1].Stateroot
				if name == "reset" {
					other = "andaru"
				}
				if tree := d.tree(); slices.Contains(tree, "andaru-var/"+other) || !slices.Contains(tree, "deploy/"+other) {
					t.Errorf("%s: left %q", at, tree)
				}
			}
			for _, entry := range d.tree() {
				if left, ok := strings.CutPrefix(entry, "andaru-var/"); ok && !slices.Contains(d.tree(), "deploy/"+left) {
					t.Errorf("%s: %s is left, which nothing says", at, entry)
				}
			}
			d.cut = 0
			if err = c.do(d); err != nil || !slices.Equal(d.tree(), whole.tree()) {
				t.Errorf("%s: then %v, left %q", at, err, d.tree())
			}
		}
		if between != 1 {
			t.Errorf("%s: %d syncs between the two deletions", name, between)
		}
	}
}

// A deployment that fails leaves the box running: it must not restart.
func TestInstallFailsBeforeTheSwitch(t *testing.T) {
	d := newDisk(t, running)
	d.leave(testSeed(t))
	d.fail = "ostree admin deploy"
	wantKey(t, d.box.Install(t.Context(), func() error { t.Error("restarted"); return nil }), Failed)
}

// The second reset of a box goes back to another name: a running installation is never written into.
func TestInstallNamesAnotherStateroot(t *testing.T) {
	d := newDisk(t, deployment{Checksum: "new", Stateroot: "andaru", Booted: true})
	d.leave(testSeed(t))
	if err := d.box.Install(t.Context(), func() error { return nil }); err != nil || !slices.Contains(d.commands, "ostree admin stateroot-init andaru-2") {
		t.Errorf("%v, ran %q", err, d.commands)
	}
}

// Every check comes before anything is deleted or changed, and Start's caller gets to know why.
func TestInstallRefusals(t *testing.T) {
	for name, c := range map[string]struct {
		prepare func(d *disk)
		want    msg.Key
	}{
		"an update runs": {func(d *disk) {
			unlock, err := update.Lock(d.box.UpdateDir)
			if err != nil {
				d.t.Fatal(err)
			}
			d.t.Cleanup(unlock)
		}, Busy},
		"an update is on trial": {func(d *disk) {
			write(d.t, filepath.Join(d.box.UpdateDir, "record.json"), `{"trial":{"image":"x"}}`)
		}, update.ErrTrial.Key},
		"no seed":       {func(d *disk) { os.Remove(filepath.Join(d.box.StateDir, seedFile)) }, Failed},
		"a broken seed": {func(d *disk) { write(d.t, filepath.Join(d.box.StateDir, seedFile), "{}") }, "config.installSeed.versionUnsupported"},
		"a seed that would not save": {func(d *disk) {
			seed := testSeed(d.t)
			seed.LAN, seed.Management = nil, &config.SeedManagement{MAC: "52:54:00:aa:bb:01", Address: "192.168.1.1/24"}
			seed.DHCP = &config.ManagementDHCP{Enabled: true, First: "10.0.0.1", Last: "10.0.0.9"}
			d.leave(seed)
		}, "config.installSeed.lan"},
		"another installation runs than ostree says": {func(d *disk) {
			write(d.t, filepath.Join(d.box.Root, "proc/cmdline"), "ostree=/ostree/boot.0/other/knew/0")
		}, Failed},
		"nothing runs":                 {func(d *disk) { d.list[0].Booted = false }, Failed},
		"no status":                    {func(d *disk) { d.fail = "ostree admin status" }, Failed},
		"no entry in the boot menu":    {func(d *disk) { os.Remove(d.entry(running)) }, Failed},
		"layered packages":             {func(d *disk) { d.layered = true }, layered},
		"/boot is full":                {func(d *disk) { d.free["boot"] = 0 }, space},
		"/boot is full but for a byte": {func(d *disk) { d.add(previous); d.free["boot"] = 0; d.shrinkPrevious() }, space},
		"the root file system is full": {func(d *disk) { d.free["sysroot"] = freeRoom - 1 }, space},
		"/var is full":                 {func(d *disk) { d.free["var"] = freeRoom - 1 }, space},
		// Such a box has no partition of its own for /var, or not this one's: the root file system must stay.
		"/var is on no partition":            {func(d *disk) { d.mounted = "/dev/vda4 /ostree/deploy/default/var xfs\n" }, Failed},
		"/var is another's directory":        {func(d *disk) { d.mounted = "/dev/vda5 /andaru xfs\n" }, Failed},
		"/var is the top of a file system":   {func(d *disk) { d.mounted = "/dev/vda5 / xfs\n" }, Failed},
		"which partition /var is is unclear": {func(d *disk) { d.mounted += d.mounted }, Failed},
	} {
		t.Run(name, func(t *testing.T) {
			d := newDisk(t, running)
			d.leave(testSeed(t))
			c.prepare(d)
			before := d.tree()
			err := d.box.Install(t.Context(), func() error { t.Error("restarted"); return nil })
			wantKey(t, err, c.want)
			if len(d.commands) != 0 || !slices.Equal(d.tree(), before) {
				t.Errorf("ran %q, left %q of %q", d.commands, d.tree(), before)
			}
			raw, err := os.ReadFile(filepath.Join(d.box.StateDir, refusalFile))
			var why msg.Error
			if err == nil {
				err = json.Unmarshal(raw, &why)
			}
			if err != nil || why.Key != c.want {
				t.Errorf("left %s: %v", raw, err)
			}
		})
	}
}

func (d *disk) shrinkPrevious() {
	if err := os.Truncate(filepath.Join(d.box.kernels(), "default-kold", "vmlinuz"), kernelSize-1); err != nil {
		d.t.Fatal(err)
	}
}

// The previous image's kernel goes first, so the room it takes counts.
func TestRoomCountsWhatGoes(t *testing.T) {
	d := newDisk(t, running, previous)
	d.free["boot"] = 0
	d.leave(testSeed(t))
	if err := d.box.Install(t.Context(), func() error { return nil }); err != nil {
		t.Error(err)
	}
}

// Start hands the seed over in a file, never in the unit's command line, and leaves neither file behind.
func TestStart(t *testing.T) {
	seed := testSeed(t)
	for name, c := range map[string]struct {
		unit func(d *disk) error
		want msg.Key
	}{
		"started":       {func(*disk) error { return nil }, ""},
		"refused":       {func(d *disk) error { d.layered = true; return d.box.Install(t.Context(), nil) }, layered},
		"no unit":       {func(*disk) error { return errors.New("exit status 1") }, Failed},
		"a running one": {nil, Busy},
	} {
		t.Run(name, func(t *testing.T) {
			d := newDisk(t, running)
			var ran []string
			d.box.Run = func(ctx context.Context, name string, args ...string) ([]byte, error) {
				if filepath.Base(name) != "systemd-run" {
					return d.run(ctx, name, args...)
				}
				ran = args
				if raw, err := os.ReadFile(filepath.Join(d.box.StateDir, seedFile)); err != nil || !strings.Contains(string(raw), "adminPasswordHash") {
					t.Errorf("the unit finds the seed %s: %v", raw, err)
				}
				return nil, c.unit(d)
			}
			if c.unit == nil {
				unlock, err := update.Lock(d.box.UpdateDir)
				if err != nil {
					t.Fatal(err)
				}
				defer unlock()
				d.leave(seed) // of the reset that runs
			}
			refused := d.box.Start(t.Context(), seed)
			if c.want == "" {
				if refused != nil {
					t.Error(refused)
				}
			} else {
				wantKey(t, refused, c.want)
			}
			if line := strings.Join(ran, " "); strings.Contains(line, "$argon2") || strings.Contains(line, "$6$") {
				t.Errorf("the unit's command line holds a hash: %s", line)
			}
			_, err := os.Stat(filepath.Join(d.box.StateDir, seedFile))
			if left := err == nil; left != (c.unit == nil) {
				t.Errorf("seed left: %v", left)
			}
			if _, err = os.Stat(filepath.Join(d.box.StateDir, refusalFile)); !errors.Is(err, os.ErrNotExist) {
				t.Errorf("refusal left: %v", err)
			}
		})
	}
}

func TestCleanup(t *testing.T) {
	fresh := deployment{Checksum: "new", Stateroot: "andaru", Booted: true}
	old := deployment{Checksum: "new", Stateroot: "default"}
	updated := deployment{Checksum: "before", Stateroot: "andaru"}
	for name, c := range map[string]struct {
		list    []deployment
		prepare func(d *disk)
		wantErr bool
		deletes bool
	}{
		"the new installation":                     {list: []deployment{fresh, old, previous}, deletes: true},
		"its own images stay":                      {list: []deployment{{Checksum: "next", Stateroot: "andaru", Staged: true}, fresh, updated, old}, deletes: true},
		"the old installation, from the boot menu": {list: []deployment{{Checksum: "new", Stateroot: "andaru"}, running}},
		"a read-only subvolume of an add-on": {list: []deployment{fresh, old}, deletes: true, prepare: func(d *disk) {
			d.readOnly = filepath.Join(d.box.partition(), "default", "subvolume")
			write(d.t, filepath.Join(d.readOnly, "file"), "")
			if err := os.Chmod(d.readOnly, 0o500); err != nil {
				d.t.Fatal(err)
			}
		}},
		"an update runs": {list: []deployment{fresh, old}, wantErr: true, prepare: func(d *disk) {
			unlock, err := update.Lock(d.box.UpdateDir)
			if err != nil {
				d.t.Fatal(err)
			}
			d.t.Cleanup(unlock)
		}},
		"an update is on trial": {list: []deployment{fresh, old}, wantErr: true, prepare: func(d *disk) {
			write(d.t, filepath.Join(d.box.UpdateDir, "record.json"), `{"trial":{"image":"x"}}`)
		}},
		"/var is another's directory": {list: []deployment{fresh, old}, wantErr: true, prepare: func(d *disk) { d.mounted = "/dev/vda5 /default xfs\n" }},
		"another one runs than ostree says": {list: []deployment{fresh, old}, wantErr: true, prepare: func(d *disk) {
			write(d.t, filepath.Join(d.box.Root, "proc/cmdline"), "ostree=/ostree/boot.0/default/knew/0")
		}},
	} {
		t.Run(name, func(t *testing.T) {
			d := newDisk(t, c.list...)
			if c.prepare != nil {
				c.prepare(d)
			}
			before, all := d.tree(), len(d.list)
			if !d.box.OthersLeft() {
				t.Error("no other installation found")
			}
			if err := d.box.Cleanup(t.Context()); (err != nil) != c.wantErr {
				t.Errorf("error %v", err)
			}
			if !c.deletes {
				if len(d.commands) != 0 || len(d.list) != all || !slices.Equal(d.tree(), before) {
					t.Errorf("ran %q, left %q", d.commands, d.tree())
				}
				return
			}
			want := slices.DeleteFunc(slices.Clone(c.list), func(v deployment) bool { return v.Stateroot != "andaru" })
			for i := range d.list {
				d.list[i].Index = 0
			}
			if !reflect.DeepEqual(d.list, want) {
				t.Errorf("left %+v, want %+v", d.list, want)
			}
			own := slices.DeleteFunc(before, func(name string) bool { return strings.Contains(name, "default") })
			if !slices.Equal(d.tree(), own) || d.box.OthersLeft() {
				t.Errorf("left %q, want %q", d.tree(), own)
			}
			if d.commands[len(d.commands)-1] != "auditctl --signal resume" {
				t.Errorf("ran %q", d.commands)
			}
		})
	}
}

// Without the running installation in the boot menu, no kernel is known to be its own, and nothing goes.
func TestCleanupNeedsTheBootEntry(t *testing.T) {
	fresh := deployment{Checksum: "new", Stateroot: "andaru", Booted: true}
	d := newDisk(t, fresh, running)
	d.list[1].Booted = false
	write(t, filepath.Join(d.box.Root, "proc/cmdline"), d.link(fresh))
	if err := os.Remove(d.entry(fresh)); err != nil {
		t.Fatal(err)
	}
	before := d.tree()
	if err := d.box.Cleanup(t.Context()); err == nil || len(d.list) != 2 || !slices.Equal(d.tree(), before) {
		t.Errorf("error %v, left %+v and %q", err, d.list, d.tree())
	}
}

// The commands run outside the terminal's foreground process group, so a Ctrl-C does not end them.
func TestRunOutlivesCtrlC(t *testing.T) {
	out, err := Box{}.run(t.Context(), "/bin/cat", "/proc/self/stat")
	fields := strings.Fields(string(out))
	if err != nil || len(fields) < 5 || fields[4] != fields[0] {
		t.Errorf("process group of %s: %v", out, err)
	}
}

// A cleanup that stops on the way leaves the other stateroot, so the next start of the engine takes it up.
func TestCleanupIsTakenUp(t *testing.T) {
	d := newDisk(t, deployment{Checksum: "new", Stateroot: "andaru", Booted: true}, deployment{Checksum: "new", Stateroot: "default"})
	d.fail = "ostree admin cleanup"
	if err := d.box.Cleanup(t.Context()); err == nil || !d.box.OthersLeft() {
		t.Fatalf("error %v, others left %v", err, d.box.OthersLeft())
	}
	d.fail = ""
	if err := d.box.Cleanup(t.Context()); err != nil || d.box.OthersLeft() {
		t.Errorf("error %v, left %q", err, d.tree())
	}
}

// The LAN an administrator last used comes first, then the first one, then the confirmed generation's; one that would
// not come up is passed over.
func TestKeptLAN(t *testing.T) {
	d := newDisk(t, running)
	lan := testLAN(t)
	if got, err := d.box.KeptLAN(); err == nil {
		t.Fatalf("a LAN from nowhere: %s", got)
	}
	named := func(name string) []byte {
		var v map[string]any
		if err := json.Unmarshal(lan, &v); err != nil {
			t.Fatal(err)
		}
		v["segments"].([]any)[0].(map[string]any)["name"] = name
		raw, _ := json.Marshal(v)
		return raw
	}
	dir := generation.Dir(d.box.StateDir)
	id, err := generation.Create(dir, generation.Manifest{SavedVersion: "1", ConfirmTimeoutSeconds: 120}, nil)
	if err != nil {
		t.Fatal(err)
	}
	write(t, filepath.Join(dir, "pointers.json"), fmt.Sprintf(`{"confirmed":%d,"lastKnownGood":null,"pending":null,"live":%d}`, id, id))
	write(t, generation.LANClosurePath(dir, id), string(named("Generation")))
	store, err := kept.OpenIn(d.box.KeptRoot, d.box.StateDir)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name kept.Name
		body []byte
		want string
	}{{"", nil, "Generation"}, {"first", named("First"), "First"}, {"last-lan", []byte(`{"kind":"lan-closure"}`), "First"}, {"last-lan", named("Last"), "Last"}} {
		if c.name != "" {
			if err = store.Put(t.Context(), c.name, c.body, true); err != nil {
				t.Fatal(err)
			}
		}
		got, err := d.box.KeptLAN()
		if err != nil || !strings.Contains(string(got), `"name":"`+c.want+`"`) {
			t.Errorf("after %s: %v, want the LAN %s, got %s", c.name, err, c.want, got)
		}
	}
}
