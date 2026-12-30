package reset

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"github.com/andaru-project/andaru/internal/authz"
	"github.com/andaru-project/andaru/internal/config"
	"github.com/andaru-project/andaru/internal/generation"
	"github.com/andaru-project/andaru/internal/identity"
	"github.com/andaru-project/andaru/internal/kept"
	"github.com/andaru-project/andaru/internal/msg"
	"github.com/andaru-project/andaru/internal/update"
)

// Message keys of a reset that was refused or failed.
const (
	Busy    msg.Key = "reset.busy"
	Failed  msg.Key = "reset.failed"
	layered msg.Key = "reset.layered"
	space   msg.Key = "reset.space"
)

// The files in the state directory, which is all the engine can write, that the unit and who started it exchange: the
// install seed, and why the reset did not start.
const (
	seedFile    = ".andaru-reset-seed.json"
	refusalFile = ".andaru-reset-refusal.json"
)

// freeRoom is what must be free on the root file system and on that of /var: far more than the second deployment and
// the seed need, as auditd suspends its log, in /var, below 50 MB.
const freeRoom = 200 << 20

// The SELinux labels of the paths that a reset makes for the new installation, as its policy gives them.
const (
	labelVar = "system_u:object_r:var_t:s0"
	labelLib = "system_u:object_r:var_lib_t:s0"
)

// Box is what a reset touches. Production gives StateDir only.
type Box struct {
	StateDir  string // /var/lib/andaru/engine
	KeptRoot  string // "" uses kept.Root
	UpdateDir string // "" uses update.Root
	Root      string // the directory that holds proc, sysroot, boot and run
	Run       func(ctx context.Context, name string, args ...string) ([]byte, error)
	Free      func(path string) (uint64, error) // the bytes free on path's file system
	Sync      func(dir string) error            // puts dir's file system on the disk
}

// NewSeed is the install seed of a reset, but for its LAN, or the management port typed on the console.
func NewSeed(admin identity.AdminHashes, dhcp config.ManagementDHCP, actor authz.Actor, source string, backup bool) config.InstallSeed {
	return config.InstallSeed{
		Version: 1, DHCP: &dhcp, AdminPasswordHash: string(admin.Verifier), AdminConsoleHash: string(admin.Console),
		Reset: &config.SeedReset{At: time.Now().UTC(), Actor: config.SeedActor(actor), Source: source, Backup: &backup},
	}
}

// KeptLAN is the management LAN a reset brings the box back on: the last one an administrator used, or else the first
// one, or else that of the confirmed generation. A copy that would not come up is passed over.
func (b Box) KeptLAN() ([]byte, error) {
	reads := []func() ([]byte, error){}
	for _, name := range []kept.Name{"last-lan", "first"} {
		reads = append(reads, func() ([]byte, error) {
			open := func() (*kept.Store, error) { return kept.Open(b.StateDir) }
			if b.KeptRoot != "" {
				open = func() (*kept.Store, error) { return kept.OpenIn(b.KeptRoot, b.StateDir) }
			}
			store, err := open()
			if err != nil {
				return nil, err
			}
			return store.Read(name)
		})
	}
	reads = append(reads, func() ([]byte, error) {
		dir := generation.Dir(b.StateDir)
		p, _, err := generation.List(dir)
		if err != nil || p.Confirmed == nil {
			return nil, errors.Join(err, fs.ErrNotExist)
		}
		return os.ReadFile(generation.LANClosurePath(dir, *p.Confirmed))
	})
	var failures []error
	for _, read := range reads {
		body, err := read()
		if err == nil {
			if _, err = config.KeptDeclaration(body, config.ManagementDHCP{}); err == nil {
				return body, nil
			}
		}
		failures = append(failures, err)
	}
	return nil, errors.Join(failures...)
}

// deployment is one of ostree admin status --json. They are in the boot menu's order: the first that is not staged is
// the default one.
type deployment struct {
	Checksum  string `json:"checksum"`
	Stateroot string `json:"stateroot"`
	Serial    int    `json:"serial"`
	Index     int    `json:"index"`
	Booted    bool   `json:"booted"`
	Staged    bool   `json:"staged"`
}

func (b Box) updateDir() string   { return cmp.Or(b.UpdateDir, update.Root) }
func (b Box) deployments() string { return filepath.Join(b.Root, "/sysroot/ostree/deploy") }

// partition is where the unit mounts the partition andaru-var, whose directories are the installations' /var.
func (b Box) partition() string { return filepath.Join(b.Root, "/run/andaru-var") }
func (b Box) kernels() string   { return filepath.Join(b.Root, "/boot/ostree") }
func (d deployment) path() string {
	return filepath.Join(d.Stateroot, "deploy", d.Checksum+"."+strconv.Itoa(d.Serial))
}
func (b Box) run(ctx context.Context, name string, args ...string) ([]byte, error) {
	if b.Run != nil {
		return b.Run(ctx, name, args...)
	}
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Env = append(os.Environ(), "LC_ALL=C")
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true} // a terminal's Ctrl-C goes to its whole foreground group
	out, err := cmd.Output()
	if exit, ok := errors.AsType[*exec.ExitError](err); ok {
		err = fmt.Errorf("%s: %w: %s", name, err, bytes.TrimSpace(exit.Stderr))
	}
	return out, err
}

// Images are the deployments on the disk, and the one that runs, as the record of the updates names them.
func (b Box) Images(ctx context.Context) (booted string, all []string, err error) {
	me, deployments, err := b.booted(ctx)
	for _, d := range deployments {
		if !d.Staged {
			all = append(all, d.path())
		}
	}
	return me.path(), all, err
}

func (b Box) at(d deployment) string { return filepath.Join(b.deployments(), d.path()) }

// booted is the deployment that runs, and all of them. ostree and the kernel's command line must agree on it.
func (b Box) booted(ctx context.Context) (deployment, []deployment, error) {
	var status struct {
		Deployments []deployment `json:"deployments"`
	}
	out, err := b.run(ctx, "/usr/bin/ostree", "admin", "status", "--json")
	if err == nil {
		err = json.Unmarshal(out, &status)
	}
	if err != nil {
		return deployment{}, nil, fmt.Errorf("list the deployments: %w", err)
	}
	line, err := os.ReadFile(filepath.Join(b.Root, "/proc/cmdline"))
	if err != nil {
		return deployment{}, nil, err
	}
	i := slices.IndexFunc(status.Deployments, func(d deployment) bool { return d.Booted })
	stateroot, _ := bootLink(strings.Fields(string(line)))
	if i < 0 || stateroot == "" || status.Deployments[i].Stateroot != stateroot {
		return deployment{}, nil, errors.New("which installation runs is not certain")
	}
	if _, err = os.Stat(b.at(status.Deployments[i])); err != nil {
		return deployment{}, nil, err
	}
	return status.Deployments[i], status.Deployments, nil
}

// bootLink is the stateroot that the argument ostree=/ostree/boot.N/STATEROOT/CHECKSUM/N names, and the name of its
// kernel's directory in /boot/ostree.
func bootLink(args []string) (stateroot, kernel string) {
	for _, a := range args {
		if link, ok := strings.CutPrefix(a, "ostree="); ok {
			if p := strings.Split(link, "/"); len(p) == 6 {
				return p[3], p[3] + "-" + p[4]
			}
		}
	}
	return "", ""
}

// bootEntry is the arguments of d's entry in the boot menu, and the name of its kernel's directory.
func (b Box) bootEntry(d deployment) ([]string, string, error) {
	entries, err := filepath.Glob(filepath.Join(b.Root, "/boot/loader/entries/*.conf"))
	if err != nil {
		return nil, "", err
	}
	want, err := filepath.EvalSymlinks(b.at(d))
	if err != nil {
		return nil, "", err
	}
	for _, entry := range entries {
		raw, err := os.ReadFile(entry)
		if err != nil {
			return nil, "", err
		}
		for line := range strings.Lines(string(raw)) {
			options, ok := strings.CutPrefix(line, "options ")
			if !ok {
				continue
			}
			args := strings.Fields(options)
			for _, a := range args {
				link, ok := strings.CutPrefix(a, "ostree=")
				if at, err := filepath.EvalSymlinks(filepath.Join(b.Root, "/sysroot", link)); ok && err == nil && at == want {
					_, kernel := bootLink(args)
					return args, kernel, nil
				}
			}
		}
	}
	return nil, "", errors.New("the running installation has no entry in the boot menu")
}

// keptArguments are the kernel arguments a reset keeps: those that find the disk, mount /var and reach the console, and the
// three that every installed box has. Each names its family too, as rd.luks names rd.luks.uuid.
var keptArguments = []string{"root", "rootflags", "rootfstype", "rw", "boot", "console", "ignition.platform.id", "mitigations", "panic",
	"andaru.fs", "andaru.btrfs.compress", "andaru.btrfs.atime", "andaru.btrfs.autodefrag", // andaru-var-generator
	"rd.auto", "rd.driver.pre", "rd.luks", "rd.md", "rd.lvm", "rd.dm"}

// splitArguments splits the kernel arguments args into those that a reset keeps and those that it drops. The system's
// own, ostree= and $ignition_firstboot, are in neither.
func splitArguments(args []string) (keep, drop []string) {
	drop = []string{}
	for _, a := range args {
		name, _, _ := strings.Cut(a, "=")
		switch {
		case name == "ostree" || strings.HasPrefix(name, "$"):
		case slices.ContainsFunc(keptArguments, func(k string) bool {
			return name == k || strings.HasPrefix(k, "rd.") && strings.HasPrefix(name, k+".")
		}):
			keep = append(keep, a)
		default:
			drop = append(drop, a)
		}
	}
	return keep, drop
}

// DroppedArguments are the kernel arguments that a reset drops.
func (b Box) DroppedArguments(ctx context.Context) ([]string, error) {
	me, _, err := b.booted(ctx)
	if err != nil {
		return nil, err
	}
	args, _, err := b.bootEntry(me)
	if err != nil {
		return nil, err
	}
	_, drop := splitArguments(args)
	return drop, nil
}

// Start has PID 1 reset the box to seed, and returns once the box is about to restart into the new installation, or
// with why it is not: nothing was deleted then, the previous image and a staged update apart.
func (b Box) Start(ctx context.Context, seed config.InstallSeed) *msg.Error {
	if update.Running(b.updateDir()) {
		return msg.New(Busy) // also another reset, whose seed must stay
	}
	// The seed holds the new password's hashes, so it goes through a file, which only root reads.
	raw, err := json.Marshal(seed)
	if err != nil {
		return msg.Wrap(Failed, err)
	}
	defer b.remove(seedFile)
	defer b.remove(refusalFile)
	b.remove(refusalFile)
	if err = os.WriteFile(filepath.Join(b.StateDir, seedFile), raw, 0o600); err != nil {
		return msg.Wrap(Failed, err)
	}
	if _, err = b.run(ctx, "/usr/bin/systemd-run", "--quiet", "--collect", "--unit=andaru-factory-reset", "--service-type=notify", "-p", "NotifyAccess=all",
		"-p", "TimeoutStartSec=infinity", "-p", "PrivateMounts=yes", "-p", "UMask=0077",
		"/usr/bin/andaru", "realize", "--state-dir", b.StateDir, "factory-reset"); err == nil {
		return nil
	}
	var why msg.Error
	if raw, readErr := os.ReadFile(filepath.Join(b.StateDir, refusalFile)); readErr == nil && json.Unmarshal(raw, &why) == nil {
		return &why
	}
	return msg.Wrap(Failed, err)
}

func (b Box) remove(name string) {
	if err := os.Remove(filepath.Join(b.StateDir, name)); err != nil && !errors.Is(err, fs.ErrNotExist) {
		slog.Warn("remove a factory reset's file", "file", name, "error", err)
	}
}

// Install is the unit's work: it checks that the box can be reset, installs the booted image a second time with the
// seed that Start left, and makes it the default one. It then calls restart, still under the update lock, as no update may
// be staged before the box restarts. Why it failed is left for Start.
func (b Box) Install(ctx context.Context, restart func() error) error {
	err := b.install(ctx, restart)
	if err == nil {
		return nil
	}
	why := msg.Keep(Failed, err)
	if raw, e2 := json.Marshal(why); e2 == nil {
		if e2 = os.WriteFile(filepath.Join(b.StateDir, refusalFile), raw, 0o600); e2 != nil {
			slog.Error("leave why the factory reset failed", "error", e2)
		}
	}
	return why
}

func (b Box) install(ctx context.Context, restart func() error) error {
	unlock, err := b.lock()
	if err != nil {
		return err
	}
	defer unlock()
	raw, err := os.ReadFile(filepath.Join(b.StateDir, seedFile))
	if err != nil {
		return err
	}
	b.remove(seedFile)
	// The code that reads it after the restart is this image's, so nothing is left to refuse then.
	seed, refused := config.ReadInstallSeed(raw)
	if refused != nil {
		return refused
	}
	if refused = seed.Check(); refused != nil {
		return refused
	}
	me, _, err := b.booted(ctx)
	if err != nil {
		return err
	}
	args, kernel, err := b.bootEntry(me)
	if err != nil {
		return err
	}
	device, fsType, err := b.varDevice(ctx, me)
	if err = errors.Join(err, b.unlayered(ctx), b.room(kernel)); err != nil {
		return err
	}
	if err = b.writable(ctx, device); err != nil {
		return err
	}
	// Make room: the staged update and the previous image, and what an interrupted reset left.
	if _, err = b.run(ctx, "/usr/bin/rpm-ostree", "cleanup", "-p", "-r"); err != nil {
		return err
	}
	if err = b.deleteOthers(ctx, func(deployment) bool { return false }); err != nil {
		return err
	}
	name := "andaru"
	if me.Stateroot == name {
		name = "andaru-2"
	}
	if _, err = b.run(ctx, "/usr/bin/ostree", "admin", "stateroot-init", name); err != nil {
		return err
	}
	// The stateroot is on the disk before its directory on the partition: it tells a later start that something is left.
	if err = b.sync(b.deployments()); err != nil {
		return err
	}
	if err = b.newVar(ctx, filepath.Join(b.partition(), name), fsType, raw); err != nil {
		return err
	}
	deploy := []string{"admin", "deploy", "--stateroot=" + name, "--no-merge", "--origin-file=" + b.at(me) + ".origin"}
	keep, _ := splitArguments(args)
	for _, a := range keep {
		deploy = append(deploy, "--karg-append="+a)
	}
	if _, err = b.run(ctx, "/usr/bin/ostree", append(deploy, me.Checksum)...); err != nil {
		return err
	}
	return restart()
}

// newVar makes dir, the /var of a new installation, with the seed in it. It fails when dir is there.
func (b Box) newVar(ctx context.Context, dir, fsType string, seed []byte) error {
	if err := b.mkdir(ctx, dir, 0o755, labelVar); err != nil {
		return err
	}
	// Fedora CoreOS's coreos-populate-lvmdevices.service writes there and does not wait for systemd-tmpfiles to make it.
	if err := b.mkdir(ctx, filepath.Join(dir, "lib"), 0o755, labelLib); err != nil {
		return err
	}
	if fsType == "btrfs" {
		// A subvolume of its own, which systemd-tmpfiles would not make: the root file system is not btrfs.
		state := filepath.Join(dir, "lib/andaru")
		if _, err := b.run(ctx, "/usr/sbin/btrfs", "subvolume", "create", state); err != nil {
			return err
		}
		if err := b.setUp(ctx, state, 0o711, labelLib); err != nil {
			return err
		}
	}
	install := filepath.Join(dir, "andaru-install")
	if err := b.mkdir(ctx, install, 0o700, labelVar); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(install, "install-seed.json"), seed, 0o600); err != nil {
		return err
	}
	return b.sync(install)
}

func (b Box) mkdir(ctx context.Context, dir string, mode os.FileMode, label string) error {
	if err := os.Mkdir(dir, 0o700); err != nil {
		return err
	}
	return b.setUp(ctx, dir, mode, label)
}

// setUp gives dir its mode, whatever the unit's umask is, and its label.
func (b Box) setUp(ctx context.Context, dir string, mode os.FileMode, label string) error {
	if err := os.Chmod(dir, mode); err != nil {
		return err
	}
	_, err := b.run(ctx, "/usr/bin/chcon", label, dir)
	return err
}

// varDevice is the partition andaru-var and its file system. /var must be the directory there that is named after the
// running installation: the ones beside it are deleted.
func (b Box) varDevice(ctx context.Context, me deployment) (device, fsType string, err error) {
	out, err := b.run(ctx, "/usr/bin/findmnt", "-nvro", "SOURCE,FSROOT,FSTYPE", "--mountpoint", "/var")
	if err != nil {
		return "", "", fmt.Errorf("find the partition of /var: %w", err)
	}
	fields := strings.Fields(string(out))
	if len(fields) != 3 || fields[1] != "/"+me.Stateroot {
		return "", "", fmt.Errorf("/var is not the directory of the running installation %s on its partition: %s", me.Stateroot, bytes.TrimSpace(out))
	}
	return fields[0], fields[2], nil
}

func (b Box) lock() (func(), error) {
	unlock, err := update.Lock(b.updateDir())
	if errors.Is(err, update.ErrLocked) {
		err = msg.New(Busy)
	}
	return unlock, err
}

// unlayered refuses a box with packages layered on its image: the reset would install them again.
func (b Box) unlayered(ctx context.Context) error {
	var status struct {
		Status struct {
			Booted struct {
				Incompatible bool `json:"incompatible"`
			} `json:"booted"`
		} `json:"status"`
	}
	out, err := b.run(ctx, "/usr/bin/bootc", "status", "--json")
	if err == nil {
		err = json.Unmarshal(out, &status)
	}
	if err == nil && status.Status.Booted.Incompatible {
		return msg.New(layered)
	}
	return err
}

// room refuses a box without the room for a second kernel beside kernel, the running one's directory. What goes first,
// every other kernel, counts as free.
func (b Box) room(kernel string) error {
	entries, err := os.ReadDir(b.kernels())
	if err != nil {
		return err
	}
	var need, free uint64
	for _, entry := range entries {
		size, err := treeSize(filepath.Join(b.kernels(), entry.Name()))
		if err != nil {
			return err
		}
		if entry.Name() == kernel {
			need = size
		} else {
			free += size
		}
	}
	for _, c := range []struct {
		dir        string
		need, free uint64
	}{{"/boot", need, free}, {"/sysroot", freeRoom, 0}, {"/var", freeRoom, 0}} {
		avail, err := b.free(filepath.Join(b.Root, c.dir))
		if err != nil {
			return err
		}
		if avail += c.free; avail < c.need {
			return msg.New(space).With(map[string]any{"dir": c.dir, "need": int(c.need>>20) + 1, "free": int(avail >> 20)})
		}
	}
	return nil
}

func (b Box) free(path string) (uint64, error) {
	if b.Free != nil {
		return b.Free(path)
	}
	var s unix.Statfs_t
	err := unix.Statfs(path, &s)
	return s.Bavail * uint64(s.Bsize), err
}

func treeSize(dir string) (size uint64, err error) {
	err = filepath.WalkDir(dir, func(_ string, d fs.DirEntry, err error) error {
		if err != nil || !d.Type().IsRegular() {
			return err
		}
		info, err := d.Info()
		if err == nil {
			size += uint64(info.Size())
		}
		return err
	})
	return size, err
}

// writable makes /sysroot and /boot writable, and mounts device, the partition of /var, in the unit's own mount
// namespace (PrivateMounts=).
func (b Box) writable(ctx context.Context, device string) error {
	for _, dir := range []string{"/sysroot", "/boot"} {
		if _, err := b.run(ctx, "/usr/bin/mount", "-o", "remount,rw", dir); err != nil {
			return err
		}
	}
	if err := os.MkdirAll(b.partition(), 0o700); err != nil {
		return err
	}
	_, err := b.run(ctx, "/usr/bin/mount", device, b.partition())
	return err
}

// deleteOthers deletes every deployment but the running one and those that keep names, then the kernels that no entry
// of the boot menu names, and the other installations. Without an entry for the running one it deletes nothing.
func (b Box) deleteOthers(ctx context.Context, keep func(deployment) bool) error {
	me, all, err := b.booted(ctx)
	if err != nil {
		return err
	}
	_, kernel, err := b.bootEntry(me)
	if err != nil {
		return err
	}
	for _, d := range slices.Backward(all) { // from the last, as each deletion moves the ones after it up
		if !d.Booted && !keep(d) {
			if _, err = b.run(ctx, "/usr/bin/ostree", "admin", "undeploy", strconv.Itoa(d.Index)); err != nil {
				return err
			}
		}
	}
	// Also a deployment without an entry, as a cut leaves it, whose directory nothing else can delete.
	if _, err = b.run(ctx, "/usr/bin/ostree", "admin", "cleanup"); err != nil {
		return err
	}
	entries, err := filepath.Glob(filepath.Join(b.Root, "/boot/loader/entries/*.conf"))
	if err != nil {
		return err
	}
	var menu strings.Builder
	for _, entry := range entries {
		raw, err := os.ReadFile(entry)
		if err != nil {
			return err
		}
		menu.Write(raw)
	}
	if err = deleteDirs(b.kernels(), func(name string) bool {
		return name == kernel || strings.Contains(menu.String(), "/ostree/"+name+"/")
	}); err != nil {
		return err
	}
	return b.deleteInstallations(ctx, me.Stateroot)
}

// deleteInstallations deletes every installation but own: their directories on the partition of /var, then, once that
// is on the disk, their stateroots. A stateroot is what says that something is left (OthersLeft), so after a power cut
// anywhere a directory with an old installation's data is still found and deleted.
func (b Box) deleteInstallations(ctx context.Context, own string) error {
	keep := func(name string) bool { return name == own }
	if err := deleteDirs(b.partition(), keep); err != nil {
		// On btrfs, a process of an add-on may have made a read-only subvolume, in which nothing can be deleted. The root
		// of each has the inode 256.
		_, _ = b.run(ctx, "find", b.partition(), "-path", filepath.Join(b.partition(), own), "-prune", "-o",
			"-inum", "256", "-type", "d", "-exec", "btrfs", "property", "set", "-f", "-ts", "{}", "ro", "false", ";")
		if err = deleteDirs(b.partition(), keep); err != nil {
			return err
		}
	}
	if err := b.sync(b.partition()); err != nil {
		return err
	}
	return deleteDirs(b.deployments(), keep)
}

func deleteDirs(dir string, keep func(name string) bool) error {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		if entry.IsDir() && !keep(entry.Name()) {
			if err = os.RemoveAll(filepath.Join(dir, entry.Name())); err != nil {
				return err
			}
		}
	}
	return nil
}

// OthersLeft reports another installation beside the running one: the one before a reset, or what a reset that did not
// get to its end left.
func (b Box) OthersLeft() bool {
	entries, err := os.ReadDir(b.deployments())
	return err == nil && len(entries) > 1
}

// StartCleanup has PID 1 delete the other installations, and does not wait for it. One that fails, as while an update
// runs, is tried again.
func (b Box) StartCleanup(ctx context.Context) error {
	_, err := b.run(ctx, "/usr/bin/systemd-run", "--quiet", "--collect", "--no-block", "--unit=andaru-factory-reset-cleanup",
		"-p", "PrivateMounts=yes", "-p", "Restart=on-failure", "-p", "RestartSec=5min",
		"/usr/bin/andaru", "realize", "--state-dir", b.StateDir, "factory-reset-cleanup")
	return err
}

// Cleanup is that unit's work. It deletes nothing unless the installation that runs is also the default one: the old
// one, started from the boot menu, must not delete the new one.
func (b Box) Cleanup(ctx context.Context) error {
	unlock, err := b.lock()
	if err != nil {
		return err
	}
	defer unlock()
	me, all, err := b.booted(ctx)
	if err != nil {
		return err
	}
	if i := slices.IndexFunc(all, func(d deployment) bool { return !d.Staged }); !all[i].Booted {
		slog.Info("another installation is the default one: nothing is deleted", "running", me.path(), "default", all[i].path())
		return nil
	}
	device, _, err := b.varDevice(ctx, me)
	if err != nil {
		return err
	}
	if err = b.writable(ctx, device); err != nil {
		return err
	}
	if err = b.deleteOthers(ctx, func(d deployment) bool { return d.Stateroot == me.Stateroot }); err != nil {
		return err
	}
	// It suspends its log on a nearly full disk, and does not resume by itself.
	if _, err = b.run(ctx, "/usr/sbin/auditctl", "--signal", "resume"); err != nil {
		slog.Warn("resume the audit log", "error", err)
	}
	return nil
}

func (b Box) sync(dir string) error {
	if b.Sync != nil {
		return b.Sync(dir)
	}
	f, err := os.Open(dir)
	if err != nil {
		return err
	}
	return errors.Join(unix.Syncfs(int(f.Fd())), f.Close())
}
