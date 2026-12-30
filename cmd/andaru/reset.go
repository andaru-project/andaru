package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/andaru-project/andaru/internal/authz"
	"github.com/andaru-project/andaru/internal/config"
	"github.com/andaru-project/andaru/internal/generation"
	"github.com/andaru-project/andaru/internal/host"
	"github.com/andaru-project/andaru/internal/identity"
	"github.com/andaru-project/andaru/internal/reset"
)

// Test seams. Production leaves them as they are.
var (
	resetBox       = reset.Box{StateDir: defaultStateDir}
	resetEUID      = os.Geteuid
	resetReadLinks = host.ReadLinks
)

// installerAddress is the management address the installer offers.
var installerAddress = netip.MustParsePrefix("192.168.1.1/24")

// runFactoryReset asks the questions and starts the reset, whose own unit survives this session.
func runFactoryReset(ctx context.Context, socket string, args []string, stdout, stderr io.Writer) int {
	if len(args) != 1 || args[0] != "run" {
		return ctlUsageError(stderr, "factory-reset")
	}
	if resetEUID() != 0 {
		fmt.Fprintln(stderr, "factory reset requires root")
		return 1
	}
	if err := factoryReset(ctx, socket, stdout, stderr); err != nil {
		fmt.Fprintln(stderr, "factory reset:", err)
		return 1
	}
	fmt.Fprintln(stdout, "The new installation is ready. The box restarts into it now.")
	return 0
}

func factoryReset(ctx context.Context, socket string, stdout, stderr io.Writer) error {
	// Only the password's hashes go into the seed, with which the new installation creates admin.
	password, err := readNewIdentityPassword(ctx, "New password for admin: ", "Repeat the new password for admin: ")
	if err != nil {
		return err
	}
	hashes, err := identity.HashAdminPassword(ctx, []byte(password))
	if errors.Is(err, identity.ErrPasswordPolicy) {
		return errors.New(adminPasswordPolicy)
	} else if err != nil {
		return err
	}
	seed := reset.NewSeed(hashes, config.ManagementDHCP{}, authz.Actor{Kind: authz.ActorSystem, ID: "root"}, "local", false)
	if err = askLAN(ctx, &seed, stdout, stderr); err != nil {
		return err
	}
	path, err := readTerminalLine(ctx, "Write a portable backup first? Path for it, empty to skip: ", false)
	if err != nil {
		return err
	}
	if path != "" {
		if err = backupPathAllowed(path); err != nil {
			return err
		}
		if runBackup(ctx, socket, []string{"create", "--include-secrets", "--include-netplane", "--output", path}, nil, stdout, stderr) != 0 {
			return errors.New("the backup was not written")
		}
		*seed.Reset.Backup = true
	}
	dropped, err := resetBox.DroppedArguments(ctx)
	if err != nil {
		return err
	}
	fmt.Fprintln(stderr, "Factory reset installs the running image afresh and restarts the box. It keeps the settings of the management interface and nothing else: every account, setting, add-on, log and file of this box is deleted.")
	if len(dropped) != 0 {
		fmt.Fprintln(stderr, "These kernel arguments go too: "+strings.Join(dropped, " "))
	}
	if phrase, err := readTerminalLine(ctx, "Type FACTORY RESET to continue: ", false); err != nil || phrase != "FACTORY RESET" {
		return errors.New("type FACTORY RESET exactly")
	}
	fmt.Fprintln(stdout, "Installing. This can take some minutes.")
	// PID 1 runs the reset, so a Ctrl-C from here on would only lose its answer.
	if refused := resetBox.Start(context.WithoutCancel(ctx), seed); refused != nil {
		return refused
	}
	return nil
}

// askLAN gives seed the kept management LAN and asks for its DHCP server (#541). On a box without one it asks for the
// port and the address too, so the box always comes back on a LAN.
func askLAN(ctx context.Context, seed *config.InstallSeed, stdout, stderr io.Writer) error {
	if body, err := resetBox.KeptLAN(); err == nil {
		offered, err := config.KeptDHCP(body)
		if err != nil {
			return err
		}
		seed.LAN = body
		*seed.DHCP, err = askDHCP(ctx, stderr, offered, func(chosen config.ManagementDHCP) error {
			if fault, ok := errors.AsType[*config.Fault](config.CheckKeptDHCP(body, chosen)); ok {
				return errors.New(fault.Details[0].Message)
			}
			return nil
		})
		return err
	}
	fmt.Fprintln(stdout, "This box has no kept management LAN.")
	links, err := resetReadLinks(ctx)
	if err != nil {
		return err
	}
	var ports []host.LinkStatus
	for _, l := range links {
		if host.Physical(l) {
			ports = append(ports, l)
		}
	}
	listPorts(stdout, ports, "")
	port, err := ask(ctx, stderr, "Management port, by number or name: ", func(answer string) (host.LinkStatus, error) {
		port, err := choosePort(ports, "", answer)
		if err == nil && port.Name == "" {
			err = errors.New("answer a port's number or name")
		}
		return port, err
	})
	if err != nil {
		return err
	}
	address, err := askAddress(ctx, stderr, installerAddress)
	if err != nil {
		return err
	}
	seed.Management = &config.SeedManagement{MAC: port.PermanentAddress, Address: address.String()}
	*seed.DHCP, err = askDHCP(ctx, stderr, config.DefaultDHCP(address), func(chosen config.ManagementDHCP) error { return checkDHCP(address, chosen) })
	return err
}

// backupPathAllowed refuses a backup where the reset, or the restart, deletes it: on the root file system, on that of
// /var or of /boot, or on one in memory.
func backupPathAllowed(path string) error {
	dir, err := filepath.Abs(filepath.Dir(path))
	if err != nil {
		return err
	}
	at, kind, err := fileSystemOf(dir)
	if err != nil {
		return err
	}
	lost := kind == "tmpfs" || kind == "ramfs" || kind == "devtmpfs"
	for _, tree := range []string{"/", "/sysroot", "/var", "/boot"} {
		other, _, err := fileSystemOf(tree)
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
		lost = lost || other == at
	}
	if lost {
		return fmt.Errorf("a backup in %s would not outlast the reset; name a path on a mounted USB disk, or download the backup in the web interface", dir)
	}
	return nil
}

// fileSystemOf is the device number and the type of the file system that path is on. The number is that of the mount,
// the same for every subvolume and bind mount of a btrfs, where stat gives each subvolume its own. Tests replace it.
var fileSystemOf = func(path string) (device, kind string, err error) {
	if _, err = os.Stat(path); err != nil { // findmnt succeeds without an answer
		return "", "", err
	}
	out, err := exec.Command("/usr/bin/findmnt", "-nvro", "MAJ:MIN,FSTYPE", "-T", path).Output()
	if err != nil {
		return "", "", fmt.Errorf("find the file system of %s: %w", path, err)
	}
	if device, kind = topMount(string(out)); device == "" {
		return "", "", fmt.Errorf("the file system of %s is not known: %q", path, out)
	}
	return device, kind, nil
}

// topMount is the last line of findmnt's MAJ:MIN,FSTYPE: mounts stacked on one place, such as a USB disk on its
// automount, each have one, the visible one last.
func topMount(out string) (device, kind string) {
	lines := strings.Split(strings.TrimSpace(out), "\n")
	if fields := strings.Fields(lines[len(lines)-1]); len(fields) == 2 {
		return fields[0], fields[1]
	}
	return "", ""
}

// factoryResetVerb is andaru realize factory-reset, the work of the unit that reset.Box.Start starts. It says that it is
// ready once the new installation is the default one, and restarts the box after the time the API's answer needs.
func factoryResetVerb(ctx context.Context, box reset.Box) error {
	return box.Install(ctx, func() error {
		for _, step := range []struct {
			name string
			args []string
			then time.Duration
		}{
			{"/usr/bin/systemd-notify", []string{"--ready"}, 5 * time.Second},
			{"/usr/bin/systemctl", []string{"reboot"}, time.Hour}, // until systemd ends this unit
		} {
			if out, err := exec.CommandContext(ctx, step.name, step.args...).CombinedOutput(); err != nil {
				return fmt.Errorf("%s: %w: %s", step.name, err, out)
			}
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(step.then):
			}
		}
		return nil
	})
}

// applyPoll is the time between two looks at an engine that does not answer yet or at an apply still going. applyLimit
// only ends a wait that would never end: the apply's own rollback timer ends any apply long before it.
var applyPoll, applyLimit = 500 * time.Millisecond, 10 * time.Minute

// engineApply has the engine apply a saved version and confirms it once it came up, as an operator would. The apply
// restarts the engine when it moves the web interface's addresses (#684), which cuts the answers of both requests: only
// the apply's own state says how it went.
func engineApply(ctx context.Context, socket, saved string) (bool, error) {
	ready := false
	for deadline := time.Now().Add(30 * time.Second); time.Now().Before(deadline) && !ready && ctx.Err() == nil; {
		ready = runCtl(ctx, socket, []string{"versions", "list"}, nil, io.Discard, io.Discard) == 0
		if !ready {
			pause(ctx)
		}
	}
	if !ready {
		return false, errors.New("the engine is not answering")
	}
	var out, errs bytes.Buffer
	code := runCtl(ctx, socket, []string{"apply", "network", "--saved-version", saved, "--confirm-timeout", "120"}, nil, &out, &errs)
	var reply applyReply
	// A reply still activating is no failure, though the command says so; no reply at all is one.
	if err := json.Unmarshal(out.Bytes(), &reply); err != nil || code != 0 && reply.State != generation.Activating {
		return false, fmt.Errorf("apply: %s", strings.TrimSpace(errs.String()))
	}
	id, refused := reply.ID, ""
	for deadline := time.Now().Add(applyLimit); ; pause(ctx) {
		reply = applyReply{}
		if err := ctlRead(ctx, socket, &reply, "applies", "get", id); err == nil {
			switch reply.State {
			case generation.Confirmed:
				return true, nil
			case generation.Awaiting:
				errs.Reset()
				if runCtl(ctx, socket, []string{"applies", "confirm", id}, nil, io.Discard, &errs) == 0 {
					return true, nil
				}
				refused = "; confirm: " + strings.TrimSpace(errs.String())
			case generation.Activating:
			default:
				why := ""
				if reply.Reason != nil {
					why = ": " + reply.Reason.Error()
				}
				return false, fmt.Errorf("apply %s is %s%s%s", id, reply.State, why, refused)
			}
		}
		if ctx.Err() != nil || time.Now().After(deadline) {
			return false, fmt.Errorf("apply %s did not end; run: andaru ctl applies get %s%s", id, id, refused)
		}
	}
}

// pause waits for applyPoll, or until ctx ends.
func pause(ctx context.Context) {
	select {
	case <-ctx.Done():
	case <-time.After(applyPoll):
	}
}
