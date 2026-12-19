package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/andaru-project/andaru/internal/config"
	"github.com/andaru-project/andaru/internal/generation"
	"github.com/andaru-project/andaru/internal/gitsync"
	"github.com/andaru-project/andaru/internal/identity"
	"github.com/andaru-project/andaru/internal/outbound"
	"github.com/andaru-project/andaru/internal/reset"
)

// Test seams. Production leaves them as they are.
var (
	resetDir      = reset.Dir
	resetStateDir = defaultStateDir
	resetEnvSeam  func(socket string) reset.Env
	resetEUID     = os.Geteuid
)

// runFactoryReset asks the questions, plans the reset and hands it to andaru-factory-reset.service,
// which survives the SSH session the new network may cut.
func runFactoryReset(ctx context.Context, socket string, args []string, stdout, stderr io.Writer) int {
	if len(args) != 1 || !map[string]bool{"run": true, "abort": true, "status": true}[args[0]] {
		return ctlUsageError(stderr, "factory-reset")
	}
	if resetEUID() != 0 {
		fmt.Fprintln(stderr, "factory reset requires root")
		return 1
	}
	env := resetEnv(socket)
	switch args[0] {
	case "status":
		active, phase, err := reset.Active(env.Dir)
		switch {
		case err != nil:
			fmt.Fprintln(stderr, err)
			return 1
		case !active:
			fmt.Fprintln(stdout, "no factory reset in progress")
		default:
			fmt.Fprintln(stdout, "factory reset: "+phase)
			fmt.Fprintln(stdout, "if it stopped, see journalctl -u andaru-factory-reset.service; resume with: systemctl start andaru-factory-reset.service")
		}
		return 0
	case "abort":
		if err := reset.Abort(env); err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		fmt.Fprintln(stdout, "factory reset aborted")
		return 0
	}
	// Only the password's hash goes into the journal: the fresh state creates admin with it.
	password, err := readNewIdentityPassword(ctx, "New password for admin: ", "Repeat the new password for admin: ")
	var hashes identity.AdminHashes
	if err == nil {
		hashes, err = identity.HashAdminPassword(ctx, []byte(password))
		if errors.Is(err, identity.ErrPasswordPolicy) {
			err = errors.New(adminPasswordPolicy)
		}
	}
	if err != nil {
		fmt.Fprintln(stderr, "factory reset cancelled:", err)
		return 1
	}
	dhcp, err := readResetDHCP(ctx, env, stderr)
	if err != nil {
		fmt.Fprintln(stderr, "factory reset cancelled:", err)
		return 1
	}
	path, err := readTerminalLine(ctx, "Write a portable backup first? Path for it, empty to skip: ", false)
	if err != nil {
		fmt.Fprintln(stderr, "factory reset cancelled:", err)
		return 1
	}
	if path != "" {
		if err = backupPathAllowed(path); err != nil {
			fmt.Fprintln(stderr, "factory reset cancelled:", err)
			return 1
		}
		if code := runBackup(ctx, socket, []string{"create", "--include-secrets", "--output", path}, nil, stdout, stderr); code != 0 {
			fmt.Fprintln(stderr, "factory reset cancelled: the backup was not written")
			return code
		}
	}
	answer, err := readTerminalLine(ctx, "Reboot when the reset is done? [y/N]: ", false)
	if err != nil || !map[string]bool{"": true, "n": true, "N": true, "y": true, "Y": true}[answer] {
		fmt.Fprintln(stderr, "factory reset cancelled: answer y or n")
		return 1
	}
	fmt.Fprintln(stderr, "Factory reset deletes every Andaru account, setting, generation and audit record in "+resetStateDir+", and every log on this box.")
	fmt.Fprintln(stderr, "The box comes back on the last LAN an administrator used, or else on the installer's, with the account admin and the password just given.")
	phrase, err := readTerminalLine(ctx, "Type FACTORY RESET to continue: ", false)
	if err != nil || phrase != "FACTORY RESET" {
		fmt.Fprintln(stderr, "factory reset cancelled; type FACTORY RESET exactly")
		return 1
	}
	if _, err = reset.Plan(ctx, env, hashes, dhcp, path != "", answer == "y" || answer == "Y", reset.Console); err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	if _, err = env.Run(ctx, "systemctl", "start", "--no-block", "andaru-factory-reset.service"); err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	fmt.Fprintln(stdout, "factory reset started; this session may drop when the network changes. Follow it with: andaru ctl factory-reset status")
	return 0
}

// readResetDHCP asks for the DHCP server the management LAN comes back with (#541), offering the kept copy's range
// (config.KeptDHCP), until the answer is one that copy takes. A box with no readable kept copy brings no LAN back: it
// asks nothing.
func readResetDHCP(ctx context.Context, env reset.Env, stderr io.Writer) (config.ManagementDHCP, error) {
	body, err := env.LastLAN()
	if err != nil {
		return config.ManagementDHCP{}, nil
	}
	offered, err := config.KeptDHCP(body)
	if err != nil {
		return config.ManagementDHCP{}, nil
	}
	shown := "off"
	if offered.Enabled {
		shown = offered.First + "-" + offered.Last
	}
	for {
		answer, err := readTerminalLine(ctx, "DHCP server on the management LAN: its range as first-last, or off ["+shown+"]: ", false)
		if err != nil {
			return config.ManagementDHCP{}, err
		}
		chosen, err := chooseResetDHCP(body, offered, answer)
		if err == nil {
			return chosen, nil
		}
		fmt.Fprintln(stderr, err)
	}
}

// chooseResetDHCP reads an answer to readResetDHCP's question: empty takes offered, off turns the server off, and
// first-last is a range, which the kept copy body must take.
func chooseResetDHCP(body []byte, offered config.ManagementDHCP, answer string) (config.ManagementDHCP, error) {
	chosen, err := parseDHCPAnswer(offered, answer)
	if err != nil {
		return config.ManagementDHCP{}, err
	}
	var fault *config.Fault
	if errors.As(config.CheckKeptDHCP(body, chosen), &fault) {
		return config.ManagementDHCP{}, errors.New(fault.Details[0].Message)
	}
	return chosen, nil
}

// factoryResetPlanVerb is andaru realize factory-reset-plan, a reset asked for in the web UI: it takes the request
// the engine left in stateDir, plans the reset as factory-reset run does, without a backup or a reboot, and starts its
// unit. A plan whose unit does not start is dropped, so the web UI can ask again. A refusal that passes exits
// reset.ExitBusy.
func factoryResetPlanVerb(ctx context.Context, stateDir string, stderr io.Writer) int {
	env := resetEnv(defaultSocket)
	request, err := reset.TakeRequest(stateDir)
	if err == nil && stateDir != env.StateDir {
		err = fmt.Errorf("the reset wipes %s, not the engine's %s", env.StateDir, stateDir)
	}
	if err == nil {
		_, err = reset.Plan(ctx, env, request.Admin, request.DHCP, false, false, request.StartedBy)
		if err == nil {
			if _, err = env.Run(ctx, "systemctl", "start", "--no-block", "andaru-factory-reset.service"); err != nil {
				err = errors.Join(err, reset.Abort(env))
			}
		}
	}
	if err != nil {
		fmt.Fprintln(stderr, "factory reset not started:", err)
		if errors.Is(err, reset.ErrBusy) {
			return reset.ExitBusy
		}
		return 1
	}
	return 0
}

// parseDHCPAnswer reads an answer to a question on the management LAN's DHCP server: empty takes offered, off turns
// the server off, and first-last is a range.
func parseDHCPAnswer(offered config.ManagementDHCP, answer string) (config.ManagementDHCP, error) {
	if answer = strings.TrimSpace(answer); strings.EqualFold(answer, "off") {
		return config.ManagementDHCP{}, nil
	} else if answer == "" {
		return offered, nil
	}
	first, last, ok := strings.Cut(answer, "-")
	if !ok {
		return config.ManagementDHCP{}, errors.New("answer a range as first-last, or off")
	}
	return config.ManagementDHCP{Enabled: true, First: strings.TrimSpace(first), Last: strings.TrimSpace(last)}, nil
}

// backupPathAllowed refuses a backup inside a tree the reset wipes or keeps.
func backupPathAllowed(path string) error {
	abs, err := filepath.Abs(path)
	if err != nil {
		return err
	}
	for _, tree := range []string{resetStateDir, "/var/lib/andaru-kept", resetDir} {
		if rel, err := filepath.Rel(tree, abs); err == nil && rel != ".." && !strings.HasPrefix(rel, "../") {
			return fmt.Errorf("the backup cannot go under %s", tree)
		}
	}
	return nil
}

// factoryResetVerb is andaru realize factory-reset: the unit's work, at the start and after a boot.
func factoryResetVerb(ctx context.Context, stderr io.Writer) int {
	op, err := reset.Resume(ctx, resetEnv(defaultSocket))
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	fmt.Fprintln(stderr, "factory reset finished:", op.Phase)
	return 0
}

// resetBlocks reports a reset that is stopping, tearing down or wiping the tree: nothing else may run then.
// denyAll says whether boot must shut the host then: always, unless the journal says Andaru never ran its network.
func resetBlocks() (blocked, denyAll bool) {
	op, err := reset.Journal(resetDir)
	if errors.Is(err, os.ErrNotExist) {
		return false, false
	}
	if err != nil {
		return true, true
	}
	// Ownership not yet read is unknown, so the host is shut too.
	return op.Fenced(), op.Fenced() && (!op.OwnershipKnown || op.Ownership.Live)
}

func resetEnv(socket string) reset.Env {
	if resetEnvSeam != nil {
		return resetEnvSeam(socket)
	}
	return productionResetEnv(socket)
}

func productionResetEnv(socket string) reset.Env {
	run := func(ctx context.Context, name string, args ...string) ([]byte, error) {
		ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
		defer cancel()
		cmd := exec.CommandContext(ctx, name, args...)
		cmd.Env = append(os.Environ(), "LC_ALL=C")
		out, err := cmd.Output()
		var exit *exec.ExitError
		if errors.As(err, &exit) {
			return out, fmt.Errorf("%s %v: %w: %s", name, args, err, exit.Stderr)
		}
		return out, err
	}
	realizer, _ := newRealizer(resetStateDir, "")
	r, _ := realizer.(generation.Realizer)
	return reset.Env{
		StateDir: resetStateDir, Dir: resetDir, SyncDir: filepath.Dir(gitsync.LocalRepository),
		SyncCache: outbound.SyncCache(outboundCache), LogRoot: "/", Realizer: r, Run: run,
		Apply:           func(ctx context.Context, saved string) (bool, error) { return engineApply(ctx, socket, saved) },
		ConsolePassword: setConsolePassword,
	}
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
