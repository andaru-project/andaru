package engine

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os/exec"
	"strconv"
	"syscall"
	"time"
)

const (
	andaruBinary = "/usr/bin/andaru"
	// Longer than any verb's lock wait plus work, so PID 1 only ever kills a wedged one.
	realizeRuntime = "RuntimeMaxSec=180"
	// A rollback waits as long, and then may try two generations, with a verb's time for each.
	rollbackRuntime = "RuntimeMaxSec=200"
	// nft, ended by the kernel for the memory a large list needs, must not take the verb with it: an apply still
	// restores what ran before, and a rollback loads the filter without the lists.
	realizeOOM = "OOMPolicy=continue"
)

// realizeRunner asks PID 1 to run the privileged realize command. The engine
// itself never writes outside its state directory.
type realizeRunner interface {
	// Arm schedules the rollback of a generation; it must succeed before anything changes.
	Arm(ctx context.Context, id, seconds int) error
	// Disarm stops the timer. A timer that fires anyway finds nothing to do.
	Disarm(ctx context.Context, id int)
	// Realize runs verb on generation id, or on none when id is 0.
	Realize(ctx context.Context, verb string, id int, extra ...string) error
}

type systemdRunner struct {
	stateDir string
	// busSocket is where realize tells the engine's subscribers of each apply's state.
	busSocket string
	exec      func(ctx context.Context, name string, args ...string) error
}

func newSystemdRunner(stateDir, busSocket string) realizeRunner {
	return systemdRunner{stateDir: stateDir, busSocket: busSocket, exec: runHelper}
}

// errEngineStopping ends the error of a helper systemd terminated (SIGTERM), as it does every process of the engine's
// unit when it stops it; the engine itself kills a helper, through its context. A cancellation: logged at debug level.
var errEngineStopping = fmt.Errorf("the engine is stopping: %w", context.Canceled)

// runHelper runs name with args; its failure says what it printed (helperError).
func runHelper(ctx context.Context, name string, args ...string) error {
	if out, err := exec.CommandContext(ctx, name, args...).CombinedOutput(); err != nil {
		return helperError(ctx, name, err, bytes.TrimSpace(out))
	}
	return nil
}

// ended is err of a process run under ctx, ending with why ctx ended (context.Cause) when it has: a process its
// context killed says only "signal: killed", and one it never started only ctx.Err(), a cancellation even when a
// failure ended ctx. A process that exited with a status of its own failed on its own.
func ended(ctx context.Context, err error) error {
	if err == nil || ctx.Err() == nil {
		return err
	}
	if exit, ok := errors.AsType[*exec.ExitError](err); ok {
		if status, ok := exit.Sys().(syscall.WaitStatus); !ok || !status.Signaled() {
			return err
		}
	}
	if cause := context.Cause(ctx); errors.Is(err, ctx.Err()) {
		if errors.Is(cause, context.Canceled) {
			return err
		}
		return fmt.Errorf("%v: %w", err, cause)
	}
	return fmt.Errorf("%w: %w", err, context.Cause(ctx))
}

// helperError is name's failure err under ctx (ended), with what it printed, out, and errEngineStopping when it was
// terminated.
func helperError(ctx context.Context, name string, err error, out []byte) error {
	err = ended(ctx, err)
	if exit, ok := errors.AsType[*exec.ExitError](err); ok {
		if status, ok := exit.Sys().(syscall.WaitStatus); ok && status.Signaled() && status.Signal() == syscall.SIGTERM {
			return fmt.Errorf("%s: %w: %s: %w", name, err, out, errEngineStopping)
		}
	}
	return fmt.Errorf("%s: %w: %s", name, err, out)
}

// command runs verb on generation id; id 0 is a verb on no generation.
func (s systemdRunner) command(verb string, id int, extra ...string) []string {
	argv := []string{andaruBinary, "realize", "--state-dir", s.stateDir, "--bus-socket", s.busSocket, verb}
	if id != 0 {
		argv = append(argv, strconv.Itoa(id))
	}
	return append(argv, extra...)
}

func (s systemdRunner) Arm(ctx context.Context, id, seconds int) error {
	// AccuracySec defaults to a minute, which would let the rollback fire that much late.
	// A rollback that fails once (lock held, /run full) is tried again: nothing else undoes an unconfirmed change.
	args := []string{"--quiet", "--collect", "--unit=andaru-rollback-" + strconv.Itoa(id), "--on-active=" + strconv.Itoa(seconds), "--timer-property=AccuracySec=1s", "-p", rollbackRuntime, "-p", realizeOOM, "-p", "Restart=on-failure", "-p", "RestartSec=10"}
	return s.exec(ctx, "/usr/bin/systemd-run", append(args, s.command("rollback", id, "deadline")...)...)
}

func (s systemdRunner) Disarm(ctx context.Context, id int) {
	if err := s.exec(ctx, "/usr/bin/systemctl", "stop", "andaru-rollback-"+strconv.Itoa(id)+".timer"); err != nil {
		slog.WarnContext(ctx, "stop rollback timer", "generation", id, "error", err)
	}
}

func (s systemdRunner) Realize(ctx context.Context, verb string, id int, extra ...string) error {
	if verb == "" {
		return errors.New("realize needs a verb")
	}
	// The name differs from the timer's service: systemd refuses a transient unit whose name is already loaded.
	var unit string
	switch {
	case verb == "cert-sync":
		// Fixed, so that while a run the engine gave up on still waits or writes, the next is refused (and retried)
		// rather than run before it: an older payload must never be placed after a newer one.
		unit = "andaru-realize-cert-sync"
	case verb == "update-baseline":
		// Not one of andaru-realize-*, which an update or a rollback waits for: it changes nothing, and takes longest on a
		// box that does not work well.
		unit = "andaru-update-baseline"
	case id != 0:
		unit = "andaru-realize-" + verb + "-" + strconv.Itoa(id)
	default:
		// Any other verb on no generation is named for its run: one that hangs does not block the next.
		unit = "andaru-realize-" + verb + "-" + strconv.FormatInt(time.Now().UnixNano(), 10)
	}
	runtime := realizeRuntime
	if verb == "addon-stage" || verb == "addon-catalog-fetch" {
		runtime = "RuntimeMaxSec=600"
	} else if verb == "rollback" {
		runtime = rollbackRuntime
	}
	args := []string{"--quiet", "--wait", "--collect", "--unit=" + unit, "-p", runtime, "-p", realizeOOM}
	if verb == "update-baseline" {
		args = append(args, "-p", "LogLevelMax=notice") // each minute: its start and end are no news for the journal
	}
	return s.exec(ctx, "/usr/bin/systemd-run", append(args, s.command(verb, id, extra...)...)...)
}
