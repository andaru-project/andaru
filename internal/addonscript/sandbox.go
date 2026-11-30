package addonscript

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"strings"
	"time"
)

// Helper is the binary that runs one job, inside the sandbox; a variable only so that a lab can run one built
// elsewhere.
var Helper = "/usr/bin/andaru-addon-script"

// SandboxProperties confine the helper's transient unit: no user of its own, network, socket, writable path, temporary
// directory, device
// or capability, a system-call filter, and caps on memory, CPU and run time. An interpreter bug lands
// in an empty, unprivileged sandbox.
var SandboxProperties = []string{
	"DynamicUser=yes",
	"PrivateNetwork=yes",
	"PrivateTmp=yes",
	// The helper needs no temporary file; its private /tmp would still be writable (lab, systemd 262).
	"InaccessiblePaths=-/tmp -/var/tmp",
	"PrivateDevices=yes",
	"ProtectSystem=strict",
	"ProtectHome=yes",
	"ProtectKernelTunables=yes",
	"ProtectKernelModules=yes",
	"ProtectKernelLogs=yes",
	"ProtectControlGroups=yes",
	"ProtectClock=yes",
	"ProtectHostname=yes",
	"ProtectProc=invisible",
	"NoNewPrivileges=yes",
	"CapabilityBoundingSet=",
	"RestrictNamespaces=yes",
	"RestrictRealtime=yes",
	"RestrictSUIDSGID=yes",
	"LockPersonality=yes",
	"MemoryDenyWriteExecute=yes",
	"SystemCallArchitectures=native",
	"SystemCallFilter=@system-service",
	// No socket at all: systemd-run refuses RestrictAddressFamilies=none for a transient unit (lab, systemd 262).
	"SystemCallFilter=~@network-io",
	"SystemCallErrorNumber=EPERM",
	"MemoryMax=256M",
	"MemorySwapMax=0",
	"CPUQuota=100%",
	fmt.Sprintf("RuntimeMaxSec=%d", int(sandboxTimeout/time.Second)),
}

// sandboxTimeout gives the helper's own Timeout room to report itself before systemd stops the unit.
const sandboxTimeout = Timeout + 5*time.Second

// SandboxArgs are systemd-run's arguments to run argv in the sandbox, its stdin and stdout piped.
func SandboxArgs(description string, argv ...string) []string {
	args := []string{"--pipe", "--wait", "--collect", "--service-type=exec", "--description=" + description}
	for _, p := range SandboxProperties {
		args = append(args, "--property="+p)
	}
	return append(append(args, "--"), argv...)
}

// systemdRun is a variable only so that tests can run the helper without systemd.
var systemdRun = func(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) error {
	cmd := exec.CommandContext(ctx, "/usr/bin/systemd-run", args...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = stdin, stdout, stderr
	return cmd.Run()
}

// Sandboxed runs one job of slug's add-on in the helper, in a transient unit confined by SandboxProperties. A failure
// says why: the script's error, or the limit the unit hit.
func Sandboxed(ctx context.Context, slug string, req Request) (Answer, error) {
	raw, err := json.Marshal(req)
	if err != nil {
		return Answer{}, err
	}
	ctx, cancel := context.WithTimeout(ctx, sandboxTimeout+5*time.Second)
	defer cancel()
	var stdout bytes.Buffer
	stderr := &tail{limit: 64 << 10}
	// JSON may spell a byte of output in six: \u003c.
	out := &capped{w: &stdout, limit: 6*MaxOutput + 1<<20}
	runErr := systemdRun(ctx, SandboxArgs("Andaru add-on script: "+slug+" "+req.Job, Helper), bytes.NewReader(raw), out, stderr)
	if runErr != nil {
		return Answer{}, &Error{Msg: sandboxFailure(stderr.String(), runErr)}
	}
	var a Answer
	if err := json.Unmarshal(stdout.Bytes(), &a); err != nil {
		return Answer{}, fmt.Errorf("add-on script answer: %w", err)
	}
	return a, nil
}

// sandboxFailure is the helper's last line of its own, or the limit systemd-run says the unit hit.
func sandboxFailure(stderr string, runErr error) string {
	var said, result string
	for line := range strings.SplitSeq(strings.TrimSpace(stderr), "\n") {
		line = strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(line, "Finished with result: "):
			result = strings.TrimPrefix(line, "Finished with result: ")
		case line == "", strings.HasPrefix(line, "Running as unit: "), strings.HasPrefix(line, "Press ^]"),
			strings.HasPrefix(line, "Main processes terminated"), strings.HasPrefix(line, "Service runtime: "),
			strings.HasPrefix(line, "CPU time consumed: "), strings.HasPrefix(line, "Memory peak: "),
			strings.HasPrefix(line, "Memory swap peak: "), strings.HasPrefix(line, "IO bytes "), strings.HasPrefix(line, "IP traffic "):
		default:
			said = line
		}
	}
	switch result {
	case "oom-kill":
		return "the script ran out of memory"
	case "timeout":
		return "the script timed out"
	}
	if said != "" {
		return said
	}
	return fmt.Sprintf("the script's sandbox failed: %v", runErr)
}

// capped fails a write past limit, so a runaway answer stops the helper instead of filling memory here.
type capped struct {
	w     io.Writer
	n     int
	limit int
}

func (c *capped) Write(p []byte) (int, error) {
	if c.n += len(p); c.n > c.limit {
		return 0, errors.New("add-on script answer too large")
	}
	return c.w.Write(p)
}

// tail keeps the last limit bytes written.
type tail struct {
	b     []byte
	limit int
}

func (t *tail) Write(p []byte) (int, error) {
	t.b = append(t.b, p...)
	if len(t.b) > t.limit {
		t.b = t.b[len(t.b)-t.limit:]
	}
	return len(p), nil
}

func (t *tail) String() string { return string(t.b) }
