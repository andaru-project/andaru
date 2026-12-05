package addonscript

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

// Helper is the binary that runs one job, inside the sandbox; a variable only so that a lab can run one built
// elsewhere.
var Helper = "/usr/bin/andaru-addon-script"

// SandboxProperties confine the helper's transient unit: no user of its own, network, socket, writable path but its
// answer's, temporary directory, device or capability, a system-call filter, and caps on memory, CPU and run time. An
// interpreter bug lands in an empty, unprivileged sandbox.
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

// The helper's request, answer and failure, at these paths in its sandbox. They are files, not the helper's standard
// input and output: systemd-run --pipe hands its pipes to PID 1 over D-Bus, and SELinux denies dbus-broker reading
// them (fifo_file, dontaudit'ed), so no script ran on an enforcing box.
const (
	SandboxIn  = "/run/in"
	SandboxOut = "/run/out"
	SandboxErr = "/run/err"
)

// maxAnswer bounds the answer the helper writes and the engine reads: JSON may spell a byte of output in six, \u003c.
const maxAnswer = 6*MaxOutput + 1<<20

// maxSaid bounds what the engine reads of what the helper and systemd-run say.
const maxSaid = 64 << 10

// scriptDir holds a root-only directory per run, the host side of the sandbox's files: tmpfiles.d's, so that an engine
// restart does not wipe a run that andaru realize started (packaging/tmpfiles.d/andaru.conf); a variable only for tests.
var scriptDir = "/run/andaru-script"

// SandboxArgs are systemd-run's arguments to run argv in the sandbox, with dir's in, out and err files bound at
// SandboxIn (read-only), SandboxOut and SandboxErr. Its /run is an empty read-only tmpfs below them, as in systemd's
// own test of TemporaryFileSystem=/var:ro with BindPaths (test/test-execute/exec-temporaryfilesystem-ro.service).
func SandboxArgs(description, dir string, argv ...string) []string {
	args := []string{"--wait", "--collect", "--service-type=exec", "--description=" + description}
	props := append(slices.Clone(SandboxProperties),
		"TemporaryFileSystem=/run:ro",
		"BindReadOnlyPaths="+filepath.Join(dir, "in")+":"+SandboxIn,
		"BindPaths="+filepath.Join(dir, "out")+":"+SandboxOut+" "+filepath.Join(dir, "err")+":"+SandboxErr,
		// The files are on the host's /run: a runaway answer is cut off here, not left to fill it.
		fmt.Sprintf("LimitFSIZE=%d", maxAnswer))
	for _, p := range props {
		args = append(args, "--property="+p)
	}
	return append(append(args, "--"), argv...)
}

// systemdRun is a variable only so that tests can run the helper without systemd.
var systemdRun = func(ctx context.Context, args []string, stderr io.Writer) error {
	cmd := exec.CommandContext(ctx, "/usr/bin/systemd-run", args...)
	cmd.Stderr = stderr
	return cmd.Run()
}

// Sandboxed runs one job of slug's add-on in the helper, in a transient unit confined by SandboxProperties. A failure
// says why: the script's error, or the limit the unit hit.
func Sandboxed(ctx context.Context, slug string, req Request) (Answer, error) {
	raw, err := json.Marshal(req)
	if err != nil {
		return Answer{}, err
	}
	dir, err := os.MkdirTemp(scriptDir, "")
	if err != nil {
		return Answer{}, err
	}
	defer os.RemoveAll(dir)
	// The unit's dynamic user is unknown until it starts: the files are open to all, in a directory only root reaches.
	if err := errors.Join(writeFile(filepath.Join(dir, "in"), raw, 0o644), writeFile(filepath.Join(dir, "out"), nil, 0o622),
		writeFile(filepath.Join(dir, "err"), nil, 0o622)); err != nil {
		return Answer{}, err
	}
	ctx, cancel := context.WithTimeout(ctx, sandboxTimeout+5*time.Second)
	defer cancel()
	stderr := &tail{limit: maxSaid}
	runErr := systemdRun(ctx, SandboxArgs("Andaru add-on script: "+slug+" "+req.Job, dir, Helper), stderr)
	if runErr != nil {
		said, _ := readCapped(filepath.Join(dir, "err"), maxSaid)
		return Answer{}, sandboxFailure(ctx, string(said), stderr.String(), runErr)
	}
	out, err := readCapped(filepath.Join(dir, "out"), maxAnswer)
	if err != nil {
		return Answer{}, err
	}
	var a Answer
	if err := json.Unmarshal(out, &a); err != nil {
		return Answer{}, fmt.Errorf("add-on script answer: %w", err)
	}
	return a, nil
}

// writeFile writes data to a new file of mode, whatever the umask.
func writeFile(path string, data []byte, mode os.FileMode) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if err != nil {
		return err
	}
	_, err = f.Write(data)
	if err == nil {
		err = f.Chmod(mode)
	}
	return errors.Join(err, f.Close())
}

// readCapped reads path, which the untrusted helper wrote, refusing more than limit bytes.
func readCapped(path string, limit int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err == nil && int64(len(b)) > limit {
		err = errors.New("add-on script answer too large")
	}
	return b, err
}

// sandboxFailure says why a run failed: the limit systemd-run says the unit hit, the caller leaving, the helper's
// failure line (the last of its err file), or what systemd-run said last.
func sandboxFailure(ctx context.Context, errFile, stderr string, runErr error) error {
	var said, result, other string
	for line := range strings.SplitSeq(strings.ToValidUTF8(errFile, ""), "\n") {
		if line = strings.TrimSpace(line); line != "" {
			said = line
		}
	}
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
			other = line
		}
	}
	switch {
	case result == "oom-kill":
		return &Error{Msg: "the script ran out of memory"}
	case result == "timeout":
		return &Error{Msg: "the script timed out"}
	case ctx.Err() != nil:
		// The caller left: what the unit, which outlives systemd-run, says next is no answer to it.
		return fmt.Errorf("add-on script: %w", ctx.Err())
	case said != "":
		return &Error{Msg: said}
	case other != "":
		return &Error{Msg: other}
	}
	return &Error{Msg: fmt.Sprintf("the script's sandbox failed: %v", runErr)}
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
