package generation

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"

	"github.com/andaru-project/andaru/internal/msg"
)

const preflightRefused msg.Key = "generation.preflight.refused"

// preflightCheck is one service's checker run on the files a generation would place: service is its product name.
type preflightCheck struct {
	service, tool string
	args          []string
}

// preflight has each service's own checker judge the files a generation would place, before any is placed (#600): a
// refusal fails the apply with nothing on the box changed. A service's file is checked as a copy beside the live one,
// under a name the service never reads, so it carries the SELinux type the service's checker may read. The units and
// what only Andaru reads (networkd's files, from which Kea's DHCPv6 template is filled) go to a private directory. No
// checked file holds a secret's value, so a checker's output is the refusal's detail, except systemd's: it loads the
// units the staged ones depend on, and a warning about one of those may quote any of its values, so only its lines
// about a staged unit are kept. A checker that did not run to its end (missing, killed, timed out) judged nothing: its
// error fails the apply without recording the generation as refused. All of it is under the generations lock, so the
// fixed paths are this run's, and what a killed run left is removed first.
//
// Kea refuses an interface networkd has not created yet: that refusal passes here, and Kea's check in settle, which
// waits for the interface, judges the file again.
func (r Realizer) preflight(ctx context.Context, g Generation, next []placed) error {
	if err := os.MkdirAll(r.Root+"/run", 0o755); err != nil {
		return err
	}
	stage := r.Root + "/run/andaru-preflight"
	sweep := func() {
		_ = os.RemoveAll(stage)
		for _, path := range []string{keaFile, kea6File, unboundFile, sshConf, syslogConf} {
			_ = os.Remove(r.Root + path + ".preflight")
		}
	}
	sweep()
	defer sweep()
	if err := os.Mkdir(stage, 0o700); err != nil {
		return err
	}
	beside := func(path string, data []byte) (string, error) {
		check := r.Root + path + ".preflight"
		if err := os.MkdirAll(filepath.Dir(check), 0o755); err != nil {
			return "", err
		}
		return check, writeAtomic(check, data, 0o600)
	}
	staged := func(f placed) (string, error) {
		path := stage + f.path
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			return "", err
		}
		return path, writeAtomic(path, f.data, 0o600)
	}

	var checks []preflightCheck
	// The script as stored: the alias and recovery sets loadFilter fills in are not judged here.
	if script, _, ok, err := r.filter(g); err != nil {
		return err
	} else if ok {
		checks = append(checks, preflightCheck{"nftables", "/usr/sbin/nft", []string{"-c", "-f", script}})
	}
	var units []string
	var err error
	quadlets := false
	for _, f := range next {
		var check preflightCheck
		path := ""
		switch {
		case f.path == keaFile:
			check = preflightCheck{"Kea", "/usr/sbin/kea-dhcp4", []string{"-t"}}
			path, err = beside(f.path, f.data)
		case f.path == kea6File:
			check = preflightCheck{"Kea", "/usr/sbin/kea-dhcp6", []string{"-t"}}
			data := f.data
			if _, ok := find(next, kea6Template); ok {
				data, err = r.stagedFill(stage, next, staged)
			}
			if err == nil {
				path, err = beside(f.path, data)
			}
		case f.path == unboundFile:
			check = preflightCheck{"Unbound", "/usr/sbin/unbound-checkconf", nil}
			path, err = beside(f.path, f.data)
		case f.path == sshConf:
			check = preflightCheck{"OpenSSH", "/usr/sbin/sshd", []string{"-G", "-f"}} // -t would also need host keys
			path, err = beside(f.path, f.data)
		case f.path == syslogConf:
			check = preflightCheck{"rsyslog", "/usr/sbin/rsyslogd", []string{"-N1", "-f"}}
			path, err = beside(f.path, f.data)
		case pppUnit.MatchString(f.path), openvpnUnit.MatchString(f.path), addonService.MatchString(f.path), addonSocket.MatchString(f.path):
			// Together: a unit that requires another the generation carries finds it beside it.
			var unit string
			if unit, err = staged(f); err == nil {
				units = append(units, unit)
			}
		case addonContainer.MatchString(f.path):
			quadlets = true
			_, err = staged(f)
		}
		if err != nil {
			return err
		}
		if path != "" {
			check.args = append(check.args, path)
			checks = append(checks, check)
		}
	}
	if len(units) > 0 {
		// Only what makes it exit non-zero refuses: a missing command or unit, a unit it cannot load.
		checks = append(checks, preflightCheck{"systemd", "/usr/bin/systemd-analyze", append([]string{"verify", "--man=no"}, units...)})
	}
	if quadlets {
		checks = append(checks, preflightCheck{"Podman", "/usr/bin/env",
			[]string{"QUADLET_UNIT_DIRS=" + stage + filepath.Dir(addonQuadletPrefix), "/usr/libexec/podman/quadlet", "-dryrun"}})
	}
	for _, c := range checks {
		_, err := r.Run(ctx, c.tool, c.args...)
		var exit *exec.ExitError
		switch {
		case err == nil, c.service == "Kea" && absentInterface(err):
		// A signal (a deadline's kill) reads as -1, and 126 and 127 are a command env could not run; sshd refuses with 255.
		case ctx.Err() != nil || !errors.As(err, &exit) || exit.ExitCode() <= 0 || exit.ExitCode() == 126 || exit.ExitCode() == 127:
			return err
		default:
			detail := err.Error()
			if c.service == "systemd" {
				detail = aboutUnits(detail, units, exit)
			}
			detail = strings.TrimSpace(strings.ReplaceAll(detail, stage, ""))
			return msg.New(preflightRefused).With(map[string]any{"service": c.service, "detail": detail})
		}
	}
	return nil
}

// stagedFill is the DHCPv6 configuration a generation carries, its template filled as the apply's check fills it, from
// the generation's own network files.
func (r Realizer) stagedFill(stage string, next []placed, staged func(placed) (string, error)) ([]byte, error) {
	for _, f := range next {
		if f.path == kea6File || f.path == kea6Template || ownPath.MatchString(f.path) && strings.HasSuffix(f.path, ".network") {
			if _, err := staged(f); err != nil {
				return nil, err
			}
		}
	}
	in := r
	in.Root = stage
	data, _, err := in.documentationFill()
	return data, err
}

// aboutUnits keeps the lines of systemd-analyze's output that are about one of units, which it names followed by a colon,
// at the start of the line or after its directory (the command line names them too, followed by a space or a bracket);
// with none, the exit status alone.
func aboutUnits(out string, units []string, exit *exec.ExitError) string {
	var kept []string
	for line := range strings.SplitSeq(out, "\n") {
		if slices.ContainsFunc(units, func(unit string) bool {
			name := filepath.Base(unit) + ":"
			return strings.HasPrefix(line, name) || strings.Contains(line, "/"+name)
		}) {
			kept = append(kept, line)
		}
	}
	if len(kept) == 0 {
		return exit.String()
	}
	return strings.Join(kept, "\n")
}

// absentInterface says Kea refused an interface the system does not have.
func absentInterface(err error) bool {
	return strings.Contains(err.Error(), "doesn't exist in the system") || strings.Contains(err.Error(), "is not present in the system")
}
