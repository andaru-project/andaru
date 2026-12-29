package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strconv"
	"strings"

	"github.com/andaru-project/andaru/internal/config"
)

// sshSettings is management.ssh: off, on port 22, keys only and on no further segment until set.
type sshSettings struct {
	Enabled   bool     `json:"enabled"`
	Port      int      `json:"port"`
	Passwords bool     `json:"passwords"`
	Keys      []string `json:"keys,omitempty"`
	Segments  []string `json:"segments,omitempty"`
}

func (s sshSettings) String() string {
	state := "SSH is off"
	if s.Enabled {
		accepts := "keys only"
		if s.Passwords {
			accepts = "keys and admin's password"
		}
		state = fmt.Sprintf("SSH is on, port %d, %s", s.Port, accepts)
		if len(s.Segments) > 0 {
			state += ", also on the segments " + strings.Join(s.Segments, ", ")
		}
	}
	if len(s.Keys) == 0 {
		return state + "; admin has no keys"
	}
	return state + "; admin's keys:\n  " + strings.Join(s.Keys, "\n  ")
}

func (s sshSettings) equal(o sshSettings) bool {
	return s.Enabled == o.Enabled && s.Port == o.Port && s.Passwords == o.Passwords && slices.Equal(s.Keys, o.Keys) && slices.Equal(s.Segments, o.Segments)
}

// sshOf reads management.ssh from the management singleton's value.
func sshOf(management map[string]any) sshSettings {
	s := sshSettings{Port: 22}
	if raw, err := json.Marshal(management["ssh"]); err == nil {
		_ = json.Unmarshal(raw, &s) // null leaves the defaults
	}
	return s
}

// sshArgs applies andaru ctl ssh's non-interactive form to s: enable, disable, port N, passwords on|off, keys FILE,
// segments ID...|none.
func sshArgs(s sshSettings, args []string) (sshSettings, error) {
	switch {
	case len(args) == 1 && args[0] == "enable":
		s.Enabled = true
	case len(args) == 1 && args[0] == "disable":
		s.Enabled = false
	case len(args) == 2 && args[0] == "port":
		port, err := strconv.Atoi(args[1])
		if err != nil || port < 1 || port > 65535 {
			return s, errors.New("the port must be a number from 1 to 65535")
		}
		s.Port = port
	case len(args) == 2 && args[0] == "passwords" && (args[1] == "on" || args[1] == "off"):
		s.Passwords = args[1] == "on"
	case len(args) == 2 && args[0] == "keys":
		keys, err := readSSHKeys(args[1])
		if err != nil {
			return s, err
		}
		s.Keys = keys
	case len(args) == 2 && args[0] == "segments" && args[1] == "none":
		s.Segments = nil
	case len(args) > 1 && args[0] == "segments":
		s.Segments = args[1:]
	default:
		return s, errUsage
	}
	return s, nil
}

// yesNo reads an answer to a yes or no question; empty keeps current.
func yesNo(current bool, answer string) (bool, error) {
	switch strings.ToLower(strings.TrimSpace(answer)) {
	case "":
		return current, nil
	case "y", "yes":
		return true, nil
	case "n", "no":
		return false, nil
	}
	return false, errors.New("answer y or n")
}

// askSSH asks for each SSH setting, s's values being the defaults.
func askSSH(ctx context.Context, s sshSettings, stderr io.Writer) (sshSettings, error) {
	mark := func(b bool) string {
		if b {
			return "[Y/n]"
		}
		return "[y/N]"
	}
	// answer keeps *b, the default, on an answer it cannot read.
	answer := func(b *bool, a string) error {
		v, err := yesNo(*b, a)
		if err == nil {
			*b = v
		}
		return err
	}
	ask := func(prompt string, read func(string) error) error {
		for {
			answer, err := readTerminalLine(ctx, prompt, false)
			if err != nil {
				return err
			}
			if err = read(answer); err == nil {
				return nil
			}
			fmt.Fprintln(stderr, err)
		}
	}
	err := ask("Enable SSH? "+mark(s.Enabled)+": ", func(a string) error { return answer(&s.Enabled, a) })
	if err != nil || !s.Enabled {
		return s, err
	}
	if err = ask(fmt.Sprintf("Port [%d]: ", s.Port), func(a string) error {
		if a = strings.TrimSpace(a); a == "" {
			return nil
		}
		next, err := sshArgs(s, []string{"port", a})
		if err == nil {
			s.Port = next.Port
		}
		return err
	}); err != nil {
		return s, err
	}
	err = ask("Accept admin's password, besides keys? "+mark(s.Passwords)+": ", func(a string) error { return answer(&s.Passwords, a) })
	return s, err
}

// sshChanges is the batch that gives the management singleton read as view the SSH settings s; it is refused if the
// singleton changed since.
func sshChanges(view config.ObjectView, s sshSettings) config.Changes {
	management := objectMap(view)
	management["ssh"] = s
	value, _ := json.Marshal(management) // decoded from JSON, so it encodes
	version := view.Version
	return config.Changes{Operations: []config.Operation{{Op: config.OpReplace, Collection: config.CollectionManagement, ExpectedVersion: &version, Value: value}}}
}

// runSSH is andaru ctl ssh: it turns SSH on or off, and sets its port, whether it accepts passwords, admin's keys and
// the further segments it listens on, then saves and applies the change as andaru ctl management does. Without arguments it asks.
func runSSH(ctx context.Context, socket string, args []string, stdout, stderr io.Writer) int {
	// keys FILE is read once, below: FILE may be standard input.
	if len(args) > 0 && !(len(args) == 2 && args[0] == "keys") {
		if _, err := sshArgs(sshSettings{}, args); errors.Is(err, errUsage) {
			return ctlUsageError(stderr, "ssh")
		}
	}
	if resetEUID() != 0 {
		fmt.Fprintln(stderr, "andaru ctl ssh requires root")
		return 1
	}
	cancelled := func(err error) int {
		fmt.Fprintln(stderr, "nothing changed:", err)
		return 1
	}
	var view config.ObjectView
	if err := ctlRead(ctx, socket, &view, "config", "get", "management"); err != nil {
		return cancelled(err)
	}
	current := sshOf(objectMap(view))
	next := current
	var err error
	if len(args) == 0 {
		fmt.Fprintln(stdout, current)
		if next, err = askSSH(ctx, current, stderr); err != nil {
			return cancelled(err)
		}
	} else if next, err = sshArgs(current, args); err != nil {
		return cancelled(err)
	}
	if next.equal(current) {
		fmt.Fprintln(stdout, "nothing to change")
		return 0
	}
	if len(args) == 0 {
		fmt.Fprintf(stdout, "%s.\n", next)
		if err := confirmApply(ctx); err != nil {
			return cancelled(err)
		}
	}
	if !saveAndApply(ctx, socket, sshChanges(view, next), stderr) {
		return 1
	}
	fmt.Fprintf(stdout, "applied: %s\n", next)
	return 0
}

// readSSHKeys reads admin's SSH keys from path, one OpenSSH public key a line; blank lines and # comments are
// skipped. The engine checks the keys.
func readSSHKeys(path string) ([]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, errors.New("the SSH keys file could not be read")
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, 80<<10+1))
	if err != nil || len(raw) > 80<<10 {
		return nil, errors.New("the SSH keys file could not be read within its size limit")
	}
	keys := []string{}
	for _, line := range strings.Split(string(raw), "\n") {
		if line = strings.TrimSpace(line); line != "" && !strings.HasPrefix(line, "#") {
			keys = append(keys, line)
		}
	}
	return keys, nil
}
