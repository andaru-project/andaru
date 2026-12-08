package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"

	"github.com/andaru-project/andaru/internal/config"
)

// sshSettings is management.ssh: off, on port 22 and keys only until set.
type sshSettings struct {
	Enabled   bool `json:"enabled"`
	Port      int  `json:"port"`
	Passwords bool `json:"passwords"`
}

func (s sshSettings) String() string {
	if !s.Enabled {
		return "SSH is off"
	}
	accepts := "keys only"
	if s.Passwords {
		accepts = "keys and admin's password"
	}
	return fmt.Sprintf("SSH is on, port %d, %s", s.Port, accepts)
}

// sshOf reads management.ssh from the management singleton's value.
func sshOf(management map[string]any) sshSettings {
	s := sshSettings{Port: 22}
	if raw, err := json.Marshal(management["ssh"]); err == nil {
		_ = json.Unmarshal(raw, &s) // null leaves the defaults
	}
	return s
}

// sshArgs applies andaru ctl ssh's non-interactive form to s: enable, disable, port N, passwords on|off.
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
	mark := func(b bool) string { return map[bool]string{true: "[Y/n]", false: "[y/N]"}[b] }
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
	err := ask("Enable SSH? "+mark(s.Enabled)+": ", func(a string) (err error) { s.Enabled, err = yesNo(s.Enabled, a); return })
	if err != nil || !s.Enabled {
		return s, err
	}
	if err = ask(fmt.Sprintf("Port [%d]: ", s.Port), func(a string) error {
		if a = strings.TrimSpace(a); a == "" {
			return nil
		}
		next, err := sshArgs(s, []string{"port", a})
		s.Port = next.Port
		return err
	}); err != nil {
		return s, err
	}
	err = ask("Accept admin's password, besides keys? "+mark(s.Passwords)+": ", func(a string) (err error) { s.Passwords, err = yesNo(s.Passwords, a); return })
	return s, err
}

// sshChanges is the batch that gives the management singleton read as view the SSH settings s; it is refused if the
// singleton changed since.
func sshChanges(view config.ObjectView, s sshSettings) config.Changes {
	management := objectMap(view)
	management["ssh"] = s
	value, _ := json.Marshal(management) // decoded from JSON, so it encodes
	version := view.Version
	return config.Changes{Operations: []config.Operation{{Op: "replace", Collection: "management", ExpectedVersion: &version, Value: value}}}
}

// runSSH is andaru ctl ssh: it turns SSH on or off, and sets its port and whether it accepts passwords, then saves
// and applies the change as andaru ctl management does. Without arguments it asks.
func runSSH(ctx context.Context, socket string, args []string, stdout, stderr io.Writer) int {
	if _, err := sshArgs(sshSettings{}, args); len(args) > 0 && errors.Is(err, errUsage) {
		return ctlUsageError(stderr, "ssh")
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
	if next == current {
		fmt.Fprintln(stdout, "nothing to change")
		return 0
	}
	if len(args) == 0 {
		fmt.Fprintf(stdout, "%s.\n", next)
		answer, err := readTerminalLine(ctx, "Save and apply? Saved changes not yet applied go live too. [y/N]: ", false)
		if err != nil {
			return cancelled(err)
		}
		if a := strings.TrimSpace(answer); a != "y" && a != "Y" {
			return cancelled(errors.New("not confirmed"))
		}
	}
	batch, _ := json.Marshal(sshChanges(view, next))
	var saved, errs bytes.Buffer
	if runCtl(ctx, socket, []string{"config", "changes"}, bytes.NewReader(batch), &saved, &errs) != 0 {
		return cancelled(errors.New(strings.TrimSpace(errs.String())))
	}
	var result config.SaveResult
	if err := json.Unmarshal(saved.Bytes(), &result); err != nil {
		return cancelled(err)
	}
	if _, err := engineApply(ctx, socket, string(result.SavedVersion)); err != nil {
		fmt.Fprintf(stderr, "saved as version %s but not applied: %v\n", result.SavedVersion, err)
		return 1
	}
	fmt.Fprintf(stdout, "applied: %s\n", next)
	return 0
}
