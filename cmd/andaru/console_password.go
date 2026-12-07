package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"time"

	"github.com/andaru-project/andaru/internal/identity"
)

// setConsolePassword gives the OS account admin hash, a password hash of identity.ConsoleHash's form (#535): chpasswd
// reads it on standard input, never from its arguments. Tests replace it.
var setConsolePassword = func(ctx context.Context, hash []byte) error {
	if !identity.ValidConsoleHash(hash) {
		return errors.New("not a console password hash")
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/usr/sbin/chpasswd", "--encrypted")
	cmd.Stdin = bytes.NewReader(append(append([]byte(identity.AdminLogin+":"), hash...), '\n'))
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("chpasswd: %w: %s", err, bytes.TrimSpace(out))
	}
	return nil
}

// consolePasswordVerb is andaru realize console-password: the engine's way to give the console's admin the web
// admin's new password, as a hash on standard input.
func consolePasswordVerb(ctx context.Context, stdin io.Reader, stderr io.Writer) int {
	// One line and nothing more: a hash is at most 256 bytes.
	line, err := io.ReadAll(io.LimitReader(stdin, 258))
	if err != nil {
		fmt.Fprintln(stderr, "the hash could not be read")
		return 2
	}
	hash := bytes.TrimSuffix(line, []byte("\n"))
	if !identity.ValidConsoleHash(hash) {
		fmt.Fprintln(stderr, "standard input holds no console password hash")
		return 2
	}
	if err = setConsolePassword(ctx, hash); err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	return 0
}
