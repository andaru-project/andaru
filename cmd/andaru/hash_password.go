package main

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"

	"github.com/andaru-project/andaru/internal/identity"
)

const hashPasswordHelp = `Hash a new password for the account admin and print the hash: the ISO's
installer puts only the hash in the install seed (docs/dev/install-seed.md),
and the first boot creates admin with it. The password is read from standard
input, one line, never from the command line. It must meet the password
policy: 8 to 128 characters, not a common password, not containing admin.

usage: andaru hash-password < PASSWORD
`

// adminPasswordPolicy is the console's refusal of a password HashAdminPassword refuses.
const adminPasswordPolicy = "the password does not meet the password policy: 8 to 128 characters, not a common password, and not containing admin"

// hashPasswordCommand is andaru hash-password: it runs on the install medium's live system, before any Andaru state
// exists. Exit 1 says the policy refused the password; 2, a usage or input error.
func hashPasswordCommand(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 1 && isHelp(args[0]) {
		fmt.Fprint(stdout, hashPasswordHelp)
		return 0
	}
	if len(args) != 0 || stdin == nil {
		return usageError(stderr, "usage: andaru hash-password < PASSWORD\n", "andaru hash-password")
	}
	// One line, at most the policy's 512 bytes, its newline aside.
	line, err := bufio.NewReader(io.LimitReader(stdin, 514)).ReadBytes('\n')
	defer clear(line)
	if err != nil && !errors.Is(err, io.EOF) {
		fmt.Fprintln(stderr, "the password could not be read")
		return 2
	}
	password := bytes.TrimSuffix(line, []byte("\n"))
	verifier, err := identity.HashAdminPassword(ctx, password)
	if errors.Is(err, identity.ErrPasswordPolicy) {
		fmt.Fprintln(stderr, adminPasswordPolicy)
		return 1
	}
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	fmt.Fprintf(stdout, "%s\n", verifier)
	return 0
}
