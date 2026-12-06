package main

import (
	"bytes"
	"context"
	"strings"
	"testing"
)

// The installer's hash: one line from standard input, the policy applied, only the hash printed.
func TestHashPassword(t *testing.T) {
	const password = "violet-lemur-install-2026"
	for _, c := range []struct {
		name, stdin string
		args        []string
		code        int
	}{
		{"a password", password + "\n", nil, 0},
		{"no newline", password, nil, 0},
		{"a password the policy refuses", "admin-box-2026\n", nil, 1},
		{"too short", "short\n", nil, 1},
		{"an argument", password + "\n", []string{password}, 2},
	} {
		var stdout, stderr bytes.Buffer
		code := run(context.Background(), append([]string{"hash-password"}, c.args...), strings.NewReader(c.stdin), &stdout, &stderr)
		if code != c.code || strings.Contains(stdout.String()+stderr.String(), password) && c.args == nil {
			t.Errorf("%s: code %d, stdout %q, stderr %q", c.name, code, stdout.String(), stderr.String())
		}
		if (code == 0) != strings.HasPrefix(stdout.String(), "$argon2id$v=19$") {
			t.Errorf("%s: stdout %q", c.name, stdout.String())
		}
	}
}
