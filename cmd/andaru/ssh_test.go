package main

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func TestSSHArgs(t *testing.T) {
	off := sshOf(map[string]any{"segment": "x"})
	if off != (sshSettings{Port: 22}) || off.String() != "SSH is off" {
		t.Fatalf("unset: %+v %q", off, off)
	}
	s := off
	for _, step := range []struct {
		args []string
		want sshSettings
	}{
		{[]string{"enable"}, sshSettings{true, 22, false}},
		{[]string{"port", "2222"}, sshSettings{true, 2222, false}},
		{[]string{"passwords", "on"}, sshSettings{true, 2222, true}},
		{[]string{"disable"}, sshSettings{false, 2222, true}},
	} {
		var err error
		if s, err = sshArgs(s, step.args); err != nil || s != step.want {
			t.Fatalf("%v: %+v, %v", step.args, s, err)
		}
	}
	for _, bad := range [][]string{{}, {"on"}, {"port"}, {"passwords", "yes"}, {"enable", "now"}} {
		if _, err := sshArgs(s, bad); !errors.Is(err, errUsage) {
			t.Errorf("%v: %v", bad, err)
		}
	}
	for _, port := range []string{"0", "65536", "ssh"} {
		if _, err := sshArgs(s, []string{"port", port}); err == nil || errors.Is(err, errUsage) {
			t.Errorf("port %s: %v", port, err)
		}
	}
	if got := (sshSettings{true, 2222, true}).String(); got != "SSH is on, port 2222, keys and admin's password" {
		t.Fatal(got)
	}
}

// The batch replaces the management singleton at the version read, with its other fields as they were.
func TestSSHChanges(t *testing.T) {
	changes := sshChanges(view("7", `{"segment":"`+mgmtSeg+`","allowedSources":["192.0.2.0/24"]}`), sshSettings{true, 2222, false})
	op := changes.Operations[0]
	if len(changes.Operations) != 1 || op.Op != "replace" || op.Collection != "management" || *op.ExpectedVersion != "7" ||
		string(op.Value) != `{"allowedSources":["192.0.2.0/24"],"segment":"`+mgmtSeg+`","ssh":{"enabled":true,"port":2222,"passwords":false}}` {
		t.Fatalf("%+v %s", changes, op.Value)
	}
}

func TestYesNo(t *testing.T) {
	for answer, want := range map[string]bool{"": true, "y": true, "YES": true, "n": false, " no ": false} {
		if got, err := yesNo(true, answer); err != nil || got != want {
			t.Errorf("%q: %v, %v", answer, got, err)
		}
	}
	if _, err := yesNo(false, "maybe"); err == nil {
		t.Fatal("maybe")
	}
}

// --ssh-keys reads one key a line, skipping blank lines and comments; --ssh-allowed takes true or false.
func TestUserUpdateSSH(t *testing.T) {
	file := filepath.Join(t.TempDir(), "keys")
	if err := os.WriteFile(file, []byte("# laptop\nssh-ed25519 AAAA a@b\n\n  ssh-rsa BBBB  \n"), 0o600); err != nil {
		t.Fatal(err)
	}
	id := "8f1c2a4e-6b3d-4c5e-9f7a-1b2c3d4e5f60"
	spec, err := parseUserUpdate([]string{id, "--revision", "3", "--ssh-allowed", "true", "--ssh-keys", file})
	if err != nil {
		t.Fatal(err)
	}
	var body struct {
		SSHAllowed bool     `json:"sshAllowed"`
		SSHKeys    []string `json:"sshKeys"`
	}
	if err = json.Unmarshal(spec.payload, &body); err != nil || !body.SSHAllowed || !slices.Equal(body.SSHKeys, []string{"ssh-ed25519 AAAA a@b", "ssh-rsa BBBB"}) {
		t.Fatalf("%s, %v", spec.payload, err)
	}
	empty := filepath.Join(t.TempDir(), "none")
	_ = os.WriteFile(empty, nil, 0o600)
	if spec, err = parseUserUpdate([]string{id, "--revision", "3", "--ssh-keys", empty}); err != nil || string(spec.payload) != `{"expectedRevision":3,"sshKeys":[]}` {
		t.Fatalf("no keys: %s, %v", spec.payload, err)
	}
	for _, bad := range [][]string{{"--ssh-allowed", "yes"}, {"--ssh-keys", filepath.Join(t.TempDir(), "missing")}} {
		if _, err = parseUserUpdate(append([]string{id, "--revision", "3"}, bad...)); err == nil {
			t.Errorf("%v accepted", bad)
		}
	}
}
