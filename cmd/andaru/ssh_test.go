package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func TestSSHArgs(t *testing.T) {
	off := sshOf(map[string]any{"segment": "x"})
	if !off.equal(sshSettings{Port: 22}) || off.String() != "SSH is off; admin has no keys" {
		t.Fatalf("unset: %+v %q", off, off)
	}
	s := off
	for _, step := range []struct {
		args []string
		want sshSettings
	}{
		{[]string{"enable"}, sshSettings{Enabled: true, Port: 22}},
		{[]string{"port", "2222"}, sshSettings{Enabled: true, Port: 2222}},
		{[]string{"passwords", "on"}, sshSettings{Enabled: true, Port: 2222, Passwords: true}},
		{[]string{"segments", "seg_a", "seg_b"}, sshSettings{Enabled: true, Port: 2222, Passwords: true, Segments: []string{"seg_a", "seg_b"}}},
		{[]string{"disable"}, sshSettings{Port: 2222, Passwords: true, Segments: []string{"seg_a", "seg_b"}}},
		{[]string{"segments", "none"}, sshSettings{Port: 2222, Passwords: true}},
	} {
		var err error
		if s, err = sshArgs(s, step.args); err != nil || !s.equal(step.want) {
			t.Fatalf("%v: %+v, %v", step.args, s, err)
		}
	}
	for _, bad := range [][]string{{}, {"on"}, {"port"}, {"passwords", "yes"}, {"segments"}, {"enable", "now"}} {
		if _, err := sshArgs(s, bad); !errors.Is(err, errUsage) {
			t.Errorf("%v: %v", bad, err)
		}
	}
	for _, port := range []string{"0", "65536", "ssh"} {
		if _, err := sshArgs(s, []string{"port", port}); err == nil || errors.Is(err, errUsage) {
			t.Errorf("port %s: %v", port, err)
		}
	}
	if got := (sshSettings{Enabled: true, Port: 2222, Passwords: true, Keys: []string{"ssh-ed25519 AAAA a@b", "ssh-rsa BBBB"}, Segments: []string{"seg_a", "seg_b"}}).String(); got != "SSH is on, port 2222, keys and admin's password, also on the segments seg_a, seg_b; admin's keys:\n  ssh-ed25519 AAAA a@b\n  ssh-rsa BBBB" {
		t.Fatal(got)
	}
}

// The batch replaces the management singleton at the version read, with its other fields as they were.
func TestSSHChanges(t *testing.T) {
	changes := sshChanges(view("7", `{"segment":"`+mgmtSeg+`","allowedSources":["192.0.2.0/24"]}`),
		sshSettings{Enabled: true, Port: 2222, Keys: []string{"ssh-ed25519 AAAA a@b"}, Segments: []string{"seg_a"}})
	op := changes.Operations[0]
	if len(changes.Operations) != 1 || op.Op != "replace" || op.Collection != "management" || *op.ExpectedVersion != "7" ||
		string(op.Value) != `{"allowedSources":["192.0.2.0/24"],"segment":"`+mgmtSeg+`","ssh":{"enabled":true,"port":2222,"passwords":false,"keys":["ssh-ed25519 AAAA a@b"],"segments":["seg_a"]}}` {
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

// keys FILE reads one key a line, skipping blank lines and comments; an empty file removes the keys.
func TestSSHKeysArgs(t *testing.T) {
	file := filepath.Join(t.TempDir(), "keys")
	if err := os.WriteFile(file, []byte("# laptop\nssh-ed25519 AAAA a@b\n\n  ssh-rsa BBBB  \n"), 0o600); err != nil {
		t.Fatal(err)
	}
	s, err := sshArgs(sshSettings{Port: 22}, []string{"keys", file})
	if err != nil || !slices.Equal(s.Keys, []string{"ssh-ed25519 AAAA a@b", "ssh-rsa BBBB"}) {
		t.Fatalf("%+v, %v", s, err)
	}
	empty := filepath.Join(t.TempDir(), "none")
	_ = os.WriteFile(empty, nil, 0o600)
	if s, err = sshArgs(s, []string{"keys", empty}); err != nil || len(s.Keys) != 0 {
		t.Fatalf("no keys: %+v, %v", s, err)
	}
	if raw, _ := json.Marshal(s); string(raw) != `{"enabled":false,"port":22,"passwords":false}` {
		t.Fatalf("no keys: %s", raw)
	}
	if _, err = sshArgs(s, []string{"keys", filepath.Join(t.TempDir(), "missing")}); err == nil || errors.Is(err, errUsage) {
		t.Fatalf("missing file: %v", err)
	}
}

// keys FILE is read once, after the engine is reached: piped keys are not spent on a run that changes nothing.
func TestSSHKeysPipeReadOnce(t *testing.T) {
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	if _, err = w.WriteString("ssh-ed25519 AAAA a@b\n"); err != nil {
		t.Fatal(err)
	}
	w.Close()
	var out, diag bytes.Buffer
	socket := filepath.Join(t.TempDir(), "absent.sock")
	if code := runSSH(context.Background(), socket, []string{"keys", fmt.Sprintf("/dev/fd/%d", r.Fd())}, &out, &diag); code != 1 {
		t.Fatalf("exit %d: %s", code, diag.String())
	}
	if rest, _ := io.ReadAll(r); string(rest) != "ssh-ed25519 AAAA a@b\n" {
		t.Fatalf("the pipe was read: %q left", rest)
	}
}
