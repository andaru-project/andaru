package main

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/andaru-project/andaru/internal/generation"
)

func TestWriteOpenVPNStatus(t *testing.T) {
	dir, root := t.TempDir(), t.TempDir()
	unit := filepath.Join(root, "run/systemd/system/andaru-openvpn-ovpn0.service")
	if err := os.MkdirAll(filepath.Dir(unit), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(unit, []byte("[Service]\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	conf := filepath.Join(root, "run/andaru-openvpn/ovpn0/openvpn.conf")
	if err := os.MkdirAll(filepath.Dir(conf), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(conf, []byte("# Andaru instance ovp_00000001-0000-4000-8000-000000000001\ndev ovpn0\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	run := func(_ context.Context, name string, args ...string) ([]byte, error) {
		return []byte("failed\n"), errors.New("exit status 3")
	}
	out := filepath.Join(dir, "openvpn-status-1234.json")
	// The engine creates the file it names.
	if err := os.WriteFile(out, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := writeOpenVPNStatus(t.Context(), dir, out, root, run); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(out)
	var got generation.OpenVPNStatus
	if err != nil || json.Unmarshal(raw, &got) != nil || len(got.Instances) != 1 || got.Instances[0].Ifname != "ovpn0" || got.Instances[0].ID != "ovp_00000001-0000-4000-8000-000000000001" ||
		got.Instances[0].ActiveState != "failed" || got.Instances[0].Clients == nil {
		t.Fatalf("%s %v", raw, err)
	}
	for _, bad := range []string{filepath.Join(dir, "sub", "openvpn-status-1.json"), filepath.Join(dir, "ipsec-status-1.json")} {
		if err := writeOpenVPNStatus(t.Context(), dir, bad, root, run); err == nil {
			t.Fatalf("unexpectedly accepted %q", bad)
		}
	}
}
