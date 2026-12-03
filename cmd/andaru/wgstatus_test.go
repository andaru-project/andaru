package main

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/andaru-project/andaru/internal/generation"
)

func TestWriteWireGuardStatus(t *testing.T) {
	dir := t.TempDir()
	run := func(context.Context, string, ...string) ([]byte, error) {
		return []byte("wg0\tPRIVATE=\tPUB=\t51820\toff\nwg0\tPEER=\tPSK=\t(none)\t10.0.0.2/32\t0\t0\t0\toff\n"), nil
	}
	out := filepath.Join(dir, "wg-status-1234.json")
	// The engine creates the file it names.
	if err := os.WriteFile(out, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := writeWireGuardStatus(t.Context(), dir, out, run, time.Now()); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(out)
	var got generation.WireGuardStatus
	if err != nil || json.Unmarshal(raw, &got) != nil || len(got.Interfaces) != 1 || got.Interfaces[0].Peers[0].PublicKey != "PEER=" {
		t.Fatalf("%s %v", raw, err)
	}
	if info, _ := os.Stat(out); info.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v", info.Mode())
	}
	// A file the engine gives up on and removes while the state is read is not made again.
	given := filepath.Join(dir, "wg-status-9999.json")
	if err := os.WriteFile(given, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	removing := func(ctx context.Context, name string, args ...string) ([]byte, error) {
		_ = os.Remove(given)
		return run(ctx, name, args...)
	}
	if err := writeWireGuardStatus(t.Context(), dir, given, removing, time.Now()); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(given); !os.IsNotExist(err) {
		t.Fatalf("a removed file came back: %v", err)
	}
	// A file the engine has given up on and removed is not made again.
	gone := filepath.Join(dir, "wg-status-5678.json")
	if err := writeWireGuardStatus(t.Context(), dir, gone, run, time.Now()); err == nil {
		t.Fatal("wrote a status file the engine removed")
	}
	if _, err := os.Lstat(gone); !os.IsNotExist(err) {
		t.Fatalf("lstat %v", err)
	}
	for _, bad := range []string{
		filepath.Join(dir, "sub", "wg-status-1.json"),
		filepath.Join(dir, "config.db"),
		filepath.Join(dir, "secrets.db"),
	} {
		if err := writeWireGuardStatus(t.Context(), dir, bad, run, time.Now()); err == nil {
			t.Fatalf("unexpectedly accepted %q", bad)
		}
	}
	link := filepath.Join(dir, "wg-status-link.json")
	if err := os.Symlink(filepath.Join(dir, "config.db"), link); err != nil {
		t.Fatal(err)
	}
	if err := writeWireGuardStatus(t.Context(), dir, link, run, time.Now()); err == nil {
		t.Fatal("symlink target was accepted")
	}
}
