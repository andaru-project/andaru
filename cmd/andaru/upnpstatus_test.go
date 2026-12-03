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

func TestWriteUPnPStatus(t *testing.T) {
	dir := t.TempDir()
	run := func(_ context.Context, name string, args ...string) ([]byte, error) {
		return []byte("inactive\n"), errors.New("exit status 3") // miniupnpd is stopped
	}
	out := filepath.Join(dir, "upnp-status-1234.json")
	// The engine creates the file it names.
	if err := os.WriteFile(out, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := writeUPnPStatus(t.Context(), dir, out, run); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(out)
	var got generation.UPnPStatus
	if err != nil || json.Unmarshal(raw, &got) != nil || got.ServiceActive || got.Mappings == nil {
		t.Fatalf("%s %v", raw, err)
	}
	for _, bad := range []string{filepath.Join(dir, "sub", "upnp-status-1.json"), filepath.Join(dir, "ipsec-status-1.json")} {
		if err := writeUPnPStatus(t.Context(), dir, bad, run); err == nil {
			t.Fatalf("unexpectedly accepted %q", bad)
		}
	}
}
