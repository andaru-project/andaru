//go:build integration

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/andaru-project/andaru/internal/config"
	"github.com/andaru-project/andaru/internal/engine"
)

// The batch andaru ctl management builds is one the engine saves: on the installer's configuration, a new port, a
// new subnet and the DHCP range that follows it.
func TestManagementChangesSave(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Fatal("integration suite requires root")
	}
	root, err := os.MkdirTemp("/var/tmp", "andaru-mgmt-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(root)
	socket, state := filepath.Join(root, "run", "engine.sock"), filepath.Join(root, "state")
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- engine.Serve(ctx, socket, state) }()
	defer func() { cancel(); <-done }()
	ctl := func(stdin []byte, args ...string) []byte {
		t.Helper()
		var out, diag bytes.Buffer
		if code := runCtl(context.Background(), socket, args, bytes.NewReader(stdin), &out, &diag); code != 0 {
			t.Fatalf("%v: %s", args, diag.String())
		}
		return out.Bytes()
	}
	ready, stop := context.WithTimeout(context.Background(), 30*time.Second)
	defer stop()
	for runCtl(ready, socket, []string{"config", "show"}, nil, &bytes.Buffer{}, &bytes.Buffer{}) != 0 {
		if ready.Err() != nil {
			t.Fatal("the engine did not start")
		}
		time.Sleep(10 * time.Millisecond)
	}

	var seed config.InstallSeed
	seed.Management.MAC, seed.Management.Address = "52:54:00:aa:bb:01", "192.168.1.1/24"
	seed.DHCP = &config.ManagementDHCP{Enabled: true, First: "192.168.1.100", Last: "192.168.1.199"}
	batch, err := seed.Batch()
	if err != nil {
		t.Fatal(err)
	}
	ctl(batch, "config", "changes")

	s, _, err := readManagementState(context.Background(), socket)
	if err != nil {
		t.Fatal(err)
	}
	if s.mac() != "52:54:00:aa:bb:01" || s.address().String() != "192.168.1.1/24" || s.DHCP == nil {
		t.Fatalf("read %s %s %v", s.mac(), s.address(), s.DHCP)
	}
	address := netip.MustParsePrefix("10.0.0.1/24")
	dhcp := config.DefaultDHCP(address)
	changes, err := managementChanges(s, "52:54:00:aa:bb:03", address, &dhcp)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(changes)
	ctl(raw, "config", "changes")

	s, _, err = readManagementState(context.Background(), socket)
	if err != nil {
		t.Fatal(err)
	}
	if s.mac() != "52:54:00:aa:bb:03" || s.address().String() != "10.0.0.1/24" || !strings.Contains(string(s.DHCP.Value), `"first":"10.0.0.100"`) {
		t.Fatalf("saved %s %s %s", s.mac(), s.address(), s.DHCP.Value)
	}
}
