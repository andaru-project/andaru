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
	seed.Management = &config.SeedManagement{MAC: "52:54:00:aa:bb:01", Address: "192.168.1.1/24"}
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
	// andaru ctl ssh's batch, on the same management singleton: SSH on another port, then a port the web interface
	// takes, which the engine refuses.
	var management config.ObjectView
	if err = ctlRead(context.Background(), socket, &management, "config", "get", "management"); err != nil {
		t.Fatal(err)
	}
	raw, _ = json.Marshal(sshChanges(management, sshSettings{Enabled: true, Port: 2222}))
	ctl(raw, "config", "changes")
	if err = ctlRead(context.Background(), socket, &management, "config", "get", "management"); err != nil {
		t.Fatal(err)
	}
	if got := sshOf(objectMap(management)); !got.equal(sshSettings{Enabled: true, Port: 2222}) {
		t.Fatalf("saved SSH %+v", got)
	}
	raw, _ = json.Marshal(sshChanges(management, sshSettings{Enabled: true, Port: 8443}))
	var out, diag bytes.Buffer
	if runCtl(context.Background(), socket, []string{"config", "changes"}, bytes.NewReader(raw), &out, &diag) == 0 || !strings.Contains(diag.String(), "config.addonPorts.portTakenByWeb") {
		t.Fatalf("the web interface's port saved: %s %s", out.String(), diag.String())
	}
}
