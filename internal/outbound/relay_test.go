package outbound

import (
	"errors"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestTheRelayServesWhileTheServiceRuns(t *testing.T) {
	b := newBench(t)
	socket := filepath.Join(b.dir, "relay.sock")
	b.run(&Service{Relay: socket})
	// Bound beside the bus connection, so maybe after it: the deadline only ends a wait for a socket that never comes.
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(time.Millisecond) {
		c, err := net.Dial("unix", socket)
		if err == nil {
			c.Close()
			break
		}
		if time.Now().After(deadline) {
			t.Fatal(err)
		}
	}
	b.stop()
	if _, err := os.Lstat(socket); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the relay's socket outlives the service: %v", err)
	}
}

func TestTheServiceRunsWithoutItsRelay(t *testing.T) {
	b := newBench(t)
	b.run(&Service{Relay: filepath.Join(b.dir, "missing", "relay.sock")}) // fails the test unless it attaches to the bus
}
