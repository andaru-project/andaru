//go:build integration

package generation

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

// The kernel's own messages: only an address that the uplink loses counts, not one it gains or renews, nor another
// interface's.
func TestFollowUPnPUplinkInNamespace(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Fatal("needs root")
	}
	runtime.LockOSThread() // never unlocked: the thread, and its namespace with it, ends with the test
	if err := unix.Unshare(unix.CLONE_NEWNET); err != nil {
		t.Fatal(err)
	}
	ip := func(args ...string) {
		t.Helper()
		if out, err := exec.Command("ip", args...).CombinedOutput(); err != nil {
			t.Fatalf("ip %q: %v\n%s", args, err, out)
		}
	}
	upnpConfFile = filepath.Join(t.TempDir(), "miniupnpd.conf")
	t.Cleanup(func() { upnpConfFile = upnpConf })
	if err := os.WriteFile(upnpConfFile, []byte("ext_ifname=wan0\nenable_upnp=yes\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	ip("link", "add", "wan0", "type", "dummy")
	ip("link", "add", "lan0", "type", "dummy")
	f, err := addressSocket()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	lost, done := make(chan string, 8), make(chan error, 1)
	go func() {
		done <- followUPnPUplink(ctx, f, func(_ context.Context, name string, args ...string) ([]byte, error) {
			lost <- name + " " + strings.Join(args, " ")
			return nil, nil
		})
	}()
	ip("addr", "add", "81.2.69.2/24", "dev", "wan0", "valid_lft", "600", "preferred_lft", "600")
	ip("addr", "change", "81.2.69.2/24", "dev", "wan0", "valid_lft", "900", "preferred_lft", "900")
	ip("addr", "add", "192.0.2.1/24", "dev", "lan0")
	ip("addr", "del", "192.0.2.1/24", "dev", "lan0")
	ip("addr", "del", "81.2.69.2/24", "dev", "wan0")
	if got := <-lost; got != "/usr/bin/systemctl try-restart --no-block andaru-upnp.service" {
		t.Fatalf("ran %q", got)
	}
	ip("addr", "add", "81.2.69.2/24", "dev", "wan0")
	ip("link", "del", "wan0")
	<-lost // the second loss, so nothing between the two was taken for one
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if len(lost) != 0 {
		t.Fatalf("%d losses too many", len(lost))
	}
}
