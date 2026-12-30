package generation

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// What Unbound reads, in its own words.
func TestRecursionDirectives(t *testing.T) {
	if want := "server:\n\tdo-not-query-address: ::/0\n"; recursionIPv4 != want {
		t.Errorf("without IPv6: %q, want %q", recursionIPv4, want)
	}
	if want := "server:\n"; recursionAll != want {
		t.Errorf("with IPv6: %q, want %q", recursionAll, want)
	}
	for _, line := range strings.Split(strings.TrimSuffix(recursionUnread, "\n"), "\n") {
		if !strings.HasPrefix(line, "#") {
			t.Errorf("%q is no comment", line)
		}
	}
}

const recursiveConf = "server:\n" + recursiveSetting

// recursiveBench is a box in recursive mode, with the folder that the boot and every apply make.
func recursiveBench(t *testing.T) *bench {
	t.Helper()
	b := newBench(t)
	writeFile(t, filepath.Join(b.net.root, unboundFile), recursiveConf)
	if err := os.MkdirAll(filepath.Join(b.net.root, leasesDir), 0o755); err != nil {
		t.Fatal(err)
	}
	return b
}

func (b *bench) recursion(t *testing.T) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(b.net.root, recursionFile))
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

// Unbound follows the IPv6 default route: it is told once when the route goes, and once when it comes back, when it
// also forgets how slow the IPv4 name servers were.
func TestRecursionFollowsTheIPv6Route(t *testing.T) {
	const reload, flush = "unbound-control reload_keep_cache", "unbound-control flush_infra all"
	b := recursiveBench(t)
	for _, step := range []struct {
		what             string
		noRoute          bool
		fail             string
		reloads, flushes int
		want             string // "": no file yet
	}{
		{"a route from the start", false, "", 0, 0, ""},
		{"the route goes, Unbound does not reload", true, reload, 1, 0, recursionUnread + recursionIPv4},
		{"the next run", true, "", 1, 0, recursionIPv4},
		{"nothing new", true, "", 0, 0, recursionIPv4},
		{"the route comes back, Unbound does not flush", false, flush, 1, 1, recursionUnread + recursionAll},
		{"the route goes again meanwhile", true, "", 1, 0, recursionIPv4},
		{"the route comes back, Unbound does not flush again", false, flush, 1, 1, recursionUnread + recursionAll},
		{"the next run after that", false, "", 1, 1, recursionAll},
		{"still there", false, "", 0, 0, recursionAll},
		{"the lookup itself fails", true, "ip -6 route get " + rootServerIPv6, 0, 0, recursionAll},
	} {
		b.net.noIPv6Route, b.net.fail, b.net.argv = step.noRoute, step.fail, nil
		if err := b.r.followIPv6Route(t.Context()); (err != nil) != (step.fail != "") {
			t.Fatalf("%s: %v", step.what, err)
		}
		if r, f := b.net.ran(reload), b.net.ran(flush); r != step.reloads || f != step.flushes {
			t.Fatalf("%s: %d reloads and %d flushes, want %d and %d", step.what, r, f, step.reloads, step.flushes)
		}
		if step.want != "" && b.recursion(t) != step.want {
			t.Fatalf("%s: %q, want %q", step.what, b.recursion(t), step.want)
		}
	}
}

// Forwarding may use an IPv6 server on the LAN, which needs no default route.
func TestForwardingKeepsIPv6Servers(t *testing.T) {
	b := recursiveBench(t)
	b.net.noIPv6Route = true
	if err := b.r.followIPv6Route(t.Context()); err != nil || b.recursion(t) != recursionIPv4 {
		t.Fatalf("recursive: %v, %q", err, b.recursion(t))
	}
	writeFile(t, filepath.Join(b.net.root, unboundFile), "server:\nforward-zone:\n")
	if err := b.r.followIPv6Route(t.Context()); err != nil || b.recursion(t) != recursionAll {
		t.Fatalf("forwarding: %v, %q", err, b.recursion(t))
	}
}

// An apply that restarts Unbound writes the file before. One that does not leaves it, so that the sync tells Unbound.
func TestRecursionOfAnApply(t *testing.T) {
	const reload = "unbound-control reload_keep_cache"
	b := recursiveBench(t)
	b.net.noIPv6Route = true
	seen := ""
	b.net.onRun = func(command string) {
		if command == "systemctl restart unbound.service" {
			data, _ := os.ReadFile(filepath.Join(b.net.root, recursionFile))
			seen = string(data)
		}
	}
	writeFile(t, filepath.Join(b.net.root, unboundAnchor), "")
	set := []placed{{path: unboundFile, data: []byte(recursiveConf), sha256: "same"}}
	if err := b.r.services(t.Context(), nil, set); err != nil || seen != recursionIPv4 {
		t.Fatalf("services = %v, the file when Unbound starts: %q", err, seen)
	}
	b.net.noIPv6Route = false
	if err := b.r.services(t.Context(), set, set); err != nil || b.recursion(t) != recursionIPv4 {
		t.Fatalf("an apply without a DNS change = %v, %q", err, b.recursion(t))
	}
	if err := b.r.SyncPrefixes(t.Context()); err != nil || b.recursion(t) != recursionAll || b.net.ran(reload) != 1 {
		t.Fatalf("sync = %v, %q, %d reloads", err, b.recursion(t), b.net.ran(reload))
	}
}

// The renderer writes the line that recursive mode is known by, in that mode only.
func TestRendererMarksRecursion(t *testing.T) {
	for file, want := range map[string]bool{"services-recursive": true, "services-forward-dot": false} {
		golden, err := os.ReadFile("../render/testdata/" + file + ".golden")
		if errors.Is(err, os.ErrNotExist) {
			t.Skip("no source tree:", err) // root integration runs carry no source tree
		}
		if err != nil {
			t.Fatal(err)
		}
		if got := strings.Contains(string(golden), recursiveSetting); got != want {
			t.Errorf("%s: %v, want %v", file, got, want)
		}
	}
}

// The sync holds the lock from reading Unbound's settings to its reload, so no apply changes them in between.
func TestFollowingTheIPv6RouteHoldsTheLock(t *testing.T) {
	b := recursiveBench(t)
	b.net.noIPv6Route = true
	other := b.r
	other.LockWait = 0
	held := map[string]bool{}
	b.net.onRun = func(command string) {
		if command == "unbound-control reload_keep_cache" && b.recursion(t) != recursionUnread+recursionIPv4 {
			t.Errorf("not marked before Unbound was told: %q", b.recursion(t))
		}
		unlock, err := other.lock()
		if held[command] = err != nil; err == nil {
			unlock()
		}
	}
	if err := b.r.followIPv6Route(t.Context()); err != nil {
		t.Fatal(err)
	}
	for _, command := range []string{"ip -6 route get " + rootServerIPv6, "unbound-control reload_keep_cache"} {
		if !held[command] {
			t.Errorf("%s ran without the lock: %v", command, held)
		}
	}
}

// The WAN is not up yet when Unbound starts at boot.
func TestRecursionAtBoot(t *testing.T) {
	b := newBench(t)
	writeFile(t, filepath.Join(b.net.root, unboundAnchor), "")
	b.runs(map[string]string{"50-andaru-eth0.network": uplinkDHCP, unboundFile: recursiveConf})
	b.reboot()
	b.net.noIPv6Route = true
	if err := b.r.Boot(t.Context()); err != nil || b.recursion(t) != recursionIPv4 {
		t.Fatalf("boot = %v, %q", err, b.recursion(t))
	}
}
