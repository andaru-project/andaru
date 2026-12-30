package generation

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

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
		{"the route goes, Unbound does not reload", true, reload, 1, 0, recursionAll},
		{"the next run", true, "", 1, 0, recursionIPv4},
		{"nothing new", true, "", 0, 0, recursionIPv4},
		{"the route comes back, Unbound does not flush", false, flush, 1, 1, recursionIPv4},
		{"the next run after that", false, "", 1, 1, recursionAll},
		{"still there", false, "", 0, 0, recursionAll},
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

// An apply writes the file before Unbound starts on it, and the link changes' run follows the route.
func TestRecursionIsChosenBeforeUnboundStarts(t *testing.T) {
	b := newBench(t)
	b.net.noIPv6Route = true
	seen := false
	b.net.onRun = func(command string) {
		if command == "systemctl restart unbound.service" {
			data, _ := os.ReadFile(filepath.Join(b.net.root, recursionFile))
			seen = string(data) == recursionIPv4
		}
	}
	writeFile(t, filepath.Join(b.net.root, unboundAnchor), "")
	writeFile(t, filepath.Join(b.net.root, unboundFile), recursiveConf)
	to := []placed{{path: unboundFile, data: []byte(recursiveConf), sha256: "new"}}
	if err := b.r.services(t.Context(), nil, to); err != nil || !seen {
		t.Fatalf("services = %v, file there when Unbound starts: %v", err, seen)
	}
	b.net.noIPv6Route = false
	if err := b.r.SyncPrefixes(t.Context()); err != nil || b.recursion(t) != recursionAll {
		t.Fatalf("sync = %v, %q", err, b.recursion(t))
	}
}

// The renderer writes the line that recursive mode is known by, in that mode only.
func TestRendererMarksRecursion(t *testing.T) {
	for file, want := range map[string]bool{"services-recursive": true, "services-forward-dot": false} {
		golden, err := os.ReadFile("../render/testdata/" + file + ".golden")
		if err != nil {
			t.Fatal(err)
		}
		if got := strings.Contains(string(golden), recursiveSetting); got != want {
			t.Errorf("%s: %v, want %v", file, got, want)
		}
	}
}
