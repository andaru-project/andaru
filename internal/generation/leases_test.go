package generation

import (
	"bufio"
	"context"
	"encoding/json"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

const leaseKea = `{"Dhcp4":{"subnet4":[
	{"id":1,"subnet":"192.168.40.0/24","reservations":[{"hw-address":"02:00:00:00:00:10","ip-address":"192.168.40.10","hostname":"nas"}],
	 "user-context":{"andaru":{"domain":"home.arpa","register":true}}},
	{"id":2,"subnet":"192.168.50.0/24","user-context":{"andaru":{"domain":"home.arpa","register":false}}}]}}`

type lease struct {
	Address  string `json:"ip-address"`
	Hostname string `json:"hostname"`
	State    int    `json:"state"`
	Subnet   int    `json:"subnet-id"`
	Valid    int    `json:"valid-lft"`
	Cltt     int    `json:"cltt"`
}

// kea answers lease4-get-all on the bench's Kea socket with leases, counting the questions.
func (b *bench) kea(leases ...lease) *int {
	b.t.Helper()
	writeFile(b.t, filepath.Join(b.net.root, keaFile), leaseKea)
	path := filepath.Join(b.net.root, "run/kea/kea4-ctrl-socket")
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		b.t.Fatal(err)
	}
	l, err := net.Listen("unix", path)
	if err != nil {
		b.t.Fatal(err)
	}
	b.t.Cleanup(func() { l.Close() })
	asked := new(int)
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			line, _ := bufio.NewReader(c).ReadString('}')
			if strings.Contains(line, "lease4-get-all") {
				*asked++
			}
			reply, _ := json.Marshal(map[string]any{"result": 0, "arguments": map[string]any{"leases": leases}})
			c.Write(reply)
			c.Close()
		}
	}()
	return asked
}

func (b *bench) leaseNames() string {
	data, _ := os.ReadFile(filepath.Join(b.net.root, leasesDir, "leases.conf"))
	return string(data)
}

func TestLeaseNamesFromKea(t *testing.T) {
	b := newBench(t)
	b.kea(lease{"192.168.40.130", "laptop-1.example.org", 0, 1, 7200, 100})
	if err := b.r.SyncLeases(t.Context()); err != nil {
		t.Fatal(err)
	}
	want := "server:\n" +
		"\tlocal-data: \"laptop-1.home.arpa. 2400 IN A 192.168.40.130\"\n" +
		"\tlocal-data-ptr: \"192.168.40.130 2400 laptop-1.home.arpa.\"\n"
	if got := b.leaseNames(); got != want || b.index("unbound-control reload_keep_cache") < 0 {
		t.Fatalf("leases file %q, argv %q", got, b.net.argv)
	}
}

func TestLeaseNamesRejectUntrustedHostnames(t *testing.T) {
	b := newBench(t)
	b.kea(lease{"192.168.40.131", "a\"\n\tlocal-zone: \".\" redirect", 0, 1, 7200, 100},
		lease{"192.168.40.132", "-bad", 0, 1, 7200, 100}, lease{"192.168.40.133", strings.Repeat("x", 64), 0, 1, 7200, 100})
	if err := b.r.SyncLeases(t.Context()); err != nil {
		t.Fatal(err)
	}
	if got := b.leaseNames(); got != "server:\n" {
		t.Fatalf("untrusted names published: %q", got)
	}
}

func TestStaticNamesWinOverLeases(t *testing.T) {
	b := newBench(t)
	b.kea(lease{"192.168.40.140", "NAS", 0, 1, 7200, 100})
	if err := b.r.SyncLeases(t.Context()); err != nil {
		t.Fatal(err)
	}
	if got := b.leaseNames(); strings.Contains(got, "192.168.40.140") {
		t.Fatalf("a lease took a static lease's name: %q", got)
	}
}

func TestNewestLeaseWinsAName(t *testing.T) {
	b := newBench(t)
	b.kea(lease{"192.168.40.150", "phone", 0, 1, 7200, 100}, lease{"192.168.40.151", "phone", 0, 1, 7200, 200}, lease{"192.168.40.152", "gone", 2, 1, 7200, 300})
	if err := b.r.SyncLeases(t.Context()); err != nil {
		t.Fatal(err)
	}
	if got := b.leaseNames(); !strings.Contains(got, "192.168.40.151") || strings.Contains(got, "192.168.40.150") || strings.Contains(got, "gone") {
		t.Fatalf("leases file %q", got)
	}
}

func TestUnregisteredSubnetPublishesNothing(t *testing.T) {
	b := newBench(t)
	b.kea(lease{"192.168.50.130", "printer", 0, 2, 7200, 100})
	if err := b.r.SyncLeases(t.Context()); err != nil {
		t.Fatal(err)
	}
	if got := b.leaseNames(); got != "server:\n" {
		t.Fatalf("leases file %q", got)
	}
}

func TestUnchangedLeasesDoNotReload(t *testing.T) {
	b := newBench(t)
	b.kea(lease{"192.168.40.130", "laptop-1", 0, 1, 7200, 100})
	if err := b.r.SyncLeases(t.Context()); err != nil {
		t.Fatal(err)
	}
	b.net.argv = nil
	if err := b.r.SyncLeases(t.Context()); err != nil {
		t.Fatal(err)
	}
	if b.index("unbound-control") >= 0 {
		t.Fatalf("reloaded for nothing: %q", b.net.argv)
	}
}

// Kea signalled again while a sync ran; the path unit would not start another, so the sync runs once more.
func TestMarkerMovedDuringSyncRunsAgain(t *testing.T) {
	b := newBench(t)
	asked := b.kea(lease{"192.168.40.130", "laptop-1", 0, 1, 7200, 100})
	marker := filepath.Join(b.net.root, leaseMarker)
	writeFile(t, marker, "")
	moved := false
	b.r.afterLeaseRead = func() {
		if !moved {
			moved = true
			writeFile(t, marker, "x")
		}
	}
	if err := b.r.SyncLeases(t.Context()); err != nil {
		t.Fatal(err)
	}
	if *asked != 2 {
		t.Fatalf("asked Kea %d times", *asked)
	}
}

func TestNoDHCPServerEmptiesLeaseNames(t *testing.T) {
	b := newBench(t)
	writeFile(t, filepath.Join(b.net.root, leasesDir, "leases.conf"), "server:\n\tlocal-data: \"old.home.arpa. 60 IN A 192.168.40.9\"\n")
	if err := b.r.SyncLeases(t.Context()); err != nil {
		t.Fatal(err)
	}
	if got := b.leaseNames(); got != "server:\n" {
		t.Fatalf("leases file %q", got)
	}
}

// The leases file, untrusted names and all, is one Unbound accepts as Debian's unbound.conf includes it.
func TestLeaseFileLoadsInUnbound(t *testing.T) {
	if _, err := exec.LookPath("unbound-checkconf"); err != nil {
		t.Skip("unbound-checkconf not installed")
	}
	b := newBench(t)
	b.kea(lease{"192.168.40.130", "laptop-1", 0, 1, 7200, 100}, lease{"192.168.40.131", "a\"\n\tlocal-zone: \".\" redirect", 0, 1, 7200, 100})
	if err := b.r.SyncLeases(t.Context()); err != nil {
		t.Fatal(err)
	}
	names := filepath.Join(b.net.root, leasesDir, "leases.conf")
	writeFile(t, names, b.leaseNames()+"\tlocal-data: \"nas.home.arpa. 1333 IN AAAA fd00:1::1002\""+staticMark+"\n")
	main := filepath.Join(t.TempDir(), "unbound.conf")
	writeFile(t, main, "server:\n\tchroot: \"\"\n\tlocal-zone: \"home.arpa.\" static\ninclude: \""+filepath.Join(b.net.root, leasesDir, "leases.conf")+"\"\n")
	if out, err := exec.Command("unbound-checkconf", main).CombinedOutput(); err != nil {
		t.Fatalf("unbound-checkconf: %s", out)
	}
}

// A reserved name on one segment is not taken by a lease on another.
func TestStaticNamesWinAcrossSubnets(t *testing.T) {
	b := newBench(t)
	b.kea(lease{"192.168.50.9", "nas", 0, 2, 7200, 100})
	writeFile(t, filepath.Join(b.net.root, keaFile), strings.Replace(leaseKea, `"register":false`, `"register":true`, 1))
	if err := b.r.SyncLeases(t.Context()); err != nil {
		t.Fatal(err)
	}
	if got := b.leaseNames(); strings.Contains(got, "nas.") {
		t.Fatalf("a lease took another segment's static name: %q", got)
	}
}

// A reload that failed is retried at the next sync, though the file already holds the names.
func TestFailedReloadIsRetried(t *testing.T) {
	b := newBench(t)
	b.kea(lease{"192.168.40.130", "laptop-1", 0, 1, 7200, 100})
	b.net.fail = "unbound-control reload_keep_cache"
	if err := b.r.SyncLeases(t.Context()); err == nil {
		t.Fatal("a failed reload passed")
	}
	b.net.fail, b.net.argv = "", nil
	if err := b.r.SyncLeases(t.Context()); err != nil || b.index("unbound-control reload_keep_cache") < 0 {
		t.Fatalf("reload not retried: %v %q", err, b.net.argv)
	}
}

// Kea signals a start before it answers on its socket, and signals no more until a lease changes: one sync waits for
// either server to answer (#603).
func TestLeaseSyncWaitsForKea(t *testing.T) {
	t.Run("DHCPv4", func(t *testing.T) {
		b := newBench(t)
		b.r.VerifyWait = time.Minute
		writeFile(t, filepath.Join(b.net.root, keaFile), leaseKea)
		var asked *int
		b.net.onRun = func(command string) { // the routes are listed after DHCPv4 was asked
			if command == "ip -6 route show proto 77" && asked == nil {
				asked = b.kea(lease{"192.168.40.130", "laptop-1", 0, 1, 7200, 100})
			}
		}
		if err := b.r.SyncLeases(t.Context()); err != nil || !strings.Contains(b.leaseNames(), "laptop-1.home.arpa.") {
			t.Fatalf("sync = %v, leases file %q", err, b.leaseNames())
		}
	})
	t.Run("DHCPv6", func(t *testing.T) {
		b := newBench(t)
		b.r.VerifyWait = time.Minute
		b.kea()
		writeFile(t, filepath.Join(b.net.root, kea6File), kea6Served)
		started := false
		b.r.afterLeaseRead = func() { // after DHCPv6 was asked
			if !started {
				started = true
				b.kea6(lease6{Address: "fd00:1::1002", Type: "IA_NA", Hostname: "phone", Subnet: 1, Valid: 4000, Cltt: 100})
			}
		}
		if err := b.r.SyncLeases(t.Context()); err != nil || !strings.Contains(b.leaseNames(), "phone.home.arpa.") {
			t.Fatalf("sync = %v, leases file %q", err, b.leaseNames())
		}
	})
}

// A lease event after a failing sync's last try is not lost with it: the path unit does not restart a running sync.
func TestMarkerMovedDuringAFailingSyncRunsAgain(t *testing.T) {
	b := newBench(t)
	b.r.VerifyWait, b.r.Poll = 0, time.Hour // one try per sync
	b.kea(lease{"192.168.40.130", "laptop-1", 0, 1, 7200, 100})
	writeFile(t, filepath.Join(b.net.root, kea6File), kea6Served)
	marker := filepath.Join(b.net.root, leaseMarker)
	writeFile(t, marker, "")
	reads := 0
	b.r.afterLeaseRead = func() {
		if reads++; reads == 1 {
			writeFile(t, marker, "x")
		}
	}
	if err := b.r.SyncLeases(t.Context()); err == nil || reads != 2 {
		t.Fatalf("sync = %v after %d reads", err, reads)
	}
}

// A sync waits for a generation change in progress, so it never publishes names that change just removed.
func TestLeaseSyncWaitsForGenerationChanges(t *testing.T) {
	b := newBench(t)
	b.kea(lease{"192.168.40.130", "laptop-1", 0, 1, 7200, 100}) // outside the bubble: a socket's waits are not durable
	b.r.LeaseSettle = 0                                         // so the sync's first wait is for the lock, which synctest.Wait then finds it in
	unlock, err := b.r.lock()
	if err != nil {
		t.Fatal(err)
	}
	synctest.Test(t, func(t *testing.T) {
		done := make(chan error, 1)
		go func() { done <- b.r.SyncLeases(t.Context()) }()
		synctest.Wait() // the sync waits for the lock
		select {
		case <-done:
			t.Fatal("the sync ran during a generation change")
		default:
		}
		unlock()
		if err := <-done; err != nil || !strings.Contains(b.leaseNames(), "laptop-1") {
			t.Fatalf("sync after the change: %v %q", err, b.leaseNames())
		}
	})
}

// An Unbound starting may or may not have read the file: the sync waits for it to settle, then reloads it (#596).
func TestStartingUnboundIsReloadedOnceStarted(t *testing.T) {
	b := newBench(t)
	b.kea(lease{"192.168.40.130", "laptop-1", 0, 1, 7200, 100})
	b.net.unboundState = "activating"
	asked := 0
	b.net.onRun = func(command string) { // the fake's lock is held
		if command == "systemctl is-active unbound.service" {
			if asked++; asked == 2 {
				b.net.unboundState = ""
			}
		}
	}
	if err := b.r.SyncLeases(t.Context()); err != nil || b.index("unbound-control") < 0 {
		t.Fatalf("sync = %v, argv %q", err, b.net.argv)
	}
}

// A stopped Unbound reads the file when it starts; the sync writes it and asks nothing of Unbound.
func TestStoppedUnboundIsNotReloaded(t *testing.T) {
	b := newBench(t)
	b.kea(lease{"192.168.40.130", "laptop-1", 0, 1, 7200, 100})
	b.net.unboundState = "inactive"
	if err := b.r.SyncLeases(t.Context()); err != nil {
		t.Fatal(err)
	}
	if got := b.leaseNames(); !strings.Contains(got, "laptop-1.home.arpa.") || b.index("unbound-control") >= 0 {
		t.Fatalf("leases file %q, argv %q", got, b.net.argv)
	}
}

// Neither systemd that does not answer nor a failed reload says what Unbound serves: the old names go back, a silent
// DHCPv6 server's among them, and the next sync reloads a running Unbound even when its names are the old ones (#596).
func TestUnansweredUnboundKeepsTheReloadDue(t *testing.T) {
	for _, fail := range []string{"systemctl is-active unbound.service", "unbound-control reload_keep_cache"} {
		t.Run(fail, func(t *testing.T) {
			b := newBench(t)
			b.kea(lease{"192.168.40.130", "laptop-1", 0, 1, 7200, 100})
			writeFile(t, filepath.Join(b.net.root, kea6File), kea6Served)
			old := "server:\n\tlocal-data: \"nas.home.arpa. 1333 IN AAAA fd00:1::1002\"\n"
			writeFile(t, filepath.Join(b.net.root, leasesDir, "leases.conf"), old)
			b.net.fail = fail
			if err := b.r.SyncLeases(t.Context()); err == nil || b.leaseNames() != leasesUnread+old {
				t.Fatalf("sync = %v, leases.conf = %q, want the old names back", err, b.leaseNames())
			}
			if err := os.Remove(filepath.Join(b.net.root, keaFile)); err != nil {
				t.Fatal(err)
			}
			b.net.fail, b.net.argv = "", nil
			_ = b.r.SyncLeases(t.Context()) // the silent DHCPv6 server's error
			if b.leaseNames() != old || b.net.ran("unbound-control reload_keep_cache") != 1 {
				t.Fatalf("leases.conf = %q, argv %q", b.leaseNames(), b.net.argv)
			}
		})
	}
}

// Kea answers 3 when it has no lease yet: no names, and no error.
func TestKeaEmptyAnswer(t *testing.T) {
	b := newBench(t)
	dir := filepath.Join(b.net.root, "run/kea")
	if err := os.MkdirAll(dir, 0o750); err != nil {
		t.Fatal(err)
	}
	l, err := net.Listen("unix", filepath.Join(dir, "kea4-ctrl-socket"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			// The request first, as Kea does: a reply written before it would race the client's write.
			_, _ = bufio.NewReader(c).ReadString('}')
			c.Write([]byte(`{"result":3,"text":"0 IPv4 lease(s) found.","arguments":{"leases":[]}}`))
			c.Close()
		}
	}()
	leases, err := b.r.keaLeases(t.Context())
	if err != nil || len(leases) != 0 {
		t.Fatalf("%v %v", leases, err)
	}
}

// A socket left by a Kea that is gone refuses the connection: Kea counts as not running.
func TestConfigSetToStoppedKea(t *testing.T) {
	b := newBench(t)
	path := filepath.Join(b.net.root, "run/kea/kea6-ctrl-socket")
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		t.Fatal(err)
	}
	l, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	l.(*net.UnixListener).SetUnlinkOnClose(false)
	l.Close()
	if listening, err := b.r.keaConfigSet(t.Context(), []byte(`{}`)); listening || err != nil {
		t.Fatalf("a stopped Kea listens or counted as a failure: %v %v", listening, err)
	}
}

// A Kea that accepts and never answers must fail the command at the context's deadline, not hang a sync.
func TestSilentKeaTimesOut(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "run/kea"), 0o750); err != nil {
		t.Fatal(err)
	}
	l, err := net.Listen("unix", filepath.Join(root, keaSocket))
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			defer c.Close()
		}
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	done := make(chan error, 1)
	go func() {
		_, _, err := Realizer{Root: root}.keaCommand(ctx, keaSocket, `{"command":"status-get"}`, nil)
		done <- err
	}()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("a silent Kea answered")
		}
	case <-time.After(10 * time.Second):
		t.Fatal("keaCommand hung on a silent Kea")
	}
}
