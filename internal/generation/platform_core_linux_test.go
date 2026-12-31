package generation

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/miekg/dns"
	"golang.org/x/sys/unix"

	"github.com/andaru-project/andaru/internal/pfblockerng"
)

// The addresses of the rendered document's box, and of its clients.
const (
	coreListener4 = "192.0.2.1"
	coreListener6 = "fd00:1::1"
	coreClient    = "192.0.2.50"
	coreStranger  = "198.51.100.9"
	coreStranger6 = "2001:db8::9"
)

// TestRealCoreServesThePlatformDocument has the Core named by PFB_CORE serve DNS by the settings and a platform
// document that Andaru rendered. It has a network of its own, where it is root, as DNS is served on port 53.
func TestRealCoreServesThePlatformDocument(t *testing.T) {
	program := os.Getenv("PFB_CORE")
	if program == "" {
		t.Skip("PFB_CORE names no Core")
	}
	if os.Geteuid() != 0 {
		t.Skip("needs root for a network of its own")
	}
	golden, err := os.ReadFile("../render/testdata/dhcp6.golden") // recursive, with a static lease
	if errors.Is(err, fs.ErrNotExist) {
		t.Skip("runs without the source tree")
	} else if err != nil {
		t.Fatal(err)
	}
	_, document, ok := strings.Cut(string(golden), "### "+pfblockerng.PlatformFile+" ")
	if ok {
		_, document, _ = strings.Cut(document, "\n")
		document, _, ok = strings.Cut(document, "\n### ")
	}
	if !ok {
		t.Fatal("the golden file has no platform document")
	}

	runtime.LockOSThread() // and never unlocked: the thread ends with the test, and its network with it
	if err := unix.Unshare(unix.CLONE_NEWNET); err != nil {
		t.Fatal(err)
	}
	ip := func(args ...string) {
		t.Helper()
		if out, err := exec.Command("ip", args...).CombinedOutput(); err != nil {
			t.Fatalf("ip %v: %v %s", args, err, out)
		}
	}
	ip("link", "set", "lo", "up")
	ip("link", "add", "lan", "type", "dummy")
	ip("link", "set", "lan", "up")
	ip("address", "add", coreClient+"/24", "dev", "lan")
	ip("address", "add", coreStranger+"/32", "dev", "lan")
	ip("address", "add", coreStranger6+"/128", "dev", "lan", "nodad")
	asked, silence := standInUnbound(t)

	b := newBench(t)
	writeFile(t, b.net.root+"/etc/group", "root:x:0:\npfb-core:x:195:\n")
	settings, _ := pfblockerng.ForDNS().File(nil, pfblockerng.DNSRecursive)
	b.live(map[string]string{"50-andaru-eth0.network": uplinkDHCP, pfblockerng.PlatformFile: document, pfblockerng.SettingsFile: settings})
	run := b.r.Run
	b.r.Run = func(ctx context.Context, name string, args ...string) ([]byte, error) {
		if slices.Equal(args, []string{"-d", "-j", "address", "show"}) {
			return exec.Command("ip", args...).Output() // of this network, on this thread
		}
		return run(ctx, name, args...)
	}
	var log bytes.Buffer
	stop := startCore(t, program, b.net.root, &log)
	t.Cleanup(func() {
		stop() // it writes to log until it ended
		if t.Failed() {
			t.Logf("Core:\n%s", log.String())
		}
	})

	ask := func(from, server, name string, kind uint16) (*dns.Msg, error) {
		m := new(dns.Msg).SetQuestion(name, kind)
		d := &net.Dialer{LocalAddr: &net.UDPAddr{IP: net.ParseIP(from)}, Timeout: 10 * time.Second}
		answer, _, err := (&dns.Client{Dialer: d, Timeout: 10 * time.Second}).Exchange(m, net.JoinHostPort(server, strconv.Itoa(pfblockerng.DNSPort)))
		return answer, err
	}
	each := func() {} // done before each question
	// Core answers PlatformChanged before it serves the change.
	until := func(what, from, server, name string, kind uint16, want string) {
		t.Helper()
		var got string
		for end := time.Now().Add(30 * time.Second); time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
			each()
			answer, err := ask(from, server, name, kind)
			if err != nil {
				got = err.Error()
				continue
			}
			if got = dns.RcodeToString[answer.Rcode]; answer.Rcode == dns.RcodeSuccess && len(answer.Answer) == 1 {
				got = strings.TrimSuffix(dns.Field(answer.Answer[0], 1), ".")
			}
			if got == want {
				return
			}
		}
		t.Fatalf("%s: %s, not %s", what, got, want)
	}

	until("a static lease", "127.0.0.1", "127.0.0.1", "nas.home.arpa.", dns.TypeAAAA, "fd00:1::10")
	until("its address", "127.0.0.1", "127.0.0.1", mustReverse(t, "fd00:1::10"), dns.TypePTR, "nas.home.arpa")

	// Core started before the box had the addresses that DNS is served on; the address sync tells it of them, of the IPv6 one
	// once no other host has it.
	ip("address", "add", coreListener4+"/24", "dev", "lan")
	ip("address", "add", coreListener6+"/64", "dev", "lan")
	each = func() {
		if err := b.r.SyncPrefixes(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	until("the IPv4 listener", coreClient, coreListener4, "nas.home.arpa.", dns.TypeAAAA, "fd00:1::10")
	until("the IPv6 listener", coreListener6, coreListener6, "nas.home.arpa.", dns.TypeAAAA, "fd00:1::10")
	each = func() {}

	// Unbound answers what the document does not name, and learns who asked.
	until("an unknown local name", coreClient, coreListener4, "laptop.home.arpa.", dns.TypeA, "NXDOMAIN")
	if got := asked(); !slices.Contains(got, coreClient+" laptop.home.arpa.") {
		t.Fatalf("Unbound was asked %q", got)
	}
	until("a client that may not ask", coreStranger, coreListener4, "nas.home.arpa.", dns.TypeAAAA, "REFUSED")

	b.kea(lease{"192.0.2.130", "laptop", 0, 1, 7200, 100})
	if err := b.r.SyncLeases(t.Context()); err != nil {
		t.Fatal(err)
	}
	until("a DHCP client", coreClient, coreListener4, "laptop.home.arpa.", dns.TypeA, "192.0.2.130")
	until("its address", coreClient, coreListener4, mustReverse(t, "192.0.2.130"), dns.TypePTR, "laptop.home.arpa")
	// Until Core served the name, it asked Unbound. Now it does no more.
	asked()
	until("a DHCP client again", coreClient, coreListener4, "laptop.home.arpa.", dns.TypeA, "192.0.2.130")
	if got := asked(); len(got) > 0 {
		t.Fatalf("Unbound was asked %q", got)
	}

	// What the apply waits for, and the health check looks at.
	core := pfblockerng.Client{Socket: b.net.root + pfblockerng.CoreSocket}
	tell := func() pfblockerng.DNSChange {
		t.Helper()
		told, err := core.SettingsChanged(t.Context())
		if err != nil || told.Instance == "" || told.Generation == 0 {
			t.Fatal(told, err)
		}
		return told
	}
	ready := func(told pfblockerng.DNSChange) {
		t.Helper()
		set := []placed{{path: pfblockerng.PlatformFile, data: []byte(document)}, {path: pfblockerng.SettingsFile, data: []byte(settings)}}
		if err := b.r.waitFor(t.Context(), func() error {
			_, err := b.r.dnsFollows(t.Context(), core, told)
			return cmp.Or(err, b.r.dnsServes(t.Context(), set))
		}); err != nil {
			t.Fatal(err)
		}
	}
	b.r.VerifyWait = 30 * time.Second
	ready(tell())

	// On a listener with a delegated prefix everyone may ask whom the filter lets through, and on the others still not.
	until("a stranger", coreStranger6, coreListener6, "nas.home.arpa.", dns.TypeAAAA, "REFUSED")
	opened := strings.Replace(document, `"openListeners": []`, `"openListeners": ["`+coreListener6+`"]`, 1)
	if opened == document {
		t.Fatal("the document names no open listeners")
	}
	writeFile(t, b.net.root+pfblockerng.PlatformFile, opened)
	if err := core.PlatformChanged(t.Context()); err != nil {
		t.Fatal(err)
	}
	until("a stranger on the open listener", coreStranger6, coreListener6, "nas.home.arpa.", dns.TypeAAAA, "fd00:1::10")
	until("a stranger on another listener", coreStranger, coreListener4, "nas.home.arpa.", dns.TypeAAAA, "REFUSED")

	// The settings name no other server to ask, and this network has none.
	silence()
	until("a name while Unbound does not answer", coreClient, coreListener4, "silent.home.arpa.", dns.TypeA, "SERVFAIL")

	// The settings change with the revision they had.
	off, _ := pfblockerng.ForDNS().File(nil, pfblockerng.DNSOff)
	writeFile(t, b.net.root+pfblockerng.SettingsFile, off)
	told := tell()
	if err := b.r.waitFor(t.Context(), func() error {
		if s, err := core.DNSStatus(t.Context()); err != nil || s.State != pfblockerng.DNSStopped {
			return fmt.Errorf("%+v %v", s, err)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := b.r.dnsFollows(t.Context(), core, told); err == nil {
		t.Fatal("a pfB-DNS that is off serves")
	}
	writeFile(t, b.net.root+pfblockerng.SettingsFile, settings)
	ready(tell())
}

func mustReverse(t *testing.T, address string) string {
	t.Helper()
	name, err := dns.ReverseAddr(address)
	if err != nil {
		t.Fatal(err)
	}
	return name
}

// startCore runs Core on the box at root, by its settings file, and returns what ends it.
func startCore(t *testing.T, program, root string, log *bytes.Buffer) (stop func()) {
	t.Helper()
	for _, dir := range []string{filepath.Dir(root + pfblockerng.CoreSocket), root + "/state", root + leasesDir} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	journal, err := net.ListenUnixgram("unixgram", &net.UnixAddr{Name: root + "/journal", Net: "unixgram"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { journal.Close() })
	core := exec.Command(program, "--socket", root+pfblockerng.CoreSocket, "--allow-uid", "0", "--state-dir", root+"/state", "--settings-file", root+pfblockerng.SettingsFile,
		"--dns-host", "--dns-journal", root+"/journal", "--dns-platform-file", root+pfblockerng.PlatformFile)
	core.Stdout, core.Stderr = log, log
	core.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL} // also when the test ends without its cleanup
	if err := core.Start(); err != nil {
		t.Fatal(err)
	}
	return func() {
		_ = core.Process.Kill()
		_ = core.Wait()
	}
}

// standInUnbound says of every name, on Unbound's PROXYv2 port, that it does not exist. asked gives the client and the name of
// each question since its last call. After silence it answers nothing.
func standInUnbound(t *testing.T) (asked func() []string, silence func()) {
	t.Helper()
	conn, err := net.ListenPacket("udp4", net.JoinHostPort(pfblockerng.UnboundAddress, strconv.Itoa(pfblockerng.UnboundProxyPort)))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	const header = 16 // the signature, the version, the family and the length of the addresses, whose first is the client's
	var mu sync.Mutex
	var questions []string
	var silent atomic.Bool
	record := func(question string) {
		mu.Lock()
		defer mu.Unlock()
		questions = append(questions, question)
	}
	go func() {
		packet := make([]byte, 4096)
		for {
			n, from, err := conn.ReadFrom(packet)
			if err != nil {
				return
			}
			if n < header+4 {
				record("without a PROXYv2 header")
				continue
			}
			addresses := int(packet[header-2])<<8 | int(packet[header-1])
			var q dns.Msg
			if header+addresses > n || q.Unpack(packet[header+addresses:n]) != nil || len(q.Question) != 1 {
				record("what does not read")
				continue
			}
			if name := q.Question[0].Name; name != "." { // Core's own check of whether Unbound answers
				client, _ := netip.AddrFromSlice(packet[header : header+4])
				record(client.String() + " " + name) // before the answer, after which the test looks
			}
			if silent.Load() {
				continue
			}
			answer, _ := new(dns.Msg).SetRcode(&q, dns.RcodeNameError).Pack()
			_, _ = conn.WriteTo(answer, from)
		}
	}()
	return func() []string {
		mu.Lock()
		defer mu.Unlock()
		since := questions
		questions = nil
		return since
	}, func() { silent.Store(true) }
}
