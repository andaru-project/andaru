package generation

import (
	"bytes"
	"context"
	"errors"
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
)

// TestRealCoreServesThePlatformDocument has the Core named by PFB_CORE serve DNS by a document that Andaru rendered, with
// pfB-DNS on, which Andaru's own settings leave off. It has a network of its own, where it is root, as DNS is served on port 53.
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
	unbound := standInUnbound(t)
	asked := func() (questions []string) { // since the last call
		for {
			select {
			case q := <-unbound:
				questions = append(questions, q)
			default:
				return questions
			}
		}
	}

	b := newBench(t)
	writeFile(t, b.net.root+"/etc/group", "root:x:0:\npfb-core:x:195:\n")
	b.live(map[string]string{"50-andaru-eth0.network": uplinkDHCP, pfblockerng.PlatformFile: document})
	run := b.r.Run
	b.r.Run = func(ctx context.Context, name string, args ...string) ([]byte, error) {
		if strings.Join(args, " ") == "-j address show" {
			return exec.CommandContext(ctx, "ip", args...).Output()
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
		d := &net.Dialer{LocalAddr: &net.UDPAddr{IP: net.ParseIP(from)}, Timeout: time.Second}
		answer, _, err := (&dns.Client{Dialer: d, Timeout: time.Second}).Exchange(m, net.JoinHostPort(server, strconv.Itoa(pfblockerng.DNSPort)))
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
			if got = dns.RcodeToString[answer.Rcode]; len(answer.Answer) == 1 {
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
}

func mustReverse(t *testing.T, address string) string {
	t.Helper()
	name, err := dns.ReverseAddr(address)
	if err != nil {
		t.Fatal(err)
	}
	return name
}

// startCore runs Core on the box at root, with pfB-DNS on, and returns what ends it.
func startCore(t *testing.T, program, root string, log *bytes.Buffer) (stop func()) {
	t.Helper()
	settings := filepath.Join(root, "settings.json")
	writeFile(t, settings, `{"format":1,"revision":1,"projections":{"dns":{"values":{"pfbDnsEnabled":true,"replyLogging":false}},"maintenance":{"values":{"enabled":true}}}}`)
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
	core := exec.Command(program, "--socket", root+pfblockerng.CoreSocket, "--allow-uid", "0", "--state-dir", root+"/state", "--settings-file", settings,
		"--dns-host", "--dns-journal", root+"/journal", "--dns-platform-file", root+pfblockerng.PlatformFile)
	core.Stdout, core.Stderr = log, log
	if err := core.Start(); err != nil {
		t.Fatal(err)
	}
	return func() {
		_ = core.Process.Kill()
		_ = core.Wait()
	}
}

// standInUnbound says of every name, on Unbound's PROXYv2 port, that it does not exist, and gives the client and the name of
// each question.
func standInUnbound(t *testing.T) <-chan string {
	t.Helper()
	conn, err := net.ListenPacket("udp4", net.JoinHostPort(pfblockerng.UnboundAddress, strconv.Itoa(pfblockerng.UnboundProxyPort)))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	const header = 16 // the signature, the version, the family and the length of the addresses, whose first is the client's
	asked := make(chan string, 64)
	go func() {
		packet := make([]byte, 4096)
		for {
			n, from, err := conn.ReadFrom(packet)
			if err != nil {
				return
			}
			if n < header+4 {
				asked <- "without a PROXYv2 header"
				continue
			}
			addresses := int(packet[header-2])<<8 | int(packet[header-1])
			var q dns.Msg
			if header+addresses > n || q.Unpack(packet[header+addresses:n]) != nil || len(q.Question) != 1 {
				asked <- "what does not read"
				continue
			}
			if name := q.Question[0].Name; name != "." { // Core's own check of whether Unbound answers
				client, _ := netip.AddrFromSlice(packet[header : header+4])
				asked <- client.String() + " " + name // before the answer, after which the test looks
			}
			answer, _ := new(dns.Msg).SetRcode(&q, dns.RcodeNameError).Pack()
			_, _ = conn.WriteTo(answer, from)
		}
	}()
	return asked
}
