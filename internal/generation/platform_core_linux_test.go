package generation

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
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
	"golang.org/x/net/quic"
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

// coreBox is a box in a network of its own, where it is root, as DNS is served on port 53, with the Core named by PFB_CORE.
type coreBox struct {
	*bench
	t *testing.T
	// document and settings are what Andaru rendered for Core.
	document, settings string
	certificate        string // of encrypted DNS, when it is on
	each               func() // done before each question
}

// newCoreBox has the platform document of a golden file and no Core running yet.
func newCoreBox(t *testing.T, golden string, mode pfblockerng.DNS) *coreBox {
	t.Helper()
	if os.Getenv("PFB_CORE") == "" {
		t.Skip("PFB_CORE names no Core")
	}
	if os.Geteuid() != 0 {
		t.Skip("needs root for a network of its own")
	}
	rendered, err := os.ReadFile("../render/testdata/" + golden + ".golden")
	if errors.Is(err, fs.ErrNotExist) {
		t.Skip("runs without the source tree")
	} else if err != nil {
		t.Fatal(err)
	}
	_, document, ok := strings.Cut(string(rendered), "### "+pfblockerng.PlatformFile+" ")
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
	settings, _ := pfblockerng.ForDNS().File(nil, mode)
	b := &coreBox{bench: newBench(t), t: t, document: document, settings: settings, each: func() {}}
	b.ip("link", "set", "lo", "up")
	b.ip("link", "add", "lan", "type", "dummy")
	b.ip("link", "set", "lan", "up")
	return b
}

func (b *coreBox) ip(args ...string) {
	b.t.Helper()
	if out, err := exec.Command("ip", args...).CombinedOutput(); err != nil {
		b.t.Fatalf("ip %v: %v %s", args, err, out)
	}
}

// start has Core run on the box's generation, with more arguments.
func (b *coreBox) start(more ...string) {
	b.t.Helper()
	writeFile(b.t, b.net.root+"/etc/group", "root:x:0:\npfb-core:x:195:\n")
	files := map[string]string{"50-andaru-eth0.network": uplinkDHCP, pfblockerng.PlatformFile: b.document, pfblockerng.SettingsFile: b.settings}
	if b.certificate != "" {
		files[pfblockerng.DNSCertificateFile] = b.certificate
	}
	b.live(files)
	run := b.r.Run
	b.r.Run = func(ctx context.Context, name string, args ...string) ([]byte, error) {
		if slices.Equal(args, []string{"-d", "-j", "address", "show"}) {
			return exec.Command("ip", args...).Output() // of this network, on this thread
		}
		return run(ctx, name, args...)
	}
	var log bytes.Buffer
	stop := startCore(b.t, os.Getenv("PFB_CORE"), b.net.root, &log, more...)
	b.t.Cleanup(func() {
		stop() // it writes to log until it ended
		if b.t.Failed() {
			b.t.Logf("Core:\n%s", log.String())
		}
	})
}

func (b *coreBox) ask(from, server, name string, kind uint16) (*dns.Msg, error) {
	m := new(dns.Msg).SetQuestion(name, kind)
	m.AuthenticatedData = true // the client wants to know whether the answer was checked
	d := &net.Dialer{LocalAddr: &net.UDPAddr{IP: net.ParseIP(from)}, Timeout: 10 * time.Second}
	answer, _, err := (&dns.Client{Dialer: d, Timeout: 10 * time.Second}).Exchange(m, net.JoinHostPort(server, strconv.Itoa(pfblockerng.DNSPort)))
	return answer, err
}

// until asks again until the answer is want, as Core answers PlatformChanged before it serves the change.
func (b *coreBox) until(what, from, server, name string, kind uint16, want string) {
	b.t.Helper()
	var got string
	for end := time.Now().Add(30 * time.Second); time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
		b.each()
		answer, err := b.ask(from, server, name, kind)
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
	b.t.Fatalf("%s: %s, not %s", what, got, want)
}

// TestRealCoreServesThePlatformDocument has a real Core serve DNS by the settings and a platform document that Andaru rendered.
func TestRealCoreServesThePlatformDocument(t *testing.T) {
	b := newCoreBox(t, "dhcp6", pfblockerng.DNSRecursive) // with a static lease
	document, settings, ip, until := b.document, b.settings, b.ip, b.until
	ip("address", "add", coreClient+"/24", "dev", "lan")
	ip("address", "add", coreStranger+"/32", "dev", "lan")
	ip("address", "add", coreStranger6+"/128", "dev", "lan", "nodad")
	asked, silence := standInUnbound(t)
	b.start()

	until("a static lease", "127.0.0.1", "127.0.0.1", "nas.home.arpa.", dns.TypeAAAA, "fd00:1::10")
	until("its address", "127.0.0.1", "127.0.0.1", mustReverse(t, "fd00:1::10"), dns.TypePTR, "nas.home.arpa")

	// Core started before the box had the addresses that DNS is served on; the address sync tells it of them, of the IPv6 one
	// once no other host has it.
	ip("address", "add", coreListener4+"/24", "dev", "lan")
	ip("address", "add", coreListener6+"/64", "dev", "lan")
	b.each = func() {
		if err := b.r.SyncPrefixes(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	until("the IPv4 listener", coreClient, coreListener4, "nas.home.arpa.", dns.TypeAAAA, "fd00:1::10")
	until("the IPv6 listener", coreListener6, coreListener6, "nas.home.arpa.", dns.TypeAAAA, "fd00:1::10")
	b.each = func() {}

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

// TestRealCoreFollowsPolicies has a real Core block names for some clients only, as the policies say: by an alias and a user, while
// a Schedule is active, by a list that no one else has, and by the name of a DNS over HTTPS server.
func TestRealCoreFollowsPolicies(t *testing.T) {
	const member, sleeper, free = "192.0.2.50", "192.0.2.51", "192.0.2.52"
	b := newCoreBox(t, "dhcp6", pfblockerng.DNSRecursive)
	for _, a := range []string{coreListener4, member, sleeper, free} {
		b.ip("address", "add", a+"/24", "dev", "lan")
	}
	asked, _ := standInUnbound(t)
	s, err := pfblockerng.Read([]byte(`{"pfblockerng":{
		"dnsFeeds":[{"id":"00000000-0000-4000-8000-000000000001","name":"Typed","kind":"custom","content":"domains","text":"games.example\n"}],
		"dnsLists":[{"id":"dnl_1","name":"Games","enabled":true,"policyOnly":true,"entries":[{"kind":"feed","ref":"00000000-0000-4000-8000-000000000001","enabled":true,"action":"deny"}]}],
		"users":[{"id":"pus_1","name":"Ana","identifiers":["` + sleeper + `"]}],
		"userGroups":[{"id":"pug_1","name":"Alias","aliases":["adr_1"]},{"id":"pug_2","name":"User","users":["pus_1"]}],
		"policies":[{"id":"pol_1","name":"Always","enabled":true,"userGroups":["pug_1"],"schedule":"sch_always","dnsLists":["dnl_1"]},
			{"id":"pol_2","name":"Never","enabled":true,"userGroups":["pug_2"],"schedule":"sch_never","dnsLists":["dnl_1"]},
			{"id":"pol_3","name":"Other","enabled":true,"userGroups":["pug_2"],"dnsLists":["dnl_1"],"response":"nodata","schedule":"sch_later","blockDoh":true,"dohServers":["dns.google"]}]}}`))
	if err != nil {
		t.Fatal(err)
	}
	b.settings, _ = s.File(nil, pfblockerng.DNSRecursive)
	everyDay := pfblockerng.ScheduleRanges([]int{1, 2, 3, 4, 5, 6, 7}, "00:00", "00:00")
	document := func(later []pfblockerng.PlatformRange) string {
		return string(pfblockerng.Platform{Listen: [][]string{{coreListener4}}, Clients: []string{"127.0.0.0/8", "192.0.2.0/24"}, Domain: "home.arpa", Aliases: map[string]pfblockerng.Alias{"adr_1": {Networks: []string{member + "/32"}}},
			Schedules: map[string][]pfblockerng.PlatformRange{"sch_always": everyDay, "sch_never": {}, "sch_later": later}}.Document())
	}
	b.document = document([]pfblockerng.PlatformRange{})
	state := b.net.root + "/state"
	if err := errors.Join(os.MkdirAll(state+"/db", 0o700), os.MkdirAll(state+"/geoip/cc", 0o700)); err != nil {
		t.Fatal(err)
	}
	b.start("--resource-dir", state+"/resources", "--db-dir", state+"/db", "--geoip-dir", state+"/geoip", "--asn-table", state+"/geoip/asn.txt", "--update-cmd", "/bin/true", "--update-loop")
	core := pfblockerng.Client{Socket: b.net.root + pfblockerng.CoreSocket}
	for end := time.Now().Add(30 * time.Second); ; time.Sleep(20 * time.Millisecond) {
		if err = core.StartUpdate(t.Context(), false, pfblockerng.DownloadNone); err == nil {
			break
		} else if time.Now().After(end) {
			t.Fatal(err)
		}
	}
	b.until("a member of the alias", member, coreListener4, "games.example.", dns.TypeA, "0.0.0.0")
	b.until("a policy that is not active", sleeper, coreListener4, "games.example.", dns.TypeA, "NXDOMAIN")
	b.until("a client without a policy", free, coreListener4, "games.example.", dns.TypeA, "NXDOMAIN")
	// A Schedule that starts, as the document has it.
	writeFile(t, b.net.root+pfblockerng.PlatformFile, document(everyDay))
	if err := core.PlatformChanged(t.Context()); err != nil {
		t.Fatal(err)
	}
	b.until("a policy that became active", sleeper, coreListener4, "games.example.", dns.TypeA, "0.0.0.0") // a list keeps its own answer
	// Of the DNS over HTTPS servers, the one that the policy names is blocked, and Unbound is not asked for it.
	asked()
	for _, server := range []string{"dns.google.", "cloudflare-dns.com."} {
		if _, err := b.ask(sleeper, coreListener4, server, dns.TypeA); err != nil {
			t.Fatal(err)
		}
	}
	if got := asked(); !slices.Equal(got, []string{sleeper + " cloudflare-dns.com."}) {
		t.Errorf("Unbound was asked %q", got)
	}
}

// TestRealCoreForwards has a real Core forward by the settings and a platform document that Andaru rendered. What the upstream
// server says of DNSSEC reaches the client, as pfB-DNS does not check that itself, and local names do not leave the box.
func TestRealCoreForwards(t *testing.T) {
	const listener, client, server, local = "192.168.40.1", "192.168.40.50", "192.0.2.53:53", "127.0.2.1:5335"
	b := newCoreBox(t, "services-static-leases", pfblockerng.DNSForward)
	b.document = strings.ReplaceAll(b.document, "home.arpa", "lan.example") // no name that Core keeps to itself in any case
	b.ip("address", "add", listener+"/24", "dev", "lan")
	b.ip("address", "add", client+"/24", "dev", "lan")
	b.ip("address", "add", "192.0.2.53/32", "dev", "lan")
	asked := standInUpstream(t, server, "192.0.2.80")
	standInUpstream(t, local, "192.0.2.81")
	b.start()

	b.until("a static lease", client, listener, "nas.lan.example.", dns.TypeA, "192.168.40.10")
	b.until("a name", client, listener, "checked.example.", dns.TypeA, "192.0.2.80")
	for name, checked := range map[string]bool{"checked.example.": true, "plain.example.": false} {
		if answer, err := b.ask(client, listener, name, dns.TypeA); err != nil || answer.Rcode != dns.RcodeSuccess || answer.AuthenticatedData != checked {
			t.Errorf("%s: %v %v, not checked %v", name, err, answer, checked)
		}
	}
	b.until("a name that fails the upstream server's check", client, listener, "bogus.example.", dns.TypeA, "SERVFAIL")

	b.until("an unknown local name", client, listener, "laptop.lan.example.", dns.TypeA, "NXDOMAIN")
	b.until("an unknown local address", client, listener, mustReverse(t, "192.168.40.77"), dns.TypePTR, "NXDOMAIN")
	if answer, err := b.ask(client, listener, "intranet.", dns.TypeA); err != nil || answer.Rcode != dns.RcodeSuccess || len(answer.Answer) > 0 {
		t.Errorf("a name without a dot: %v %v", err, answer)
	}
	if got := asked(); !slices.Contains(got, "checked.example.") || slices.Contains(got, "intranet.") || slices.ContainsFunc(got, func(name string) bool {
		return strings.HasSuffix(name, ".lan.example.") || strings.HasSuffix(name, ".arpa.")
	}) {
		t.Errorf("the upstream server was asked %q", got)
	}

	// A server on the box itself, on another port.
	next := strings.Replace(b.document, server, local, 1)
	if next == b.document {
		t.Fatal("the document does not name the upstream server")
	}
	writeFile(t, b.net.root+pfblockerng.PlatformFile, next)
	if err := (pfblockerng.Client{Socket: b.net.root + pfblockerng.CoreSocket}).PlatformChanged(t.Context()); err != nil {
		t.Fatal(err)
	}
	b.until("a server on the box", client, listener, "plain.example.", dns.TypeA, "192.0.2.81")
}

// Over TLS, HTTPS and QUIC, pfB-DNS asks the server on the protocol's port, and takes only one that proves the upstream's TLS name.
func TestRealCoreForwardsEncrypted(t *testing.T) {
	const listener, client, server = "192.168.40.1", "192.168.40.50", "192.0.2.53"
	const tlsName, plainServer = "dns.example.com", `"address": "192.0.2.53:53",
          "host": ""`
	for _, c := range []struct {
		mode pfblockerng.DNS
		port int
	}{
		{pfblockerng.DNSForwardTLS, pfblockerng.DNSTLSPort},
		{pfblockerng.DNSForwardHTTPS, pfblockerng.DNSHTTPSPort},
		{pfblockerng.DNSForwardQUIC, pfblockerng.DNSTLSPort},
	} {
		t.Run(string(c.mode), func(t *testing.T) {
			b := newCoreBox(t, "services-static-leases", c.mode)
			upstream := func(name string) string {
				document := strings.Replace(b.document, plainServer, fmt.Sprintf(`"address": "%s:%d", "host": "%s"`, server, c.port, name), 1)
				if document == b.document {
					t.Fatal("the document does not name the upstream server")
				}
				return document
			}
			impostor := upstream("other.example.net")
			b.document = upstream(tlsName)
			b.ip("address", "add", listener+"/24", "dev", "lan")
			b.ip("address", "add", client+"/24", "dev", "lan")
			b.ip("address", "add", server+"/32", "dev", "lan")
			asked := standInEncrypted(t, server, "192.0.2.80")
			askedPlain := standInUpstream(t, net.JoinHostPort(server, strconv.Itoa(pfblockerng.DNSPort)), "192.0.2.81")
			b.start()

			b.until("a name", client, listener, "plain.example.", dns.TypeA, "192.0.2.80")
			if got := asked(); !slices.Contains(got, string(c.mode)+" plain.example.") || slices.ContainsFunc(got, func(q string) bool { return !strings.HasPrefix(q, string(c.mode)+" ") }) {
				t.Errorf("the upstream server was asked %q", got)
			}

			writeFile(t, b.net.root+pfblockerng.PlatformFile, impostor)
			if err := (pfblockerng.Client{Socket: b.net.root + pfblockerng.CoreSocket}).PlatformChanged(t.Context()); err != nil {
				t.Fatal(err)
			}
			b.until("a server without the TLS name", client, listener, "other.example.", dns.TypeA, "SERVFAIL")
			if got := askedPlain(); len(got) > 0 {
				t.Errorf("asked in plain DNS: %q", got)
			}
		})
	}
}

// TestRealCoreAnswersEncrypted asks a real Core over TLS, HTTPS and QUIC, and has it serve a renewed certificate without a
// restart.
func TestRealCoreAnswersEncrypted(t *testing.T) {
	const name = "dns.example.com"
	b := newCoreBox(t, "dhcp6", pfblockerng.DNSRecursive)
	b.ip("address", "add", coreListener4+"/24", "dev", "lan")
	b.ip("address", "add", coreListener6+"/64", "dev", "lan", "nodad")
	b.ip("address", "add", coreClient+"/24", "dev", "lan")
	s := pfblockerng.ForDNS()
	s.Encrypted = pfblockerng.Encrypted{DoT: true, DoH: true, DoQ: true, DoHPort: pfblockerng.DoHListenPort, Name: name}
	b.settings, _ = s.File(nil, pfblockerng.DNSRecursive)
	first, roots := dnsCertificate(t, name, 1)
	renewed, renewedRoots := dnsCertificate(t, name, 2)
	b.certificate = first
	b.start()
	b.until("plain DNS", coreClient, coreListener4, "nas.home.arpa.", dns.TypeAAAA, "fd00:1::10")
	for server, from := range map[string]string{coreListener4: coreClient, coreListener6: coreListener6} {
		b.until("its own name", from, server, name+".", dns.TypeA, coreListener4)
		b.until("its own name", from, server, name+".", dns.TypeAAAA, coreListener6)
	}

	m := new(dns.Msg).SetQuestion("nas.home.arpa.", dns.TypeAAAA)
	m.Id = 0 // as DNS over QUIC wants it, and HTTPS likes it
	question, err := m.Pack()
	if err != nil {
		t.Fatal(err)
	}
	exchange := func(conn io.ReadWriter) ([]byte, error) {
		if _, err := conn.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(question))), question...)); err != nil {
			return nil, err
		}
		if s, ok := conn.(*quic.Stream); ok {
			s.CloseWrite()
		}
		var size uint16
		if err := binary.Read(conn, binary.BigEndian, &size); err != nil {
			return nil, err
		}
		answer := make([]byte, size)
		_, err := io.ReadFull(conn, answer)
		return answer, err
	}
	// Not by http.Client, which dials on a thread outside this network.
	dial := func(ctx context.Context, server string, port int, c *tls.Config) (net.Conn, error) {
		return (&tls.Dialer{Config: c}).DialContext(ctx, "tcp", net.JoinHostPort(server, strconv.Itoa(port)))
	}
	asks := map[string]func(ctx context.Context, server string, c *tls.Config) ([]byte, error){
		"TLS": func(ctx context.Context, server string, c *tls.Config) ([]byte, error) {
			conn, err := dial(ctx, server, pfblockerng.DNSTLSPort, c)
			if err != nil {
				return nil, err
			}
			defer conn.Close()
			return exchange(conn)
		},
		"HTTPS": func(ctx context.Context, server string, c *tls.Config) ([]byte, error) {
			conn, err := dial(ctx, server, pfblockerng.DoHListenPort, c)
			if err != nil {
				return nil, err
			}
			defer conn.Close()
			r, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://"+name+"/dns-query", bytes.NewReader(question))
			if err != nil {
				return nil, err
			}
			r.Header.Set("Content-Type", "application/dns-message")
			if err := r.Write(conn); err != nil {
				return nil, err
			}
			answer, err := http.ReadResponse(bufio.NewReader(conn), r)
			if err != nil {
				return nil, err
			}
			defer answer.Body.Close()
			return io.ReadAll(answer.Body)
		},
		"QUIC": func(ctx context.Context, server string, c *tls.Config) ([]byte, error) {
			c.NextProtos, c.MinVersion = []string{"doq"}, tls.VersionTLS13
			network := "udp4"
			if strings.Contains(server, ":") {
				network = "udp6"
			}
			endpoint, err := quic.Listen(network, net.JoinHostPort(server, "0"), nil)
			if err != nil {
				return nil, err
			}
			defer endpoint.Close(ctx)
			conn, err := endpoint.Dial(ctx, network, net.JoinHostPort(server, strconv.Itoa(pfblockerng.DNSTLSPort)), &quic.Config{TLSConfig: c})
			if err != nil {
				return nil, err
			}
			defer conn.Close()
			stream, err := conn.NewStream(ctx)
			if err != nil {
				return nil, err
			}
			stream.SetReadContext(ctx)
			return exchange(stream)
		},
	}
	answers := func(what string, roots *x509.CertPool) {
		t.Helper()
		for protocol, ask := range asks {
			for _, server := range []string{coreListener4, coreListener6} {
				var last error
				for end := time.Now().Add(30 * time.Second); ; time.Sleep(20 * time.Millisecond) {
					ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
					packet, err := ask(ctx, server, &tls.Config{ServerName: name, RootCAs: roots})
					cancel()
					var answer dns.Msg
					if last = cmp.Or(err, answer.Unpack(packet)); last == nil && (len(answer.Answer) != 1 || dns.Field(answer.Answer[0], 1) != "fd00:1::10") {
						last = errors.New(answer.String())
					}
					if last == nil || time.Now().After(end) {
						break
					}
				}
				if last != nil {
					t.Errorf("%s: %s at %s: %v", what, protocol, server, last)
				}
			}
		}
	}
	answers("the first certificate", roots)
	if err := b.r.syncDNSCertificate(t.Context(), renewed); err != nil {
		t.Fatal(err)
	}
	answers("the renewed certificate", renewedRoots)
}

// dnsCertificate is the content of pfblockerng.DNSCertificateFile for name, and the roots that trust it alone.
func dnsCertificate(t *testing.T, name string, serial int64) (string, *x509.CertPool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(serial), DNSNames: []string{name}, NotBefore: time.Date(2000, 1, 1, 0, 0, 0, 0, time.UTC), NotAfter: time.Date(9999, 1, 1, 0, 0, 0, 0, time.UTC),
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	cert := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(cert)
	return string(cert) + string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})), roots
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
func startCore(t *testing.T, program, root string, log *bytes.Buffer, more ...string) (stop func()) {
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
	core := exec.Command(program, append([]string{"--socket", root + pfblockerng.CoreSocket, "--allow-uid", "0", "--state-dir", root + "/state", "--settings-file", root + pfblockerng.SettingsFile,
		"--dns-host", "--dns-journal", root + "/journal", "--dns-platform-file", root + pfblockerng.PlatformFile, "--dns-tls-pem", root + pfblockerng.DNSCertificateFile}, more...)...)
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
	var silent atomic.Bool
	record, asked := questionLog()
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
	return asked, func() { silent.Store(true) }
}

// questionLog keeps what a stand-in was asked; asked gives it since its last call.
func questionLog() (record func(string), asked func() []string) {
	var mu sync.Mutex
	var questions []string
	return func(question string) {
			mu.Lock()
			defer mu.Unlock()
			questions = append(questions, question)
		}, func() []string {
			mu.Lock()
			defer mu.Unlock()
			since := questions
			questions = nil
			return since
		}
}

// standInUpstream is an upstream server at address, where every name has the address answer: it checked checked.example, and
// bogus.example fails its check. asked gives the names it was asked since the last call.
func standInUpstream(t *testing.T, address, answer string) (asked func() []string) {
	t.Helper()
	conn, err := net.ListenPacket("udp4", address)
	if err != nil {
		t.Fatal(err)
	}
	record, asked := questionLog()
	server := &dns.Server{PacketConn: conn, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
		record(q.Question[0].Name)
		_ = w.WriteMsg(upstreamAnswer(q, answer))
	})}
	go func() { _ = server.ActivateAndServe() }()
	t.Cleanup(func() { conn.Close() })
	return asked
}

func upstreamAnswer(q *dns.Msg, address string) *dns.Msg {
	name := q.Question[0].Name
	m := new(dns.Msg).SetReply(q)
	m.RecursionAvailable, m.AuthenticatedData = true, q.AuthenticatedData && name == "checked.example."
	if name == "bogus.example." {
		m.Rcode = dns.RcodeServerFailure
	} else if q.Question[0].Qtype == dns.TypeA {
		m.Answer = []dns.RR{&dns.A{Hdr: dns.RR_Header{Name: name, Rrtype: dns.TypeA, Class: dns.ClassINET}, A: net.ParseIP(address)}}
	}
	return m
}

// standInEncrypted is an upstream server at host over TLS, HTTPS and QUIC, on their own ports, with a certificate for
// *.example.com that programs started later trust. asked gives the protocol and the name of each question since the last call.
func standInEncrypted(t *testing.T, host, answer string) (asked func() []string) {
	t.Helper()
	record, asked := questionLog()
	reply := func(protocol pfblockerng.DNS, packet []byte) []byte {
		var q dns.Msg
		if q.Unpack(packet) != nil || len(q.Question) != 1 {
			record(string(protocol) + " what does not read")
			return nil
		}
		record(string(protocol) + " " + q.Question[0].Name)
		m, _ := upstreamAnswer(&q, answer).Pack()
		return m
	}
	listen := func(port int) net.Listener {
		l, err := net.Listen("tcp4", net.JoinHostPort(host, strconv.Itoa(port)))
		if err != nil {
			t.Fatal(err)
		}
		return l
	}

	https := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		packet, _ := io.ReadAll(r.Body)
		if r.URL.Path != "/dns-query" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(reply(pfblockerng.DNSForwardHTTPS, packet))
	}))
	https.Listener.Close()
	https.Listener, https.EnableHTTP2 = listen(pfblockerng.DNSHTTPSPort), true
	https.StartTLS()
	t.Cleanup(https.Close)
	trusted := filepath.Join(t.TempDir(), "ca.pem")
	writeFile(t, trusted, string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: https.Certificate().Raw})))
	t.Setenv("SSL_CERT_FILE", trusted)
	config := func(alpn string) *tls.Config {
		return &tls.Config{Certificates: https.TLS.Certificates, NextProtos: []string{alpn}, MinVersion: tls.VersionTLS13}
	}

	overTLS := &dns.Server{Listener: tls.NewListener(listen(pfblockerng.DNSTLSPort), config("dot")), Handler: dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
		packet, _ := q.Pack()
		_, _ = w.Write(reply(pfblockerng.DNSForwardTLS, packet))
	})}
	go func() { _ = overTLS.ActivateAndServe() }()
	t.Cleanup(func() { overTLS.Listener.Close() })

	const lengthSize = 2 // of the length before each message on a QUIC stream
	overQUIC, err := quic.Listen("udp4", net.JoinHostPort(host, strconv.Itoa(pfblockerng.DNSTLSPort)), &quic.Config{TLSConfig: config("doq")})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(func() {
		cancel()
		_ = overQUIC.Close(ctx)
	})
	go func() {
		for {
			conn, err := overQUIC.Accept(ctx)
			if err != nil {
				return
			}
			go func() {
				for {
					stream, err := conn.AcceptStream(ctx)
					if err != nil {
						return
					}
					// A question and its answer are a stream, each after its length.
					if packet, err := io.ReadAll(stream); err == nil && len(packet) > lengthSize {
						m := reply(pfblockerng.DNSForwardQUIC, packet[lengthSize:])
						_, _ = stream.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(m))), m...))
					}
					_ = stream.Close()
				}
			}()
		}
	}()
	return asked
}
