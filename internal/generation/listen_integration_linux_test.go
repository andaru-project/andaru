//go:build integration

package generation

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/andaru-project/andaru/internal/metrics"
)

// sshd and the metrics listener, real ones, in a namespace without any filter, as one whose rules accept everything:
// they answer on the management address, also to a client that comes in by the WAN, as through a VPN, and not on the
// WAN address. sshd also answers on lan1, a segment chosen for it alone. Both follow an address that comes, and
// an SSH connection opened before sshd's restart stays. More addresses than sshd takes leave it running on management.
func TestSSHAndMetricsListenOnManagementInNamespace(t *testing.T) {
	if os.Getenv("ANDARU_TEST_NAMESPACE") == "" {
		if os.Geteuid() != 0 {
			t.Skip("namespaces need root")
		}
		for _, tool := range []string{"/usr/sbin/sshd", "/usr/bin/ss", "/usr/sbin/ip", "ssh-keygen", "unshare"} {
			if _, err := exec.LookPath(tool); err != nil {
				if os.Getenv("ANDARU_TEST_REQUIRE_TOOLS") == "1" {
					t.Fatalf("%s is required", tool)
				}
				t.Skipf("%s is not installed", tool)
			}
		}
		// A mount namespace too, for the /run/sshd some builds of sshd need.
		cmd := exec.Command("unshare", "--net", "--mount", os.Args[0], "-test.v", "-test.run=^"+t.Name()+"$", "-test.timeout=60s")
		cmd.Env = append(os.Environ(), "ANDARU_TEST_NAMESPACE=1")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("%v\n%s", err, out)
		}
		return
	}
	sh := func(script string) {
		t.Helper()
		if out, err := exec.Command("sh", "-ec", script).CombinedOutput(); err != nil {
			t.Fatalf("%v: %s", err, out)
		}
	}
	root := t.TempDir()
	// peer is a host on the WAN: its route to the management address goes by the box's WAN interface.
	sh(`mount -t tmpfs none /run; mkdir -p /run/sshd /run/netns
		ip netns add peer
		ip link set lo up
		ip link add mgmt0 type dummy; ip link set mgmt0 up; ip addr add 192.0.2.1/24 dev mgmt0
		ip link add lan1 type dummy; ip link set lan1 up; ip addr add 192.0.3.1/24 dev lan1
		ip link add wan0 type veth peer name wan0 netns peer
		ip link set wan0 up; ip addr add 198.51.100.1/24 dev wan0
		ip -n peer link set wan0 up; ip -n peer addr add 198.51.100.2/24 dev wan0; ip -n peer route add 192.0.2.0/23 via 198.51.100.1
		mkdir -p ` + root + `/run/andaru-ssh ` + root + `/etc; ssh-keygen -q -t ed25519 -N '' -f ` + root + `/etc/key`)

	var daemon *exec.Cmd
	stop := func() {
		if daemon != nil { // as systemd with KillMode=process: the listening sshd alone
			_ = daemon.Process.Signal(syscall.SIGTERM)
			_ = daemon.Wait()
		}
	}
	defer func() { stop() }()
	restarts := 0
	b := newBench(t)
	b.r.Root = root
	b.r.Run = func(ctx context.Context, name string, args ...string) ([]byte, error) {
		if filepath.Base(name) != "systemctl" {
			return exec.CommandContext(ctx, name, args...).Output()
		}
		if strings.Join(args, " ") != "restart "+sshUnit {
			return nil, fmt.Errorf("systemctl %q", args)
		}
		restarts++
		stop()
		daemon = exec.Command("/usr/sbin/sshd", "-D", "-e", "-f", root+sshConf)
		log, err := daemon.StderrPipe()
		if err != nil {
			return nil, err
		}
		if err := daemon.Start(); err != nil {
			return nil, err
		}
		// sshd binds every address before it says where it listens, loopback, the first it was given, last.
		lines := bufio.NewScanner(log)
		for lines.Scan() {
			if strings.HasPrefix(lines.Text(), "Server listening on 127.0.0.1 ") {
				go func() { _, _ = io.Copy(io.Discard, log) }()
				return nil, nil
			}
		}
		return nil, fmt.Errorf("sshd ended before it listened")
	}
	// 192.0.2.9 is a static address that is not there yet.
	writeFile(t, root+sshConf, "Port 22\n# listen-interfaces [\"mgmt0\"]\n# listen-further [\"lan1\"]\nListenAddress 127.0.0.1\nListenAddress 192.0.2.1\nListenAddress 192.0.2.9\nInclude "+root+sshListen+"\nHostKey "+root+"/etc/key\nPidFile none\n")
	sync := func() {
		t.Helper()
		if err := b.r.followSSH(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	sync()

	ctx, cancel := context.WithCancel(t.Context())
	served := make(chan error, 1)
	go func() {
		served <- metrics.Run(ctx, metrics.Config{Interfaces: []string{"mgmt0"}, Addresses: []netip.Addr{netip.MustParseAddr("203.0.113.5")},
			Port: 9100, Auth: metrics.Auth{Method: "none"}}, slog.New(slog.DiscardHandler))
	}()
	defer func() {
		cancel()
		if err := <-served; err != nil {
			t.Error(err)
		}
	}()

	// probe connects from the box or from peer, and says whether something listens there.
	probe := func(peer bool, address string) bool {
		t.Helper()
		host, port, err := net.SplitHostPort(address)
		if err != nil {
			t.Fatal(err)
		}
		argv := []string{"bash", "-c", `exec 3<>"/dev/tcp/$0/$1"`, host, port}
		if peer {
			argv = append([]string{"ip", "netns", "exec", "peer"}, argv...)
		}
		return exec.Command(argv[0], argv[1:]...).Run() == nil
	}
	// comes waits for address, which the metrics listener finds at its next look.
	comes := func(address string) {
		t.Helper()
		for !probe(false, address) {
			select {
			case err := <-served:
				t.Fatalf("the metrics listener ended: %v", err)
			case <-t.Context().Done():
				t.Fatalf("%s never answered", address)
			case <-time.After(50 * time.Millisecond):
			}
		}
	}
	comes("192.0.2.1:9100")
	for address, want := range map[string]bool{"192.0.2.1:22": true, "192.0.2.1:9100": true, "192.0.3.1:22": true, "192.0.3.1:9100": false, "198.51.100.1:22": false, "198.51.100.1:9100": false} {
		if got := probe(true, address); got != want {
			t.Errorf("from the WAN, %s answers %v, want %v", address, got, want)
		}
	}

	session, err := net.Dial("tcp", "192.0.2.1:22")
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	from := bufio.NewReader(session)
	if banner, err := from.ReadString('\n'); err != nil || !strings.HasPrefix(banner, "SSH-2.0-") {
		t.Fatalf("banner %q: %v", banner, err)
	}

	before := restarts
	sync()
	if restarts != before {
		t.Fatal("an unchanged sync restarted sshd")
	}
	// The static address comes, a delegated one, and a virtual address moves here.
	sh("ip addr add 192.0.2.9/24 dev mgmt0; ip addr add 2001:db8::1/64 dev mgmt0 nodad; ip addr add 169.254.7.1/16 dev mgmt0; ip addr add 203.0.113.5/32 dev lo")
	sync()
	if restarts != before+1 {
		t.Fatalf("%d restarts for the new addresses", restarts-before)
	}
	for _, address := range []string{"192.0.2.1:22", "192.0.2.9:22", "169.254.7.1:22", "[2001:db8::1]:22"} {
		if !probe(false, address) {
			t.Errorf("%s does not answer", address)
		}
	}
	for _, address := range []string{"192.0.2.9:9100", "169.254.7.1:9100", "[2001:db8::1]:9100", "203.0.113.5:9100"} {
		comes(address)
	}
	for _, address := range []string{"198.51.100.1:22", "198.51.100.1:9100"} {
		if probe(true, address) {
			t.Errorf("%s answers after the change", address)
		}
	}
	// The connection from before the restart still speaks SSH: sshd answers our version with its key exchange.
	if _, err := io.WriteString(session, "SSH-2.0-test\r\n"); err != nil {
		t.Fatal(err)
	}
	if head, err := from.Peek(6); err != nil || head[5] != 20 { // SSH_MSG_KEXINIT
		t.Fatalf("the open connection after the restart: % x, %v", head, err)
	}
	response, err := http.Get("http://192.0.2.1:9100/")
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()

	sh("for i in $(seq 20 40); do ip addr add 192.0.3.$i/24 dev lan1; done")
	sync()
	for address, want := range map[string]bool{"192.0.2.1:22": true, "[2001:db8::1]:22": true, "192.0.3.1:22": true, "192.0.3.40:22": false} {
		if got := probe(false, address); got != want {
			t.Errorf("with more addresses than sshd takes, %s answers %v, want %v", address, got, want)
		}
	}
}
