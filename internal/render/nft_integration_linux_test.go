//go:build integration

package render

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"
)

// lab is a firewall namespace with a WAN and a LAN neighbour, wired with veth pairs named as the fixture's links.
type lab struct {
	t            *testing.T
	fw, wan, lan string
}

func (l *lab) run(ns string, args ...string) (string, error) {
	out, err := exec.Command("ip", append([]string{"netns", "exec", ns}, args...)...).CombinedOutput()
	return string(out), err
}

func (l *lab) must(ns string, args ...string) {
	l.t.Helper()
	if out, err := l.run(ns, args...); err != nil {
		l.t.Fatalf("%s %v: %v\n%s", ns, args, err, out)
	}
}

func newLab(t *testing.T) *lab {
	if os.Geteuid() != 0 {
		t.Skip("namespaces need root")
	}
	for _, tool := range []string{"nft", "ip", "python3", "ping"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Fatalf("%s is required", tool)
		}
	}
	tag := fmt.Sprint(os.Getpid())
	l := &lab{t: t, fw: "andaru-fw-" + tag, wan: "andaru-wan-" + tag, lan: "andaru-lan-" + tag}
	for _, ns := range []string{l.fw, l.wan, l.lan} {
		if out, err := exec.Command("ip", "netns", "add", ns).CombinedOutput(); err != nil {
			t.Fatalf("netns add: %v %s", err, out)
		}
		t.Cleanup(func() { _ = exec.Command("ip", "netns", "del", ns).Run() })
		l.must(ns, "ip", "link", "set", "lo", "up")
	}
	for _, side := range []struct{ fwName, peer, ns, fwAddr, peerAddr string }{
		{"ens18", "w0", l.wan, "10.1.0.1/24", "10.1.0.2/24"},
		{"ens19", "l0", l.lan, "10.2.0.1/24", "10.2.0.2/24"},
	} {
		l.must(l.fw, "ip", "link", "add", side.fwName, "type", "veth", "peer", "name", side.peer, "netns", side.ns)
		l.must(l.fw, "ip", "addr", "add", side.fwAddr, "dev", side.fwName)
		l.must(l.fw, "ip", "link", "set", side.fwName, "up")
		l.must(side.ns, "ip", "addr", "add", side.peerAddr, "dev", side.peer)
		l.must(side.ns, "ip", "link", "set", side.peer, "up")
		l.must(side.ns, "ip", "route", "add", "default", "via", strings.Split(side.fwAddr, "/")[0])
	}
	l.must(l.fw, "sysctl", "-qw", "net.ipv4.ip_forward=1")
	return l
}

// load renders the declaration and loads its filter into the firewall namespace.
func (l *lab) load(in Input) {
	l.t.Helper()
	f, ok := nftFile(l.t, render(l.t, in))
	if !ok {
		l.t.Fatal("no filter rendered")
	}
	script := filepath.Join(l.t.TempDir(), "andaru.nft")
	if err := os.WriteFile(script, []byte(f.Content), 0o600); err != nil {
		l.t.Fatal(err)
	}
	l.must(l.fw, "nft", "-f", script)
}

// listen starts a TCP server in ns on port that writes the peer address of each connection to a file.
func (l *lab) listen(ns string, port int) string {
	l.t.Helper()
	peers := filepath.Join(l.t.TempDir(), "peers")
	cmd := exec.Command("ip", "netns", "exec", ns, "python3", "-c", fmt.Sprintf(`
import socket
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind(("0.0.0.0", %d)); s.listen()
print("ready", flush=True)
while True:
    c, peer = s.accept(); open(%q, "a").write(peer[0] + "\n"); c.close()
`, port, peers))
	startReady(l.t, cmd)
	return peers
}

// startReady starts cmd and returns once it prints "ready", which a listener does once it listens.
func startReady(t *testing.T, cmd *exec.Cmd) {
	t.Helper()
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err = cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
	got := make(chan string, 1)
	go func() { line, _ := bufio.NewReader(out).ReadString('\n'); got <- line }()
	select {
	case line := <-got:
		if line != "ready\n" {
			t.Fatalf("listener did not start: %q", line)
		}
	case <-time.After(10 * time.Second): // a hang guard: a listener that starts prints its line at once
		t.Fatal("listener printed nothing in 10 s")
	}
}

// connects reports whether a TCP connection from ns reaches addr:port within a second.
func (l *lab) connects(ns, addr string, port int) bool { return l.connectsWithin(ns, addr, port, 1) }

func (l *lab) connectsWithin(ns, addr string, port int, seconds float64) bool {
	_, err := l.run(ns, "python3", "-c", fmt.Sprintf(`import socket; socket.create_connection((%q, %d), timeout=%g).close()`, addr, port, seconds))
	return err == nil
}

var (
	managementDrop    = regexp.MustCompile(`(?m)^\s*(.* tcp dport (?:22|8443)) drop # handle (\d+)$`)
	managementCounter = regexp.MustCompile(`tcp dport (?:22|8443) counter packets (\d+)`)
)

// droppedByManagement sends one SYN from src to addr:port and reports whether a management drop rule dropped it:
// it waits for the rules' counters to rise, an event, rather than for a connection to time out (#492).
func (l *lab) droppedByManagement(ns, src, addr string, port int) bool {
	l.t.Helper()
	chain := func() string {
		out, err := l.run(l.fw, "nft", "-a", "list", "chain", "inet", "andaru", "input")
		if err != nil {
			l.t.Fatalf("list the input chain: %v %s", err, out)
		}
		return out
	}
	// Count the management drops: the rendered rules carry no counter.
	for _, m := range managementDrop.FindAllStringSubmatch(chain(), -1) {
		l.must(l.fw, "nft", "replace", "rule", "inet", "andaru", "input", "handle", m[2], m[1]+" counter drop")
	}
	dropped := func() int {
		n := 0
		for _, m := range managementCounter.FindAllStringSubmatch(chain(), -1) {
			v, _ := strconv.Atoi(m[1])
			n += v
		}
		return n
	}
	before := dropped()
	family := "AF_INET"
	if strings.Contains(addr, ":") {
		family = "AF_INET6"
	}
	// A non-blocking connect sends one SYN and returns; closing the socket sends nothing more.
	l.must(ns, "python3", "-c", fmt.Sprintf(`import socket; s = socket.socket(socket.%s); s.bind((%q, 0)); s.setblocking(False); s.connect_ex((%q, %d))`, family, src, addr, port))
	// The deadline only fails a SYN that never reached the rule.
	for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
		if dropped() > before {
			return true
		}
	}
	return false
}

func (l *lab) pings(ns, addr string) bool {
	_, err := l.run(ns, "ping", "-c1", "-W1", addr)
	return err == nil
}

// unanswered waits until ns has resolved addr on dev or given up on it, and reports whether it gave up: a FAILED
// neighbour entry means every solicitation the kernel sent, until it stopped, went unanswered.
func (l *lab) unanswered(ns, dev, addr string) (bool, string) {
	l.t.Helper()
	for end := time.Now().Add(30 * time.Second); time.Now().Before(end); time.Sleep(50 * time.Millisecond) {
		out, _ := l.run(ns, "ip", "neigh", "show", addr, "dev", dev)
		if strings.Contains(out, "lladdr") || strings.Contains(out, "FAILED") {
			return !strings.Contains(out, "lladdr"), out
		}
	}
	l.t.Fatalf("%s neither resolved nor failed %s", ns, addr)
	return false, ""
}

func TestFilterInNamespace(t *testing.T) {
	l := newLab(t)
	// Another subsystem's table must survive every load.
	l.must(l.fw, "nft", "add", "table", "inet", "podman")
	l.must(l.fw, "nft", "add", "chain", "inet", "podman", "keep")

	// The starter policy, with one drop placed above the LAN's accept for port 8080.
	in := change(t, fixture(t, "filter-two-zones"), func(d map[string]any) {
		svc := map[string]any{"id": "svc_00000009-0000-4000-8000-000000000009", "name": "alt-web", "protocol": "tcp", "ports": []any{"8080"}}
		aliases := d["aliases"].(map[string]any)
		aliases["ports"] = append(aliases["ports"].([]any), svc)
		drop := map[string]any{"id": "rul_00000009-0000-4000-8000-000000000009", "name": "no alt-web", "enabled": true, "action": "drop",
			"from": map[string]any{"zones": []any{"zon_00000002-0000-4000-8000-000000000002"}, "addresses": []any{}}, "to": map[string]any{"zones": []any{}, "addresses": []any{}}, "ports": []any{svc["id"]}, "log": false}
		d["rules"] = append([]any{drop}, d["rules"].([]any)...)
	})
	l.load(in)
	l.load(in) // replacing the table again is one atomic transaction

	if !l.pings(l.lan, "10.2.0.1") {
		t.Error("the LAN cannot ping the firewall, which a starter rule allows")
	}
	// Three echo requests of one ping: one attempt.
	if _, err := l.run(l.wan, "ping", "-c3", "-i0.2", "-W1", "10.1.0.1"); err == nil {
		t.Error("unsolicited WAN ping reached the firewall")
	}
	l.listen(l.fw, 22)
	if !l.connects(l.lan, "10.2.0.1", 22) {
		t.Error("SSH on the management segment was refused")
	}
	if l.connects(l.wan, "10.1.0.1", 22) {
		t.Error("SSH from the WAN reached the firewall")
	}
	peers := l.listen(l.wan, 80)
	l.listen(l.wan, 8080)
	if !l.connects(l.lan, "10.1.0.2", 80) {
		t.Fatal("the LAN cannot reach the WAN")
	}
	// The server records the peer after accept, which can land after the client returns.
	var seen []byte
	for end := time.Now().Add(10 * time.Second); time.Now().Before(end) && strings.TrimSpace(string(seen)) != "10.1.0.1"; time.Sleep(20 * time.Millisecond) {
		seen, _ = os.ReadFile(peers)
	}
	if strings.TrimSpace(string(seen)) != "10.1.0.1" {
		t.Errorf("the WAN saw %q, want the masqueraded 10.1.0.1", seen)
	}
	// Linux sends a SYN again after a second: waiting past it makes the attempt one of two SYNs at least.
	if l.connectsWithin(l.lan, "10.1.0.2", 8080, 2.5) {
		t.Error("a drop placed above the LAN's accept did not win")
	}
	l.listen(l.lan, 81)
	if l.connects(l.wan, "10.2.0.2", 81) {
		t.Error("unsolicited WAN traffic was forwarded to the LAN")
	}
	if out, err := l.run(l.fw, "nft", "list", "table", "inet", "podman"); err != nil || !strings.Contains(out, "chain keep") {
		t.Errorf("the podman table was touched: %v %s", err, out)
	}

	// The drop's connection attempt counts once, though its SYN was sent again; each refused attempt the policy
	// dropped counts too (the WAN's ping and SSH to the firewall, its connection to the LAN), and an allowed
	// connection's traffic after its first packet counts to the rule that allowed it.
	counters := l.namedCounters()
	if got := counters["rule rul_00000009-0000-4000-8000-000000000009"]; got < 2 {
		t.Errorf("the drop saw %d SYNs, want 2 or more", got)
	}
	if got := counters["attempts rul_00000009-0000-4000-8000-000000000009"]; got != 1 {
		t.Errorf("the drop counted %d attempts, want 1", got)
	}
	if got := counters["attempts "+policyCounter+"input"]; got != 2 {
		t.Errorf("the input policy counted %d attempts, want 2", got)
	}
	if got := counters["attempts "+policyCounter+"forward"]; got != 1 {
		t.Errorf("the forward policy counted %d attempts, want 1", got)
	}
	// The LAN's connection to the WAN's port 80, past its SYN: the SYN-ACK, the ACK and the closing packets at least.
	if got := counters["connections rul_00000003-0000-4000-8000-000000000003"]; got < 3 {
		t.Errorf("the LAN's allow rule counted %d packets of its connection, want 3 or more: %v", got, counters)
	}
}

// namedCounters is the packets of each named counter of the firewall's table, by its kind and comment, and of each
// rule's own counters, by "rule" and its comment.
func (l *lab) namedCounters() map[string]uint64 {
	l.t.Helper()
	out, err := l.run(l.fw, "nft", "-t", "-j", "list", "table", "inet", "andaru")
	if err != nil {
		l.t.Fatalf("list table: %v %s", err, out)
	}
	var listing struct {
		Nftables []struct {
			Counter *struct {
				Name, Comment string
				Packets       uint64
			} `json:"counter"`
			Rule *struct {
				Comment string
				Expr    []json.RawMessage
			} `json:"rule"`
		} `json:"nftables"`
	}
	if err := json.Unmarshal([]byte(out), &listing); err != nil {
		l.t.Fatal(err)
	}
	counters := map[string]uint64{}
	for _, item := range listing.Nftables {
		if c := item.Counter; c != nil {
			counters[strings.Split(c.Name, "_")[0]+" "+c.Comment] += c.Packets
		}
		if r := item.Rule; r != nil && r.Comment != "" {
			for _, raw := range r.Expr {
				var e struct{ Counter *struct{ Packets uint64 } }
				if json.Unmarshal(raw, &e) == nil && e.Counter != nil {
					counters["rule "+r.Comment] += e.Counter.Packets
				}
			}
		}
	}
	return counters
}

// Port forwards in a real kernel: the WAN reaches the LAN host through the forward and the firewall through a
// self target, sees nothing directly, and an excluded source is not translated.
func TestPortForwardsInNamespace(t *testing.T) {
	l := newLab(t)
	in := change(t, fixture(t, "nat-port-forwards"), func(d map[string]any) {
		// The forwards below reach the firewall's SSH, which answers while it is on.
		d["management"].(map[string]any)["ssh"] = map[string]any{"enabled": true, "port": 22, "passwords": false}
		for _, f := range d["nat"].(map[string]any)["portForwards"].([]any) {
			if target, ok := f.(map[string]any)["target"].(map[string]any); ok && target["address"] != nil {
				target["address"] = "10.2.0.2"
			}
		}
		// The exclusion now names the WAN neighbour, so its connections on 1000-1001 stay untranslated.
		addresses := d["aliases"].(map[string]any)["addresses"].([]any)
		addresses[len(addresses)-1].(map[string]any)["address"] = "10.1.0.2"
	})
	l.load(in)
	peers := l.listen(l.lan, 80)
	l.listen(l.lan, 2000)
	l.listen(l.fw, 22)
	if !l.connects(l.wan, "10.1.0.1", 8080) {
		t.Fatal("the forward 8080 to the LAN host did not connect")
	}
	var seen []byte
	for end := time.Now().Add(10 * time.Second); time.Now().Before(end) && strings.TrimSpace(string(seen)) == ""; time.Sleep(20 * time.Millisecond) {
		seen, _ = os.ReadFile(peers)
	}
	if strings.TrimSpace(string(seen)) != "10.1.0.2" {
		t.Errorf("the LAN host saw %q, want the real client 10.1.0.2", seen)
	}
	if l.connects(l.wan, "10.2.0.2", 80) {
		t.Error("the LAN host was reachable directly; the associated rule must admit only translated connections")
	}
	if !l.connects(l.wan, "10.1.0.1", 2222) {
		t.Error("the forward 2222 to the firewall's SSH did not connect")
	}
	if l.connects(l.wan, "10.1.0.1", 1000) {
		t.Error("an excluded source was translated")
	}
	// Allowed sources hold for a forward to the firewall's SSH as for a rule (#492).
	for _, c := range []struct {
		source string
		want   bool
	}{{"10.1.0.2", true}, {"10.2.0.99", false}} {
		l.load(change(t, in, func(d map[string]any) { d["management"].(map[string]any)["allowedSources"] = []any{c.source} }))
		if c.want && !l.connectsWithin(l.wan, "10.1.0.1", 2222, 10) {
			t.Errorf("allowed sources %s: the forward 2222 to the firewall's SSH did not connect", c.source)
		}
		if !c.want && !l.droppedByManagement(l.wan, "10.1.0.2", "10.1.0.1", 2222) {
			t.Errorf("allowed sources %s: no management rule dropped the forward 2222 to the firewall's SSH", c.source)
		}
	}
}

// 1:1 in a real kernel: the WAN reaches the inside host on its own external address, the host leaves through it,
// and a LAN client reflected onto the external address is answered through the firewall.
func TestOneToOneInNamespace(t *testing.T) {
	l := newLab(t)
	l.must(l.fw, "ip", "addr", "add", "10.1.0.29/24", "dev", "ens18")
	in := change(t, fixture(t, "nat-one-to-one"), func(d map[string]any) {
		segments := d["segments"].([]any)
		segments[0].(map[string]any)["addressing"].(map[string]any)["ipv4"] = map[string]any{"mode": "static", "addresses": []any{"10.1.0.1/24", "10.1.0.29/24"}, "gateway": "10.1.0.2"}
		segments[1].(map[string]any)["addressing"].(map[string]any)["ipv4"] = map[string]any{"mode": "static", "addresses": []any{"10.2.0.1/24"}}
		nat := d["nat"].(map[string]any)
		server := nat["oneToOne"].([]any)[1].(map[string]any)
		server["external"], server["internal"] = "10.1.0.29", "10.2.0.2"
		nat["oneToOne"] = nat["oneToOne"].([]any)[:2]
		delete(nat, "portForwards")
		// 1:1 has no associated rule: the policy admits the WAN to the host, as an operator would write it.
		d["rules"] = append(d["rules"].([]any), map[string]any{"id": "rul_00000009-0000-4000-8000-000000000009", "name": "to the server",
			"enabled": true, "action": "accept", "from": map[string]any{"zones": []any{"zon_00000001-0000-4000-8000-000000000001"}, "addresses": []any{}}, "to": map[string]any{"zones": []any{"zon_00000002-0000-4000-8000-000000000002"}, "addresses": []any{}}, "ports": []any{}, "log": false})
	})
	l.load(in)
	wait := func(peers, want string) {
		t.Helper()
		var seen []byte
		for end := time.Now().Add(10 * time.Second); time.Now().Before(end) && !strings.Contains(string(seen), want); time.Sleep(20 * time.Millisecond) {
			seen, _ = os.ReadFile(peers)
		}
		if !strings.Contains(string(seen), want) {
			t.Errorf("peers %q, want %s", seen, want)
		}
	}
	inside := l.listen(l.lan, 80)
	if !l.connects(l.wan, "10.1.0.29", 80) {
		t.Fatal("the WAN did not reach the inside host on its external address")
	}
	wait(inside, "10.1.0.2")
	outside := l.listen(l.wan, 81)
	if !l.connects(l.lan, "10.1.0.2", 81) {
		t.Fatal("the inside host could not reach the WAN")
	}
	wait(outside, "10.1.0.29")
	// Reflection: the LAN host asks its own external address and is answered through the firewall.
	if !l.connects(l.lan, "10.1.0.29", 80) {
		t.Error("reflection to the external address did not connect")
	}
	wait(inside, "10.2.0.1")
}

// Codex's case: forward A (self:2222 to the firewall's SSH, auto rule) and forward B (a routed address's 2222 to the
// same SSH, filterRule none). B's connections must meet the policy, not A's rule.
func TestForwardRuleAdmitsOnlyItsOwnTranslations(t *testing.T) {
	l := newLab(t)
	in := change(t, fixture(t, "nat-port-forwards"), func(d map[string]any) {
		addresses := d["aliases"].(map[string]any)["addresses"].([]any)
		addresses = append(addresses, map[string]any{"id": "adr_00000008-0000-4000-8000-000000000008", "name": "routed", "kind": "host", "address": "10.9.9.9"})
		d["aliases"].(map[string]any)["addresses"] = addresses
		nat := d["nat"].(map[string]any)
		forwards := nat["portForwards"].([]any)
		b := map[string]any{"id": "pfw_00000009-0000-4000-8000-000000000009", "name": "routed-ssh", "enabled": true,
			"ingressZones": []any{"zon_00000001-0000-4000-8000-000000000001"}, "protocol": "tcp", "from": []any{},
			"to": map[string]any{"address": "adr_00000008-0000-4000-8000-000000000008"}, "ports": "2222",
			"target": map[string]any{"address": "10.1.0.1"}, "targetPort": 22, "filterRule": "none"}
		nat["portForwards"] = []any{forwards[3], b}
	})
	l.load(in)
	l.must(l.wan, "ip", "route", "add", "10.9.9.9/32", "via", "10.1.0.1")
	l.listen(l.fw, 22)
	if !l.connects(l.wan, "10.1.0.1", 2222) {
		t.Fatal("forward A did not connect")
	}
	if l.connects(l.wan, "10.9.9.9", 2222) {
		t.Error("forward B, which has no rule, was admitted by forward A's rule")
	}
}

// Virtual addresses in a real kernel: forwards from the WAN reach a service on the dummy device in both
// families, and the virtual address itself is not open to the WAN.
func TestVirtualAddressesInNamespace(t *testing.T) {
	l := newLab(t)
	in := change(t, fixture(t, "virtual"), func(d map[string]any) {
		for _, f := range d["nat"].(map[string]any)["portForwards"].([]any) {
			if f.(map[string]any)["protocol"] == "udp" {
				f.(map[string]any)["protocol"] = "tcp"
			}
		}
	})
	l.must(l.fw, "ip", "link", "add", "andaru-vip", "type", "dummy")
	l.must(l.fw, "ip", "addr", "add", "172.16.53.53/32", "dev", "andaru-vip")
	l.must(l.fw, "ip", "addr", "add", "fd00:53:53:53:53:53:53:53/128", "dev", "andaru-vip")
	l.must(l.fw, "ip", "link", "set", "andaru-vip", "up")
	l.must(l.fw, "ip", "-6", "addr", "add", "fd00:1::1/64", "dev", "ens18", "nodad")
	l.must(l.wan, "ip", "-6", "addr", "add", "fd00:1::2/64", "dev", "w0", "nodad")
	l.must(l.wan, "ip", "-6", "route", "add", "default", "via", "fd00:1::1")
	l.load(in)
	cmd := exec.Command("ip", "netns", "exec", l.fw, "python3", "-c", `
import socket, threading
def bound(port):
    s = socket.socket(socket.AF_INET6); s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind(("::", port)); s.listen()
    return s
def serve(s):
    while True: s.accept()[0].close()
for s in [bound(p) for p in (53, 22)]: threading.Thread(target=serve, args=(s,), daemon=True).start()
print("ready", flush=True)
threading.Event().wait()
`)
	startReady(t, cmd)
	for _, c := range []struct {
		addr string
		port int
		want bool
		what string
	}{
		{"10.1.0.1", 53, true, "the IPv4 forward to the virtual address"},
		{"fd00:1::1", 53, true, "the IPv6 forward to the virtual address"},
		{"fd00:1::1", 2222, true, "the IPv6 forward to the firewall's own port 22"},
		{"172.16.53.53", 53, false, "the virtual address itself, from the WAN"},
		{"fd00:53:53:53:53:53:53:53", 53, false, "the IPv6 virtual address itself, from the WAN"},
	} {
		l.must(l.wan, "ip", "route", "replace", "172.16.53.53/32", "via", "10.1.0.1")
		if got := l.connects(l.wan, c.addr, c.port); got != c.want {
			t.Errorf("%s: connected %v, want %v", c.what, got, c.want)
		}
	}
}

// With allowed sources set, a rule from the management segment's zone to the firewall opens everything there but
// SSH and the web interface, which stay limited to the allowed sources.
func TestAllowedSourcesOutrankRules(t *testing.T) {
	l := newLab(t)
	l.load(change(t, fixture(t, "filter-two-zones"), func(d map[string]any) {
		d["management"].(map[string]any)["allowedSources"] = []any{"10.2.0.99"}
		d["rules"] = []any{map[string]any{"id": "rul_00000009-0000-4000-8000-000000000009", "name": "LAN to this firewall", "enabled": true, "action": "accept",
			"from":  map[string]any{"zones": []any{"zon_00000002-0000-4000-8000-000000000002"}, "addresses": []any{}},
			"to":    map[string]any{"zones": []any{firewallZone}, "addresses": []any{}},
			"ports": []any{}, "log": false}}
	}))
	l.listen(l.fw, 22)
	l.listen(l.fw, 8080)
	if !l.connects(l.lan, "10.2.0.1", 8080) {
		t.Error("the rule to the firewall did not let the LAN in")
	}
	if l.connects(l.lan, "10.2.0.1", 22) {
		t.Error("the rule to the firewall opened SSH to a host the allowed sources leave out")
	}
}

// Linux answers on any of its addresses from any interface, so allowed sources hold on every interface: a rule from
// another segment to this firewall reaches neither SSH, on any address, nor the web interface's address, in either
// family (#492). Without allowed sources such a rule still opens them.
func TestAllowedSourcesHoldOnEveryInterface(t *testing.T) {
	l := newLab(t)
	guest := "andaru-guest-" + fmt.Sprint(os.Getpid())
	if out, err := exec.Command("ip", "netns", "add", guest).CombinedOutput(); err != nil {
		t.Fatalf("netns add: %v %s", err, out)
	}
	t.Cleanup(func() { _ = exec.Command("ip", "netns", "del", guest).Run() })
	l.must(guest, "ip", "link", "set", "lo", "up")
	l.must(l.fw, "ip", "link", "add", "ens20", "type", "veth", "peer", "name", "g0", "netns", guest)
	l.must(l.fw, "ip", "link", "set", "ens20", "up")
	l.must(guest, "ip", "link", "set", "g0", "up")
	for _, a := range []struct{ ns, dev, addr, via string }{
		{l.fw, "ens19", "fd00:2::1/64", ""}, {l.fw, "ens20", "10.3.0.1/24", ""}, {l.fw, "ens20", "fd00:3::1/64", ""},
		{l.lan, "l0", "10.2.0.99/24", ""}, {l.lan, "l0", "fd00:2::99/64", "fd00:2::1"},
		{guest, "g0", "10.3.0.2/24", "10.3.0.1"}, {guest, "g0", "fd00:3::2/64", "fd00:3::1"},
	} {
		args := []string{"ip", "addr", "add", a.addr, "dev", a.dev}
		if strings.Contains(a.addr, ":") {
			args = append(args, "nodad")
		}
		l.must(a.ns, args...)
		if a.via != "" {
			l.must(a.ns, "ip", "route", "add", "default", "via", a.via)
		}
	}
	// One listener per port, on both families, so a refused connection is the filter's doing.
	cmd := exec.Command("ip", "netns", "exec", l.fw, "python3", "-c", `
import socket, sys, threading
def bound(port):
    s = socket.socket(socket.AF_INET6); s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind(("::", port)); s.listen(); return s
def serve(s):
    while True: s.accept()[0].close()
for s in [bound(22), bound(8443)]: threading.Thread(target=serve, args=(s,), daemon=True).start()
print("ready", flush=True); threading.Event().wait()
`)
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
	if line, err := bufio.NewReader(out).ReadString('\n'); line != "ready\n" {
		t.Fatalf("the listeners did not start: %q %v", line, err)
	}
	type probe struct {
		ns, src, addr string
		port          int
		want          bool
	}
	check := func(probes []probe) {
		t.Helper()
		for _, p := range probes {
			if !p.want {
				if !l.droppedByManagement(p.ns, p.src, p.addr, p.port) {
					t.Errorf("%s from %s to [%s]:%d: no management rule dropped it", p.ns, p.src, p.addr, p.port)
				}
				continue
			}
			// The timeout only fails a connection that never opens.
			_, err := l.run(p.ns, "python3", "-c", fmt.Sprintf(`import socket; socket.create_connection((%q, %d), timeout=10, source_address=(%q, 0)).close()`, p.addr, p.port, p.src))
			if err != nil {
				t.Errorf("%s from %s to [%s]:%d: did not connect: %v", p.ns, p.src, p.addr, p.port, err)
			}
		}
	}

	in := fixture(t, "filter-management-everywhere")
	l.load(in)
	check([]probe{
		// The allowed sources manage from the management segment; a rule from there opens the firewall, but not its
		// management, to another host.
		{l.lan, "10.2.0.99", "10.2.0.1", 22, true}, {l.lan, "10.2.0.99", "10.2.0.1", 8443, true}, {l.lan, "fd00:2::99", "fd00:2::1", 22, true},
		{l.lan, "10.2.0.2", "10.2.0.1", 22, false}, {l.lan, "10.2.0.2", "10.2.0.1", 8443, false},
		// Nor does the guest rule from the guest segment.
		{guest, "10.3.0.2", "10.2.0.1", 8443, false}, {guest, "10.3.0.2", "10.2.0.1", 22, false}, {guest, "10.3.0.2", "10.3.0.1", 22, false},
		{guest, "fd00:3::2", "fd00:2::1", 22, false}, {guest, "fd00:3::2", "fd00:3::1", 22, false},
		// Port 8443 on an address the web interface does not listen on is the rules' to open, as an add-on's.
		{guest, "10.3.0.2", "10.3.0.1", 8443, true}, {guest, "fd00:3::2", "fd00:2::1", 8443, true}, {l.lan, "10.2.0.2", "10.3.0.1", 8443, true},
	})

	// In recovery the web interface moves to the guest segment's address, which only the recovery accept opens.
	l.load(change(t, in, func(d map[string]any) {
		d["management"].(map[string]any)["recoverySegments"] = []any{"seg_00000003-0000-4000-8000-000000000003"}
	}))
	check([]probe{{l.lan, "10.2.0.2", "10.3.0.1", 8443, false}, {guest, "10.3.0.2", "10.3.0.1", 8443, false}})
	l.must(l.fw, "nft", "add", "element", "inet", "andaru", "recovery", "{ ens20 }")
	check([]probe{
		{guest, "10.3.0.2", "10.3.0.1", 8443, true}, {guest, "10.3.0.2", "10.3.0.1", 22, true},
		{l.lan, "10.2.0.2", "10.3.0.1", 8443, false},
	})

	l.load(change(t, in, func(d map[string]any) { delete(d["management"].(map[string]any), "allowedSources") }))
	check([]probe{
		{l.lan, "10.2.0.2", "10.2.0.1", 22, true},
		{guest, "10.3.0.2", "10.2.0.1", 8443, true}, {guest, "fd00:3::2", "fd00:2::1", 22, true},
	})
}

// A side's zone and addresses must both match, "not" leaves the named addresses out, and only a rule that names
// the firewall reaches it: "any" is every network, never the box.
func TestRuleSidesInNamespace(t *testing.T) {
	l := newLab(t)
	const lanZone, peer, other = "zon_00000002-0000-4000-8000-000000000002", "adr_00000008-0000-4000-8000-000000000008", "adr_00000009-0000-4000-8000-000000000009"
	side := func(zones []any, not bool, addresses ...any) map[string]any {
		s := map[string]any{"zones": zones, "addresses": append([]any{}, addresses...)}
		if not {
			s["not"] = true
		}
		return s
	}
	with := func(from, to map[string]any) {
		t.Helper()
		l.load(change(t, fixture(t, "filter-two-zones"), func(d map[string]any) {
			aliases := d["aliases"].(map[string]any)
			aliases["addresses"] = append(aliases["addresses"].([]any),
				map[string]any{"id": peer, "name": "the LAN peer", "kind": "host", "address": "10.2.0.2"},
				map[string]any{"id": other, "name": "another host", "kind": "host", "address": "10.2.0.99"})
			d["rules"] = []any{map[string]any{"id": "rul_00000009-0000-4000-8000-000000000009", "name": "the rule", "enabled": true, "action": "accept",
				"from": from, "to": to, "ports": []any{}, "log": false}}
		}))
	}
	l.listen(l.wan, 8080)
	l.listen(l.fw, 8080)
	lan, anywhere, firewall := []any{lanZone}, side([]any{}, false), side([]any{firewallZone}, false)
	out := func() bool { return l.connects(l.lan, "10.1.0.2", 8080) }
	in := func() bool { return l.connects(l.lan, "10.2.0.1", 8080) }

	with(side(lan, false, peer), anywhere)
	if !out() {
		t.Error("the peer, arriving from its zone, was refused")
	}
	if in() {
		t.Error("a rule to any network reached the firewall itself")
	}
	with(side(lan, false, other), anywhere)
	if out() {
		t.Error("a host the rule does not name passed because its zone matched")
	}
	with(side([]any{"zon_00000001-0000-4000-8000-000000000001"}, false, peer), anywhere)
	if out() {
		t.Error("a host arriving from another zone passed because its address matched")
	}
	with(side(lan, true, peer), anywhere)
	if out() {
		t.Error("a host the rule leaves out passed")
	}
	with(side(lan, true, other), anywhere)
	if !out() {
		t.Error("a host the rule does not leave out was refused")
	}
	with(side(lan, false, peer), firewall)
	if !in() {
		t.Error("a rule to the firewall did not reach it")
	}
	if out() {
		t.Error("a rule to the firewall let traffic through it")
	}
}

// The heaviest line a forward renders, with as many left-out sources as validation allows (config.maxLeftOut),
// still loads: the kernel caps the matches on one rule.
func TestLeftOutCapLoads(t *testing.T) {
	l := newLab(t)
	const maxLeftOut = 40
	in := change(t, fixture(t, "nat-port-forwards"), func(d map[string]any) {
		aliases := d["aliases"].(map[string]any)
		var from []any
		for i := range maxLeftOut {
			id := fmt.Sprintf("adr_%08x-0000-4000-8000-%012x", 0x100+i, 0x100+i)
			aliases["addresses"] = append(aliases["addresses"].([]any), map[string]any{"id": id, "name": id[:12], "kind": "network", "prefix": fmt.Sprintf("10.%d.0.0/16", 100+i)})
			from = append(from, id)
		}
		f := d["nat"].(map[string]any)["portForwards"].([]any)[2].(map[string]any)
		f["from"], f["fromNegated"], f["protocol"], f["log"] = from, true, "tcp-udp", true
		f["to"], f["toNegated"] = map[string]any{"address": from[0]}, true
	})
	l.load(in)
}

func TestInlineLiteralsLoad(t *testing.T) {
	l := newLab(t)
	const maxLeftOut = 40
	leftOutV6 := make([]any, maxLeftOut)
	for i := range maxLeftOut {
		leftOutV6[i] = fmt.Sprintf("2001:db8:%x::/47", (i+1)*2)
	}
	in := change(t, fixture(t, "nat-port-forwards"), func(d map[string]any) {
		d["management"].(map[string]any)["allowedSources"] = []any{"10.0.0.1", "10.0.0.0/24", "10.0.1.1-10.0.1.5", "2001:db8::1"}
		d["rules"] = append(d["rules"].([]any),
			map[string]any{
				"id": "rul_00000011-0000-4000-8000-000000000011", "name": "lit", "enabled": true, "action": "accept",
				"from":  map[string]any{"zones": []any{}, "addresses": []any{"10.0.0.1", "10.0.0.10-10.0.0.20"}},
				"to":    map[string]any{"zones": []any{}, "addresses": []any{"198.51.100.0/24", "198.51.100.10-198.51.100.20"}, "not": true},
				"ports": []any{"tcp/443", "udp/53,5353", "tcp/8000-8080", "icmp", "icmp/echo-request"},
				"log":   false,
			},
			map[string]any{
				"id": "rul_00000012-0000-4000-8000-000000000012", "name": "lit-v6", "enabled": true, "action": "reject",
				"from":  map[string]any{"zones": []any{}, "addresses": []any{"2001:db8::1-2001:db8::ff"}, "not": true},
				"to":    map[string]any{"zones": []any{}, "addresses": []any{"2001:db8::/64"}},
				"ports": []any{"tcp/443", "icmpv6"},
				"log":   false,
			},
		)
		pfs := d["nat"].(map[string]any)["portForwards"].([]any)
		pf0 := pfs[0].(map[string]any)
		pf0["from"] = []any{"198.51.100.7"}
		pf0["to"] = map[string]any{"address": "203.0.113.5"}
		// Heaviest port forward line with 40 negated non-byte-aligned IPv6 CIDRs must stay under the kernel rule size cap.
		pf2 := pfs[2].(map[string]any)
		pf2["family"], pf2["from"], pf2["fromNegated"], pf2["protocol"], pf2["log"] = "ipv6", leftOutV6, true, "tcp-udp", true
		pf2["to"], pf2["toNegated"], pf2["target"] = map[string]any{"address": "2001:db8:fe::/47"}, true, map[string]any{"self": true}
		d["nat"].(map[string]any)["oneToOne"] = []any{
			map[string]any{
				"id": "oto_00000015-0000-4000-8000-000000000015", "name": "lit-o2o", "enabled": true,
				"zone": "zon_00000001-0000-4000-8000-000000000001", "external": "203.0.113.50", "internal": "192.0.2.50",
				"destination": []any{"198.51.100.9", "198.51.100.10-198.51.100.20"}, "destinationNegated": true,
			},
		}
	})
	l.load(in)
}

// The WireGuard interfaces' zone sets and listen-port rules load, scoped to uplinks or to named segments.
func TestWireGuardFilterLoads(t *testing.T) {
	l := newLab(t)
	l.load(fixture(t, "wireguard"))
	out, err := l.run(l.fw, "nft", "list", "chain", "inet", "andaru", "input")
	if err != nil || !strings.Contains(out, "iifname @uplinks udp dport 51820 accept") || !strings.Contains(out, `udp dport 51821 accept`) {
		t.Fatalf("%v\n%s", err, out)
	}
}

// The IPsec connections' rules load: IKE, NAT-T and ESP input, XFRM interfaces in their zones, and a policy-based
// connection's zone matched by its reqid, also kept out of the masquerade.
func TestIPsecFilterLoads(t *testing.T) {
	l := newLab(t)
	l.load(fixture(t, "ipsec"))
	req := strconv.Itoa(ipsecReqid("ips_00000002-0000-4000-8000-000000000002", map[int]bool{}))
	for chain, want := range map[string][]string{
		"input":       {"iifname @uplinks udp dport { 500, 4500 } accept", "meta ipsec exists ipsec in reqid " + req, `iifname "ens18" udp dport 500 accept`},
		"forward":     {"ipsec out reqid " + req},
		"postrouting": {"ipsec out reqid " + req + " accept"},
	} {
		out, err := l.run(l.fw, "nft", "list", "chain", "inet", "andaru", chain)
		for _, line := range want {
			if err != nil || !strings.Contains(out, line) {
				t.Fatalf("%s lacks %q: %v\n%s", chain, line, err, out)
			}
		}
	}
}

// The OpenVPN instances' rules load: a server's listen port on the uplinks, its interface in its zone, and a client
// with uplinkNat among the uplinks.
func TestOpenVPNFilterLoads(t *testing.T) {
	l := newLab(t)
	l.load(fixture(t, "openvpn"))
	out, err := l.run(l.fw, "nft", "list", "chain", "inet", "andaru", "input")
	if err != nil || !strings.Contains(out, "iifname @uplinks udp dport 1194 accept") {
		t.Fatalf("%v\n%s", err, out)
	}
	out, err = l.run(l.fw, "nft", "list", "set", "inet", "andaru", "uplinks")
	if err != nil || !strings.Contains(out, `"ovpn1"`) {
		t.Fatalf("%v\n%s", err, out)
	}
}
